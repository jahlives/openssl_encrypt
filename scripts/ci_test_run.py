#!/usr/bin/env python3
"""Run the full unit-test suite on the GitLab host and compare it to a baseline.

gitlab#345: the development container needs ~1.5 h for the suite; the GitLab
runner (tag ``high-cpu``) has the exact hash-pinned environment. This helper
turns the CI ``test`` job into the remote executor for the TDD baseline/after
comparison WITHOUT ever putting an untested commit on a development branch:

  1. push the current HEAD (or --rev) to a scratch branch ``ci/<name>``;
  2. create a pipeline for it and poll the ``test`` job;
  3. download its ``junit.xml`` artifact;
  4. compare it by test id with a baseline junit -- by default the junit of
     the newest ``test`` job on --baseline-ref whose junit artifact still
     exists (successful first, then failed), or an explicit --baseline-pipeline /
     --baseline-job / --baseline-file; a missing or non-XML artifact is skipped;
  5. print regressions (pass before, fail after) and newly passing tests;
     exit 1 on regressions, 2 on infrastructure errors;
  6. optionally delete the scratch branch (--cleanup).

Authentication: ``glab`` must be able to reach the GitLab host; the token comes
from the GITLAB_TOKEN environment variable, is passed to git through an
in-memory credential helper for the push, and is never written to disk or
printed. Usage:

    python scripts/ci_test_run.py --name cascade-wrap --baseline-ref feature/v1.5.x-development

Compare two junit files offline:

    python scripts/ci_test_run.py --compare baseline.xml after.xml
"""

import argparse
import json
import os
import re
import subprocess  # nosec B404 - fixed argument lists, never a shell
import sys
import time
import xml.etree.ElementTree as ET
from typing import Dict, Iterator, List, Optional, Set, Tuple
from urllib.parse import quote

PROJECT = os.environ.get("CI_TEST_PROJECT", "world/openssl_encrypt")
TEST_JOB = "test"
POLL_SECONDS = 30
MAX_WAIT_SECONDS = 4 * 3600
# gitlab#348 review A5: ElementTree resolves no external entities, but it does
# expand internal ones. A junit needs no DTD at all, so any DOCTYPE is refused
# before parsing (that is what an entity bomb needs), and the document is
# capped -- a full-suite junit is a few MiB.
# Override with CI_TEST_MAX_JUNIT_BYTES when a run that breaks thousands of
# tests produces a larger artifact (the error message names the variable).
MAX_JUNIT_BYTES = int(os.environ.get("CI_TEST_MAX_JUNIT_BYTES", str(16 << 20)))


def _project_path() -> str:
    return PROJECT.replace("/", "%2F")


def _glab_api(path: str, *extra) -> object:
    """Call the GitLab API through glab (which carries GITLAB_TOKEN itself)."""
    cmd = ["glab", "api", path, *extra]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # nosec B603
    if proc.returncode != 0:
        raise RuntimeError(f"glab api {path} failed: {_scrub(proc.stderr.strip())[-400:]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return proc.stdout


def _glab_api_bytes(path: str) -> bytes:
    proc = subprocess.run(["glab", "api", path], capture_output=True, check=False)  # nosec B603
    if proc.returncode != 0:
        raise RuntimeError(
            f"glab api {path} failed: {_scrub(proc.stderr.decode(errors='replace'))[-400:]}"
        )
    return proc.stdout


def _glab_api_list(path: str) -> list:
    """``_glab_api`` for endpoints that return a JSON array (review A4: a
    non-list body -- an error page, a dict -- is a RuntimeError, not a
    TypeError traceback later)."""
    data = _glab_api(path)
    if not isinstance(data, list):
        raise RuntimeError(f"glab api {path}: expected a JSON array")
    return data


def _scrub(text: str) -> str:
    """Remove the GitLab token (and anything shaped like one) from subprocess
    output before it reaches an error message (review A6/5): a glab run with
    debug tracing enabled echoes its request headers."""
    token = os.environ.get("GITLAB_TOKEN")
    if token:
        text = text.replace(token, "***")
    return re.sub(r"glpat-[A-Za-z0-9_-]{20,}", "***", text)


def _git(*args: str, env: Optional[dict] = None) -> str:
    proc = subprocess.run(  # nosec B603
        ["git", *args], capture_output=True, text=True, check=False, env=env
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {_scrub(proc.stderr.strip())[-400:]}")
    return proc.stdout.strip()


def push_scratch_branch(rev: str, name: str, force: bool) -> str:
    """Push ``rev`` to origin as ci/<name> using an in-memory credential helper."""
    if "GITLAB_TOKEN" not in os.environ:
        raise RuntimeError("GITLAB_TOKEN is not set")
    branch = f"ci/{name}"
    helper = '!f() { echo "username=oauth2"; echo "password=${GITLAB_TOKEN}"; }; f'
    # -o ci.skip: GitLab would otherwise start a push pipeline AND this helper
    # creates one through the API -- two full-suite runs of the same commit on
    # the same runner (observed as pipelines 4243 + 4244). Exactly one pipeline,
    # the one this helper polls, is created below.
    args = [
        "-c",
        f"credential.helper={helper}",
        "push",
        "-o",
        "ci.skip",
        "origin",
        f"{rev}:refs/heads/{branch}",
    ]
    if force:
        args.append("--force-with-lease")
    _git(*args)
    return branch


def create_pipeline(ref: str) -> int:
    data = _glab_api(f"projects/{_project_path()}/pipeline?ref={quote(ref, safe='')}", "-X", "POST")
    if not isinstance(data, dict) or data.get("id") is None:
        raise RuntimeError("glab api pipeline: no pipeline id in the response")
    return int(data["id"])


def wait_for_test_job(pipeline_id: int) -> dict:
    """Poll until the ``test`` job of the pipeline has a usable attempt.

    Returns the newest attempt that finished with success or failed (both
    carry a junit artifact, since the job keeps artifacts ``when: always``).
    A cancelled retry does not hide an earlier completed attempt.
    """
    deadline = time.monotonic() + MAX_WAIT_SECONDS
    while time.monotonic() < deadline:
        jobs = _glab_api_list(
            f"projects/{_project_path()}/pipelines/{pipeline_id}/jobs"
            f"?include_retried=true&per_page=100"
        )
        attempts = sorted(
            (j for j in jobs if isinstance(j, dict) and j.get("name") == TEST_JOB),
            key=lambda j: int(j.get("id", 0)),
            reverse=True,
        )
        if attempts:
            newest = attempts[0]
            if newest["status"] in ("success", "failed"):
                return newest
            if newest["status"] in ("canceled", "skipped", "manual"):
                completed = [a for a in attempts if a["status"] in ("success", "failed")]
                return completed[0] if completed else newest
            status = newest["status"]
        else:
            status = "pending"
        print(f"  pipeline {pipeline_id}: {TEST_JOB} job {status} ...", file=sys.stderr)
        time.sleep(POLL_SECONDS)
    raise RuntimeError("timed out waiting for the test job")


def check_junit(data: bytes, what: str) -> bytes:
    """Make sure ``data`` is a bounded, well-formed XML document (gitlab#348).

    A 404/expired artifact used to come back as a JSON error body and was
    saved as the baseline; parse before trusting. Every junit this script
    reads -- downloaded, --baseline-file or --compare -- goes through here.
    """
    if len(data) > MAX_JUNIT_BYTES:
        raise RuntimeError(
            f"{what}: junit document exceeds {MAX_JUNIT_BYTES} bytes "
            "(raise CI_TEST_MAX_JUNIT_BYTES if the run really produced it)"
        )
    # ASCII-compatible encoding only: a UTF-16/32 BOM would hide the byte
    # patterns below from this scan while expat still honours the DTD
    if not data.lstrip(b" \t\r\n").startswith(b"<"):
        raise RuntimeError(f"{what}: junit document does not start with '<'")
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise RuntimeError(f"{what}: junit document carries a DTD; refused")
    try:
        # nosec B314 - ElementTree resolves no external entities (verified against
        # the stdlib) and a DTD -- the vehicle of internal entity expansion -- is
        # refused above
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise RuntimeError(f"{what}: junit document is not XML ({exc})") from exc
    # review round 2: well-formed is not enough -- a JSON error page wrapped in
    # XML, or a pytest run that died at collection, is an empty baseline that
    # would report "0 passed / 0 failed" and hide every regression
    if root.tag not in ("testsuites", "testsuite") or next(root.iter("testcase"), None) is None:
        raise RuntimeError(f"{what}: not a junit document with test cases")
    return data


def download_junit(job_id: int) -> bytes:
    """Download a job's junit.xml and make sure it IS XML (gitlab#348)."""
    data = _glab_api_bytes(f"projects/{_project_path()}/jobs/{job_id}/artifacts/junit.xml")
    return check_junit(data, f"job {job_id}")


def try_download_junit(job_id: int) -> Optional[bytes]:
    """``download_junit`` that answers None instead of raising (missing/expired/not XML)."""
    try:
        return download_junit(job_id)
    except RuntimeError as exc:
        print(f"skipping job {job_id}: {exc}", file=sys.stderr)
        return None


def _pick_test_jobs(jobs) -> List[Tuple[int, str]]:
    """(id, status) of the ``test`` attempts in ``jobs``: successful first, then failed, id-desc.

    Shared by the --baseline-ref walk and --baseline-pipeline so both apply the
    same success-first rule (gitlab#348 review A2).
    """
    picked = [
        (int(j["id"]), str(j["status"]))
        for j in jobs
        if isinstance(j, dict)
        and j.get("name") == TEST_JOB
        and j.get("status") in ("success", "failed")
        and j.get("id") is not None
    ]
    return sorted(picked, key=lambda js: (js[1] != "success", -js[0]))


def _pipeline_test_jobs(pipeline_id: int) -> List[Tuple[int, str]]:
    return _pick_test_jobs(
        _glab_api_list(
            f"projects/{_project_path()}/pipelines/{pipeline_id}/jobs"
            f"?include_retried=true&per_page=100"
        )
    )


def candidate_test_jobs(ref: str) -> Iterator[Tuple[int, str]]:
    """Yield (job id, status) of ``test`` jobs on ``ref``: successful newest-first, then failed.

    A failed job still carries a complete junit (pytest ran to the end), so it
    is a usable baseline when every successful job's artifact has expired --
    the caller must tell the operator when it falls back to one. Lazy: the
    job lists are fetched pipeline by pipeline (newest id first) and the walk
    stops as soon as the consumer has what it needs.
    """
    pipelines = _glab_api_list(
        f"projects/{_project_path()}/pipelines?ref={quote(ref, safe='')}"
        "&per_page=30&order_by=id&sort=desc"
    )
    failed: List[Tuple[int, str]] = []
    for p in pipelines:
        if not isinstance(p, dict) or p.get("id") is None:
            raise RuntimeError("glab api pipelines: malformed entry")
        for job_id, status in _pipeline_test_jobs(int(p["id"])):
            if status == "success":
                yield job_id, status
            else:
                failed.append((job_id, status))
    for job in failed:
        yield job


def baseline_junit_for_ref(
    ref: str,
) -> Tuple[Optional[int], Optional[str], Optional[bytes]]:
    """(job id, job status, junit) of the newest usable ``test`` job on ``ref``, or Nones."""
    for job_id, status in candidate_test_jobs(ref):
        data = try_download_junit(job_id)
        if data is not None:
            return job_id, status, data
    return None, None, None


def parse_junit(data: bytes) -> Tuple[Set[str], Set[str], Set[str]]:
    """Return (passed, failed, skipped) test ids from a junit XML document."""
    root = ET.fromstring(data)  # nosec B314 - our own CI artifact, no external entities
    passed: Set[str] = set()
    failed: Set[str] = set()
    skipped: Set[str] = set()
    for case in root.iter("testcase"):
        test_id = f"{case.get('classname', '')}::{case.get('name', '')}"
        children = {child.tag for child in case}
        if children & {"failure", "error"}:
            failed.add(test_id)
        elif "skipped" in children:
            skipped.add(test_id)
        else:
            passed.add(test_id)
    return passed, failed, skipped


def compare(baseline: bytes, after: bytes) -> Dict[str, list]:
    b_pass, b_fail, _ = parse_junit(baseline)
    a_pass, a_fail, _ = parse_junit(after)
    return {
        "regressions": sorted(a_fail & b_pass),
        "fixed": sorted(a_pass & b_fail),
        "new_failures": sorted(a_fail - b_pass - b_fail),
        "still_failing": sorted(a_fail & b_fail),
        "counts": [len(b_pass), len(b_fail), len(a_pass), len(a_fail)],
    }


def report(result: Dict[str, list]) -> int:
    bp, bf, ap, af = result["counts"]
    print(f"baseline: {bp} passed / {bf} failed    after: {ap} passed / {af} failed")
    print(f"REGRESSIONS (passed before, fail after): {len(result['regressions'])}")
    for t in result["regressions"]:
        print("   ", t)
    print(f"new tests failing (not in baseline): {len(result['new_failures'])}")
    for t in result["new_failures"]:
        print("   ", t)
    print(f"fixed (failed before, pass after): {len(result['fixed'])}")
    print(f"still failing (pre-existing): {len(result['still_failing'])}")
    for t in result["still_failing"]:
        print("   ", t)
    if (bp + bf) * 10 < (ap + af) * 9:
        print(
            f"WARNING: the baseline has only {bp + bf} tests against {ap + af} after -- "
            "a truncated baseline hides regressions as 'new tests failing'",
            file=sys.stderr,
        )
    return 1 if (result["regressions"] or result["new_failures"]) else 0


def baseline_job_status(job_id: int) -> str:
    """Status of an explicitly named baseline job; ``"unknown"`` if it cannot be read.

    gitlab#381: the lookup used to run after the finished after-run and a
    failure aborted the whole run with rc 2. It is advisory, so a failure is
    reported and the run continues.
    """
    try:
        info = _glab_api(f"projects/{_project_path()}/jobs/{job_id}")
    except (RuntimeError, OSError, KeyError, ValueError, TypeError) as e:
        print(f"WARNING: status of baseline job {job_id} unavailable: {e}", file=sys.stderr)
        return "unknown"
    status = info.get("status") if isinstance(info, dict) else None
    return status if isinstance(status, str) and status else "unknown"


def baseline_status_is_usable(status: str) -> bool:
    """Whether a job in ``status`` can have a complete junit (gitlab#381).

    The same rule the automatic selection applies: only a job that finished
    (success or failed) ran pytest to the end. ``unknown`` is let through with
    the warning ``warn_if_failed_baseline`` prints for every non-success.
    """
    return status in ("success", "failed", "unknown")


def warn_if_failed_baseline(job_id: int, status: str, where: str) -> None:
    """gitlab#348 review A1: a failed job's junit is complete but its failures are
    not known-good -- a test that failed there for an unrelated reason and fails
    after for a new one lands in 'still failing'. Say so loudly."""
    if status == "success":
        print(f"baseline: job {job_id} ({where}, successful)", file=sys.stderr)
        return
    print(
        f"WARNING: baseline job {job_id} ({where}) {status.upper()} -- tests listed under "
        "'still failing' may hide a regression; compare them by hand",
        file=sys.stderr,
    )


def _write_private(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` as a 0600 regular file (a junit embeds assertion reprs).

    O_NOFOLLOW: a pre-planted symlink is refused; fchmod: a pre-existing 0644
    file from an older run is tightened, since the mode argument only applies
    at creation (review round 2).
    """
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally:
        os.close(fd)


def delete_branch(branch: str) -> None:
    _glab_api(
        f"projects/{_project_path()}/repository/branches/{branch.replace('/', '%2F')}",
        "-X",
        "DELETE",
    )


def _positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive id")
    return value


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--name", help="scratch branch name (ci/<name>); default: short HEAD sha")
    ap.add_argument("--rev", default="HEAD", help="revision to test (default HEAD)")
    # exactly one baseline source (gitlab#348 review A3): no silent precedence
    base = ap.add_mutually_exclusive_group()
    base.add_argument(
        "--baseline-ref", help="branch whose newest test job with an artifact is the baseline"
    )
    base.add_argument(
        "--baseline-pipeline",
        type=_positive_int,
        help="pipeline id whose test job is the baseline",
    )
    base.add_argument("--baseline-file", help="local junit.xml to use as the baseline")
    base.add_argument(
        "--baseline-job", type=_positive_int, help="job id whose junit.xml is the baseline"
    )
    base.add_argument(
        "--compare", nargs=2, metavar=("BASELINE_XML", "AFTER_XML"), help="offline compare only"
    )
    ap.add_argument(
        "--after-file", default="ci_junit_after.xml", help="where to save the after junit"
    )
    ap.add_argument(
        "--force", action="store_true", help="force-with-lease when the scratch branch exists"
    )
    ap.add_argument("--cleanup", action="store_true", help="delete the scratch branch afterwards")
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.compare:
            with open(args.compare[0], "rb") as fb, open(args.compare[1], "rb") as fa:
                return report(
                    compare(
                        check_junit(fb.read(), args.compare[0]),
                        check_junit(fa.read(), args.compare[1]),
                    )
                )

        name = args.name or _git("rev-parse", "--short", args.rev)
        branch = push_scratch_branch(args.rev, name, args.force)
        print(f"pushed {args.rev} -> origin/{branch}", file=sys.stderr)
        pipeline_id = create_pipeline(branch)
        print(f"pipeline {pipeline_id} created", file=sys.stderr)
        job = wait_for_test_job(pipeline_id)
        print(f"test job {job['id']} finished: {job['status']}", file=sys.stderr)
        if job["status"] in ("skipped", "manual", "canceled"):
            print("test job did not run; check the ci/* rules", file=sys.stderr)
            return 2
        after = download_junit(int(job["id"]))
        _write_private(args.after_file, after)

        baseline: Optional[bytes] = None
        if args.baseline_file is not None:
            with open(args.baseline_file, "rb") as fh:
                baseline = check_junit(fh.read(), "--baseline-file")
        elif args.baseline_job is not None:
            status = baseline_job_status(args.baseline_job)
            if baseline_status_is_usable(status):
                baseline = try_download_junit(args.baseline_job)
                if baseline is not None:
                    warn_if_failed_baseline(args.baseline_job, status, "--baseline-job")
            else:
                print(
                    f"WARNING: --baseline-job {args.baseline_job} is {status.upper()}: a job that "
                    "did not run to the end has a truncated junit and is not used as a baseline",
                    file=sys.stderr,
                )
        elif args.baseline_pipeline is not None:
            for job_id, status in _pipeline_test_jobs(args.baseline_pipeline):
                baseline = try_download_junit(job_id)
                if baseline is not None:
                    warn_if_failed_baseline(job_id, status, f"pipeline {args.baseline_pipeline}")
                    break
        elif args.baseline_ref is not None:
            job_id, status, baseline = baseline_junit_for_ref(args.baseline_ref)
            if job_id is not None:
                warn_if_failed_baseline(job_id, status or "unknown", args.baseline_ref)
        if baseline is None:
            print("no baseline available; after-run results only:", file=sys.stderr)
            a_pass, a_fail, a_skip = parse_junit(after)
            print(f"after: {len(a_pass)} passed / {len(a_fail)} failed / {len(a_skip)} skipped")
            for t in sorted(a_fail):
                print("   FAILED", t)
            return 1 if a_fail else 0
        rc = report(compare(baseline, after))
        if args.cleanup:
            delete_branch(branch)
            print(f"deleted origin/{branch}", file=sys.stderr)
        return rc
    except (RuntimeError, OSError, ET.ParseError, KeyError, ValueError, TypeError) as e:
        # OSError: a missing --baseline-file / unwritable --after-file;
        # ParseError: a SyntaxError subclass, not a RuntimeError (review A4);
        # KeyError/ValueError/TypeError: a malformed GitLab payload (review F5)
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
