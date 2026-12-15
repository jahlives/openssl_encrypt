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
     the last successful ``test`` job on --baseline-ref (the target
     development branch), or an explicit --baseline-pipeline / --baseline-file;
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
import subprocess  # nosec B404 - fixed argument lists, never a shell
import sys
import time
import xml.etree.ElementTree as ET
from typing import Dict, Optional, Set, Tuple

PROJECT = os.environ.get("CI_TEST_PROJECT", "world/openssl_encrypt")
TEST_JOB = "test"
POLL_SECONDS = 30
MAX_WAIT_SECONDS = 4 * 3600


def _project_path() -> str:
    return PROJECT.replace("/", "%2F")


def _glab_api(path: str, *extra) -> object:
    """Call the GitLab API through glab (which carries GITLAB_TOKEN itself)."""
    cmd = ["glab", "api", path, *extra]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # nosec B603
    if proc.returncode != 0:
        raise RuntimeError(f"glab api {path} failed: {proc.stderr.strip()[-400:]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return proc.stdout


def _glab_api_bytes(path: str) -> bytes:
    proc = subprocess.run(["glab", "api", path], capture_output=True, check=False)  # nosec B603
    if proc.returncode != 0:
        raise RuntimeError(f"glab api {path} failed: {proc.stderr.decode(errors='replace')[-400:]}")
    return proc.stdout


def _git(*args: str, env: Optional[dict] = None) -> str:
    proc = subprocess.run(  # nosec B603
        ["git", *args], capture_output=True, text=True, check=False, env=env
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {proc.stderr.strip()[-400:]}")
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
    data = _glab_api(f"projects/{_project_path()}/pipeline?ref={ref}", "-X", "POST")
    return int(data["id"])


def wait_for_test_job(pipeline_id: int) -> dict:
    """Poll until the ``test`` job of the pipeline has a usable attempt.

    Returns the newest attempt that finished with success or failed (both
    carry a junit artifact, since the job keeps artifacts ``when: always``).
    A cancelled retry does not hide an earlier completed attempt.
    """
    deadline = time.monotonic() + MAX_WAIT_SECONDS
    while time.monotonic() < deadline:
        jobs = _glab_api(
            f"projects/{_project_path()}/pipelines/{pipeline_id}/jobs"
            f"?include_retried=true&per_page=100"
        )
        attempts = sorted(
            (j for j in jobs if j["name"] == TEST_JOB), key=lambda j: j["id"], reverse=True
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


def download_junit(job_id: int) -> bytes:
    return _glab_api_bytes(f"projects/{_project_path()}/jobs/{job_id}/artifacts/junit.xml")


def last_successful_test_job(ref: str) -> Optional[int]:
    """Job id of the newest successful ``test`` job on ``ref``, or None."""
    pipelines = _glab_api(
        f"projects/{_project_path()}/pipelines?ref={ref}&per_page=30&order_by=updated_at&sort=desc"
    )
    for p in pipelines:
        jobs = _glab_api(f"projects/{_project_path()}/pipelines/{p['id']}/jobs?per_page=100")
        for j in jobs:
            if j["name"] == TEST_JOB and j["status"] == "success":
                return int(j["id"])
    return None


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
    return 1 if (result["regressions"] or result["new_failures"]) else 0


def delete_branch(branch: str) -> None:
    _glab_api(
        f"projects/{_project_path()}/repository/branches/{branch.replace('/', '%2F')}",
        "-X",
        "DELETE",
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--name", help="scratch branch name (ci/<name>); default: short HEAD sha")
    ap.add_argument("--rev", default="HEAD", help="revision to test (default HEAD)")
    ap.add_argument("--baseline-ref", help="branch whose last successful test job is the baseline")
    ap.add_argument(
        "--baseline-pipeline", type=int, help="pipeline id whose test job is the baseline"
    )
    ap.add_argument("--baseline-file", help="local junit.xml to use as the baseline")
    ap.add_argument(
        "--after-file", default="ci_junit_after.xml", help="where to save the after junit"
    )
    ap.add_argument(
        "--force", action="store_true", help="force-with-lease when the scratch branch exists"
    )
    ap.add_argument("--cleanup", action="store_true", help="delete the scratch branch afterwards")
    ap.add_argument(
        "--compare", nargs=2, metavar=("BASELINE_XML", "AFTER_XML"), help="offline compare only"
    )
    args = ap.parse_args(argv)

    if args.compare:
        with open(args.compare[0], "rb") as fb, open(args.compare[1], "rb") as fa:
            return report(compare(fb.read(), fa.read()))

    try:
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
        with open(args.after_file, "wb") as fh:
            fh.write(after)

        if args.baseline_file:
            with open(args.baseline_file, "rb") as fh:
                baseline = fh.read()
        else:
            if args.baseline_pipeline:
                jobs = _glab_api(
                    f"projects/{_project_path()}/pipelines/{args.baseline_pipeline}/jobs?per_page=100"
                )
                base_job = next((j for j in jobs if j["name"] == TEST_JOB), None)
                base_job_id = int(base_job["id"]) if base_job else None
            elif args.baseline_ref:
                base_job_id = last_successful_test_job(args.baseline_ref)
            else:
                base_job_id = None
            if base_job_id is None:
                print("no baseline available; after-run results only:", file=sys.stderr)
                a_pass, a_fail, a_skip = parse_junit(after)
                print(f"after: {len(a_pass)} passed / {len(a_fail)} failed / {len(a_skip)} skipped")
                for t in sorted(a_fail):
                    print("   FAILED", t)
                return 1 if a_fail else 0
            baseline = download_junit(base_job_id)
        rc = report(compare(baseline, after))
        if args.cleanup:
            delete_branch(branch)
            print(f"deleted origin/{branch}", file=sys.stderr)
        return rc
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
