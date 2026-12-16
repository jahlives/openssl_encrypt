#!/usr/bin/env python3
"""
Regression tests for gitlab#348 — ``scripts/ci_test_run.py`` baseline selection.

The helper picked the newest successful ``test`` job and crashed when its
junit artifact had expired (404 → raw glab error), and once saved a JSON
error body as a baseline. It now walks the candidates lazily, newest-first
(successful first, then failed), skips jobs whose artifact is missing or not
XML, accepts ``--baseline-job``, refuses non-positive ids and more than one
baseline source, bounds and validates every junit it reads, writes the after
junit 0600, and tells the operator when the baseline is a FAILED job (whose
"still failing" set may hide a regression).
"""

import importlib.util
import io
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "scripts", "ci_test_run.py")

JUNIT = b'<?xml version="1.0"?><testsuites><testsuite name="s"><testcase classname="m" name="t"/></testsuite></testsuites>'
NOT_XML = b'{"message":"404 Not Found"}'
EMPTY_JUNIT = b'<?xml version="1.0"?><testsuites><testsuite name="s" tests="0"/></testsuites>'
NOT_JUNIT = b"<html><body>error</body></html>"
DTD_JUNIT = (
    b'<?xml version="1.0"?><!DOCTYPE t [<!ENTITY a "aaaa">]>'
    b'<testsuites><testsuite name="s"><testcase classname="m" name="&a;"/></testsuite></testsuites>'
)


def _load():
    spec = importlib.util.spec_from_file_location("ci_test_run_348", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _api_for(pipelines, jobs):
    def api(path, *extra):
        if "/pipelines?" in path:
            return pipelines
        pid = int(path.split("/pipelines/")[1].split("/")[0])
        return jobs[pid]

    return api


@unittest.skipUnless(os.path.exists(SCRIPT), "needs the repository checkout")
class TestBaselineSelection(unittest.TestCase):
    def setUp(self):
        self.mod = _load()

    def test_well_formed_but_empty_or_foreign_xml_is_refused(self):
        for doc in (EMPTY_JUNIT, NOT_JUNIT):
            with self.subTest(doc=doc[:30]), self.assertRaises(RuntimeError):
                self.mod.check_junit(doc, "x")

    def test_xunit1_root_testsuite_is_accepted(self):
        doc = b'<?xml version="1.0"?><testsuite name="s"><testcase classname="m" name="t"/></testsuite>'
        self.assertEqual(self.mod.check_junit(doc, "x"), doc)

    def test_utf16_document_is_refused(self):
        with self.assertRaises(RuntimeError):
            self.mod.check_junit(JUNIT.decode().encode("utf-16"), "x")

    def test_dtd_is_refused_before_parsing(self):
        with mock.patch.object(self.mod.ET, "fromstring") as parse:
            with self.assertRaises(RuntimeError):
                self.mod.check_junit(DTD_JUNIT, "x")
        parse.assert_not_called()

    def test_non_list_api_payload_is_a_runtime_error(self):
        with mock.patch.object(self.mod, "_glab_api", return_value={"message": "forbidden"}):
            with self.assertRaises(RuntimeError):
                list(self.mod.candidate_test_jobs("feature/x"))
        with mock.patch.object(self.mod, "_glab_api", return_value="<html>"):
            with self.assertRaises(RuntimeError):
                self.mod.wait_for_test_job(1)

    def test_token_is_scrubbed_from_subprocess_errors(self):
        with mock.patch.dict(os.environ, {"GITLAB_TOKEN": "glpat-SECRETSECRETSECRETSECRET1"}):
            self.assertNotIn(
                "SECRET", self.mod._scrub("PRIVATE-TOKEN: glpat-SECRETSECRETSECRETSECRET1")
            )
            self.assertNotIn("abcdefghij", self.mod._scrub("x glpat-abcdefghijabcdefghijabcd y"))

    def test_ref_is_url_encoded(self):
        api = mock.Mock(return_value=[])
        with mock.patch.object(self.mod, "_glab_api", api):
            list(self.mod.candidate_test_jobs("feature/a b&c"))
        self.assertIn("ref=feature%2Fa%20b%26c", api.call_args[0][0])

    def test_non_xml_artifact_is_refused_and_skipped(self):
        with mock.patch.object(self.mod, "_glab_api_bytes", return_value=NOT_XML):
            with self.assertRaises(RuntimeError):
                self.mod.download_junit(1)
            with redirect_stderr(io.StringIO()):
                self.assertIsNone(self.mod.try_download_junit(1))

    def test_oversized_junit_is_refused(self):
        self.mod.MAX_JUNIT_BYTES = 10
        with self.assertRaises(RuntimeError):
            self.mod.check_junit(JUNIT, "x")

    def test_expired_newest_job_falls_back_to_the_next_candidate(self):
        pipelines = [{"id": 10}, {"id": 9}]
        jobs = {
            10: [{"id": 101, "name": "test", "status": "success"}],
            9: [{"id": 91, "name": "test", "status": "success"}],
        }

        def api_bytes(path):
            if "/jobs/101/" in path:
                raise RuntimeError("glab api failed: 404 Not Found")
            return JUNIT

        with mock.patch.object(
            self.mod, "_glab_api", side_effect=_api_for(pipelines, jobs)
        ), mock.patch.object(self.mod, "_glab_api_bytes", side_effect=api_bytes), redirect_stderr(
            io.StringIO()
        ):
            job_id, status, data = self.mod.baseline_junit_for_ref("feature/x")
        self.assertEqual((job_id, status, data), (91, "success", JUNIT))

    def test_failed_jobs_are_used_only_after_every_successful_one(self):
        pipelines = [{"id": 3}, {"id": 2}, {"id": 1}]
        jobs = {
            3: [{"id": 31, "name": "test", "status": "failed"}],
            2: [{"id": 21, "name": "test", "status": "success"}],
            1: [{"id": 11, "name": "build", "status": "success"}],
        }
        with mock.patch.object(self.mod, "_glab_api", side_effect=_api_for(pipelines, jobs)):
            self.assertEqual(
                list(self.mod.candidate_test_jobs("feature/x")), [(21, "success"), (31, "failed")]
            )

    def test_candidate_walk_is_lazy(self):
        """A usable artifact in the newest pipeline must not fetch every older job list."""
        pipelines = [{"id": 3}, {"id": 2}]
        jobs = {3: [{"id": 31, "name": "test", "status": "success"}], 2: []}
        api = mock.Mock(side_effect=_api_for(pipelines, jobs))
        with mock.patch.object(self.mod, "_glab_api", api), mock.patch.object(
            self.mod, "_glab_api_bytes", return_value=JUNIT
        ):
            self.assertEqual(self.mod.baseline_junit_for_ref("feature/x")[0], 31)
        self.assertEqual(api.call_count, 2, "pipelines list + one job list")

    def test_pipelines_are_requested_newest_id_first(self):
        api = mock.Mock(return_value=[])
        with mock.patch.object(self.mod, "_glab_api", api):
            list(self.mod.candidate_test_jobs("feature/x"))
        self.assertIn("order_by=id&sort=desc", api.call_args[0][0])

    def test_pick_test_jobs_prefers_success_within_a_pipeline(self):
        jobs = [
            {"id": 5, "name": "test", "status": "failed"},
            {"id": 4, "name": "test", "status": "success"},
            {"id": 6, "name": "test", "status": "canceled"},
            {"id": 7, "name": "build", "status": "success"},
        ]
        self.assertEqual(self.mod._pick_test_jobs(jobs), [(4, "success"), (5, "failed")])

    def test_no_usable_candidate_yields_none(self):
        with mock.patch.object(self.mod, "_glab_api", return_value=[]):
            self.assertEqual(self.mod.baseline_junit_for_ref("feature/x"), (None, None, None))

    def test_failed_baseline_is_announced(self):
        err = io.StringIO()
        with redirect_stderr(err):
            self.mod.warn_if_failed_baseline(31, "failed", "feature/x")
        self.assertIn("WARNING", err.getvalue())
        self.assertIn("FAILED", err.getvalue())
        err = io.StringIO()
        with redirect_stderr(err):
            self.mod.warn_if_failed_baseline(21, "success", "feature/x")
        self.assertNotIn("WARNING", err.getvalue())

    def test_report_lists_still_failing_ids(self):
        result = {
            "regressions": [],
            "fixed": [],
            "new_failures": [],
            "still_failing": ["m::flaky"],
            "counts": [10, 1, 10, 1],
        }
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(self.mod.report(result), 0)
        self.assertIn("m::flaky", out.getvalue())

    def test_report_warns_on_a_truncated_baseline(self):
        result = {
            "regressions": [],
            "fixed": [],
            "new_failures": [],
            "still_failing": [],
            "counts": [50, 0, 100, 0],
        }
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.mod.report(result)
        self.assertIn("truncated baseline", err.getvalue())


@unittest.skipUnless(os.path.exists(SCRIPT), "needs the repository checkout")
class TestParser(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.parser = self.mod.build_parser()

    def test_compare_excludes_a_baseline_source(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.parser.parse_args(["--compare", "a", "b", "--baseline-ref", "x"])

    def test_baseline_job_is_parsed(self):
        self.assertEqual(self.parser.parse_args(["--baseline-job", "7"]).baseline_job, 7)

    def test_non_positive_ids_are_refused(self):
        for argv in (["--baseline-job", "0"], ["--baseline-pipeline", "-3"]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    self.parser.parse_args(argv)

    def test_baseline_sources_are_mutually_exclusive(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.parser.parse_args(["--baseline-job", "7", "--baseline-ref", "x"])


@unittest.skipUnless(os.path.exists(SCRIPT), "needs the repository checkout")
class TestMainErrorPaths(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def test_compare_refuses_a_non_xml_file_without_a_traceback(self):
        bad = os.path.join(self.tmp, "bad.xml")
        good = os.path.join(self.tmp, "good.xml")
        with open(bad, "wb") as fh:
            fh.write(NOT_XML)
        with open(good, "wb") as fh:
            fh.write(JUNIT)
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            rc = self.mod.main(["--compare", bad, good])
        self.assertEqual(rc, 2)
        self.assertIn("error:", err.getvalue())

    def test_missing_baseline_file_is_an_error_exit_not_a_traceback(self):
        job = {"id": 5, "status": "success"}
        with mock.patch.object(self.mod, "_git", return_value="abc"), mock.patch.object(
            self.mod, "push_scratch_branch", return_value="ci/abc"
        ), mock.patch.object(self.mod, "create_pipeline", return_value=1), mock.patch.object(
            self.mod, "wait_for_test_job", return_value=job
        ), mock.patch.object(
            self.mod, "download_junit", return_value=JUNIT
        ), redirect_stderr(
            io.StringIO()
        ):
            rc = self.mod.main(
                [
                    "--after-file",
                    os.path.join(self.tmp, "after.xml"),
                    "--baseline-file",
                    os.path.join(self.tmp, "does-not-exist.xml"),
                ]
            )
        self.assertEqual(rc, 2)

    def test_after_file_is_written_private(self):
        path = os.path.join(self.tmp, "after.xml")
        self.mod._write_private(path, JUNIT)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0)
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), JUNIT)

    def test_pre_existing_wide_after_file_is_tightened(self):
        path = os.path.join(self.tmp, "after.xml")
        with open(path, "wb") as fh:
            fh.write(b"old")
        os.chmod(path, 0o644)
        self.mod._write_private(path, JUNIT)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "needs O_NOFOLLOW")
    def test_symlinked_after_file_is_refused(self):
        victim = os.path.join(self.tmp, "victim")
        with open(victim, "wb") as fh:
            fh.write(b"keep")
        link = os.path.join(self.tmp, "after.xml")
        os.symlink(victim, link)
        with self.assertRaises(OSError):
            self.mod._write_private(link, JUNIT)
        with open(victim, "rb") as fh:
            self.assertEqual(fh.read(), b"keep")

    def test_empty_baseline_warns_in_report(self):
        result = {
            "regressions": [],
            "fixed": [],
            "new_failures": [],
            "still_failing": [],
            "counts": [0, 0, 100, 0],
        }
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.mod.report(result)
        self.assertIn("truncated baseline", err.getvalue())


if __name__ == "__main__":
    unittest.main()
