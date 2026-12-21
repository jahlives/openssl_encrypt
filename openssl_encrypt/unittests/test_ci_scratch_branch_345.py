#!/usr/bin/env python3
"""
gitlab#345 / github#200: the GitLab `test` job doubles as the remote test
executor for the TDD baseline/after comparison.

Pins in .gitlab-ci.yml:
  * the `test` job writes junit.xml and exports it as a junit report artifact;
  * on `ci/*` scratch branches the `test` job runs automatically and is
    blocking, `test-fallback` does not run, and `source-integrity-verify` is
    non-blocking (every code change makes the manifest stale until the
    maintainer re-signs it; development/release branches stay blocking);
  * development branches keep their manual, non-blocking `test` job.
"""

import os
import re
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CI = os.path.join(ROOT, ".gitlab-ci.yml")
CI_RE = re.compile(r"\^ci\\/")


def _rules_for(job, pattern):
    return [
        r
        for r in job.get("rules", [])
        if isinstance(r, dict) and re.search(pattern, r.get("if", ""))
    ]


@unittest.skipUnless(os.path.exists(CI), "needs the repository checkout")
class TestCiScratchBranchFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(CI, "r", encoding="utf-8") as fh:
            cls.ci = yaml.safe_load(fh)

    def test_test_job_exports_junit(self):
        job = self.ci["test"]
        script = "\n".join(job["script"])
        self.assertIn("--junitxml=junit.xml", script)
        self.assertEqual(job["artifacts"]["reports"]["junit"], "junit.xml")

    def test_ci_branches_run_tests_automatically_and_blocking(self):
        rules = _rules_for(self.ci["test"], CI_RE)
        self.assertEqual(len(rules), 1, "exactly one ci/* rule on the test job")
        self.assertNotEqual(rules[0].get("when"), "manual")
        self.assertIs(rules[0].get("allow_failure", False), False)

    def test_feature_branches_keep_the_manual_non_blocking_test(self):
        rules = _rules_for(self.ci["test"], r"\^feature\\/")
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["when"], "manual")
        self.assertIs(rules[0]["allow_failure"], True)

    def test_fallback_does_not_run_on_ci_branches(self):
        self.assertEqual(_rules_for(self.ci["test-fallback"], CI_RE), [])

    def test_integrity_check_is_advisory_on_ci_branches_only(self):
        job = self.ci["source-integrity-verify"]
        ci_rules = _rules_for(job, CI_RE)
        self.assertEqual(len(ci_rules), 1)
        self.assertIs(ci_rules[0].get("allow_failure"), True)
        for rule in _rules_for(job, r"\^feature\\/|\^releases\\/|== \"dev\"|== \"main\""):
            self.assertIsNot(rule.get("allow_failure", False), True, rule)

    def test_test_job_retries_only_on_runner_failures(self):
        """A failing suite is deterministic; retrying on script_failure only
        repeats a ~35-minute run for the same verdict (pipeline 4217: 3 attempts)."""
        retry = self.ci["test"].get("retry", {})
        self.assertEqual(retry.get("when"), ["runner_system_failure"])

    def test_fallback_is_tied_to_the_test_job(self):
        """gitlab#412: ``when: on_failure`` looks at earlier stages unless the
        job names what it needs, so a failed integrity check started the slow
        fallback on every push while the test job itself never ran."""
        fallback = self.ci["test-fallback"]
        self.assertEqual(fallback.get("needs"), ["test"])
        self.assertEqual(fallback["stage"], self.ci["test"]["stage"])
        for rule in fallback["rules"]:
            self.assertEqual(rule.get("when"), "on_failure", rule)

    def test_helper_script_exists_and_never_prints_the_token(self):
        path = os.path.join(ROOT, "scripts", "ci_test_run.py")
        self.assertTrue(os.path.exists(path))
        src = open(path, encoding="utf-8").read()
        self.assertIn("GITLAB_TOKEN", src)
        self.assertNotRegex(src, r"print\([^)]*GITLAB_TOKEN")
        self.assertIn("junit.xml", src)
        self.assertIn('"ci.skip"', src, "the push must not start a second, push-triggered pipeline")


if __name__ == "__main__":
    unittest.main()
