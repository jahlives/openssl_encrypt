#!/usr/bin/env python3
"""
gitlab#344 / github#199: ``python_requires`` carries an upper bound that
matches the newest supported classifier.

The pinned production wheels stop before Python 3.15 (blake3 1.0.5 ≤ cp313,
rpds-py 0.30.0 ≤ cp314, openssl-encrypt-randomx 1.0.0 cp313 only); on 3.15
pip falls back to sdists whose build backends do not support the interpreter
and the whole ``pip install -r requirements.txt`` aborts. An explicit bound
makes pip refuse up front with a clear message instead. The bound is raised
deliberately together with the classifiers when the wheels catch up.
"""

import re
import unittest

from packaging.specifiers import SpecifierSet
from packaging.version import Version

from openssl_encrypt.unittests.test_install_requires_metadata import (
    REPO_ROOT,
    _captured_setup_kwargs,
)


@unittest.skipUnless((REPO_ROOT / "setup.py").exists(), "needs a repository checkout")
class TestPythonRequiresUpperBound(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kwargs = _captured_setup_kwargs()
        cls.spec = SpecifierSet(cls.kwargs["python_requires"])
        cls.minors = sorted(
            Version(m.group(1))
            for c in cls.kwargs.get("classifiers", [])
            for m in [re.fullmatch(r"Programming Language :: Python :: (3\.\d+)", c)]
            if m
        )

    def test_has_lower_and_upper_bound(self):
        ops = {s.operator for s in self.spec}
        self.assertIn(">=", ops)
        self.assertTrue(ops & {"<", "<="}, f"no upper bound in {self.spec}")

    def test_bound_matches_the_classifiers(self):
        self.assertTrue(self.minors, "no Python minor-version classifiers declared")
        for minor in self.minors:
            self.assertTrue(
                self.spec.contains(f"{minor}.0"),
                f"classifier {minor} is outside python_requires {self.spec}",
            )
        newest = self.minors[-1]
        above = f"{newest.major}.{newest.minor + 1}.0"
        self.assertFalse(
            self.spec.contains(above),
            f"python_requires {self.spec} admits {above}, which no classifier supports",
        )

    def test_current_bound_values(self):
        """Pins today's values so a bump is a deliberate, reviewed change."""
        self.assertTrue(self.spec.contains("3.11.0"))
        self.assertTrue(self.spec.contains("3.14.0"))
        self.assertFalse(self.spec.contains("3.15.0"))

    def test_readme_states_the_same_range(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        newest = self.minors[-1]
        oldest = self.minors[0]
        self.assertRegex(
            readme,
            rf"Python {re.escape(str(oldest))}\s*[-–]\s*{re.escape(str(newest))}",
            "README requirements line does not state the supported range",
        )


if __name__ == "__main__":
    unittest.main()
