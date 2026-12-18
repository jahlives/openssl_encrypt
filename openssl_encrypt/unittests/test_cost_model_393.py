#!/usr/bin/env python3
"""The decrypt cost estimate must not sit far below what the derivation takes (gitlab#393).

gitlab#392 made sure every header entry is costed; this is about HOW it is
costed. Measured against the executors:

* a hash round in the tool's loops costs several times the raw hashlib call
  the benchmark timed (memory handling per round);
* Balloon is linear in ``space_cost`` (the model used ``space ** 0.85``), the
  sequential chain runs ``parallelism`` instances whose work adds up and
  contends, and the per-block work grows with ``delta``;
* Argon2 with fewer lanes than the benchmark's 4 is slower.

With the model corrected and the 120 s ceiling kept (maintainer decision),
sequential-chain files with default Balloon settings and the paranoid
template on the sequential chain are above the ceiling: they ask for
confirmation, or need ``--allow-high-kdf-cost`` when unattended.
"""

import base64
import contextlib
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules import decryption_estimator as de
from openssl_encrypt.modules.benchmark_constants import (
    HARD_MEMORY_CEILING_KB,
    HARD_TIME_CEILING_SECONDS,
)
from openssl_encrypt.modules.crypt_errors import ValidationError


def _refused(estimate) -> bool:
    try:
        de.enforce_memory_ceiling(
            estimate.peak_memory_kb, allow_high_kdf_cost=False, interactive=False
        )
        de.enforce_time_ceiling(
            estimate.total_time_seconds, allow_high_kdf_cost=False, interactive=False
        )
    except ValidationError:
        return True
    return False


def _estimate(kdf_config, hash_config=None, sequential=False):
    meta = {
        "format_version": 13 if sequential else 14,
        "xor_mode": "sequential" if sequential else "independent",
        "derivation_config": {"hash_config": hash_config or {}, "kdf_config": kdf_config},
    }
    return de.estimate_decryption_cost(meta)


def _seconds(kdf_config, hash_config=None, sequential=False):
    return _estimate(kdf_config, hash_config, sequential).total_time_seconds


def _best(function, repeat=2):
    best = float("inf")
    for _ in range(repeat):
        start = time.perf_counter()
        function()
        best = min(best, time.perf_counter() - start)
    return best


def _raw_hash_round():
    """Seconds per raw hash round on THIS machine, taken the way the model takes
    its unit from the benchmark table: the slowest of four common digests."""
    rounds = 100000
    figures = []
    for name in ("sha256", "sha512", "sha3_256", "blake2b"):
        digest = getattr(hashlib, name)

        def loop(digest=digest):
            data = b"x" * 32
            for _ in range(rounds):
                data = digest(data).digest()

        figures.append(_best(loop) / rounds)
    return max(figures)


def _tracing_active() -> bool:
    """Whether Python-level tracing (coverage, a debugger) is slowing this process."""
    if sys.gettrace() is not None:
        return True
    monitoring = getattr(sys, "monitoring", None)  # Python 3.12+: coverage's sysmon core
    if monitoring is not None:
        for tool in (monitoring.COVERAGE_ID, monitoring.DEBUGGER_ID, monitoring.PROFILER_ID):
            if monitoring.get_tool(tool) is not None:
                return True
    return False


def _model_covers(test, label, run, modelled_units, margin=2.0, attempts=3):
    """The model, in its own units, is at least 1/margin of what `run` takes here.

    Both sides are ratios to a raw hash round, so the comparison holds on any
    host; the unit is measured next to each run and a busy runner gets three
    attempts.
    """
    if _tracing_active():
        # Line tracing multiplies the cost of the pure-Python loops (the CI
        # job runs under --cov: 3-5x) but not of the raw digests they are
        # compared with, so the ratio says nothing about the model there.
        test.skipTest("timing comparison is meaningless under coverage / tracing")
    worst = None
    for _ in range(attempts):
        measured_units = _best(run, repeat=3) / _raw_hash_round()
        if modelled_units >= measured_units / margin:
            return
        worst = measured_units
    test.fail(f"{label}: modelled {modelled_units:.0f} units, measured {worst:.0f}")


class TestHashLoopOverhead(unittest.TestCase):
    def test_every_round_carries_the_loop_overhead(self):
        unit = de._hash_round_seconds()
        for name in ("sha256", "sha512", "sha3_512", "blake2b", "blake3", "shake256"):
            with self.subTest(algorithm=name):
                per_round = de.estimate_hash_operation(name, 10**6)[0] / 10**6
                self.assertGreaterEqual(per_round, de._HASH_LOOP_OVERHEAD_UNITS * unit)

    def test_zero_rounds_cost_nothing(self):
        self.assertEqual(de.estimate_hash_operation("sha256", 0), (0.0, 0))

    def test_model_is_within_a_factor_of_two_of_the_executors(self):
        """Relative to each machine's own raw hash speed, so it holds anywhere."""
        rounds = 60000

        def sequential(name):
            def run():
                with contextlib.redirect_stderr(io.StringIO()):
                    crypt_core.multi_hash_password(b"pw" * 8, b"s" * 16, {name: rounds}, quiet=True)

            return run

        def independent(name):
            def run():
                with contextlib.redirect_stderr(io.StringIO()):
                    crypt_core.compute_hash_independent(
                        b"pw" * 8, b"s" * 16, name, rounds, 32, quiet=True
                    )

            return run

        cases = [
            ("sequential sha512", "sha512", sequential),
            ("independent sha512", "sha512", independent),
        ]
        try:
            import blake3  # noqa: F401 - the stage with the largest loop overhead

            cases.append(("sequential blake3", "blake3", sequential))
        except ImportError:
            pass
        for label, name, make in cases:
            with self.subTest(case=label):
                modelled = de.estimate_hash_operation(name, rounds)[0] / de._hash_round_seconds()
                _model_covers(self, label, make(name), modelled)

    def test_stages_no_derivation_path_executes_cost_nothing(self):
        never_run = {name: {"rounds": 1_000_000} for name in crypt_core.UNAPPLIED_HASH_STAGES}
        for sequential in (False, True):
            with self.subTest(sequential=sequential):
                self.assertEqual(_seconds({}, dict(never_run), sequential), 0.0)
        applied = dict(never_run, sha256={"rounds": 1000})
        self.assertGreater(_seconds({}, applied), 0.0)

    def test_a_stage_the_benchmark_table_lacks_is_not_free(self):
        """The 1.4.x chain runs `whirlpool`; nothing bounds a name no schema lists."""
        self.assertNotIn("futurehash", de.HASH_BENCHMARK_DATA)
        per_round = de.estimate_hash_operation("futurehash", 10**6)[0] / 10**6
        self.assertGreaterEqual(per_round, de._HASH_LOOP_OVERHEAD_UNITS * de._hash_round_seconds())
        for sequential in (False, True):
            with self.subTest(sequential=sequential):
                estimate = _estimate({}, {"futurehash": {"rounds": 10**9}}, sequential)
                self.assertTrue(_refused(estimate))
                flat = de.estimate_decryption_cost(
                    {"format_version": 3, "hash_config": {"sha256": 2, "futurehash": 10**9}}
                )
                self.assertTrue(_refused(flat))
        whirlpool = _estimate({}, {"whirlpool": {"rounds": 10**9}}, True)
        self.assertEqual(_refused(whirlpool), "whirlpool" not in crypt_core.UNAPPLIED_HASH_STAGES)

    def test_settings_and_kdf_entries_in_a_flat_table_are_no_hash_stages(self):
        estimate = de.estimate_decryption_cost(
            {
                "format_version": 3,
                "hash_config": {
                    "sha256": 2,
                    "pbkdf2_iterations": 100000,
                    "type": "id",
                    "algorithm": "aes-gcm",
                    "argon2": {"enabled": False, "rounds": 10**9},
                },
            }
        )
        names = [name for name, _t, _m in estimate.breakdown]
        self.assertEqual([n for n in names if n.startswith("Hash:")], ["Hash: SHA256 (2 rounds)"])
        self.assertFalse(_refused(estimate))

    def test_an_object_as_rounds_is_refused_under_any_key(self):
        """The flatten turns {"rounds": X} into X for every key, KDF names included."""
        planted = {"enabled": True, "memory_cost": 64 * 1024 * 1024}
        keys = ("argon2", "balloon", "derivation_config", "kdf_config", "sha384", "sha256")
        for key in keys:
            for version in (3, 9, 14):
                with self.subTest(key=key, version=version):
                    table = {"sha512": {"rounds": 2}, key: {"rounds": dict(planted)}}
                    meta = {"format_version": version, "hash_config": table}
                    meta["derivation_config"] = {"hash_config": table, "kdf_config": {}}
                    self.assertTrue(_refused(de.estimate_decryption_cost(meta)))

    def test_every_applied_stage_at_the_schema_cap_stays_below_the_ceiling(self):
        applied = {
            name: {"rounds": 1_000_000}
            for name in (
                "sha256",
                "sha512",
                "sha3_256",
                "sha3_512",
                "blake2b",
                "blake3",
                "shake256",
            )
        }
        estimate = _estimate({}, applied)
        self.assertFalse(_refused(estimate))

    def test_a_round_count_that_ran_for_an_hour_is_refused(self):
        """2.3e8 sha512 rounds estimated to 117 s and ran for well over an hour."""
        estimate = _estimate({}, {"sha512": {"rounds": 230_000_000}}, sequential=True)
        self.assertTrue(_refused(estimate))
        # the schema cap of 1 000 000 rounds per stage stays far below the ceiling
        self.assertFalse(_refused(_estimate({}, {"sha512": {"rounds": 1_000_000}})))


class TestPbkdf2ChainLoop(unittest.TestCase):
    """The 1.4.x chain runs `rounds` one-iteration derivations in a loop."""

    def test_every_chain_round_carries_the_loop_cost(self):
        unit = de._hash_round_seconds()
        for meta in (
            {"format_version": 3, "pbkdf2_iterations": 10**6, "hash_config": {}},
            {
                "format_version": 9,
                "derivation_config": {
                    "hash_config": {},
                    "kdf_config": {"pbkdf2": {"rounds": 10**6}},
                },
            },
        ):
            with self.subTest(version=meta["format_version"]):
                seconds = de.estimate_decryption_cost(meta).total_time_seconds
                self.assertGreaterEqual(seconds / 10**6, de._PBKDF2_CHAIN_ROUND_UNITS * unit)
        # An independent-path header only records the member: no loop there.
        recorded = _estimate({"pbkdf2": {"rounds": 10**7}})
        chained = _estimate({"pbkdf2": {"rounds": 10**7}}, None, sequential=True)
        self.assertLess(recorded.total_time_seconds, chained.total_time_seconds / 10)
        self.assertEqual(recorded.parallel_time_seconds(), recorded.total_time_seconds)
        self.assertFalse(_refused(recorded))
        heavy = {"format_version": 3, "pbkdf2_iterations": 2 * 10**8, "hash_config": {}}
        self.assertTrue(_refused(de.estimate_decryption_cost(heavy)))
        usual = {"format_version": 3, "pbkdf2_iterations": 100000, "hash_config": {}}
        self.assertFalse(_refused(de.estimate_decryption_cost(usual)))

    def test_model_is_within_a_factor_of_two_of_the_chain_where_it_exists(self):
        rounds = 30000

        def run():
            with contextlib.redirect_stderr(io.StringIO()):
                crypt_core.generate_key(
                    b"password-password",
                    b"s" * 16,
                    {"sha256": 1, "pbkdf2_iterations": rounds},
                    quiet=True,
                    format_version=9,
                )

        try:
            run()
        except Exception:
            self.skipTest("this release line has no PBKDF2 chain stage")
        modelled = (
            de.estimate_decryption_cost(
                {"format_version": 3, "pbkdf2_iterations": rounds, "hash_config": {}}
            ).total_time_seconds
            / de._hash_round_seconds()
        )
        _model_covers(self, "pbkdf2 chain", run, modelled)


class TestBalloonModel(unittest.TestCase):
    BASE = {"enabled": True, "time_cost": 3, "rounds": 1}

    def test_linear_in_space_and_time_cost(self):
        for sequential in (False, True):
            with self.subTest(sequential=sequential):
                small = _seconds({"balloon": dict(self.BASE, space_cost=1024)}, None, sequential)
                large = _seconds({"balloon": dict(self.BASE, space_cost=65536)}, None, sequential)
                self.assertAlmostEqual(large / small, 64.0, places=6)
                slow = _seconds(
                    {"balloon": dict(self.BASE, space_cost=1024, time_cost=30)}, None, sequential
                )
                self.assertAlmostEqual(slow / small, 10.0, places=6)

    def test_sequential_instances_add_up(self):
        def seq(parallelism):
            return _seconds(
                {"balloon": dict(self.BASE, space_cost=1024, parallelism=parallelism)},
                None,
                sequential=True,
            )

        self.assertAlmostEqual(seq(8) / seq(4), 2.0, places=6)
        self.assertAlmostEqual(seq(256) / seq(4), 64.0, places=6)
        self.assertGreater(seq(2), 2 * seq(1))  # two instances contend
        one_direct = _seconds({"balloon": dict(self.BASE, space_cost=1024, delta=3)})
        self.assertGreater(seq(1), one_direct)  # even one goes through the pool
        self.assertGreaterEqual(seq(4) / one_direct, 4 * 2.5)

    def test_the_independent_path_runs_one_instance(self):
        one = _seconds({"balloon": dict(self.BASE, space_cost=1024, parallelism=1)})
        many = _seconds({"balloon": dict(self.BASE, space_cost=1024, parallelism=64)})
        self.assertEqual(one, many)

    def test_delta_scales_the_work_per_block(self):
        def ind(delta):
            return _seconds({"balloon": dict(self.BASE, space_cost=1024, delta=delta)})

        # a block step is 1 + 3 * delta hash calls (balloon.py)
        self.assertAlmostEqual(ind(10) / ind(3), 31 / 10, places=6)
        self.assertAlmostEqual(ind(100) / ind(3), 301 / 10, places=6)
        absent = _seconds({"balloon": dict(self.BASE, space_cost=1024)})
        self.assertEqual(absent, ind(4))  # the independent path's default
        for bad in (-5, 0, "x", True, None, float("nan")):
            with self.subTest(delta=bad):
                self.assertGreaterEqual(ind(bad), ind(3))

    def test_model_is_within_a_factor_of_two_of_the_executor(self):
        from openssl_encrypt.modules.balloon import _balloon, balloon_m

        unit = de._hash_round_seconds()
        cases = (
            (
                "one instance",
                lambda: _balloon("password", b"salt-salt", 1024, 3, 3),
                _seconds({"balloon": dict(self.BASE, space_cost=1024, delta=3)}),
            ),
            (
                "one instance, delta 30",
                lambda: _balloon("password", b"salt-salt", 256, 3, 30),
                _seconds({"balloon": dict(self.BASE, space_cost=256, delta=30)}),
            ),
            (
                "sequential, 4 instances",
                lambda: balloon_m("password", "salt-salt", 1024, 3, 4),
                _seconds({"balloon": dict(self.BASE, space_cost=1024, parallelism=4)}, None, True),
            ),
            (
                "sequential, 32 instances",
                lambda: balloon_m("password", "salt-salt", 128, 3, 32),
                _seconds({"balloon": dict(self.BASE, space_cost=128, parallelism=32)}, None, True),
            ),
        )
        for label, run, modelled in cases:
            with self.subTest(case=label):
                _model_covers(self, label, run, modelled / unit)

    def test_memory_figure_is_unchanged(self):
        estimate = _estimate(
            {"balloon": dict(self.BASE, space_cost=65536, parallelism=4)}, None, True
        )
        self.assertEqual(estimate.peak_memory_kb, 4 * ((65536 * 128) // 1024 + 1))


class TestArgon2Lanes(unittest.TestCase):
    BASE = {"enabled": True, "time_cost": 3, "memory_cost": 65536, "rounds": 1}

    def test_fewer_lanes_than_the_benchmark_cost_more(self):
        def run(parallelism):
            return _seconds({"argon2": dict(self.BASE, parallelism=parallelism)})

        self.assertGreater(run(1), 2 * run(4))
        self.assertGreater(run(2), run(4))

    def test_every_pass_pays_for_starting_its_lanes(self):
        """Thread start-up per lane and pass, whatever the memory."""
        unit = de._hash_round_seconds()

        def run(parallelism, time_cost=3, memory_cost=65536):
            entry = dict(self.BASE, parallelism=parallelism, time_cost=time_cost)
            entry["memory_cost"] = memory_cost
            return _seconds({"argon2": entry})

        self.assertAlmostEqual(
            run(256) - run(4), 3 * 252 * de._ARGON2_LANE_PASS_UNITS * unit, places=9
        )
        # the reported shape: tiny memory, 256 lanes, many passes
        crafted = dict(self.BASE, time_cost=13000, parallelism=256, memory_cost=2048)
        self.assertTrue(_refused(_estimate({"argon2": crafted})))

    def test_lane_start_up_is_within_a_factor_of_two_of_argon2(self):
        import argon2.low_level as low_level

        lanes, passes = 128, 8

        def run():
            low_level.hash_secret_raw(
                b"pw" * 8, b"s" * 16, passes, 8 * lanes, lanes, 32, low_level.Type.ID
            )

        modelled = passes * lanes * de._ARGON2_LANE_PASS_UNITS
        _model_covers(self, "argon2 lanes", run, modelled)

    def test_values_that_are_no_lane_count_are_costed_as_one_lane(self):
        one = _seconds({"argon2": dict(self.BASE, parallelism=1)})
        for bad in (0, -3, "4", None, True, 2.5):
            with self.subTest(parallelism=bad):
                self.assertGreaterEqual(_seconds({"argon2": dict(self.BASE, parallelism=bad)}), one)

    def test_absent_means_the_path_default(self):
        absent = _seconds({"argon2": dict(self.BASE)})
        self.assertEqual(absent, _seconds({"argon2": dict(self.BASE, parallelism=8)}))
        self.assertNotEqual(absent, _seconds({"argon2": dict(self.BASE, parallelism=4)}))
        sequential = _seconds({"argon2": dict(self.BASE)}, None, True)
        self.assertEqual(
            sequential, _seconds({"argon2": dict(self.BASE, parallelism=4)}, None, True)
        )

    def test_the_reported_single_lane_header_is_refused(self):
        """time_cost 13000 at 64 MiB estimated to 119 s with four lanes assumed."""
        crafted = dict(self.BASE, time_cost=13000, parallelism=1)
        self.assertTrue(_refused(_estimate({"argon2": crafted})))


class TestWhatTheDecisionMeansForShippedSettings(unittest.TestCase):
    """Keep 120 s: configurations that really run for minutes are above it."""

    CLI_BALLOON = {"enabled": True, "space_cost": 65536, "time_cost": 3, "parallelism": 4}

    def test_sequential_cli_default_balloon_is_above_the_ceiling(self):
        estimate = _estimate({"balloon": dict(self.CLI_BALLOON, rounds=10)}, None, True)
        self.assertTrue(_refused(estimate))
        self.assertLess(estimate.peak_memory_kb, HARD_MEMORY_CEILING_KB)

    def test_one_sequential_round_of_it_is_below(self):
        self.assertFalse(
            _refused(_estimate({"balloon": dict(self.CLI_BALLOON, rounds=1)}, None, True))
        )

    def test_the_default_path_with_the_same_settings_is_far_below(self):
        estimate = _estimate({"balloon": dict(self.CLI_BALLOON, rounds=1)})
        self.assertFalse(_refused(estimate))
        self.assertLess(estimate.total_time_seconds, HARD_TIME_CEILING_SECONDS / 4)

    def test_templates(self):
        templates = Path(de.__file__).parents[1] / "templates"
        expected_refused = {("paranoid", True)}
        for name in ("quick", "standard", "paranoid"):
            config = json.loads((templates / f"{name}.json").read_text())["hash_config"]
            hashes = {k: {"rounds": v} for k, v in config.items() if isinstance(v, int)}
            for sequential in (False, True):
                kdf = {k: dict(v) for k, v in config.items() if isinstance(v, dict)}
                if not sequential:
                    for single in ("scrypt", "balloon", "hkdf"):
                        if "rounds" in kdf.get(single, {}):
                            kdf[single]["rounds"] = 1  # what the writer records there
                with self.subTest(template=name, sequential=sequential):
                    estimate = _estimate(kdf, hashes, sequential)
                    self.assertEqual(_refused(estimate), (name, sequential) in expected_refused)

    def test_every_committed_vector_still_passes(self):
        spec = Path(__file__).parent / "testfiles" / "format_spec"
        manifest = json.loads((spec / "manifest.json").read_text())
        paths = [spec / f"{name}.enc" for name in manifest["vectors"]]
        paths += [spec / name for name in manifest["corpus_vectors"]]
        paths += sorted((spec / "writer_kat").glob("*.enc"))
        checked = 0
        for path in paths:
            try:
                meta = crypt_core.extract_file_metadata(str(path))["metadata"]
            except Exception:
                continue
            if not isinstance(meta, dict) or "format_version" not in meta:
                continue
            with self.subTest(vector=path.name):
                self.assertFalse(_refused(de.estimate_decryption_cost(meta)))
            checked += 1
        self.assertGreater(checked, 40)


class TestKeystoreTimeCeiling(unittest.TestCase):
    """The keystore's own gate checked memory only."""

    def _keystore(self, method, params):
        header = {"version": "1.0", "protection": {"method": method, "params": params}}
        header_json = json.dumps(header).encode("utf-8")
        blob = struct.pack(">I", len(header_json)) + header_json + b"\x00" * 32
        fd, path = tempfile.mkstemp(suffix=".pqc")
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        return path

    def _argon2(self, **members):
        params = {"memory_cost": 65536, "time_cost": 3, "parallelism": 4}
        params.update(members)
        return self._keystore(
            "argon2id+aes-256-gcm",
            {
                "argon2_params": params,
                "salt": base64.b64encode(b"\x00" * 16).decode(),
                "kdf_version": 2,
            },
        )

    def _load(self, path, **kw):
        from openssl_encrypt.modules.pqc_keystore import PQCKeystore

        return PQCKeystore(path).load_keystore("whatever", **kw)

    def test_huge_argon2_time_cost_is_refused_before_the_kdf(self):
        from unittest import mock

        import argon2.low_level

        path = self._argon2(time_cost=2**31, memory_cost=8)
        with mock.patch.object(
            argon2.low_level, "hash_secret_raw", side_effect=AssertionError("KDF reached")
        ) as kdf, mock.patch("sys.stdin.isatty", return_value=False):
            with self.assertRaises(ValidationError) as ctx:
                self._load(path)
        kdf.assert_not_called()
        self.assertIn("ceiling", str(ctx.exception).lower())
        self.assertIn("--allow-high-kdf-cost", str(ctx.exception))

    def test_values_that_cannot_be_costed_are_refused(self):
        from unittest import mock

        for members in (
            {"time_cost": -5},
            {"time_cost": "3"},
            {"time_cost": float("nan")},
            {"memory_cost": -1},
            {"memory_cost": "65536"},
        ):
            with self.subTest(members=members):
                with mock.patch("sys.stdin.isatty", return_value=False):
                    with self.assertRaises(ValidationError) as ctx:
                        self._load(self._argon2(**members))
                self.assertIn("ceiling", str(ctx.exception).lower())

    def test_huge_scrypt_work_is_refused(self):
        from unittest import mock

        from openssl_encrypt.modules.pqc_keystore import KeystoreProtectionMethod

        path = self._keystore(
            KeystoreProtectionMethod.SCRYPT_CHACHA20.value,
            {
                "scrypt_params": {"n": 2, "r": 1, "p": 2**27},
                "salt": base64.b64encode(b"\x00" * 16).decode(),
            },
        )
        from openssl_encrypt.modules import pqc_keystore

        with mock.patch.object(
            pqc_keystore, "Scrypt", side_effect=AssertionError("KDF reached")
        ) as kdf, mock.patch("sys.stdin.isatty", return_value=False):
            with self.assertRaises(ValidationError) as ctx:
                self._load(path)
        kdf.assert_not_called()
        self.assertIn("ceiling", str(ctx.exception).lower())

    def test_lane_and_pass_counts_beyond_what_any_writer_uses_are_refused(self):
        from unittest import mock

        for members in ({"parallelism": 17}, {"parallelism": 2**19}, {"time_cost": 65}):
            with self.subTest(members=members):
                with mock.patch("sys.stdin.isatty", return_value=False):
                    with self.assertRaises(ValidationError) as ctx:
                        self._load(self._argon2(**members))
                self.assertIn("ceiling", str(ctx.exception).lower())
        for members in ({"parallelism": 16}, {"time_cost": 64, "memory_cost": 8}):
            with self.subTest(members=members):
                try:
                    self._load(self._argon2(**members))
                except Exception as exc:  # noqa: BLE001 - fails later, at the AEAD tag
                    self.assertNotIn("ceiling", str(exc).lower())

    def test_every_level_the_writer_uses_passes_the_gate(self):
        from openssl_encrypt.modules.pqc_keystore import KeystoreSecurityLevel, PQCKeystore

        for level in KeystoreSecurityLevel:
            with self.subTest(level=level):
                path = os.path.join(tempfile.mkdtemp(), "ks.pqc")
                keystore = PQCKeystore(path)
                keystore.create_keystore("Keystore-393-Password!", level)
                with open(path, "rb") as handle:
                    blob = handle.read()
                size = struct.unpack(">I", blob[:4])[0]
                params = json.loads(blob[4 : 4 + size])["protection"]["params"]
                name = "argon2" if "argon2_params" in params else "scrypt"
                seconds, memory = de.estimate_standalone_kdf(name, params[f"{name}_params"])
                self.assertLess(seconds, HARD_TIME_CEILING_SECONDS)
                self.assertLessEqual(memory, HARD_MEMORY_CEILING_KB)

    def test_scrypt_levels_of_the_writer_pass_the_gate(self):
        """pqc_keystore._get_protection_params: standard, high, paranoid."""
        for n, r, p in ((65536, 8, 1), (262144, 8, 1), (1048576, 16, 2)):
            with self.subTest(n=n):
                seconds, memory = de.estimate_standalone_kdf("scrypt", {"n": n, "r": r, "p": p})
                self.assertLess(seconds, HARD_TIME_CEILING_SECONDS)
                self.assertLessEqual(memory, HARD_MEMORY_CEILING_KB)

    def test_legacy_pbkdf2_method_is_gated(self):
        from unittest import mock

        from openssl_encrypt.modules import pqc_keystore

        def keystore(iterations):
            return self._keystore(
                pqc_keystore.KeystoreProtectionMethod.PBKDF2_AES_GCM.value,
                {
                    "pbkdf2_params": {"iterations": iterations},
                    "salt": base64.b64encode(b"\x00" * 16).decode(),
                },
            )

        for iterations in (10**12, -1, "100000", None):
            with self.subTest(iterations=iterations):
                with mock.patch.object(
                    pqc_keystore, "PBKDF2HMAC", side_effect=AssertionError("KDF reached")
                ) as kdf, mock.patch("sys.stdin.isatty", return_value=False):
                    with self.assertRaises(ValidationError) as ctx:
                        self._load(keystore(iterations))
                kdf.assert_not_called()
                self.assertIn("ceiling", str(ctx.exception).lower())
        try:
            self._load(keystore(600000))
        except Exception as exc:  # noqa: BLE001 - fails later, at the AEAD tag
            self.assertNotIn("ceiling", str(exc).lower())

    def test_ordinary_parameters_pass_the_gate(self):
        try:
            self._load(self._argon2())
        except Exception as exc:  # noqa: BLE001 - it fails later, at the AEAD tag
            self.assertNotIn("ceiling", str(exc).lower())

    def test_the_override_reaches_the_kdf(self):
        from unittest import mock

        import argon2.low_level

        path = self._argon2(time_cost=2**31, memory_cost=8)
        with mock.patch.object(
            argon2.low_level, "hash_secret_raw", side_effect=RuntimeError("KDF reached")
        ) as kdf:
            with self.assertRaises(Exception):
                self._load(path, allow_high_kdf_cost=True)
        self.assertGreaterEqual(kdf.call_count, 1)


class TestParallelKdfContention(unittest.TestCase):
    """Under --parallel-kdf the pure-Python stages take turns on the interpreter."""

    HASHES = {
        name: {"rounds": 1_000_000}
        for name in ("sha256", "sha512", "sha3_256", "sha3_512", "blake2b", "blake3", "shake256")
    }

    def test_only_interpreter_stages_are_scaled(self):
        native = _estimate({"argon2": {"enabled": True, "rounds": 5}})
        self.assertEqual(native.parallel_time_seconds(), native.total_time_seconds)
        hashed = _estimate({}, {"sha512": {"rounds": 100000}})
        self.assertAlmostEqual(
            hashed.parallel_time_seconds(), de._THREAD_CONTENTION * hashed.total_time_seconds
        )
        mixed = _estimate(
            {"argon2": {"enabled": True, "rounds": 5}}, {"sha512": {"rounds": 100000}}
        )
        self.assertAlmostEqual(
            mixed.parallel_time_seconds(),
            native.total_time_seconds + de._THREAD_CONTENTION * hashed.total_time_seconds,
        )
        refused = _estimate({"hkdf": {"enabled": True, "rounds": -1}})
        self.assertEqual(refused.parallel_time_seconds(), float("inf"))

    def test_paranoid_template_with_the_pool_stays_below_the_ceiling(self):
        """Guards a regeneration of benchmark_constants.py on a slower machine."""
        template = Path(de.__file__).parents[1] / "templates" / "paranoid.json"
        config = json.loads(template.read_text())["hash_config"]
        hashes = {k: {"rounds": v} for k, v in config.items() if isinstance(v, int)}
        kdf = {k: dict(v) for k, v in config.items() if isinstance(v, dict)}
        for single in ("scrypt", "balloon", "hkdf"):
            if "rounds" in kdf.get(single, {}):
                kdf[single]["rounds"] = 1
        estimate = _estimate(kdf, hashes)
        self.assertLess(estimate.parallel_time_seconds(), HARD_TIME_CEILING_SECONDS)

    def test_the_sequential_chain_ignores_the_pool_and_is_costed_without_it(self):
        from unittest import mock

        seen = []
        real = de.enforce_time_ceiling

        def spy(seconds, **kw):
            seen.append(seconds)
            return real(seconds, **kw)

        from openssl_encrypt.modules.crypt_core import (
            EncryptionAlgorithm,
            decrypt_file,
            encrypt_file,
        )

        tmp = tempfile.mkdtemp()
        src = os.path.join(tmp, "plain")
        with open(src, "wb") as handle:
            handle.write(b"gitlab#393\n")
        path = os.path.join(tmp, "seq.enc")
        password = b"Cost-Model-393-Password!"
        encrypt_file(
            src,
            path,
            password,
            hash_config={
                "sha256": 5000,
                "scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1, "rounds": 1},
            },
            algorithm=EncryptionAlgorithm.AES_GCM,
            format_version=13,
            xor_mode="sequential",
            quiet=True,
        )
        with mock.patch.object(de, "enforce_time_ceiling", side_effect=spy):
            decrypt_file(path, path + ".a", password, quiet=True)
            decrypt_file(path, path + ".b", password, quiet=True, parallel_kdf=True)
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[0], seen[1])

    def test_decrypt_applies_it_only_when_the_pool_is_used(self):
        from unittest import mock

        from openssl_encrypt.modules.crypt_core import (
            EncryptionAlgorithm,
            decrypt_file,
            encrypt_file,
        )

        estimate = _estimate({}, dict(self.HASHES))
        self.assertLess(estimate.total_time_seconds, HARD_TIME_CEILING_SECONDS)
        self.assertGreater(estimate.parallel_time_seconds(), HARD_TIME_CEILING_SECONDS)

        tmp = tempfile.mkdtemp()
        src = os.path.join(tmp, "plain")
        with open(src, "wb") as handle:
            handle.write(b"gitlab#393\n")
        path = os.path.join(tmp, "file.enc")
        password = b"Cost-Model-393-Password!"
        argon2 = {"enabled": True, "time_cost": 1, "memory_cost": 8192, "parallelism": 4}
        encrypt_file(
            src,
            path,
            password,
            hash_config={"sha256": 2, "argon2": dict(argon2, hash_len=32, type=2, rounds=1)},
            algorithm=EncryptionAlgorithm.AES_GCM,
            quiet=True,
        )
        with open(path, "rb") as handle:
            meta_b64, _, payload = handle.read().partition(b":")
        meta = json.loads(base64.b64decode(meta_b64))
        for name, entry in self.HASHES.items():
            meta["derivation_config"]["hash_config"][name] = dict(entry)
        with open(path, "wb") as handle:
            handle.write(base64.b64encode(json.dumps(meta).encode()) + b":" + payload)

        def outcome(**kw):
            with mock.patch.object(
                crypt_core,
                "compute_hash_independent",
                side_effect=AssertionError("hashing reached"),
            ) as hashing, mock.patch("sys.stdin.isatty", return_value=False):
                try:
                    decrypt_file(path, path + ".out", password, quiet=True, **kw)
                except ValidationError as exc:
                    return "refused", hashing.call_count, str(exc)
                except BaseException as exc:  # noqa: B902 - the outcome is asserted
                    return "other", hashing.call_count, str(exc)
            return "decrypted", hashing.call_count, ""

        kind, calls, text = outcome(parallel_kdf=True)
        self.assertEqual((kind, calls), ("refused", 0), text)
        self.assertIn("--allow-high-kdf-cost", text)
        kind, calls, _ = outcome()
        self.assertNotEqual(kind, "refused")
        self.assertGreaterEqual(calls, 1)


class TestWarningText(unittest.TestCase):
    def test_an_entry_that_cannot_be_costed_is_not_printed_as_infs(self):
        estimate = _estimate({"hkdf": {"enabled": True, "rounds": -1}})
        text = "\n".join(estimate.warnings)
        self.assertNotIn("infs", text)
        self.assertIn("unbounded", text)


if __name__ == "__main__":
    unittest.main()
