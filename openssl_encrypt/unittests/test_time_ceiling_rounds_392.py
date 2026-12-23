#!/usr/bin/env python3
"""A crafted header must not hide KDF cost from the decrypt ceilings (gitlab#392).

Three ways the estimate came out lower than what the derivation then did:

1. The estimator multiplied each KDF stage's time by the file's own ``rounds``
   and summed the stages. A negative value subtracted time: one stage with
   ``rounds: -1000000000`` hid an expensive stage next to it from the 120 s
   time ceiling of gitlab#247.
2. ``rounds: 0`` estimated a scrypt / balloon / hkdf stage at 0 s, while the
   independent-XOR derivation runs these once whatever ``rounds`` says.
3. A KDF entry placed directly in ``derivation_config.hash_config`` (not in
   ``kdf_config``) reached the derivation but was never estimated - neither
   its time nor its memory.

Now every entry a derivation path can read is costed, a stage runs for the
estimate if any of them enables it, the three single-pass stages count at
least one pass, and an entry that cannot be costed is over both ceilings.
"""

import base64
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from openssl_encrypt.modules import crypt_core
from openssl_encrypt.modules.benchmark_constants import (
    HARD_MEMORY_CEILING_KB,
    HARD_TIME_CEILING_SECONDS,
)
from openssl_encrypt.modules.crypt_core import EncryptionAlgorithm, decrypt_file, encrypt_file
from openssl_encrypt.modules.crypt_errors import ValidationError
from openssl_encrypt.modules.decryption_estimator import (
    enforce_memory_ceiling,
    enforce_time_ceiling,
    estimate_decryption_cost,
)

PASSWORD = b"Residuals-392-Strong-Password!"
# ~35 ms per round in the estimator's model: 100000 rounds are far over 120 s.
EXPENSIVE_ARGON2 = {
    "enabled": True,
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
    "type": 2,
    "rounds": 100000,
}
STAGES = {
    "scrypt": {"enabled": True, "n": 64, "r": 1, "p": 1},
    "balloon": {"enabled": True, "time_cost": 1, "space_cost": 16, "parallelism": 1},
    "hkdf": {"enabled": True, "info": "x"},
    "randomx": {"enabled": True, "mode": "light"},
    "pbkdf2": {},
}


def _estimate(kdf_config, version=14):
    return estimate_decryption_cost(
        {
            "format_version": version,
            "derivation_config": {
                "hash_config": {"sha256": {"rounds": 2}},
                "kdf_config": kdf_config,
            },
        }
    )


def _refused(estimate) -> bool:
    """What every decrypt gate does with an estimate, without a terminal."""
    try:
        enforce_memory_ceiling(
            estimate.peak_memory_kb, allow_high_kdf_cost=False, interactive=False
        )
        enforce_time_ceiling(
            estimate.total_time_seconds, allow_high_kdf_cost=False, interactive=False
        )
    except ValidationError:
        return True
    return False


class TestNegativeRoundsCannotHideAnotherStage(unittest.TestCase):
    def test_the_expensive_stage_alone_is_refused(self):
        estimate = _estimate({"argon2": dict(EXPENSIVE_ARGON2)})
        self.assertGreater(estimate.total_time_seconds, HARD_TIME_CEILING_SECONDS)
        self.assertTrue(_refused(estimate))

    def test_a_negative_rounds_stage_next_to_it(self):
        for name, stage in STAGES.items():
            for rounds in (-1, -(10**9), -(10**15)):
                with self.subTest(stage=name, rounds=rounds):
                    cfg = dict(stage, rounds=rounds)
                    estimate = _estimate({"argon2": dict(EXPENSIVE_ARGON2), name: cfg})
                    self.assertTrue(_refused(estimate))
                    self.assertGreaterEqual(estimate.total_time_seconds, 0)

    def test_negative_argon2_rounds_next_to_expensive_scrypt(self):
        scrypt = {"enabled": True, "n": 2**20, "r": 64, "p": 64, "rounds": 1}
        self.assertTrue(_refused(_estimate({"scrypt": dict(scrypt)})))
        argon2 = dict(EXPENSIVE_ARGON2, rounds=-(10**9))
        self.assertTrue(_refused(_estimate({"scrypt": dict(scrypt), "argon2": argon2})))

    def test_a_negative_rounds_stage_alone(self):
        """No stage's time is ever below zero, whatever else is in the header."""
        for name, stage in STAGES.items():
            with self.subTest(stage=name):
                estimate = _estimate({name: dict(stage, rounds=-5)})
                self.assertTrue(_refused(estimate))

    def test_values_that_are_no_round_count(self):
        for name, stage in STAGES.items():
            for rounds in (1.5, -0.5, float("nan"), float("inf"), "3", True, [2]):
                with self.subTest(stage=name, rounds=rounds):
                    estimate = _estimate({name: dict(stage, rounds=rounds)})
                    self.assertTrue(_refused(estimate))

    def test_null_rounds(self):
        """Refused where it is a loop count; one pass for the single-pass stages."""
        for name in ("argon2", "randomx", "pbkdf2"):
            with self.subTest(stage=name):
                stage = EXPENSIVE_ARGON2 if name == "argon2" else STAGES[name]
                self.assertTrue(_refused(_estimate({name: dict(stage, rounds=None)})))
        for name in ("scrypt", "balloon", "hkdf"):
            with self.subTest(stage=name):
                with_null = _estimate({name: dict(STAGES[name], rounds=None)})
                absent = _estimate({name: dict(STAGES[name])})
                self.assertEqual(with_null.total_time_seconds, absent.total_time_seconds)
                self.assertGreater(with_null.total_time_seconds, 0)

    def test_an_entry_that_cannot_be_costed_is_over_both_ceilings(self):
        """A "yes" to the memory prompt must not wave the unknown time through."""
        for kdf in ({"hkdf": "x"}, {"hkdf": {"enabled": True, "rounds": -1}}):
            with self.subTest(kdf=kdf):
                estimate = _estimate(kdf)
                self.assertGreater(estimate.peak_memory_kb, HARD_MEMORY_CEILING_KB)
                with self.assertRaises(ValidationError):
                    enforce_time_ceiling(
                        estimate.total_time_seconds, allow_high_kdf_cost=False, interactive=False
                    )

    def test_other_negative_cost_members_cannot_subtract_either(self):
        hostile = [
            {"argon2": dict(EXPENSIVE_ARGON2, rounds=5, memory_cost=-(10**12))},
            {"argon2": dict(EXPENSIVE_ARGON2, rounds=5, time_cost=-(10**12))},
            {"balloon": {"enabled": True, "time_cost": -(10**9), "space_cost": 16, "rounds": 5}},
            {"balloon": {"enabled": True, "time_cost": 1, "space_cost": -(10**9), "rounds": 5}},
            {"scrypt": {"enabled": True, "n": -(2**40), "r": 8, "p": 1, "rounds": 5}},
        ]
        for extra in hostile:
            with self.subTest(extra=extra):
                first = next(iter(extra))
                kdf = {"argon2": dict(EXPENSIVE_ARGON2)} if first != "argon2" else {}
                kdf.update(extra)
                if first == "argon2":
                    kdf["scrypt"] = {"enabled": True, "n": 2**20, "r": 64, "p": 64, "rounds": 1}
                estimate = _estimate(kdf)
                self.assertTrue(_refused(estimate))

    def test_legacy_flat_header(self):
        """Format 3 keeps the KDF dicts in the flat hash_config (gitlab#233)."""
        estimate = estimate_decryption_cost(
            {
                "format_version": 3,
                "hash_config": {
                    "sha256": 2,
                    "argon2": dict(EXPENSIVE_ARGON2),
                    "hkdf": {"enabled": True, "rounds": -(10**9)},
                },
            }
        )
        self.assertTrue(_refused(estimate))

    def test_legacy_formats_honour_the_nested_shapes_too(self):
        """generate_key reads hash_config.derivation_config.kdf_config for any format."""
        huge = {"enabled": True, "memory_cost": 64 * 1024 * 1024, "rounds": 1000}
        expensive_scrypt = {"enabled": False, "n": 2**20, "r": 64, "p": 64}
        for version in (1, 2, 3):
            for hash_config in (
                {"sha256": 1, "derivation_config": {"kdf_config": {"argon2": dict(huge)}}},
                {"sha256": 1, "kdf_config": {"argon2": dict(huge)}},
                {
                    "sha256": 1,
                    "scrypt": dict(expensive_scrypt),
                    "derivation_config": {"kdf_config": {"scrypt": {"enabled": True, "n": 2}}},
                },
            ):
                with self.subTest(version=version, hash_config=hash_config):
                    estimate = estimate_decryption_cost(
                        {"format_version": version, "hash_config": hash_config}
                    )
                    self.assertTrue(_refused(estimate))

    def test_a_rounds_member_that_is_an_object_is_refused_explicitly(self):
        """The decrypt flatten replaces {"rounds": X} by X - a way to plant a table."""
        planted = {"hash_config": {"sha512": 10**12}, "kdf_config": {}}
        for bad in (planted, None, "5", [5]):
            for version in (3, 9, 14):
                with self.subTest(rounds=bad, version=version):
                    hash_config = {"sha256": {"rounds": 2}, "derivation_config": {"rounds": bad}}
                    meta = {"format_version": version, "hash_config": hash_config}
                    meta["derivation_config"] = {"hash_config": hash_config, "kdf_config": {}}
                    estimate = estimate_decryption_cost(meta)
                    self.assertGreater(estimate.peak_memory_kb, HARD_MEMORY_CEILING_KB)
                    self.assertTrue(_refused(estimate))

    def test_shadowed_kdf_config(self):
        """The nested copy the executor honours is estimated too (gitlab#233)."""
        estimate = estimate_decryption_cost(
            {
                "format_version": 14,
                "derivation_config": {
                    "hash_config": {
                        "derivation_config": {
                            "kdf_config": {"hkdf": {"enabled": True, "rounds": -(10**9)}}
                        }
                    },
                    "kdf_config": {"argon2": dict(EXPENSIVE_ARGON2)},
                },
            }
        )
        self.assertTrue(_refused(estimate))


EXPENSIVE = {
    "scrypt": {"enabled": True, "n": 2**20, "r": 64, "p": 64},
    "balloon": {"enabled": True, "space_cost": 1000000, "time_cost": 100000},
}


class TestZeroRoundsIsStillOnePass(unittest.TestCase):
    """The independent-XOR derivation never reads rounds of scrypt / balloon / hkdf."""

    def test_recorded_rounds_above_one_are_one_pass_on_the_independent_path(self):
        """Files written before gitlab#337 record rounds 10 there; one pass ran."""
        for name in ("scrypt", "balloon", "hkdf"):
            with self.subTest(stage=name):
                ten = _estimate({name: dict(STAGES[name], rounds=10)})
                one = _estimate({name: dict(STAGES[name], rounds=1)})
                self.assertEqual(ten.total_time_seconds, one.total_time_seconds)
                seq_ten = _sequential({name: dict(STAGES[name], rounds=10)})
                seq_one = _sequential({name: dict(STAGES[name], rounds=1)})
                self.assertGreater(seq_ten.total_time_seconds, seq_one.total_time_seconds)

    def test_zero_costs_what_one_costs(self):
        for name in ("scrypt", "balloon", "hkdf"):
            with self.subTest(stage=name):
                zero = _estimate({name: dict(STAGES[name], rounds=0)})
                one = _estimate({name: dict(STAGES[name], rounds=1)})
                self.assertGreater(zero.total_time_seconds, 0)
                self.assertEqual(zero.total_time_seconds, one.total_time_seconds)

    def test_an_expensive_stage_with_zero_rounds_is_refused(self):
        for name, stage in EXPENSIVE.items():
            with self.subTest(stage=name):
                self.assertTrue(_refused(_estimate({name: dict(stage, rounds=1)})))
                self.assertTrue(_refused(_estimate({name: dict(stage, rounds=0)})))

    def test_balloon_delta_is_counted(self):
        """The independent path reads delta from the file (default 4, up to 100)."""
        base = {"enabled": True, "space_cost": 65536, "time_cost": 20, "rounds": 1}
        three = _estimate({"balloon": dict(base, delta=3)}).total_time_seconds
        absent = _estimate({"balloon": dict(base)}).total_time_seconds
        self.assertEqual(_estimate({"balloon": dict(base, delta=4)}).total_time_seconds, absent)
        self.assertGreater(absent, three)
        self.assertGreater(
            _estimate({"balloon": dict(base, delta=100)}).total_time_seconds, 20 * three
        )
        for delta in (-5, "x", True, None, float("nan")):
            with self.subTest(delta=delta):
                self.assertGreaterEqual(
                    _estimate({"balloon": dict(base, delta=delta)}).total_time_seconds, three
                )


def _sequential(kdf_config, hash_config=None, version=13):
    return estimate_decryption_cost(
        {
            "format_version": version,
            "xor_mode": "sequential",
            "derivation_config": {
                "hash_config": (
                    hash_config if hash_config is not None else {"sha256": {"rounds": 2}}
                ),
                "kdf_config": kdf_config,
            },
        }
    )


class TestSequentialBalloonIsCostedAsItRuns(unittest.TestCase):
    """generate_key: space_cost 65536, time_cost 3, parallelism 4 when absent,
    and `parallelism` instances whose work adds up."""

    def test_time_scales_with_parallelism(self):
        base = {"enabled": True, "space_cost": 1024, "time_cost": 3, "rounds": 1}
        four = _sequential({"balloon": dict(base, parallelism=4)}).total_time_seconds
        sixteen = _sequential({"balloon": dict(base, parallelism=16)}).total_time_seconds
        self.assertAlmostEqual(sixteen / four, 4.0, places=1)
        # (the factor itself is pinned in test_cost_model_393.py)
        one = _sequential({"balloon": dict(base, parallelism=1)}).total_time_seconds
        self.assertLess(one, four)

    def test_absent_members_use_the_chain_defaults(self):
        absent = _sequential({"balloon": {"enabled": True, "rounds": 1}})
        explicit = _sequential(
            {
                "balloon": {
                    "enabled": True,
                    "rounds": 1,
                    "space_cost": 65536,
                    "time_cost": 3,
                    "parallelism": 4,
                }
            }
        )
        self.assertEqual(absent.total_time_seconds, explicit.total_time_seconds)
        self.assertGreater(absent.total_time_seconds, 1.0)

    def test_the_reported_header_is_refused(self):
        estimate = _sequential({"balloon": {"enabled": True, "parallelism": 256, "rounds": 3000}})
        self.assertTrue(_refused(estimate))
        self.assertTrue(
            _refused(_sequential({"balloon": {"enabled": True, "parallelism": 256, "rounds": 3}}))
        )

    def test_the_independent_path_keeps_its_own_defaults(self):
        """Pre-M3 format 11 files stored no space_cost and really used 16."""
        estimate = estimate_decryption_cost(
            {
                "format_version": 11,
                "derivation_config": {
                    "hash_config": {},
                    "kdf_config": {"balloon": {"enabled": True, "rounds": 1}},
                },
            }
        )
        self.assertFalse(_refused(estimate))
        self.assertLess(estimate.total_time_seconds, 1.0)

    def test_route_rule(self):
        from openssl_encrypt.modules.decryption_estimator import _routes_independent

        for meta, expected in (
            ({"format_version": 14}, True),
            ({"format_version": 12}, True),
            ({"format_version": 11}, True),
            ({"format_version": 13}, False),
            ({"format_version": 13, "xor_mode": "independent"}, True),
            ({"format_version": 13, "xor_mode": "sequential"}, False),
            ({"format_version": 9}, False),
            ({"format_version": 3}, False),
            ({}, False),
        ):
            with self.subTest(meta=meta):
                self.assertEqual(_routes_independent(meta), expected)

    def test_absent_argon2_and_scrypt_members_on_the_independent_path(self):
        """compute_kdf_independent: argon2 memory 102400 KiB, scrypt n 32768."""
        estimate = _estimate({"argon2": {"enabled": True}})
        self.assertEqual(estimate.peak_memory_kb, 102400)
        default_n = _estimate({"scrypt": {"enabled": True}}).total_time_seconds
        explicit_n = _estimate({"scrypt": {"enabled": True, "n": 32768, "r": 8, "p": 1}})
        self.assertEqual(default_n, explicit_n.total_time_seconds)


class TestNestedHashRoundsAreCosted(unittest.TestCase):
    """The sequential chain hashes from hash_config.derivation_config.hash_config."""

    HEAVY = {"sha512": 10**12}

    def test_nested_table(self):
        for nested in (
            {"derivation_config": {"hash_config": dict(self.HEAVY)}},
            {"derivation_config": {"hash_config": {"sha512": {"rounds": 10**12}}}},
            {"hash_config": dict(self.HEAVY)},
        ):
            with self.subTest(nested=nested):
                hash_config = {"sha256": {"rounds": 2}}
                hash_config.update(nested)
                self.assertTrue(_refused(_sequential({}, hash_config)))
                self.assertTrue(_refused(_with_hash_config(hash_config)))

    def test_format_3(self):
        estimate = estimate_decryption_cost(
            {
                "format_version": 3,
                "hash_config": {"sha256": 2, "derivation_config": {"hash_config": self.HEAVY}},
            }
        )
        self.assertTrue(_refused(estimate))

    def test_a_small_nested_table_costs_little(self):
        estimate = _sequential(
            {}, {"sha256": 2, "derivation_config": {"hash_config": {"sha512": 5}}}
        )
        self.assertFalse(_refused(estimate))

    def test_a_hash_config_that_is_no_table_fails_the_estimate(self):
        with self.assertRaises(Exception):
            _sequential({}, "nonsense")


class TestReferenceWrittenFilesAreNotRefused(unittest.TestCase):
    """Every committed vector of the format specification still passes the gate."""

    def test_format_spec_vectors(self):
        import pathlib

        spec = pathlib.Path(__file__).parent / "testfiles" / "format_spec"
        manifest = json.loads((spec / "manifest.json").read_text())
        paths = [spec / f"{name}.enc" for name in manifest["vectors"]]
        paths += [spec / name for name in manifest["corpus_vectors"]]
        paths += sorted((spec / "writer_kat").glob("*.enc"))
        checked = 0
        skipped = []
        for path in paths:
            if not path.is_file():
                continue
            try:
                meta = crypt_core.extract_file_metadata(str(path))["metadata"]
            except Exception:
                meta = None  # armored / hidden-header vectors have no plain header
            if not isinstance(meta, dict) or "format_version" not in meta:
                skipped.append(path.name)
                continue
            with self.subTest(vector=path.name):
                self.assertFalse(_refused(estimate_decryption_cost(meta)))
            checked += 1
        self.assertGreater(checked, 40)
        # every vector without a readable header is one of the known kinds:
        # wrapped containers, or a file only the other release line reads
        for name in skipped:
            self.assertRegex(name, r"armor|hidden|keyed|decoy|15x", name)


def _with_hash_config(hash_config, kdf_config=None, version=14):
    return estimate_decryption_cost(
        {
            "format_version": version,
            "derivation_config": {"hash_config": hash_config, "kdf_config": kdf_config or {}},
        }
    )


class TestEveryEntryADerivationCanReadIsCosted(unittest.TestCase):
    HUGE_ARGON2 = {"enabled": True, "memory_cost": 64 * 1024 * 1024, "time_cost": 1}

    def test_kdf_entry_directly_in_hash_config(self):
        estimate = _with_hash_config({"sha256": {"rounds": 2}, "argon2": dict(self.HUGE_ARGON2)})
        self.assertGreater(estimate.peak_memory_kb, HARD_MEMORY_CEILING_KB)
        self.assertTrue(_refused(estimate))

    def test_each_kdf_name_in_hash_config(self):
        for name, stage in (("argon2", EXPENSIVE_ARGON2), *EXPENSIVE.items()):
            with self.subTest(stage=name):
                self.assertTrue(_refused(_with_hash_config({name: dict(stage)})))
        self.assertTrue(
            _refused(_with_hash_config({"randomx": {"enabled": True, "rounds": 10**6}}))
        )
        self.assertTrue(_refused(_sequential({}, {"hkdf": {"enabled": True, "rounds": 10**9}})))

    def test_a_cheap_entry_in_kdf_config_does_not_mask_it(self):
        estimate = _with_hash_config(
            {"argon2": dict(self.HUGE_ARGON2)},
            {"argon2": dict(EXPENSIVE_ARGON2, rounds=1), "scrypt": dict(STAGES["scrypt"])},
        )
        self.assertTrue(_refused(estimate))

    def test_enabled_in_one_place_and_cost_in_another(self):
        """The sequential chain reads `enabled` from the nested shape and the
        scrypt / balloon members from the flat entry."""
        disabled_but_expensive = dict(EXPENSIVE["scrypt"], enabled=False)
        shadow = {"derivation_config": {"kdf_config": {"scrypt": {"enabled": True, "n": 2}}}}
        self.assertTrue(_refused(_with_hash_config(shadow, {"scrypt": disabled_but_expensive})))
        self.assertTrue(
            _refused(
                _with_hash_config(
                    {"kdf_config": {"scrypt": {"enabled": True, "n": 2}}},
                    {"scrypt": disabled_but_expensive},
                )
            )
        )

    def test_a_stage_no_entry_enables_costs_nothing(self):
        estimate = _with_hash_config(
            {"scrypt": dict(EXPENSIVE["scrypt"], enabled=False)},
            {"scrypt": dict(EXPENSIVE["scrypt"], enabled=False)},
        )
        self.assertFalse(_refused(estimate))

    def test_hash_round_counts_under_kdf_names_stay_hash_entries(self):
        """A flat integer (or the {"rounds": n} hash form) is no KDF entry."""
        self.assertFalse(_refused(_with_hash_config({"sha256": {"rounds": 2}, "scrypt": 0})))
        self.assertFalse(_refused(_with_hash_config({"sha256": 2, "argon2": 0}, version=3)))

    def test_pbkdf2_count_in_a_flat_hash_config(self):
        self.assertTrue(_refused(_with_hash_config({"pbkdf2": 10**13})))
        self.assertTrue(_refused(_with_hash_config({"pbkdf2": {"rounds": 10**13}})))
        self.assertFalse(_refused(_with_hash_config({"pbkdf2": 100000})))

    def test_flat_pbkdf2_iterations_in_a_legacy_hash_config(self):
        """Formats 1-3 hand hash_config to the chain as it is (1.4.x runs the count)."""
        for version in (1, 2, 3):
            for count in (10**13, -5, "7", 1.5, None):
                with self.subTest(version=version, count=count):
                    estimate = estimate_decryption_cost(
                        {
                            "format_version": version,
                            "hash_config": {"sha256": 2, "pbkdf2_iterations": count},
                        }
                    )
                    self.assertTrue(_refused(estimate))
            for count in (0, 100000):
                with self.subTest(version=version, count=count):
                    estimate = estimate_decryption_cost(
                        {
                            "format_version": version,
                            "hash_config": {"sha256": 2, "pbkdf2_iterations": count},
                        }
                    )
                    self.assertFalse(_refused(estimate))

    def test_an_ordinary_header_has_one_entry_per_stage(self):
        estimate = _with_hash_config(
            {"sha256": {"rounds": 2}},
            {"argon2": dict(EXPENSIVE_ARGON2, rounds=1), "scrypt": dict(STAGES["scrypt"])},
        )
        self.assertEqual(len([op for op in estimate.breakdown if op[0].startswith("KDF")]), 2)


class TestOrdinaryHeadersAreEstimatedAsBefore(unittest.TestCase):
    def test_shipped_templates_against_the_ceilings_on_both_paths(self):
        import pathlib

        from openssl_encrypt.modules import decryption_estimator

        templates = pathlib.Path(decryption_estimator.__file__).parents[1] / "templates"
        for name in ("quick", "standard", "paranoid"):
            config = json.loads((templates / f"{name}.json").read_text())["hash_config"]
            hashes = {k: {"rounds": v} for k, v in config.items() if isinstance(v, int)}
            for version, mode in ((13, "sequential"), (14, "independent")):
                kdf = {k: dict(v) for k, v in config.items() if isinstance(v, dict)}
                if mode == "independent":
                    # what the writer records there (gitlab#337): one pass
                    for single in ("scrypt", "balloon", "hkdf"):
                        if "rounds" in kdf.get(single, {}):
                            kdf[single]["rounds"] = 1
                with self.subTest(template=name, mode=mode):
                    estimate = estimate_decryption_cost(
                        {
                            "format_version": version,
                            "xor_mode": mode,
                            "derivation_config": {"hash_config": hashes, "kdf_config": kdf},
                        }
                    )
                    # gitlab#393: with the cost model corrected, the paranoid
                    # template on the sequential chain (Balloon 65536 / 3 / 4
                    # x 5 rounds) really runs for minutes and is above the
                    # ceiling; everything else stays well below.
                    if (name, mode) == ("paranoid", "sequential"):
                        self.assertTrue(_refused(estimate))
                    else:
                        self.assertFalse(_refused(estimate))
                        self.assertLess(
                            estimate.total_time_seconds, 0.75 * HARD_TIME_CEILING_SECONDS
                        )

    def test_valid_rounds(self):
        for name, stage in STAGES.items():
            for rounds in (0, 1, 10):
                with self.subTest(stage=name, rounds=rounds):
                    estimate = _estimate({name: dict(stage, rounds=rounds)})
                    self.assertFalse(_refused(estimate))
                    self.assertLessEqual(estimate.peak_memory_kb, HARD_MEMORY_CEILING_KB)

    def test_absent_rounds(self):
        for name, stage in STAGES.items():
            with self.subTest(stage=name):
                self.assertFalse(_refused(_estimate({name: dict(stage)})))

    def test_a_disabled_stage_with_any_rounds_costs_nothing(self):
        """Nothing runs a disabled stage, so its members are not judged."""
        for name in ("argon2", "scrypt", "balloon", "hkdf", "randomx"):
            with self.subTest(stage=name):
                estimate = _estimate({name: {"enabled": False, "rounds": -5}})
                self.assertFalse(_refused(estimate))

    def test_figures_of_fully_specified_entries_are_unchanged(self):
        """Pinned against the estimator's own per-stage functions."""
        from openssl_encrypt.modules import decryption_estimator as de

        argon2 = dict(EXPENSIVE_ARGON2, rounds=10)
        scrypt = {"enabled": True, "n": 16384, "r": 8, "p": 1, "rounds": 3}
        hkdf = {"enabled": True, "rounds": 5}
        estimate = _sequential({"argon2": argon2, "scrypt": scrypt, "hkdf": hkdf})
        expected = (
            de.estimate_hash_operation("sha256", 2)[0]
            + de.estimate_argon2(argon2)[0]
            + de.estimate_scrypt(scrypt)[0]
            + de.estimate_hkdf(hkdf)[0]
        )
        self.assertAlmostEqual(estimate.total_time_seconds, expected, places=9)
        self.assertEqual(estimate.peak_memory_kb, de.estimate_scrypt(scrypt)[1])


class TestCraftedFileIsRefusedBeforeTheKdf(unittest.TestCase):
    """End to end: the header of a real file, edited the way an attacker would."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        src = os.path.join(self.tmp, "plain")
        with open(src, "wb") as fh:
            fh.write(b"gitlab#392\n")
        self.files = {}
        for label, kw in (
            ("independent", {}),
            ("sequential", {"format_version": 13, "xor_mode": "sequential"}),
        ):
            path = os.path.join(self.tmp, label + ".enc")
            encrypt_file(
                src,
                path,
                PASSWORD,
                hash_config={
                    "sha256": 2,
                    "argon2": dict(EXPENSIVE_ARGON2, rounds=1),
                    "hkdf": {"enabled": True, "rounds": 1, "info": "openssl_encrypt_hkdf"},
                },
                algorithm=EncryptionAlgorithm.AES_GCM,
                quiet=True,
                **kw,
            )
            self.files[label] = path

    def _craft(self, path, hkdf_rounds):
        with open(path, "rb") as fh:
            meta_b64, _, payload = fh.read().partition(b":")
        meta = json.loads(base64.b64decode(meta_b64))
        kdf = meta["derivation_config"]["kdf_config"]
        kdf["argon2"]["rounds"] = EXPENSIVE_ARGON2["rounds"]
        if hkdf_rounds is not None:
            kdf["hkdf"]["rounds"] = hkdf_rounds
        crafted = path + ".crafted"
        with open(crafted, "wb") as fh:
            fh.write(base64.b64encode(json.dumps(meta).encode()) + b":" + payload)
        return crafted

    def _decrypt(self, path, **kw):
        import argon2.low_level

        with mock.patch.object(
            argon2.low_level, "hash_secret_raw", side_effect=AssertionError("the KDF was reached")
        ) as kdf, mock.patch("sys.stdin.isatty", return_value=False):
            try:
                decrypt_file(path, path + ".out", PASSWORD, quiet=True, **kw)
            except ValidationError as exc:
                return "refused", kdf.call_count, str(exc)
            except BaseException as exc:  # noqa: B902 - the outcome is what is asserted
                return "other", kdf.call_count, f"{type(exc).__name__}: {exc}"
        return "decrypted", kdf.call_count, ""

    def test_the_fixture_is_refused_without_the_trick(self):
        for label, path in self.files.items():
            with self.subTest(path=label):
                outcome, calls, text = self._decrypt(self._craft(path, None))
                self.assertEqual((outcome, calls), ("refused", 0), text)

    def test_negative_rounds_no_longer_open_the_gate(self):
        for label, path in self.files.items():
            with self.subTest(path=label):
                outcome, calls, text = self._decrypt(self._craft(path, -(10**9)))
                self.assertEqual((outcome, calls), ("refused", 0), text)
                self.assertIn("--allow-high-kdf-cost", text)

    def test_the_override_still_reaches_the_kdf(self):
        """--allow-high-kdf-cost is the user's own decision and keeps working."""
        outcome, calls, _ = self._decrypt(
            self._craft(self.files["sequential"], -(10**9)), allow_high_kdf_cost=True
        )
        self.assertNotEqual(outcome, "refused")
        self.assertGreaterEqual(calls, 1)

    def test_kdf_entry_in_hash_config_no_longer_reaches_the_kdf(self):
        """It ran with 64 GiB of memory while the estimate said 64 KB."""
        for label, path in self.files.items():
            with self.subTest(path=label):
                with open(path, "rb") as fh:
                    meta_b64, _, payload = fh.read().partition(b":")
                meta = json.loads(base64.b64decode(meta_b64))
                del meta["derivation_config"]["kdf_config"]["argon2"]
                meta["derivation_config"]["hash_config"]["argon2"] = {
                    "enabled": True,
                    "memory_cost": 64 * 1024 * 1024,
                    "time_cost": 1,
                    "parallelism": 1,
                }
                crafted = path + ".flat"
                with open(crafted, "wb") as fh:
                    fh.write(base64.b64encode(json.dumps(meta).encode()) + b":" + payload)
                outcome, calls, text = self._decrypt(crafted)
                self.assertEqual((outcome, calls), ("refused", 0), text)

    def test_nested_hash_rounds_no_longer_run_unestimated(self):
        path = self.files["sequential"]
        with open(path, "rb") as fh:
            meta_b64, _, payload = fh.read().partition(b":")
        meta = json.loads(base64.b64decode(meta_b64))
        meta["derivation_config"]["hash_config"]["derivation_config"] = {
            "hash_config": {"sha512": 10**12}
        }
        crafted = path + ".nested"
        with open(crafted, "wb") as fh:
            fh.write(base64.b64encode(json.dumps(meta).encode()) + b":" + payload)
        with mock.patch.object(
            crypt_core, "multi_hash_password", side_effect=AssertionError("hashing was reached")
        ) as hashing:
            outcome, _calls, text = self._decrypt(crafted)
        self.assertEqual(outcome, "refused", text)
        hashing.assert_not_called()

    def test_zero_rounds_no_longer_hide_an_expensive_stage(self):
        path = self.files["independent"]
        with open(path, "rb") as fh:
            meta_b64, _, payload = fh.read().partition(b":")
        meta = json.loads(base64.b64decode(meta_b64))
        meta["derivation_config"]["kdf_config"]["balloon"] = dict(EXPENSIVE["balloon"], rounds=0)
        crafted = path + ".zero"
        with open(crafted, "wb") as fh:
            fh.write(base64.b64encode(json.dumps(meta).encode()) + b":" + payload)
        from openssl_encrypt.modules import balloon as balloon_module

        with mock.patch.object(
            balloon_module, "_balloon", side_effect=AssertionError("balloon was reached")
        ) as balloon:
            outcome, _calls, text = self._decrypt(crafted)
        self.assertEqual(outcome, "refused", text)
        balloon.assert_not_called()

    def test_a_failed_estimate_is_refused_for_time_as_well(self):
        """Each gate refused only for memory when the estimator itself raised."""
        from openssl_encrypt.modules import decryption_estimator

        path = self.files["sequential"]
        with mock.patch.object(
            decryption_estimator, "estimate_decryption_cost", side_effect=RuntimeError("boom")
        ), mock.patch.object(decryption_estimator, "enforce_memory_ceiling"):
            outcome, calls, text = self._decrypt(path)
        self.assertEqual((outcome, calls), ("refused", 0), text)
        self.assertIn("unbounded", text)

    def test_an_untouched_file_still_decrypts(self):
        for label, path in self.files.items():
            with self.subTest(path=label):
                decrypt_file(path, path + ".out", PASSWORD, quiet=True)
                with open(path + ".out", "rb") as fh:
                    self.assertEqual(fh.read(), b"gitlab#392\n")


class TestAsymmetricDecryptIsCostedAsTheSequentialChain(unittest.TestCase):
    """decrypt_file_asymmetric always runs generate_key, whatever xor_mode the header claims."""

    def test_xor_mode_cannot_select_the_cheap_defaults(self):
        import importlib.util

        if importlib.util.find_spec("oqs") is None:
            self.skipTest("oqs not installed")
        from openssl_encrypt.modules.crypt_core import decrypt_file_asymmetric
        from openssl_encrypt.unittests import test_format_spec_vectors as spec

        info = spec.MANIFEST["vectors"]["v7_recipient_wrap3"]
        recipient = spec._recipient(info)
        with open(os.path.join(spec.SPEC_DIR, "v7_recipient_wrap3.enc"), "rb") as fh:
            meta_b64, _, payload = fh.read().partition(b":")
        meta = json.loads(base64.b64decode(meta_b64))
        meta["xor_mode"] = "independent"
        # no space_cost / time_cost: the sequential chain uses 65536 / 3
        meta["derivation_config"]["kdf_config"]["balloon"] = {
            "enabled": True,
            "parallelism": 256,
            "rounds": 30,
        }
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        crafted = os.path.join(tmp, "crafted.enc")
        with open(crafted, "wb") as fh:
            fh.write(base64.b64encode(json.dumps(meta).encode()) + b":" + payload)
        with mock.patch.object(
            crypt_core, "balloon_m", side_effect=AssertionError("balloon was reached")
        ) as balloon, mock.patch("sys.stdin.isatty", return_value=False):
            with self.assertRaises(Exception) as ctx:
                decrypt_file_asymmetric(
                    crafted,
                    os.path.join(tmp, "out"),
                    recipient=spec._identity_from_raw_keys(recipient),
                    sender_public_key=recipient["sender_sig_public"],
                    skip_verification=True,
                    quiet=True,
                )
        balloon.assert_not_called()
        self.assertIn("--allow-high-kdf-cost", str(ctx.exception))


class TestCeilingFunctionsRefuseWhatIsNoCost(unittest.TestCase):
    def test_time(self):
        for value in (float("nan"), -1.0, -(10.0**9), float("inf")):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    enforce_time_ceiling(value, allow_high_kdf_cost=False, interactive=False)

    def test_memory(self):
        for value in (float("nan"), -1, float("inf")):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    enforce_memory_ceiling(value, allow_high_kdf_cost=False, interactive=False)

    def test_unbounded_time_can_be_displayed(self):
        from openssl_encrypt.modules.decryption_estimator import format_time

        self.assertEqual(format_time(float("inf")), "unbounded")
        self.assertEqual(format_time(0.5), "500ms")

    def test_zero_and_small_values_pass(self):
        enforce_time_ceiling(0.0, allow_high_kdf_cost=False, interactive=False)
        enforce_memory_ceiling(0, allow_high_kdf_cost=False, interactive=False)


if __name__ == "__main__":
    unittest.main()
