"""
Decryption time and memory estimation module.

This module provides functionality to estimate the computational cost (time and memory)
of decryption operations based on metadata configuration. This helps detect potential
DoS attacks where malicious actors inflate metadata values to overwhelm the system.
"""

import math
import sys
from typing import Dict, List, Tuple

try:
    from .benchmark_constants import (
        HARD_MEMORY_CEILING_KB,
        HARD_TIME_CEILING_SECONDS,
        HASH_BENCHMARK_DATA,
        KDF_BENCHMARK_DATA,
        WARNING_THRESHOLDS,
    )
except ImportError:
    # Fallback if benchmark_constants.py doesn't exist yet
    HASH_BENCHMARK_DATA = {}
    KDF_BENCHMARK_DATA = {}
    WARNING_THRESHOLDS = {"time_seconds": 10, "memory_kb": 1048576}
    HARD_MEMORY_CEILING_KB = 8 * 1024 * 1024  # 8 GiB
    HARD_TIME_CEILING_SECONDS = 120.0


# gitlab#393: how the executors' real cost relates to the raw primitives the
# benchmark timed. Expressed in units of one raw hash round from the benchmark
# table (the slowest of four common digests, see _hash_round_seconds), so the
# figures follow the benchmarked machine's speed; the ratios were measured
# against the executors themselves (2026-12-18) relative to raw SHA-256 on a
# host with hardware SHA-256, i.e. against a small unit - which makes them
# conservative on other hosts. test_cost_model_393.py re-checks them.
#
# One round of a hash stage in multi_hash_password / compute_hash_independent
# costs the raw digest plus per-round memory handling (two secure copies and a
# progress hook): measured 7.8 - 13.1 units on top of the digest.
_HASH_LOOP_OVERHEAD_UNITS = 11.0
# One block step of ONE Balloon instance (per unit of space_cost x time_cost)
# at delta 3: measured 22 units, exactly linear in space_cost from 16 to
# 16384. A block step is 1 + 3 * delta hash calls (balloon.py).
_BALLOON_BLOCK_UNITS = 22.0
_BALLOON_REF_DELTA = 3
# The sequential chain runs `parallelism` instances in threads that share the
# interpreter lock: their work adds up and they contend (measured 2.1x - 3.0x
# on top of the sum for 2 - 256 instances; a single instance run through the
# pool about 1.25x a direct call).
_BALLOON_CONTENTION = 3.0
_BALLOON_POOL_OVERHEAD = 1.25
# The same contention for stages that run concurrently as threads under
# --parallel-kdf (hash loops, Balloon: pure Python; measured 2.8x - 3.2x).
_THREAD_CONTENTION = 3.0
# Argon2 was benchmarked with 4 lanes; with fewer the same work takes longer
# (measured: 1 lane 2.1x, 2 lanes 1.6x the 4-lane time). (4 / lanes) ** 0.7
# bounds both from above.
_ARGON2_BENCH_LANES = 4
_ARGON2_LANE_EXPONENT = 0.7
# Every pass starts its lanes as threads again: measured 0.14 - 0.2 ms per
# lane and pass whatever the memory (250 units) - with 256 lanes and a large
# time_cost that dwarfs the memory work the old formula costed.
_ARGON2_LANE_PASS_UNITS = 250.0
# The sequential chain of the 1.4.x line runs its PBKDF2 stage as `rounds`
# separate one-iteration derivations in a Python loop (measured 8 units per
# round), not as one call with that many iterations, which is what the
# benchmark timed (about a third of a unit per iteration).
_PBKDF2_CHAIN_ROUND_UNITS = 10.0


def _hash_round_seconds() -> float:
    """Seconds for one raw hash round on the benchmarked machine (the model's unit).

    The slowest of SHA-256, SHA-512, SHA3-256 and BLAKE2b: a single digest
    would tie the whole model to whether the benchmarked CPU happens to
    accelerate it.

    Returns:
        float: The per-round figure, or a fallback when the table is empty.
    """
    figures = [
        HASH_BENCHMARK_DATA.get(name, {}).get("time_per_10k_rounds", 0.0)
        for name in ("sha256", "sha512", "sha3_256", "blake2b")
    ]
    return (max(figures) or 0.0075) / 10000.0


def _as_count(value, fallback: int) -> int:
    """An integer >= 1 from header content, or ``fallback`` for anything else.

    Args:
        value: The recorded member.
        fallback: What to use when it is no positive integer.

    Returns:
        int: ``value`` or ``fallback``.
    """
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return value
    return fallback


class DecryptionEstimate:
    """Container for estimation results with breakdown and warnings."""

    def __init__(self):
        """Initialize empty estimate."""
        self.total_time_seconds = 0.0
        self.peak_memory_kb = 0
        # Sum of every operation's memory. The sequential derivation frees each
        # KDF's buffer before the next, so peak_memory_kb (the max) bounds it;
        # but the parallel-KDF path runs components concurrently, so its real
        # peak is the sum (gitlab#128 review).
        self.total_memory_kb = 0
        self.breakdown: List[Tuple[str, float, int]] = []  # (name, time, memory)
        # Time of the stages that are pure Python (hash loops, Balloon): under
        # --parallel-kdf they run as threads sharing the interpreter lock.
        self.interpreter_time_seconds = 0.0
        self.warnings: List[str] = []

    def add_operation(self, name: str, time_sec: float, memory_kb: int, interpreter: bool = False):
        """
        Add an operation to the estimate.

        Args:
            name: Human-readable operation name
            time_sec: Estimated time in seconds
            memory_kb: Estimated memory in kilobytes
            interpreter: The stage is pure Python (contends under threads)
        """
        self.total_time_seconds += time_sec
        if interpreter:
            self.interpreter_time_seconds += time_sec
        self.peak_memory_kb = max(self.peak_memory_kb, memory_kb)
        self.total_memory_kb += memory_kb
        self.breakdown.append((name, time_sec, memory_kb))

    def parallel_time_seconds(self) -> float:
        """Total time when the stages run concurrently (``--parallel-kdf``).

        gitlab#393: the pool does not make pure-Python stages faster - they
        take turns on the interpreter lock and lose time doing so - so their
        share is scaled by the measured contention. Native stages (Argon2,
        scrypt) release the lock and are counted as they are; no credit is
        given for them overlapping.

        Returns:
            float: Seconds to compare against the time ceiling.
        """
        return self.total_time_seconds + (_THREAD_CONTENTION - 1.0) * self.interpreter_time_seconds

    def exceeds_thresholds(self) -> bool:
        """
        Check if estimate exceeds warning thresholds.

        Returns:
            True if time or memory exceeds thresholds
        """
        return (
            self.total_time_seconds > WARNING_THRESHOLDS["time_seconds"]
            or self.peak_memory_kb > WARNING_THRESHOLDS["memory_kb"]
        )


def estimate_hash_operation(algo_name: str, rounds: int) -> Tuple[float, int]:
    """
    Estimate time and memory for a hash operation.

    Args:
        algo_name: Name of hash algorithm (e.g., "sha256", "blake2b")
        rounds: Number of rounds to perform

    Returns:
        Tuple of (time_seconds, memory_kb)
    """
    if rounds == 0:
        return (0.0, 0)

    # Normalize algorithm name (handle variations)
    algo_name = algo_name.lower().replace("-", "_").replace("sha3", "sha3")

    if algo_name in HASH_BENCHMARK_DATA:
        time_per_10k = HASH_BENCHMARK_DATA[algo_name].get("time_per_10k_rounds", 0.01)
    else:
        # gitlab#393: a name the benchmark table lacks used to cost nothing,
        # but a release line may well execute it (the 1.4.x chain runs
        # `whirlpool`, which is not in the table) and no schema bounds its
        # rounds. Cost it as the slowest digest that was benchmarked; names
        # that are never executed are skipped by the caller.
        time_per_10k = (
            max(
                (entry.get("time_per_10k_rounds", 0.0) for entry in HASH_BENCHMARK_DATA.values()),
                default=0.0,
            )
            or 0.05
        )

    # Scale from benchmark (per 10k rounds) to actual rounds, plus what the
    # executors' loops add to every round (gitlab#393).
    estimated_time = (rounds / 10000.0) * time_per_10k
    estimated_time += rounds * _HASH_LOOP_OVERHEAD_UNITS * _hash_round_seconds()

    # Hash operations use minimal memory (just for hash state)
    memory_kb = 64

    return (estimated_time, memory_kb)


def estimate_pbkdf2(config: Dict) -> Tuple[float, int]:
    """
    Estimate PBKDF2 KDF operation.

    Args:
        config: PBKDF2 configuration dictionary

    Returns:
        Tuple of (time_seconds, memory_kb)
    """
    rounds = config.get("rounds", 0)
    if rounds == 0:
        return (0.0, 0)

    bench = KDF_BENCHMARK_DATA.get("pbkdf2", {})
    time_per_100k = bench.get("time_per_100k_iterations", 0.03)
    memory_kb = bench.get("memory_kb", 512)

    time_seconds = (rounds / 100000.0) * time_per_100k

    return (time_seconds, memory_kb)


def estimate_argon2(config: Dict) -> Tuple[float, int]:
    """
    Estimate Argon2 KDF operation.

    Args:
        config: Argon2 configuration dictionary

    Returns:
        Tuple of (time_seconds, memory_kb)
    """
    if not config.get("enabled", False):
        return (0.0, 0)

    rounds = config.get("rounds", 1)
    time_cost = config.get("time_cost", 3)
    memory_cost = config.get("memory_cost", 65536)  # in KB

    bench = KDF_BENCHMARK_DATA.get("argon2", {})
    base_time = bench.get("base_time", 0.037)
    time_per_timecost = bench.get("time_per_timecost", 0.007)

    # Real Argon2 work is memory_cost x time_cost block computations, so runtime
    # scales LINEARLY with memory_cost. The benchmark constants above were
    # measured at the reference memory_cost of 65536 KB (64 MiB), so scale the
    # per-round time by memory_cost / reference; without this the estimate is
    # memory-blind and a crafted file with a large-but-under-the-8-GiB-ceiling
    # memory_cost and a modest round count slips under both the memory and time
    # ceilings while running for hours (gitlab#247, F30 review).
    _ARGON2_BENCH_REF_MEMORY_KB = 65536.0
    try:
        mem_scale = max(1.0, float(memory_cost) / _ARGON2_BENCH_REF_MEMORY_KB)
    except (TypeError, ValueError):
        mem_scale = 1.0
    time_per_round = (base_time + max(0, time_cost - 3) * time_per_timecost) * mem_scale
    # gitlab#393: fewer lanes than the benchmark's 4 run the same work on fewer
    # threads. A value that is no lane count is costed as a single lane.
    lanes = _as_count(config.get("parallelism", _ARGON2_BENCH_LANES), 1)
    if lanes < _ARGON2_BENCH_LANES:
        time_per_round *= (_ARGON2_BENCH_LANES / lanes) ** _ARGON2_LANE_EXPONENT
    # ... and every pass starts every lane as a thread again.
    passes = time_cost if _is_cost(time_cost) else 0
    time_per_round += passes * lanes * _ARGON2_LANE_PASS_UNITS * _hash_round_seconds()
    time_seconds = rounds * time_per_round

    # Memory is directly the memory_cost parameter
    memory_kb = memory_cost

    return (time_seconds, memory_kb)


def estimate_scrypt(config: Dict) -> Tuple[float, int]:
    """
    Estimate Scrypt KDF operation.

    Args:
        config: Scrypt configuration dictionary

    Returns:
        Tuple of (time_seconds, memory_kb)
    """
    if not config.get("enabled", False):
        return (0.0, 0)

    rounds = config.get("rounds", 1)
    n = config.get("n", 16384)
    r = config.get("r", 8)
    p = config.get("p", 1)

    bench = KDF_BENCHMARK_DATA.get("scrypt", {})
    time_n_16384 = bench.get("time_n_16384", 0.03)

    if n <= 0 or r <= 0 or p <= 0:
        return (0.0, 0)

    # Real scrypt CPU work is proportional to N x r x p (the mix runs N sequential
    # steps over a 128*r-byte block, p times), so time must scale with all three,
    # not N alone. Estimating from N only left r/p as a memory-blind time axis: a
    # crafted n=16384, r=256, p=16 config sits at exactly the 8 GiB memory ceiling
    # yet does ~512x the reference work, pinning a core before authentication
    # (gitlab#247, F30 review). This also removes the old power-of-2-only
    # (doubling-count) precision loss. Reference is the benchmark point
    # n=16384 / r=8 / p=1.
    _SCRYPT_REF_WORK = 16384 * 8 * 1
    try:
        work_scale = max(1.0, (float(n) * float(r) * float(p)) / _SCRYPT_REF_WORK)
    except (TypeError, ValueError):
        work_scale = 1.0
    time_per_round = time_n_16384 * work_scale
    time_seconds = rounds * time_per_round

    # Scrypt's core memory footprint is ~128 * N * r bytes (the benchmark's
    # memory_per_n was 0, which under-reported this to zero and let a crafted
    # high-N file bypass the memory ceiling - gitlab#128).
    memory_kb = (128 * n * r * p) // 1024

    return (time_seconds, memory_kb)


def estimate_balloon(config: Dict) -> Tuple[float, int]:
    """
    Estimate Balloon KDF operation.

    Args:
        config: Balloon configuration dictionary

    Returns:
        Tuple of (time_seconds, memory_kb)
    """
    if not config.get("enabled", False):
        return (0.0, 0)

    rounds = config.get("rounds", 1)
    space_cost = config.get("space_cost", 16)
    time_cost = config.get("time_cost", 20)
    # Balloon runs `parallelism` concurrent instances, each with its own
    # space_cost buffer, so peak memory scales with it. Modeling it here lets the
    # memory ceiling catch a crafted balloon.parallelism before any KDF work
    # (gitlab#233, scan F9). balloon_m's own hard cap is the backstop.
    parallelism = config.get("parallelism", config.get("parallel_cost", 1))
    try:
        parallelism = max(1, int(parallelism))
    except (TypeError, ValueError):
        parallelism = 1

    # gitlab#393: one instance's work is space_cost x time_cost block steps,
    # each 1 + 3 * delta hash calls - linear in all three (the earlier
    # space ** 0.85 fit and the benchmark's single 16-block point, which is
    # dominated by thread start-up, under-costed large values). How many
    # instances run is the path's business: the caller scales for the
    # sequential chain; the independent path runs one.
    delta = _as_count(config.get("delta", _BALLOON_REF_DELTA), _BALLOON_REF_DELTA)
    per_block = (
        _BALLOON_BLOCK_UNITS
        * _hash_round_seconds()
        * (1 + 3 * delta)
        / (1 + 3 * _BALLOON_REF_DELTA)
    )
    time_per_round = float(space_cost) * float(time_cost) * per_block
    time_seconds = rounds * time_per_round

    # Balloon holds a list of `space_cost` 32-byte hash digests (balloon.py
    # `buf`); with per-object + list overhead the real footprint is ~90 B/block.
    # Use 128 B/block: a conservative over-estimate (safe against a DoS bypass)
    # that is still ~250x tighter than the old 32-KB/block figure, which would
    # have refused legitimate high-space_cost files on unattended decrypts
    # (gitlab#128 review).
    # Each of `parallelism` concurrent instances holds its own buffer, plus a
    # per-instance ThreadPoolExecutor Future/_WorkItem (~0.3 KB), so both scale
    # with parallelism (gitlab#233, scan F9).
    per_instance_kb = (space_cost * 128) // 1024 + 1  # +1 for the task overhead
    memory_kb = max(1, parallelism * per_instance_kb)

    return (time_seconds, memory_kb)


def estimate_hkdf(config: Dict) -> Tuple[float, int]:
    """
    Estimate HKDF KDF operation.

    Args:
        config: HKDF configuration dictionary

    Returns:
        Tuple of (time_seconds, memory_kb)
    """
    if not config.get("enabled", False):
        return (0.0, 0)

    rounds = config.get("rounds", 1)

    bench = KDF_BENCHMARK_DATA.get("hkdf", {})
    time_per_round = bench.get("time_per_round", 0.0001)
    memory_kb = bench.get("memory_kb", 128)

    time_seconds = rounds * time_per_round

    return (time_seconds, memory_kb)


def estimate_randomx(config: Dict) -> Tuple[float, int]:
    """
    Estimate RandomX KDF operation.

    Args:
        config: RandomX configuration dictionary

    Returns:
        Tuple of (time_seconds, memory_kb)
    """
    if not config.get("enabled", False):
        return (0.0, 0)

    rounds = config.get("rounds", 1)
    mode = config.get("mode", "light")

    randomx_bench = KDF_BENCHMARK_DATA.get("randomx", {})

    # Check if RandomX is available or use fallback
    if randomx_bench.get("optional") and randomx_bench.get("estimated"):
        # Use fallback estimates
        mode_bench = randomx_bench.get(mode, randomx_bench.get("light", {}))
    else:
        mode_bench = randomx_bench.get(mode, {})

    time_per_round = mode_bench.get("time_per_round", 0.5 if mode == "light" else 2.0)
    memory_kb = mode_bench.get("memory_kb", 262144 if mode == "light" else 2097152)

    time_seconds = rounds * time_per_round

    return (time_seconds, memory_kb)


# gitlab#392: the KDF stages the estimator knows, and the three the
# independent-XOR derivation runs exactly once whatever `rounds` says
# (crypt_core.UNAPPLIED_ROUNDS_KDF_STAGES).
_KDF_NAMES = ("pbkdf2", "argon2", "scrypt", "balloon", "hkdf", "randomx")
_SINGLE_PASS_KDF_NAMES = ("scrypt", "balloon", "hkdf")


def _is_round_count(rounds) -> bool:
    """Whether a recorded ``rounds`` can be multiplied into a cost.

    gitlab#392: the value comes from the file. A negative one made its stage
    contribute NEGATIVE time, which hid another stage's cost from the time
    ceiling; a float or a boolean is no count either.

    Args:
        rounds: The recorded member.

    Returns:
        bool: True for an integer >= 0.
    """
    return isinstance(rounds, int) and not isinstance(rounds, bool) and rounds >= 0


def _is_cost(value) -> bool:
    """Whether an estimated time or memory figure is a usable, non-negative number.

    Args:
        value: A figure an estimator returned.

    Returns:
        bool: True for a finite int / float >= 0 (not a boolean).
    """
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


def _routes_independent(metadata: Dict) -> bool:
    """Whether decrypt derives this file's key on the independent-XOR path.

    The same rule ``decrypt_file`` applies (an explicit ``xor_mode``, formats
    11 / 12 and 14+); everything else is the sequential chain. The two paths
    use different defaults for absent members, and only the sequential chain
    runs Balloon ``parallelism`` times.

    Args:
        metadata: Parsed metadata dictionary from the encrypted file.

    Returns:
        bool: True for the independent-XOR path.
    """
    format_version = metadata.get("format_version", 3)
    if metadata.get("xor_mode", "sequential") == "independent":
        return True
    return (
        isinstance(format_version, int)
        and not isinstance(format_version, bool)
        and (format_version in (11, 12) or format_version >= 14)
    )


# gitlab#392: what each derivation path uses for a member the header omits
# (crypt_core.generate_key / compute_kdf_independent). The estimators' own
# defaults matched neither path for Balloon (a 175-fold under-estimate on
# the sequential chain).
_ROUTE_DEFAULTS = {
    True: {  # independent-XOR
        "argon2": {"time_cost": 2, "memory_cost": 102400, "parallelism": 8},
        "scrypt": {"n": 32768, "r": 8, "p": 1},
        "balloon": {"space_cost": 16, "time_cost": 20, "delta": 4},
    },
    False: {  # sequential chain
        "argon2": {"time_cost": 3, "memory_cost": 65536, "parallelism": 4},
        "balloon": {"space_cost": 65536, "time_cost": 3, "parallelism": 4},
    },
}


# Keys of a hash_config table that are KDF entries or settings, costed by
# Phase 2 or not at all - never hash stages.
_NOT_HASH_STAGES = frozenset(_KDF_NAMES) | {
    "pbkdf2_iterations",
    "derivation_config",
    "kdf_config",
    "hash_config",
    "type",
    "algorithm",
    "_is_from_decryption_metadata",
}


def _hash_sections(hash_config) -> List[Dict]:
    """The hash-round tables a derivation can read from a header's hash_config.

    gitlab#392: the sequential chain takes its hash rounds from a nested
    ``derivation_config.hash_config`` inside the flattened dict when one is
    there (it survives the flatten like the KDF shadows of gitlab#233), so
    3 000 000 rounds placed there ran while the estimate saw none.

    Args:
        hash_config: The header's ``hash_config``.

    Returns:
        list: The top-level table and any nested ones (dicts only).
    """
    sections = []
    if isinstance(hash_config, dict):
        sections.append(hash_config)
        nested = hash_config.get("derivation_config")
        if isinstance(nested, dict) and isinstance(nested.get("hash_config"), dict):
            sections.append(nested["hash_config"])
        if isinstance(hash_config.get("hash_config"), dict):
            sections.append(hash_config["hash_config"])
    return sections


def _kdf_candidates(metadata: Dict) -> Tuple[Dict, Dict[str, list]]:
    """Every KDF entry of a header that a derivation path can end up reading.

    gitlab#392: the decrypt paths flatten ``derivation_config.hash_config``
    into the dict they hand the derivation and then merge ``kdf_config`` over
    it, and the derivation reads ``enabled`` and the cost members from
    different places depending on the path (flat entry, nested
    ``derivation_config.kdf_config``). An entry in any of these places can
    therefore be the one that runs - an ``argon2`` dict put directly into
    ``hash_config`` ran with its own ``memory_cost`` while nothing estimated
    it. Instead of modelling which one wins on which path, all of them are
    collected and each is costed.

    Args:
        metadata: Parsed metadata dictionary from the encrypted file.

    Returns:
        tuple: ``(hash_config, candidates)`` where ``candidates`` maps a KDF
        name to the list of entries found for it (dicts, or whatever a
        crafted header put there).
    """
    format_version = metadata.get("format_version", 3)
    candidates: Dict[str, list] = {name: [] for name in _KDF_NAMES}

    def _take(section, flat: bool) -> None:
        if not isinstance(section, dict):
            return
        if flat and "pbkdf2_iterations" in section:
            # The sequential chain of the 1.4.x line reads its PBKDF2 count
            # from this flat key when the dict reaches it unchanged (formats
            # 1-3); costed on every line and format, whatever its type.
            count = section["pbkdf2_iterations"]
            if isinstance(count, dict) and "rounds" in count:
                count = count["rounds"]
            candidates["pbkdf2"].append({"rounds": count})
        for name in _KDF_NAMES:
            if name not in section:
                continue
            value = section[name]
            if flat and not isinstance(value, dict):
                # In a flat hash_config a non-dict under a KDF name is a hash
                # round count (or the legacy pbkdf2 forms); only the object
                # form is a KDF entry the derivation reads members from.
                if name == "pbkdf2" and _is_round_count(value):
                    candidates[name].append({"rounds": value})
                continue
            candidates[name].append(value)

    if format_version >= 4:
        derivation_config = metadata.get("derivation_config", {})
        hash_config = derivation_config.get("hash_config", {})
        _take(derivation_config.get("kdf_config", {}), flat=False)
    else:
        # Legacy v3 format: flat hash_config, PBKDF2 at root level.
        hash_config = metadata.get("hash_config", {})
        pbkdf2_iterations = metadata.get("pbkdf2_iterations", 0)
        if pbkdf2_iterations != 0:
            candidates["pbkdf2"].append({"rounds": pbkdf2_iterations})

    if isinstance(hash_config, dict):
        # For EVERY format version: KDF entries directly in hash_config reach
        # the derivation (v3 passes the dict as it is, v4+ keeps them through
        # the flatten - F29), and generate_key honours the nested shapes
        # whenever they are present (F28, gitlab#233), format 3 included.
        _take(hash_config, flat=True)
        _shadow = hash_config.get("derivation_config")
        if isinstance(_shadow, dict):
            _take(_shadow.get("kdf_config"), flat=False)
        _take(hash_config.get("kdf_config"), flat=False)

    return hash_config, candidates


def estimate_standalone_kdf(kdf_name: str, config) -> Tuple[float, int]:
    """Cost of ONE pass of a KDF whose parameters come from an untrusted header.

    For gates outside the file decryptor (the keystore, gitlab#393): the
    same per-stage model, and the same rule that parameters which cannot be
    costed count as over both ceilings.

    Args:
        kdf_name: ``"argon2"``, ``"scrypt"`` or ``"pbkdf2"`` (``iterations``).
        config: The header's parameter object for that KDF.

    Returns:
        tuple: ``(time_seconds, memory_kb)``; ``(inf, ceiling + 1)`` when the
        parameters are not an object or produce no usable figure.
    """
    refused = (float("inf"), HARD_MEMORY_CEILING_KB + 1)
    estimators = {
        "argon2": estimate_argon2,
        "scrypt": estimate_scrypt,
        "pbkdf2": estimate_pbkdf2,
    }
    # member -> largest value the writers produce with room to spare (the
    # bounds of pqc_keyfile / recovery_slots for Argon2); None = bounded only
    # by the ceilings.
    required = {
        "argon2": {"time_cost": 64, "memory_cost": None, "parallelism": 16},
        "scrypt": {"n": None, "r": None, "p": None},
        "pbkdf2": {"iterations": None},
    }
    if kdf_name not in estimators or not isinstance(config, dict):
        return refused
    # These derivations take every member from the header and need all of
    # them; a missing one, or one that is no positive integer, is nothing the
    # writer produced (and the per-stage formulas would clamp it away).
    for member, upper in required[kdf_name].items():
        value = _as_count(config.get(member), 0)
        if value < 1 or (upper is not None and value > upper):
            return refused
    entry = dict(config)
    entry["enabled"] = True
    entry["rounds"] = entry["iterations"] if kdf_name == "pbkdf2" else 1
    try:
        time_sec, memory_kb = estimators[kdf_name](entry)
    except Exception:
        return refused
    if not _is_cost(time_sec) or not _is_cost(memory_kb):
        return refused
    return (time_sec, memory_kb)


def estimate_decryption_cost(metadata: Dict) -> DecryptionEstimate:
    """
    Calculate time and memory estimates from encrypted file metadata.

    This is the main estimation function that parses metadata and calculates
    total computational cost by analyzing hash chains and KDF operations.

    Args:
        metadata: Parsed metadata dictionary from encrypted file

    Returns:
        DecryptionEstimate object with breakdown and warnings
    """
    estimate = DecryptionEstimate()

    hash_config, kdf_candidates = _kdf_candidates(metadata)

    independent = _routes_independent(metadata)

    def _over_ceiling(kdf_name: str, why: str, kind: str = "KDF") -> None:
        # Crafted metadata is untrusted: an entry that cannot be costed must
        # not silently disable the guards. Record it as over BOTH ceilings so
        # enforcement fires closed (gitlab#128 review); the time figure is
        # unbounded as well so that a "yes" to the memory prompt on a terminal
        # does not wave the unknown CPU time through (gitlab#392).
        estimate.add_operation(
            f"{kind}: {kdf_name.upper()} ({why})", float("inf"), HARD_MEMORY_CEILING_KB + 1
        )

    # Phase 1: Hash Chain Operations
    _sections = _hash_sections(hash_config)
    if not _sections:
        # Not a table at all: keep the old behaviour of failing the estimate
        # (the callers refuse a failed estimate).
        hash_config.items()
    # Hash stages no derivation path executes (crypt_core.UNAPPLIED_HASH_STAGES,
    # gitlab#294) cost nothing: the sequential chain skips them and the
    # independent path refuses them before any work. The set is the release
    # line's own, so it is taken from there.
    try:
        from .crypt_core import UNAPPLIED_HASH_STAGES as _never_run
    except Exception:  # pragma: no cover - estimator used without the core
        _never_run = frozenset()
    for _section in _sections:
        for algo_name, algo_config in _section.items():
            if isinstance(algo_config, dict):
                rounds = algo_config.get("rounds", 0)
                if isinstance(rounds, bool) or not isinstance(rounds, (int, float)):
                    # A `rounds` that is itself an object (or null, a string):
                    # the decrypt flatten replaces the entry by that value, so
                    # it can smuggle a whole nested table past this loop.
                    # Checked for EVERY key, before the skips below - the
                    # flatten does this to any name, KDF names included.
                    _over_ceiling(str(algo_name), "invalid rounds", kind="Hash")
                    continue
            else:
                # Legacy format: direct integer value
                rounds = algo_config if isinstance(algo_config, int) else 0
            if algo_name in _never_run or algo_name in _NOT_HASH_STAGES:
                continue

            if rounds > 0:
                time_sec, memory_kb = estimate_hash_operation(str(algo_name), rounds)
                estimate.add_operation(
                    f"Hash: {str(algo_name).upper()} ({rounds:,} rounds)",
                    time_sec,
                    memory_kb,
                    interpreter=True,
                )

    # Phase 2: KDF Operations
    kdf_estimators = {
        "pbkdf2": estimate_pbkdf2,
        "argon2": estimate_argon2,
        "scrypt": estimate_scrypt,
        "balloon": estimate_balloon,
        "hkdf": estimate_hkdf,
        "randomx": estimate_randomx,
    }

    for kdf_name, estimator_func in kdf_estimators.items():
        entries = kdf_candidates[kdf_name]
        if not entries:
            continue
        if not all(isinstance(entry, dict) for entry in entries):
            _over_ceiling(kdf_name, "unparseable")
            continue
        # The stage runs if ANY place the derivation may read says so (pbkdf2
        # is switched by its rounds); then every entry is costed as enabled,
        # because the path decides which entry supplies the cost members.
        if kdf_name != "pbkdf2" and not any(entry.get("enabled", False) for entry in entries):
            continue
        for entry in entries:
            config = dict(entry)
            if kdf_name != "pbkdf2":
                config["enabled"] = True
            if kdf_name in _SINGLE_PASS_KDF_NAMES and config.get("rounds") is None:
                # absent / null: one pass, which is what the default models
                config.pop("rounds", None)
            if "rounds" in config:
                # gitlab#392: the sum below would take a negative product and
                # let one stage cancel another's cost.
                if not _is_round_count(config["rounds"]):
                    _over_ceiling(kdf_name, "invalid rounds")
                    continue
                if kdf_name in _SINGLE_PASS_KDF_NAMES:
                    # The independent-XOR derivation runs these exactly once
                    # whatever the member says (so `rounds: 0` is one pass,
                    # and the `rounds: 10` of older files is one pass too);
                    # on the sequential chain at least one pass is counted.
                    config["rounds"] = 1 if independent else max(1, config["rounds"])
            # Absent members: what the path that will run this file uses.
            for _member, _default in _ROUTE_DEFAULTS[independent].get(kdf_name, {}).items():
                config.setdefault(_member, _default)
            if kdf_name == "balloon" and not independent:
                # The sequential chain never passes the file's delta on.
                config.pop("delta", None)
            try:
                time_sec, memory_kb = estimator_func(config)
                if kdf_name == "pbkdf2" and not independent:
                    # (only the sequential chain has a PBKDF2 stage; an
                    # independent-path header merely records the member)
                    time_sec += (
                        config.get("rounds", 0) * _PBKDF2_CHAIN_ROUND_UNITS * _hash_round_seconds()
                    )
                if kdf_name == "balloon" and not independent:
                    # The sequential chain runs `parallelism` Balloon
                    # instances (up to 256): their work adds up, and more
                    # than one contend for the interpreter (gitlab#393).
                    instances = _as_count(config["parallelism"], 1)
                    time_sec *= instances * (
                        _BALLOON_CONTENTION if instances > 1 else _BALLOON_POOL_OVERHEAD
                    )
            except Exception:
                _over_ceiling(kdf_name, "estimate failed")
                continue
            # gitlab#392: no member may produce a negative or non-finite
            # figure (a negative memory_cost, time_cost, ...): the same
            # cancellation by another route.
            if not _is_cost(time_sec) or not _is_cost(memory_kb):
                _over_ceiling(kdf_name, "invalid estimate")
                continue
            if time_sec > 0 or memory_kb > 0:
                rounds = config.get("rounds", 1)
                estimate.add_operation(
                    f"KDF: {kdf_name.upper()} ({rounds} rounds)",
                    time_sec,
                    memory_kb,
                    interpreter=kdf_name in ("balloon", "hkdf")
                    or (kdf_name == "pbkdf2" and not independent),
                )

    # Generate warnings if thresholds exceeded
    if estimate.exceeds_thresholds():
        estimate.warnings.append(
            "⚠️  WARNING: Estimated decryption time or memory exceeds safe thresholds!"
        )
        estimate.warnings.append(
            "⚠️  This may indicate malicious metadata designed to DoS your system."
        )

        if estimate.total_time_seconds > WARNING_THRESHOLDS["time_seconds"]:
            threshold = WARNING_THRESHOLDS["time_seconds"]
            estimate.warnings.append(
                f"⚠️  Time: {format_time(estimate.total_time_seconds)} "
                f"(threshold: {threshold}s)"
            )

        if estimate.peak_memory_kb > WARNING_THRESHOLDS["memory_kb"]:
            mb = estimate.peak_memory_kb / 1024
            threshold_mb = WARNING_THRESHOLDS["memory_kb"] / 1024
            estimate.warnings.append(f"⚠️  Memory: {mb:.0f} MB (threshold: {threshold_mb:.0f} MB)")

    return estimate


def enforce_memory_ceiling(
    peak_memory_kb: int,
    allow_high_kdf_cost: bool = False,
    interactive: bool = None,
) -> None:
    """Refuse a decrypt whose estimated peak memory exceeds the hard ceiling.

    A crafted file/keystore can declare huge memory-hard KDF cost parameters
    that are consumed before authentication, OOM-crashing the host (gitlab#128).
    This guard runs before any KDF executes.

    The refusal is escapable so a user can still choose an expensive config for
    their own files: ``allow_high_kdf_cost=True`` bypasses it outright, and on an
    interactive terminal the user is prompted to proceed. Enforcement is
    deliberately independent of the estimate-display flags (``quiet`` /
    ``no_estimate``) so unattended decrypts stay protected.

    Args:
        peak_memory_kb: Estimated peak memory (KB) from estimate_decryption_cost.
        allow_high_kdf_cost: If True, proceed regardless (explicit override).
        interactive: Whether to prompt. None resolves to sys.stdin.isatty().

    Raises:
        ValidationError: If over the ceiling and neither overridden nor confirmed.
    """
    from .crypt_errors import ValidationError

    # 0 <= ... so that NaN or a negative figure is refused, not waved through
    # (gitlab#392).
    if allow_high_kdf_cost or 0 <= peak_memory_kb <= HARD_MEMORY_CEILING_KB:
        return

    detail = (
        f"This file's key-derivation parameters would require an estimated "
        f"{format_memory(peak_memory_kb)} of memory, above the "
        f"{format_memory(HARD_MEMORY_CEILING_KB)} safety ceiling. A crafted file "
        f"can use this to exhaust memory before the password is even checked."
    )

    if interactive is None:
        interactive = sys.stdin.isatty()

    if interactive:
        print("\n⚠️  WARNING: " + detail, file=sys.stderr)
        print(
            "Proceed anyway? This may crash your system. [y/N]: ",
            end="",
            file=sys.stderr,
            flush=True,
        )
        try:
            response = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            response = ""
        if response in ("y", "yes"):
            return
        raise ValidationError(
            "Decryption cancelled: key-derivation memory cost above the safety "
            "ceiling. Re-run with --allow-high-kdf-cost to override."
        )

    raise ValidationError(detail + " If you trust this file, re-run with --allow-high-kdf-cost.")


def enforce_time_ceiling(
    total_time_seconds: float,
    allow_high_kdf_cost: bool = False,
    interactive: bool = None,
) -> None:
    """Refuse a decrypt whose estimated total KDF time exceeds the hard ceiling.

    The CPU-time sibling of :func:`enforce_memory_ceiling` (gitlab#247, F30). A
    crafted file can declare huge KDF iteration counts with tiny memory, slipping
    under the memory ceiling while pinning a CPU core for an unbounded time before
    the password is checked. This guard runs before any KDF executes.

    Like the memory ceiling it is escapable (``allow_high_kdf_cost=True`` or an
    interactive confirmation) so a user may choose an expensive config for their
    own files, and its enforcement is independent of the estimate-display flags
    (``quiet`` / ``no_estimate``) so unattended decrypts stay protected.

    Args:
        total_time_seconds: Estimated total time (s) from estimate_decryption_cost.
        allow_high_kdf_cost: If True, proceed regardless (explicit override).
        interactive: Whether to prompt. None resolves to sys.stdin.isatty().

    Raises:
        ValidationError: If over the ceiling and neither overridden nor confirmed.
    """
    from .crypt_errors import ValidationError

    # 0 <= ... so that NaN or a negative figure is refused, not waved through
    # (gitlab#392).
    if allow_high_kdf_cost or 0 <= total_time_seconds <= HARD_TIME_CEILING_SECONDS:
        return

    # total_time_seconds may be float('inf') as a fail-closed marker (the
    # estimate could not be computed); format_time can't render that.
    estimated = (
        format_time(total_time_seconds)
        if math.isfinite(total_time_seconds)
        else "an unbounded time"
    )
    detail = (
        f"This file's key-derivation parameters would take an estimated "
        f"{estimated}, above the "
        f"{format_time(HARD_TIME_CEILING_SECONDS)} safety ceiling. A crafted file "
        f"can use this to pin the CPU before the password is even checked."
    )

    if interactive is None:
        interactive = sys.stdin.isatty()

    if interactive:
        print("\n⚠️  WARNING: " + detail, file=sys.stderr)
        print(
            "Proceed anyway? This may hang your system. [y/N]: ",
            end="",
            file=sys.stderr,
            flush=True,
        )
        try:
            response = input().strip().lower()
        except (EOFError, KeyboardInterrupt):
            response = ""
        if response in ("y", "yes"):
            return
        raise ValidationError(
            "Decryption cancelled: key-derivation time cost above the safety "
            "ceiling. Re-run with --allow-high-kdf-cost to override."
        )

    raise ValidationError(detail + " If you trust this file, re-run with --allow-high-kdf-cost.")


def format_time(seconds: float) -> str:
    """
    Format time duration in human-readable format.

    Args:
        seconds: Time in seconds

    Returns:
        Formatted string (e.g., "250ms", "1.5s", "2m 30s")
    """
    if not math.isfinite(seconds):
        return "unbounded"  # the fail-closed marker of an entry that cannot be costed
    if seconds < 1.0:
        return f"{seconds*1000:.0f}ms"
    elif seconds < 60:
        return f"{seconds:.1f}s"
    else:
        minutes = int(seconds // 60)
        secs = seconds % 60
        return f"{minutes}m {secs:.0f}s"


def format_memory(kb: int) -> str:
    """
    Format memory size in human-readable format.

    Args:
        kb: Memory in kilobytes

    Returns:
        Formatted string (e.g., "512 KB", "64.5 MB", "2.00 GB")
    """
    if kb < 1024:
        return f"{kb} KB"
    elif kb < 1024 * 1024:
        return f"{kb/1024:.1f} MB"
    else:
        return f"{kb/(1024*1024):.2f} GB"
