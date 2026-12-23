#!/usr/bin/env python3
"""
=============================================================================
 SPECIFICATION TEST TOOL ONLY — NOT FOR PRODUCTION DECRYPTION
 DO NOT INSTALL OR SHIP THIS AS A USER-FACING DECRYPTION TOOL.
=============================================================================
Clean-room decryptor written from openssl_encrypt/docs/FORMAT.md alone. It
imports nothing from the openssl_encrypt package; the only non-stdlib
dependencies are `cryptography`, `argon2-cffi`, `blake3`, the optional
`whirlpool` (1.4.x-only stage, Appendix A.7) and the two libraries the
specification designates as references: `randomx_native`
(openssl-encrypt-randomx) and `oqs` (liboqs-python). `--dump-intermediates`
writes every recorded value, key material included, next to the input file
(mode 0600, never overwriting): fixtures only. The command line takes the
password as part of `path::password` and is therefore visible in the process
list and shell history — fixtures only, never a real credential.

Its purpose is to prove that the document is sufficient to reimplement the
format, and to record every intermediate value for the worked vectors. It
therefore deliberately EXPOSES SECRETS: on the command line it writes all
intermediates (seed, component outputs, keys) to `<file>.intermediates.json`.
It performs no zeroization, no constant-time discipline beyond what the
underlying libraries provide, and no hardening. Never point it at real data.

Coverage: see FORMAT.md §13 "Coverage matrix".
"""

import base64
import hashlib
import hmac
import json
import os
import struct
import sys

import argon2.low_level as a2
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, AESSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class FormatError(Exception):
    pass


_B64_KEEP = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
_B64_DROP = bytes(b for b in range(256) if b not in _B64_KEEP)


def payload_decode(region):
    """FORMAT.md section 3.3 (RF-1), written out (gitlab#346): drop every
    non-alphabet byte, stop at the quantum holding the first '=', require that
    quantum to be complete and padded xx== / xxx=, then decode strictly. The
    stdlib's non-validating decoder is NOT used: its tolerance differs between
    CPython versions."""
    kept = bytes(region).translate(None, _B64_DROP)
    first_pad = kept.find(b"=")
    if first_pad != -1:
        kept = kept[: (first_pad // 4 + 1) * 4]
        data_chars = kept[-4:].rstrip(b"=")
        check(
            len(kept) % 4 == 0 and len(data_chars) >= 2 and b"=" not in data_chars,
            "payload padding",
        )
    else:
        check(len(kept) % 4 == 0, "payload padding")
    return base64.b64decode(kept, validate=True)


def signed_payload_digest(meta):
    """§9.2 step 2a: the usable payload digest of recipient-mode metadata.

    Only a string of 64 hexadecimal characters is a digest (compared in lower
    case); anything else - absent, another type, another length, 64 characters
    that are not hex - is "no usable digest", exactly as for a file that
    records none.
    """
    hashes_ = meta.get("hashes") if isinstance(meta, dict) else None
    recorded = hashes_.get("encrypted_hash") if isinstance(hashes_, dict) else None
    if not isinstance(recorded, str) or len(recorded) != 64:
        return None
    recorded = recorded.lower()
    if any(c not in "0123456789abcdef" for c in recorded):
        return None
    return recorded


def check(cond, msg):
    if not cond:
        raise FormatError(msg)


def u32be(n):
    return struct.pack(">I", n)


def u32le(n):
    return struct.pack("<I", n)


def u64le(n):
    return struct.pack("<Q", n)


def hkdf(ikm, salt, info, length, h=hashes.SHA256):
    return HKDF(algorithm=h(), length=length, salt=salt, info=info).derive(ikm)


def sha256(b):
    return hashlib.sha256(b).digest()


INTER = {}


def note(k, v):
    INTER[k] = v.hex() if isinstance(v, (bytes, bytearray)) else v


# ---------- §3 containers ----------
def dearmor(data):
    lines = [l.strip() for l in data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")]
    begin = next(i for i, l in enumerate(lines) if l.startswith(b"-----BEGIN OPENSSL-ENCRYPT "))
    label = lines[begin][len(b"-----BEGIN OPENSSL-ENCRYPT ") : -5]
    end = next(
        i for i, l in enumerate(lines) if l == b"-----END OPENSSL-ENCRYPT " + label + b"-----"
    )
    body = lines[begin + 1 : end]
    if b"" in body:
        body = body[body.index(b"") + 1 :]  # optional headers
    crc = None
    b64 = b""
    for l in body:
        if l.startswith(b"=") and len(l) == 5:
            crc = l[1:]
        elif l:
            b64 += l
    payload = base64.b64decode(b64, validate=True)
    if crc is not None:
        c = 0xB704CE
        for byte in payload:
            c ^= byte << 16
            for _ in range(8):
                c <<= 1
                if c & 0x1000000:
                    c ^= 0x1864CFB
        c &= 0xFFFFFF
        check(
            base64.b64encode(bytes([(c >> 16) & 255, (c >> 8) & 255, c & 255])) == crc,
            "CRC-24 mismatch",
        )
    return payload


def looks_standard(data):
    import re

    colon = data.find(b":")
    if colon <= 0:
        return False
    cand = data[:colon]
    if len(cand) % 4 != 0 or not re.match(rb"^[A-Za-z0-9+/]+={0,2}$", cand):
        return False
    try:
        dec = base64.b64decode(cand, validate=True)
    except Exception:
        return False
    return dec[:1] == b"{"


def hchacha20(key, nonce16):
    # RFC/draft-irtf-cfrg-xchacha-03 §2.2
    def rotl(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    def qr(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF
        s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF
        s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF
        s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF
        s[b] = rotl(s[b] ^ s[c], 7)

    st = (
        list(struct.unpack("<4I", b"expand 32-byte k"))
        + list(struct.unpack("<8I", key))
        + list(struct.unpack("<4I", nonce16))
    )
    for _ in range(10):
        qr(st, 0, 4, 8, 12)
        qr(st, 1, 5, 9, 13)
        qr(st, 2, 6, 10, 14)
        qr(st, 3, 7, 11, 15)
        qr(st, 0, 5, 10, 15)
        qr(st, 1, 6, 11, 12)
        qr(st, 2, 7, 8, 13)
        qr(st, 3, 4, 9, 14)
    return struct.pack("<8I", *(st[0:4] + st[12:16]))


def xchacha_keystream(key, nonce24, n):
    sub = hchacha20(key, nonce24[:16])
    cn = b"\x00" * 8 + nonce24[16:]
    return Cipher(algorithms.ChaCha20(sub, cn), mode=None).encryptor().update(b"\x00" * n)


def xchacha_aead_decrypt(key, nonce24, ct_tag, aad):
    sub = hchacha20(key, nonce24[:16])
    cn = b"\x00" * 4 + nonce24[16:]
    return ChaCha20Poly1305(sub).decrypt(cn, ct_tag, aad)


def open_hidden(data, second_password):
    salt, nonce, wl = data[0:16], data[16:40], data[40:44]
    DK, DS = b"oe-hidden-header/keyless/v1", b"oe-hidden-header/keyed/v1"
    if second_password:
        m = hashlib.sha3_512(DS + salt + second_password).digest()
        for _ in range(100_000):
            m = hashlib.sha3_512(m + salt).digest()
        for _ in range(5):
            m = a2.hash_secret_raw(m, salt, 3, 131072, 4, 64, a2.Type.ID)
        m = hashlib.scrypt(m, salt=salt, n=2**15, r=8, p=1, dklen=64, maxmem=256 * 1024 * 1024)
        okey = hkdf(m, salt, DS + b"|final", 64, hashes.SHA512)
    else:
        okey = hkdf(salt, DK, b"outer-key", 64, hashes.SHA512)
    stream_key, len_key = okey[:32], okey[32:]
    header_len = struct.unpack(
        ">I", bytes(a ^ b for a, b in zip(wl, xchacha_keystream(len_key, nonce, 4)))
    )[0]
    check(header_len <= 64 * 1024 * 1024, "hidden header length above 64 MiB")
    check(60 + header_len <= len(data), "hidden header length does not fit the file")
    region, auth, body = (
        data[44 : 44 + header_len],
        data[44 + header_len : 60 + header_len],
        data[60 + header_len :],
    )
    if second_password:
        header = xchacha_aead_decrypt(stream_key, nonce, region + auth, salt + nonce + wl)
    else:
        header = bytes(
            a ^ b for a, b in zip(region, xchacha_keystream(stream_key, nonce, header_len))
        )
    note("hidden.outer_key", okey)
    note("hidden.header_len", header_len)
    return header, body


# ---------- §5 derivation ----------
HASHES = {
    "sha256": lambda b: hashlib.sha256(b).digest(),
    "sha512": lambda b: hashlib.sha512(b).digest(),
    "sha3_256": lambda b: hashlib.sha3_256(b).digest(),
    "sha3_512": lambda b: hashlib.sha3_512(b).digest(),
    "blake2b": lambda b: hashlib.blake2b(b).digest(),
    "shake256": lambda b: hashlib.shake_256(b).digest(64),
}
try:
    import blake3 as _b3

    HASHES["blake3"] = lambda b: _b3.blake3(b).digest()
except ImportError:
    pass
ORDER_H = ["sha256", "sha512", "sha3_256", "sha3_512", "blake2b", "blake3", "shake256", "whirlpool"]
try:  # whirlpool [1.4.x only], Appendix A.7
    import whirlpool as _wp

    HASHES["whirlpool"] = lambda b: _wp.new(b).digest()
except ImportError:
    pass


def _hash_fn(name):
    """A configured hash stage whose implementation is missing is a hard, explicit stop."""
    try:
        return HASHES[name]
    except KeyError:
        raise SystemExit(
            f"hash stage '{name}' is not available in this environment (1.5.x removed whirlpool; "
            "decrypt such a file with a 1.4.x release or install the missing module)"
        )


def Hb(*args):  # Appendix B
    t = b""
    for a in args:
        t += u64le(a) if isinstance(a, int) else (a.encode() if isinstance(a, str) else bytes(a))
    return sha256(t)


def balloon(password, salt, space_cost, time_cost, delta):
    buf = [Hb(0, password, salt)]
    cnt = 1
    for s in range(1, space_cost):
        buf.append(Hb(cnt, buf[s - 1]))
        cnt += 1
    for t in range(time_cost):
        for s in range(space_cost):
            buf[s] = Hb(cnt, buf[(s - 1) % space_cost], buf[s])
            cnt += 1
            for i in range(delta):
                idx = Hb(t, s, i)
                other = struct.unpack("<I", Hb(cnt, salt, idx)[:4])[0] % space_cost
                cnt += 1
                buf[s] = Hb(cnt, buf[s], buf[other])
                cnt += 1
    return buf[-1]


def balloon_m(password, salt_text, space_cost, time_cost, parallel_cost, delta=3):
    out = None
    for p in range(parallel_cost):
        r = balloon(password, salt_text.encode() + u64le(p + 1), space_cost, time_cost, delta)
        out = r if out is None else bytes(a ^ b for a, b in zip(out, r))
    return Hb(password, salt_text, out)


def randomx_kdf(inp, s, mode, hash_len):
    import randomx_native

    seed = sha256(s + u32le(0) + b"randomx_kdf_seed")
    return randomx_native.RandomX(seed, full_mem=(mode == "fast")).calculate_hash(inp)[:hash_len]


def key_length(alg):
    if alg in ("aes-siv", "threefish-512"):
        return 64
    if alg == "threefish-1024":
        return 128
    return 32


def N(b, L):
    return b if len(b) == L else hkdf(b, None, b"v10_xor_normalize", L)


def rounds_of(hc, name):
    v = hc.get(name, 0)
    return v.get("rounds", 0) if isinstance(v, dict) else v


def derive_independent(password, salt, hc, kc, v, L, pepper=None):
    if v >= 14:
        LP = lambda b: u32be(len(b)) + b
        seed = LP(password) + LP(salt) + LP(pepper or b"")
        x = sha256(seed)
        note("seed_tlv", seed)
    else:
        x = sha256((password + (pepper or b"")) + salt)
    note("x", x)
    cs = (
        (lambda n: hkdf(salt, None, b"openssl_encrypt.indep-xor.v13.salt:" + n.encode(), len(salt)))
        if v >= 13
        else (lambda n: salt)
    )
    comps = [("C0", N(x, L))]
    for h in ORDER_H:
        r = rounds_of(hc, h)
        if r <= 0:
            continue
        cur = x + cs(h)
        note(f"cs.{h}", cs(h))
        for _ in range(r):
            cur = _hash_fn(h)(cur)
        comps.append((f"C.{h}", N(cur, L)))
    for k, cfg in kc.items():
        if not (isinstance(cfg, dict) and cfg.get("enabled")):
            continue
        s = cs(k)
        note(f"cs.{k}", s)
        if k == "argon2":
            t = cfg.get("type", "id")
            typ = {"i": a2.Type.I, "d": a2.Type.D}.get(t, a2.Type.ID)
            cur = x
            for _ in range(cfg.get("rounds", 1)):
                cur = a2.hash_secret_raw(
                    cur,
                    s,
                    cfg.get("time_cost", 2),
                    cfg.get("memory_cost", 102400),
                    cfg.get("parallelism", 8),
                    L,
                    typ,
                )
                s = cur[:32]
            comps.append(("C.argon2", cur))
        elif k == "scrypt":
            n, r, p = cfg.get("n", 32768), cfg.get("r", 8), cfg.get("p", 1)
            comps.append(
                (
                    "C.scrypt",
                    hashlib.scrypt(x, salt=s, n=n, r=r, p=p, dklen=L, maxmem=2 * 128 * n * r * p),
                )
            )
        elif k == "balloon":
            sc = cfg.get("space_cost")
            check(sc is not None or v < 14, "balloon space_cost required at v >= 14")
            sc = 16 if sc is None else sc
            b = balloon(x.hex(), s, sc, cfg.get("time_cost", 20), cfg.get("delta", 4))
            comps.append(("C.balloon", b if len(b) == L else hkdf(b, s, b"balloon-hkdf-expand", L)))
        elif k == "hkdf":
            info = cfg.get("info", b"independent-xor-hkdf")
            info = info.encode() if isinstance(info, str) else info
            comps.append(("C.hkdf", hkdf(x, s, info, L)))
        elif k == "randomx":
            cur = x
            for _ in range(cfg.get("rounds", 1)):
                cur = randomx_kdf(cur, s, cfg.get("mode", "light"), cfg.get("hash_len", L))
                s = cur[:32]
            comps.append(("C.randomx", N(cur, L)))
    K = bytes(L)
    for name, c in comps:
        note(name, c)
        K = bytes(a ^ b for a, b in zip(K, c))
    note("K", K)
    return K


def derive_sequential(password, salt, hc, kc, v, L, pepper=None, pbkdf2_variant=None):
    use_xor = v >= 10 or v == 8
    acc = [N(sha256(password + salt), L)]
    note("acc0", acc[0])
    init = password + salt + (pepper or b"")
    any_hash = any(rounds_of(hc, h) > 0 for h in ORDER_H)
    if any_hash:
        buf = bytearray(
            init.ljust(max(64, len(init)), b"\x00")
            if (rounds_of(hc, "blake3") > 0 and v >= 7)
            else init
        )
        for h in [k for k in hc.keys() if k in ORDER_H]:  # JSON key order
            r = rounds_of(hc, h)
            if r <= 0:
                continue
            for i in range(r):
                if h in ("sha256", "sha3_256", "sha512", "sha3_512", "whirlpool"):
                    out = _hash_fn(h)(bytes(buf))
                elif h == "blake2b":
                    k = sha256(salt + str(i).encode()) if i == 0 or v < 7 else bytes(buf[:32])
                    out = hashlib.blake2b(bytes(buf), key=k[:32], digest_size=64).digest()
                elif h == "blake3":
                    _hash_fn(h)  # explicit stop when the blake3 module is missing
                    k = sha256(salt + str(i).encode()) if i == 0 or v < 7 else bytes(buf[:32])
                    out = _b3.blake3(bytes(buf), key=k[:32]).digest(64)
                elif h == "shake256":
                    m = sha256(salt + str(i).encode()) if i == 0 or v < 7 else bytes(buf[:32])
                    out = hashlib.shake_256(bytes(buf) + m).digest(64)
                else:
                    raise NotImplementedError(h)
                buf[0 : len(out)] = out[: len(buf)] if len(out) > len(buf) else out
            acc.append(N(bytes(buf), L))
            note(f"acc.{h}", acc[-1])
        p = bytes(buf)
    else:
        p = init
    key_stretch = False
    variant = kc.get("kdf_flag_variant") if pbkdf2_variant is None else pbkdf2_variant

    def rs(i, p):
        return salt if i == 0 else (p[:16] if v >= 7 else sha256(salt + str(i).encode())[:16])

    for k in ["argon2", "balloon", "scrypt", "hkdf", "randomx", "pbkdf2"]:
        cfg = kc.get(k)
        if k == "pbkdf2" and cfg is True:
            cfg = {"rounds": 1}  # Appendix A.6: the boolean form ran exactly one round
        if not (
            isinstance(cfg, dict)
            and (cfg.get("enabled") or (k == "pbkdf2" and cfg.get("rounds", 0) > 0))
        ):
            continue  # §5.1: pbkdf2 is activated by rounds > 0, every other KDF by enabled
        rounds = cfg.get("rounds", 1)
        _ks_before = key_stretch
        # §5.5: a stage counts as key stretching only if it ran at least one round
        # (enabled: true with rounds: 0 is writable on the sequential path: it runs
        # nothing, still appends its snapshot below, and does not stretch).
        if k == "pbkdf2" and variant == "loud":
            key_stretch = True  # pbkdf2 counts as stretching only in the loud variant
        for i in range(rounds):
            if k == "argon2":
                typ = {2: a2.Type.ID, 1: a2.Type.I, 0: a2.Type.D}.get(
                    cfg.get("type", 2), a2.Type.ID
                )
                p = a2.hash_secret_raw(
                    p,
                    rs(i, p),
                    cfg.get("time_cost", 3),
                    cfg.get("memory_cost", 65536),
                    cfg.get("parallelism", 4),
                    L,
                    typ,
                )
            elif k == "balloon":
                sc_, tc_, pc_ = (
                    cfg.get("space_cost", 65536),
                    cfg.get("time_cost", 3),
                    cfg.get("parallelism", 4),
                )
                if not all(
                    isinstance(x, int) and not isinstance(x, bool) for x in (sc_, tc_, pc_)
                ) or not (sc_ >= 1 and tc_ >= 1 and 1 <= pc_ <= 256 and sc_ <= 1_000_000):
                    note(
                        "kdf.dropped", f"balloon (parameters space={sc_} time={tc_} parallel={pc_})"
                    )
                    break  # §5.3 dropped stage
                p = balloon_m(
                    p,
                    repr(rs(i, p)),
                    cfg.get("space_cost", 65536),
                    cfg.get("time_cost", 3),
                    cfg.get("parallelism", 4),
                )
            elif k == "scrypt":
                check(all(m in cfg for m in ("n", "r", "p")), "scrypt n, r, p are required")
                n_, r_, p_ = cfg["n"], cfg["r"], cfg["p"]
                if not all(
                    isinstance(x, int) and not isinstance(x, bool) for x in (n_, r_, p_)
                ) or not (n_ >= 2 and n_ & (n_ - 1) == 0 and r_ >= 1 and p_ >= 1):
                    note("kdf.dropped", f"scrypt (parameters n={n_} r={r_} p={p_})")
                    break  # §5.3 dropped stage: no rounds, no snapshot, no key stretching
                p = hashlib.scrypt(
                    p,
                    salt=rs(i, p),
                    n=cfg["n"],
                    r=cfg["r"],
                    p=cfg["p"],
                    dklen=32,
                    maxmem=2 * 128 * cfg["n"] * cfg["r"] * cfg["p"],
                )
            elif k == "hkdf":
                hname = cfg.get("algorithm", "sha256")
                H = {
                    "sha256": hashes.SHA256,
                    "sha384": hashes.SHA384,
                    "sha512": hashes.SHA512,
                    "sha224": hashes.SHA224,
                }[hname]
                info = cfg.get("info", b"openssl_encrypt_hkdf")
                info = info.encode() if isinstance(info, str) else info
                p = hkdf(p, rs(i, p), info, L, H)
            elif k == "randomx":
                s = sha256(salt + p[:16] + b"randomx_salt")[:16] if i == 0 else p[:32]
                p = randomx_kdf(p, s, cfg.get("mode", "light"), cfg.get("hash_len", L))
            elif k == "pbkdf2":
                # Appendix A.3: below v7 EVERY pbkdf2 round (round 0 included) uses the full
                # 32-byte SHA256(salt || ascii(i)); v7+ uses salt / p[0:16] like the others.
                ps = rs(i, p) if v >= 7 else sha256(salt + str(i).encode())
                p = PBKDF2HMAC(algorithm=hashes.SHA256(), length=L, salt=ps, iterations=1).derive(p)
        else:
            acc.append(N(p, L))
            note(f"acc.{k}", acc[-1])
            if k == "randomx":
                key_stretch = True  # §5.1: randomx stretches even with rounds 0
            elif k != "pbkdf2":
                key_stretch = key_stretch or rounds >= 1
            continue
        key_stretch = _ks_before  # the dropped stage did not stretch
    if not use_xor:
        note("K", p)
        return p, key_stretch  # v9 and below: the chain output is the key
    if v < 13:
        acc.append(N(p, L))
    K = bytes(L)
    for c in acc:
        K = bytes(a ^ b for a, b in zip(K, c))
    note("K", K)
    return K, key_stretch


def finalize(K, alg, salt, independent, key_stretch=True):
    if independent:
        if alg == "fernet":
            return base64.urlsafe_b64encode(K)
        if alg == "aes-siv":
            return hashlib.sha512(K).digest()
        if alg.startswith("threefish"):
            return hkdf(
                K, salt, f"{alg}-key-expansion".encode(), 64 if alg.endswith("512") else 128
            )
        if alg == "cascade":
            return K
        return sha256(K)
    else:
        if not key_stretch:
            if alg in ("aes-gcm", "camellia", "chacha20-poly1305"):
                key = sha256(K)
            elif alg == "aes-siv":
                key = hashlib.sha512(K).digest()
            else:
                # §5.5: the 44-byte standard-Base64 text IS the key (fernet, threefish,
                # cascade master key, PQC hybrids). Ciphers that need exactly 32 bytes
                # were never written on this branch and MUST be rejected (A-2).
                check(
                    alg not in ("xchacha20-poly1305", "aes-gcm-siv", "aes-ocb3"),
                    "A-2: sequential no-KDF derivation with a 32-byte-key cipher is unreachable",
                )
                key = base64.b64encode(sha256(K))
        else:
            key = base64.urlsafe_b64encode(K) if alg == "fernet" else K
        if alg.startswith("threefish"):
            key = hkdf(
                key, salt, f"{alg}-key-expansion".encode(), 64 if alg.endswith("512") else 128
            )
        return key


def normalize_v3(meta):
    """Appendix A.1: map the flat v1-v3 shape onto the v4 nested shape (in place, once)."""
    if "derivation_config" in meta or meta.get("format_version", 4) > 3:
        return meta
    hc = dict(meta.get("hash_config") or {})
    kc = {}
    for k in ("scrypt", "argon2", "balloon"):
        if isinstance(hc.get(k), dict):
            kc[k] = hc.pop(k)
    # The PBKDF2 count of a v2/v3 file is hash_config.pbkdf2_iterations (nested); the
    # top-level pbkdf2_iterations is NOT used by the reader for v2/v3.
    n = hc.pop("pbkdf2_iterations", 0)
    hc.pop("type", None)
    if n:
        kc["pbkdf2"] = {"rounds": n}
    meta["derivation_config"] = {
        "salt": meta["salt"],
        "hash_config": {k: {"rounds": r} for k, r in hc.items()},
        "kdf_config": kc,
    }
    meta.setdefault("encryption", {})["algorithm"] = meta.get("algorithm", "fernet")
    meta["hashes"] = {k: meta[k] for k in ("original_hash", "encrypted_hash") if k in meta}
    return meta


def derive_key(password, meta, pepper=None, cascade=False):
    normalize_v3(meta)
    v = meta["format_version"]
    dc = meta["derivation_config"]
    salt = base64.b64decode(dc["salt"])
    hc, kc = dc.get("hash_config", {}), dc.get("kdf_config", {})
    alg = "cascade" if cascade else meta["encryption"]["algorithm"]
    L = key_length(alg)
    note("salt", salt)
    xm = meta.get("xor_mode", "sequential")
    if xm == "independent" or v in (11, 12) or v >= 14:
        K = derive_independent(password, salt, hc, kc, v, L, pepper)
        key = finalize(K, alg, salt, True)
    else:
        K, ks = derive_sequential(password, salt, hc, kc, v, L, pepper)
        key = finalize(K, alg, salt, False, ks)
    note("key", key)
    return key


def derive_key_candidates(password, meta, pepper=None, cascade=False):
    """Files with a pbkdf2 stage and no recorded kdf_flag_variant were derived per verbosity: try quiet, then loud."""
    kc = meta["derivation_config"].get("kdf_config", {})
    if (
        isinstance(kc.get("pbkdf2"), dict)
        and kc["pbkdf2"].get("rounds", 0) > 0
        and "kdf_flag_variant" not in kc
        and not (
            meta.get("xor_mode") == "independent"
            or meta["format_version"] in (11, 12)
            or meta["format_version"] >= 14
        )
    ):
        for variant in ("quiet", "loud"):
            v = meta["format_version"]
            dc = meta["derivation_config"]
            salt = base64.b64decode(dc["salt"])
            alg = "cascade" if cascade else meta["encryption"]["algorithm"]
            L = key_length(alg)
            K, ks = derive_sequential(
                password, salt, dc.get("hash_config", {}), kc, v, L, pepper, pbkdf2_variant=variant
            )
            note("pbkdf2_variant_tried", variant)
            try:
                key = finalize(K, alg, salt, False, ks)
                note("key", key)
                yield key
            except FormatError:
                continue  # §5.5: the variant is impossible for this cipher; try the other one
    else:
        yield derive_key(password, meta, pepper, cascade)


# ---------- §7.1.3 Threefish-CTR + Poly1305 (pure Python, Skein 1.3) ----------
_TF_R = {
    8: [
        [46, 36, 19, 37],
        [33, 27, 14, 42],
        [17, 49, 36, 39],
        [44, 9, 54, 56],
        [39, 30, 34, 24],
        [13, 50, 10, 17],
        [25, 29, 39, 43],
        [8, 35, 56, 22],
    ],
    16: [
        [24, 13, 8, 47, 8, 17, 22, 37],
        [38, 19, 10, 55, 49, 18, 23, 52],
        [33, 4, 51, 13, 34, 41, 59, 17],
        [5, 20, 48, 41, 47, 28, 16, 25],
        [41, 9, 37, 31, 12, 47, 44, 30],
        [16, 34, 56, 51, 4, 53, 42, 41],
        [31, 44, 47, 46, 19, 42, 44, 25],
        [9, 48, 35, 52, 23, 31, 37, 20],
    ],
}
_TF_P = {8: [2, 1, 4, 7, 6, 5, 0, 3], 16: [0, 9, 2, 13, 6, 11, 4, 15, 10, 7, 12, 3, 14, 5, 8, 1]}
_C240 = 0x1BD11BDAA9FC1A22
M64 = (1 << 64) - 1


def threefish_encrypt_block(key, tweak, block):
    nw = len(key) // 8
    rounds = 72 if nw == 8 else 80
    k = list(struct.unpack("<%dQ" % nw, key))
    k.append(_C240 ^ (0 if nw == 0 else __import__("functools").reduce(lambda a, b: a ^ b, k)))
    t = list(struct.unpack("<2Q", tweak))
    t.append(t[0] ^ t[1])
    v = list(struct.unpack("<%dQ" % nw, block))

    def inject(s):
        for i in range(nw):
            v[i] = (v[i] + k[(s + i) % (nw + 1)]) & M64
        v[nw - 3] = (v[nw - 3] + t[s % 3]) & M64
        v[nw - 2] = (v[nw - 2] + t[(s + 1) % 3]) & M64
        v[nw - 1] = (v[nw - 1] + s) & M64

    for d in range(rounds):
        if d % 4 == 0:
            inject(d // 4)
        R = _TF_R[nw][d % 8]
        for j in range(nw // 2):
            x0, x1 = v[2 * j], v[2 * j + 1]
            x0 = (x0 + x1) & M64
            x1 = ((x1 << R[j]) | (x1 >> (64 - R[j]))) & M64 ^ x0
            v[2 * j], v[2 * j + 1] = x0, x1
        v = [v[_TF_P[nw][i]] for i in range(nw)]
    inject(rounds // 4)
    return struct.pack("<%dQ" % nw, *v)


def threefish_aead_decrypt(key, blob, aad, bits):
    from cryptography.hazmat.primitives.poly1305 import Poly1305

    bs = bits // 8
    nlen = bs // 2
    nonce, ct, tag = blob[:nlen], blob[nlen:-16], blob[-16:]
    tweak = nonce[:16]
    poly_block = (nonce + b"\xff").ljust(bs, b"\x00")
    poly_key = threefish_encrypt_block(key, tweak, poly_block)[:32]
    note("threefish.nonce", nonce)
    note("threefish.ciphertext", ct)
    note("threefish.tag", tag)
    note("threefish.poly_key", poly_key)
    for _i in (0, 1):
        _c = bytearray(nonce[16:].ljust(bs, b"\x00"))
        _c[nlen - 16 : nlen - 8] = u64le(_i)
        note(f"threefish.counter{_i}", bytes(_c))
        note(f"threefish.keystream{_i}", threefish_encrypt_block(key, tweak, bytes(_c)))
    pad16 = lambda x: x + b"\x00" * ((16 - len(x) % 16) % 16)
    a = aad or b""
    p = Poly1305(poly_key)
    p.update(pad16(a) + pad16(ct) + u64le(len(a)) + u64le(len(ct)))
    check(hmac.compare_digest(p.finalize(), tag), "Threefish-Poly1305 tag mismatch")
    out = b""
    for i in range(0, len(ct), bs):
        # §7.1.3 (corrected in 1.3, HF-3): counter block = nonce[16:] || uint64_le(i) || zeros,
        # i.e. the counter sits immediately after the nonce tail (offset 16 for -512, 48 for -1024).
        counter = bytearray(nonce[16:].ljust(bs, b"\x00"))
        counter[nlen - 16 : nlen - 8] = u64le(i // bs)
        ks = threefish_encrypt_block(key, tweak, bytes(counter))
        blk = ct[i : i + bs]
        out += bytes(x ^ y for x, y in zip(blk, ks))
    return out


# ---------- §8.2 recovery slots (DEK without the main password) ----------
def _gf_mul(a, b):  # GF(2^8), AES polynomial x^8 + x^4 + x^3 + x + 1
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = (a << 1) ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return r & 0xFF


def _gf_inv(a):
    return next(x for x in range(1, 256) if _gf_mul(a, x) == 1)


def shamir_combine(shares):
    """Shamir share files (§8.2): reconstruct the secret at x = 0, byte by byte."""
    check(
        all(s.get("header") == "ossl_encrypt_share" and s.get("version") == 1 for s in shares),
        "share header",
    )
    ms = [s["metadata"] for s in shares]
    check(
        len({m["threshold"] for m in ms}) == 1 and len({m["total_shares"] for m in ms}) == 1,
        "share metadata",
    )
    check(len({m.get("key_id") for m in ms}) == 1, "share key_id")
    check(all(m.get("algorithm", "shamir-gf256") == "shamir-gf256" for m in ms), "share algorithm")
    xs = [m["share_index"] for m in ms]
    check(
        len(shares) >= ms[0]["threshold"]
        and len(set(xs)) == len(xs)
        and all(1 <= x <= 255 for x in xs),
        "share set",
    )
    n = len(shares[0]["data"])
    check(all(len(s["data"]) == n for s in shares), "share length")
    out = bytearray(n)
    for b in range(n):
        acc = 0
        for i, s in enumerate(shares):
            num, den = 1, 1
            for j, t in enumerate(shares):
                if i != j:
                    num = _gf_mul(num, xs[j])
                    den = _gf_mul(den, xs[i] ^ xs[j])
            acc ^= _gf_mul(s["data"][b], _gf_mul(num, _gf_inv(den)))
        out[b] = acc
    return bytes(out)


def unlock_slot(meta, slot_type, credential):
    enc = meta["encryption"]
    slot = next(s for s in enc["dek_slots"] if s["type"] == slot_type)
    salt = base64.b64decode(slot["params"]["salt"])
    if slot_type == "recovery_code":
        code = "".join(
            ch for ch in credential.decode().upper() if ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        )
        raw = base64.b32decode(code + "=" * ((8 - len(code) % 8) % 8))
        kek = hkdf(raw, salt, b"openssl_encrypt.envelope.recovery-code-kek.v1", 32)
    elif slot_type == "pqc":
        import oqs

        p = slot["params"]
        kem = oqs.KeyEncapsulation(p["kem_algorithm"], secret_key=credential)
        shared = kem.decap_secret(base64.b64decode(p["encapsulated_key"]))
        kek = hkdf(shared, salt, b"openssl_encrypt.envelope.pqc-recipient-kek.v1", 32)
    elif slot_type == "shamir":
        secret = shamir_combine(credential)  # credential = list of share-file dicts
        note("slot.shamir_secret", secret)
        kek = hkdf(secret, salt, b"openssl_encrypt.envelope.shamir-secret-kek.v1", 32)
    elif slot_type == "passphrase":
        a = slot["params"]["argon2"]
        check(
            1 <= a["time_cost"] <= 64
            and 8 <= a["memory_cost"] <= 2097152
            and 1 <= a["parallelism"] <= 16,
            "slot argon2 params out of bounds",
        )
        kek = a2.hash_secret_raw(
            credential, salt, a["time_cost"], a["memory_cost"], a["parallelism"], 32, a2.Type.ID
        )
    else:
        raise NotImplementedError(slot_type)
    note("slot.kek", kek)
    wk = hkdf(kek, None, b"openssl_encrypt.envelope.dek-wrap.v1", 32)
    note("slot.wrap_key", wk)  # same wrap-key step as §8.1
    w = base64.b64decode(slot["wrap"])
    dek = AESGCM(wk).decrypt(w[:12], w[12:], None)
    # slot-set MAC, exactly as in §8.1
    cnt = enc.get("dek_slot_count")
    slots = enc.get("dek_slots") or []
    mk = hkdf(dek, None, b"openssl_encrypt.envelope.slot-set-mac.v1", 32)
    canon = json.dumps(slots, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    if cnt is not None:
        check(len(slots) == cnt, "dek_slots length does not match dek_slot_count")
    if (cnt is not None and cnt > 0) or (cnt is None and slots):  # same rule as unwrap_dek (§8.1)
        check(
            hmac.compare_digest(
                hmac.new(mk, canon, hashlib.sha256).digest(), base64.b64decode(enc["dek_slots_mac"])
            ),
            "slot MAC",
        )
    note("envelope.dek", dek)
    return dek


# ---------- §9.1 PQC hybrid single-keypair ----------
KEM_OF = {
    "ml-kem-512": "ML-KEM-512",
    "ml-kem-768": "ML-KEM-768",
    "ml-kem-1024": "ML-KEM-1024",
    "hqc-128": "HQC-128",
    "hqc-192": "HQC-192",
    "hqc-256": "HQC-256",
    "kyber512": "ML-KEM-512",
    "kyber768": "ML-KEM-768",
    "kyber1024": "ML-KEM-1024",
}


SIG_HYBRIDS = (
    "mayo-1-hybrid",
    "mayo-3-hybrid",
    "mayo-5-hybrid",
    "cross-128-hybrid",
    "cross-192-hybrid",
    "cross-256-hybrid",
)


def is_pqc_hybrid(alg):
    return any(alg.startswith(k + "-") for k in KEM_OF) or alg in SIG_HYBRIDS


def decrypt_pqc_hybrid(meta, key, blob, aad):
    import oqs

    enc = meta["encryption"]
    alg = enc["algorithm"]
    v = meta["format_version"]
    kem_name = KEM_OF[next((k for k in KEM_OF if alg.startswith(k + "-")), "ml-kem-768")]
    check(
        enc.get("pqc_key_encrypted") is True,
        "unwrapped embedded PQC private key refused (opt-in only)",
    )
    check("pqc_key_salt" in enc, "pqc_key_salt must be present (unused)")
    wrapped = base64.b64decode(enc["pqc_private_key"])
    kk = hashlib.sha3_256(key).digest()
    try:
        private = AESGCM(kk).decrypt(wrapped[:12], wrapped[12:], None)
    except Exception:
        private = AESGCM(kk).decrypt(wrapped[:12], wrapped[16:], None)
    note("pqc.private_key_len", len(private))
    if alg in SIG_HYBRIDS:  # Appendix A.9: historical signature-key hybrids (v5/v6 only)
        check(v <= 6, "signature-key hybrid ids are only valid at format_version 5-6")
        salt = (
            base64.b64decode(enc["pqc_sig_hkdf_salt"])
            if enc.get("pqc_sig_hkdf_salt")
            else b"OpenSSL-Encrypt-PQ-Signature-Hybrid"
        )
        dk = hkdf(private, salt, b"encryption-key-" + alg.encode(), 32)
        note("pqc.sig_data_key", dk)
        return AESGCM(dk).decrypt(blob[:12], blob[12:], aad)
    kem = oqs.KeyEncapsulation(kem_name, secret_key=private)
    ct_len = kem.details["length_ciphertext"]
    data_alg = enc.get("encryption_data", "aes-gcm")
    # §9.1 step 4: the stored nonce is 12 bytes for every data cipher except the
    # 1.5.x Threefish forms, which store their own 32 / 64-byte nonce instead.
    tf_bits = {"threefish-512": 512, "threefish-1024": 1024}.get(data_alg)
    if tf_bits:
        encaps, rest = blob[:ct_len], blob[ct_len:]
        nonce, ct = rest[: tf_bits // 16], rest[tf_bits // 16 :]
    else:
        encaps, nonce, ct = blob[:ct_len], blob[ct_len : ct_len + 12], blob[ct_len + 12 :]
    ss = kem.decap_secret(encaps)
    note("pqc.shared_secret", ss)

    def aead(dk):
        if data_alg == "aes-siv":
            # §9.1 step 7: the 12 stored bytes are the FIRST S2V component, the
            # AAD (when bound) the second; nothing is passed as an IV.
            return AESSIV(dk).decrypt(ct, [nonce] + ([aad] if aad is not None else []))
        if data_alg == "xchacha20-poly1305":
            # §9.1 step 7: 12-byte nonce, plain IETF ChaCha20-Poly1305 (no HChaCha20).
            return ChaCha20Poly1305(dk).decrypt(nonce, ct, aad)
        if tf_bits:
            # 1.5.x only: dk is expanded to the Threefish key length with a second HKDF.
            tf_key = hkdf(dk, None, data_alg.encode() + b"-pqc-key-expansion", tf_bits // 8)
            note("pqc.threefish_key", tf_key)
            return threefish_aead_decrypt(tf_key, nonce + ct, aad, tf_bits)
        return {"aes-gcm": AESGCM, "aes-gcm-siv": AESGCMSIV, "chacha20-poly1305": ChaCha20Poly1305}[
            data_alg
        ](dk).decrypt(nonce, ct, aad)

    if v >= 14:
        info = (
            b"openssl_encrypt.kem.v14|"
            + kem_name.encode()
            + b"|"
            + data_alg.encode()
            + b"|ct="
            + sha256(encaps)
        )
        dk = hkdf(ss, None, info, 32)
        note("pqc.kem_info", info)
        note("pqc.data_key", dk)
        return aead(dk)
    if v >= 12:
        dk = hkdf(ss, None, b"openssl_encrypt-kem-key-" + kem_name.encode(), 32)
        note("pqc.data_key", dk)
        try:
            return aead(dk)
        except Exception:
            dk = sha256(ss)
            note("pqc.data_key_legacy_retry", dk)
            return aead(dk)
    return aead(sha256(ss))


# ---------- §9.2 recipient mode ----------
def decrypt_recipient(meta, payload, rcpt, allow_unsigned=False):
    """rcpt = {"key_id", "kem_algorithm", "private_key", "sender_sig_algorithm", "sender_sig_public"}."""
    import oqs

    a = meta["asymmetric"]
    entry = next(r for r in a["recipients"] if r["key_id"] == rcpt["key_id"])
    if not allow_unsigned:
        canon = json.dumps(
            {k: v for k, v in meta.items() if k != "signature"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        note("recipient.canon_len", len(canon))
        # §9.2: the on-disk "ML-DSA-*" names denote liboqs "Dilithium2/3/5" (round-3
        # CRYSTALS-Dilithium), not FIPS 204 ML-DSA. Verified against v7_recipient_wrap3.
        SIG = {"ML-DSA-44": "Dilithium2", "ML-DSA-65": "Dilithium3", "ML-DSA-87": "Dilithium5"}

        # The sender identity says which algorithm its key belongs to; legacy
        # spellings, letter case and surrounding white space of the stored
        # value do not matter (§9.2 step 2).
        def _sig_name(name):
            known = {n.lower(): n for n in SIG}
            known.update(
                {"dilithium2": "ML-DSA-44", "dilithium3": "ML-DSA-65", "dilithium5": "ML-DSA-87"}
            )
            return known.get(name.strip().lower()) if isinstance(name, str) else None

        senders = _sig_name(rcpt["sender_sig_algorithm"])
        check(senders is not None, "sender identity names no known signature algorithm")
        sig = oqs.Signature(SIG[senders])
        check(
            sig.verify(
                canon, base64.b64decode(meta["signature"]["value"]), rcpt["sender_sig_public"]
            ),
            "ML-DSA signature",
        )
        # §9.2 step 2: signature.algorithm is not signature-covered
        check(
            _sig_name(meta["signature"].get("algorithm")) == senders,
            "signature algorithm is not the sender identity's",
        )
    # §9.2 step 2a: the payload against the digest in the signed metadata. The
    # bulk AEAD has no associated data and every recipient can derive its key.
    body = payload_decode(payload)
    hashes_ = meta.get("hashes") if isinstance(meta.get("hashes"), dict) else {}
    recorded = signed_payload_digest(meta)
    if recorded is not None:
        check(
            hmac.compare_digest(sha256(body).hex(), recorded),
            "payload digest (hashes.encrypted_hash)",
        )
    else:
        check(
            allow_unsigned or bool(hashes_.get("original_hash")),
            "signed metadata carries no digest of the content",
        )
    encaps = base64.b64decode(entry["encapsulated_key"])
    kem = oqs.KeyEncapsulation(entry["kem_algorithm"], secret_key=rcpt["private_key"])
    ss = kem.decap_secret(encaps)
    ep = base64.b64decode(entry["encrypted_password"])
    wv = entry.get("wrap_version")
    if wv is not None:
        check(wv == 3, "wrap_version must be 3")
        info = (
            b"openssl_encrypt.password_wrap.v3|"
            + entry["kem_algorithm"].encode()
            + b"|ct="
            + sha256(encaps)
        )
        note("recipient.wrap_info", info)
        wks = [hkdf(ss, None, info, 32)]
    else:
        wks = [
            hkdf(ss, None, b"openssl_encrypt.password_wrap.v2", 32),
            sha256(b"openssl_encrypt.password_wrap.v1" + ss),
        ]
    bulk_pw = None
    for wk in wks:
        try:
            bulk_pw = AESGCM(wk).decrypt(ep[:12], ep[12:], None)
            break
        except Exception:  # nosec B112 - authenticated trial of the v2 / v1 wrap keys
            continue
    check(bulk_pw is not None, "password unwrap")
    note("recipient.bulk_password", bulk_pw)
    dc = meta["derivation_config"]
    salt = base64.b64decode(dc["salt"])
    hc, kc = dc.get("hash_config", {}), dc.get("kdf_config", {})
    v = meta["format_version"]
    last = None
    variants = [None] if kc.get("kdf_flag_variant") or not kc.get("pbkdf2") else ["quiet", "loud"]
    for var in variants:
        K, ks = derive_sequential(bulk_pw, salt, hc, kc, v, 32, None, var)
        dk = finalize(K, "fernet", salt, False, ks)
        note("recipient.dk", dk)
        try:
            plaintext = AESGCM(dk[:32]).decrypt(body[:12], body[12:], None)
        except Exception as e:
            last = e
            continue
        # §9.2 step 5 / §10: files of releases 1.4.0-1.4.8 sign SHA-256 of the plaintext
        if hashes_.get("original_hash"):
            check(
                isinstance(hashes_["original_hash"], str)
                and hmac.compare_digest(sha256(plaintext).hex(), hashes_["original_hash"].lower()),
                "plaintext digest (hashes.original_hash)",
            )
        return plaintext
    raise last


# ---------- §6/§7 ----------
def envelope_aad(meta):
    import copy

    r = copy.deepcopy(meta)
    r.pop("derivation_config", None)
    # §6.2: the five envelope members (cascade_wrap_salt since spec 1.5.0)
    for k in ("wrapped_dek", "dek_slots", "dek_slots_mac", "dek_slot_count", "cascade_wrap_salt"):
        r.get("encryption", {}).pop(k, None)
    return json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def decrypt_single(alg, key, blob, aad, meta, x1="single"):
    """x1 selects the XChaCha nonce-format-1 rule (§7.1.1): "single" (one-shot file),
    "cascade" (a cascade layer) or "stream" (a streaming chunk)."""
    enc = meta["encryption"]
    if alg == "aes-siv" and x1 == "cascade":  # §7.2: SIV(16) || ct, no stored nonce
        return AESSIV(key).decrypt(blob, [aad] if aad is not None else None)
    if alg == "aes-gcm":
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    if alg == "aes-gcm-siv":
        return AESGCMSIV(key).decrypt(blob[:12], blob[12:], aad)
    if alg == "aes-ocb3":  # [1.4.x only], read-only
        from cryptography.hazmat.primitives.ciphers.aead import AESOCB3

        return AESOCB3(key).decrypt(blob[:12], blob[12:], aad)
    if alg == "aes-siv":
        return AESSIV(key).decrypt(blob[16:], [aad] if aad is not None else None)
    if alg == "chacha20-poly1305":
        return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], aad)
    if alg == "xchacha20-poly1305":
        if enc.get("xchacha_nonce_format", 1) == 2:
            return xchacha_aead_decrypt(key, blob[:24], blob[24:], aad)
        # format 1 (legacy): three context-dependent rules, all authenticated.
        if x1 == "cascade":  # layer nonce is 24 bytes; HKDF funnel to 12
            n12 = hkdf(key, blob[:16], blob[16:24], 12)
            note(
                "xchacha1.rule", "cascade layer: HKDF(ikm=key, salt=nonce[0:16], info=nonce[16:24])"
            )
            return ChaCha20Poly1305(key).decrypt(n12, blob[24:], aad)
        if x1 == "stream":  # derived 12-byte chunk nonce, used directly
            note("xchacha1.rule", "streaming: derived 12-byte nonce used directly")
            return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], aad)
        # one-shot file: 24 bytes stored, only the first 12 are the ChaCha nonce; older
        # files stored 12 bytes. Same length-ambiguity trial as the reference reader.
        try:
            pt = ChaCha20Poly1305(key).decrypt(blob[:12], blob[24:], aad)
            note("xchacha1.rule", "one-shot: nonce = stored[0:12] of 24, ciphertext = blob[24:]")
            return pt
        except Exception:
            note("xchacha1.rule", "one-shot: 12-byte stored nonce")
            return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], aad)
    if alg == "fernet":
        return Fernet(key).decrypt(blob)
    if alg in ("threefish-512", "threefish-1024"):
        return threefish_aead_decrypt(key, blob, aad, int(alg.split("-")[1]))
    raise NotImplementedError(alg)


# §11: cipher_chain entries may be aliases; the HKDF info uses the literal string (A-4),
# the alias is resolved only to select the primitive and its sizes.
ALIAS = {
    "aes-gcm": "aes-256-gcm",
    "aes256-gcm": "aes-256-gcm",
    "aesgcm": "aes-256-gcm",
    "aes-gcm-siv": "aes-256-gcm-siv",
    "aesgcmsiv": "aes-256-gcm-siv",
    "aes-siv": "aes-256-siv",
    "aessiv": "aes-256-siv",
    "aes-ocb3": "aes-256-ocb3",
    "aesocb3": "aes-256-ocb3",
    "chacha20": "chacha20-poly1305",
    "chacha20poly1305": "chacha20-poly1305",
    "xchacha20": "xchacha20-poly1305",
    "xchacha20poly1305": "xchacha20-poly1305",
    "tf512": "threefish-512",
    "threefish512": "threefish-512",
    "tf1024": "threefish-1024",
    "threefish1024": "threefish-1024",
}
NONCE = {
    "threefish-512": 32,
    "threefish-1024": 64,
    "aes-256-gcm": 12,
    "aes-gcm": 12,
    "aes-256-gcm-siv": 12,
    "aes-256-siv": 0,  # §7.2: an AES-SIV cascade layer stores no nonce (nonce_size 0)
    "chacha20-poly1305": 12,
    "xchacha20-poly1305": 24,
}
KEYSZ = {
    "threefish-512": 64,
    "threefish-1024": 128,
    "aes-256-gcm": 32,
    "aes-gcm": 32,
    "aes-256-gcm-siv": 32,
    "aes-256-siv": 64,
    "chacha20-poly1305": 32,
    "xchacha20-poly1305": 32,
}
CANON = {
    "threefish-512": "threefish-512",
    "threefish-1024": "threefish-1024",
    "aes-256-gcm": "aes-gcm",
    "aes-gcm": "aes-gcm",
    "aes-256-gcm-siv": "aes-gcm-siv",
    "aes-256-siv": "aes-siv",
    "chacha20-poly1305": "chacha20-poly1305",
    "xchacha20-poly1305": "xchacha20-poly1305",
}
HK = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


def cascade_decrypt(
    master_key,
    master_salt,
    chain,
    hkdf_hash,
    v,
    data,
    aad,
    xnf,
    chunk=None,
    scheme=None,
    index=None,
):
    H = HK[hkdf_hash]
    prev = b""
    layers = []
    if scheme == 2:  # 1.5.x cascade-over-streaming: per-chunk HKDF salt
        salt = hkdf(
            master_salt + u32be(index), master_salt, b"oesc-cascade-chunk-salt:" + u32be(index), 32
        )
    elif scheme == 1:  # early 1.5.x: file salt reused per chunk
        salt = master_salt
    else:  # 1.4.x: chunk nonce appended (chunk is None for non-streaming files)
        salt = master_salt + chunk if chunk else master_salt
    for i, c in enumerate(chain):
        ls = hkdf(salt, None, b"cascade:salt:" + str(i).encode(), 32, H) if v >= 12 else salt
        cn = ALIAS.get(c, c)  # sizes and primitive by canonical name; info by literal name
        k = hkdf(master_key, ls, b"cascade:key:" + c.encode() + prev, KEYSZ[cn], H)
        n = (
            hkdf(master_key, ls, b"cascade:nonce:" + c.encode() + prev, NONCE[cn], H)
            if NONCE[cn]
            else b""
        )
        prev = k[:16]
        layers.append((c, k, n))
        # Streaming files derive a cascade per chunk: label the values with the chunk index
        # (§13.39); non-streaming files keep the bare label (index is None).
        pfx = f"cascade.chunk{index}." if index is not None else "cascade."
        note(f"{pfx}layer{i}.key", k)
        note(f"{pfx}layer{i}.salt", ls)
    for i in range(len(chain) - 1, -1, -1):
        c, k, _ = layers[i]
        a = aad if (v >= 12 or i == 0) else None
        data = decrypt_single(
            CANON[ALIAS.get(c, c)],
            k,
            data,
            a,
            {"encryption": {"xchacha_nonce_format": xnf}},
            x1="cascade",
        )
    return data


def decrypt_stream(payload, key, aad_prefix, meta):
    st = meta["streaming"]
    enc = meta["encryption"]
    alg = enc.get("algorithm", "cascade")  # cascade files carry no algorithm
    check(
        payload[:4] == b"OESC" and struct.unpack("<I", payload[4:8])[0] == 1, "format check failed"
    )
    count = st["chunk_count"]
    check(struct.unpack("<I", payload[-36:-32])[0] == count, "trailer chunk count mismatch")
    trailer = payload[-32:]
    prefix = base64.b64decode(st["nonce_prefix"])
    pos = 8
    tags = []
    out = b""
    ns = (
        24
        if (alg == "xchacha20-poly1305" and enc.get("xchacha_nonce_format", 1) == 2)
        else {"aes-siv": 16, "threefish-512": 32, "threefish-1024": 64}.get(alg, 12)
    )  # cascade: 12
    for i in range(count):
        idx, ln = struct.unpack("<II", payload[pos : pos + 8])
        check(idx == i, "chunk index out of sequence")
        pos += 8
        ct = payload[pos : pos + ln]
        pos += ln
        tags.append(ct[-16:])
        nonce = hkdf(prefix + u32be(i), prefix, b"oesc-chunk-nonce:" + u32be(i), ns)
        aad = aad_prefix + b":" + u32be(i) + b":" + u32be(count)
        if i == 0:
            note("stream.nonce0", nonce)
            note("stream.aad0", aad)
        if enc.get("cascade"):
            scheme = st.get(
                "cascade_nonce_scheme"
            )  # present (2) only on 1.5.x files; 1.4.x files: None
            if i == 0:
                note(
                    "stream.cascade_scheme",
                    "1.5.x scheme %d" % scheme if scheme else "1.4.x (cascade_salt || chunk nonce)",
                )
            out += cascade_decrypt(
                key,
                base64.b64decode(enc["cascade_salt"]),
                enc["cipher_chain"],
                enc.get("hkdf_hash", "sha256"),
                meta["format_version"],
                ct,
                aad,
                enc.get("xchacha_nonce_format", 1),
                chunk=nonce,
                scheme=scheme,
                index=i,
            )
        else:
            if alg == "aes-siv" and i == 0:
                note("stream.aessiv", "derived nonce discarded; S2V input is [aad_i] only")
            out += decrypt_single(alg, key, nonce + ct, aad, meta, x1="stream")
    check(pos == len(payload) - 36, "pos == len(payload) - 36")
    hk = hkdf(key, None, b"openssl_encrypt-streaming-hmac-key", 32)
    note("stream.hmac_key", hk)
    check(
        hmac.compare_digest(hmac.new(hk, b"".join(tags), hashlib.sha256).digest(), trailer),
        "trailer HMAC",
    )
    return out


def unwrap_dek(meta, kek):
    enc = meta["encryption"]
    wk = hkdf(kek, None, b"openssl_encrypt.envelope.dek-wrap.v1", 32)
    note("envelope.wrap_key", wk)
    cnt = enc.get("dek_slot_count")
    aad = (
        None
        if cnt is None
        else b"openssl_encrypt.envelope.wrapped-dek.slot-count.v1|" + str(cnt).encode()
    )
    w = base64.b64decode(enc["wrapped_dek"])
    if enc.get("cascade"):
        # §8.1 (spec 1.5.0): the wrap's master salt is encryption.cascade_wrap_salt
        # when present (exactly 32 bytes, else reject -- never fall back to the
        # fixed salt); the fixed literal is for legacy files without the field.
        if "cascade_wrap_salt" in enc:
            check(isinstance(enc["cascade_wrap_salt"], str), "cascade_wrap_salt is not a string")
            wrap_salt = base64.b64decode(enc["cascade_wrap_salt"], validate=True)
            check(len(wrap_salt) == 32, "cascade_wrap_salt must decode to 32 bytes")
        else:
            wrap_salt = b"oesc.envelope.cascade-wrap.salt1"
        note("envelope.cascade_wrap_salt", wrap_salt)
        dek = cascade_decrypt(
            wk,
            wrap_salt,
            enc["cipher_chain"],
            enc.get("hkdf_hash", "sha256"),
            12,
            w,
            aad,
            enc.get("xchacha_nonce_format", 1),
        )
    else:
        dek = AESGCM(wk).decrypt(w[:12], w[12:], aad)
    slots = enc.get("dek_slots") or []
    mk = hkdf(dek, None, b"openssl_encrypt.envelope.slot-set-mac.v1", 32)
    canon = json.dumps(slots, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    if cnt is not None:
        check(len(slots) == cnt, "dek_slots length does not match dek_slot_count")
    if (cnt is not None and cnt > 0) or (cnt is None and slots):
        check(
            hmac.compare_digest(
                hmac.new(mk, canon, hashlib.sha256).digest(), base64.b64decode(enc["dek_slots_mac"])
            ),
            "slot MAC",
        )
    note("envelope.dek", dek)
    return dek


def decrypt_file(path, password, second_password=None, slot=None, recipient=None):
    """slot = (slot_type, credential) recovers the DEK through a recovery slot instead of the
    password (credential: bytes, or a list of share dicts for shamir); recipient = the §9.2
    key material dict for mode "asymmetric" files."""
    INTER.clear()
    data = open(path, "rb").read()
    if data.lstrip().startswith(b"-----BEGIN OPENSSL-ENCRYPT "):
        data = dearmor(data)
        note("armor", "dearmored")
    if len(data) >= 60 and not looks_standard(data):
        header, body = open_hidden(data, second_password)
        meta_b64 = base64.b64encode(header)
        payload = body
        hidden = True
    else:
        meta_b64, payload = data.split(b":", 1)
        header = base64.b64decode(meta_b64)
        hidden = False
    meta = normalize_v3(json.loads(header))
    enc = meta["encryption"]
    v = meta["format_version"]
    note("metadata_b64_len", len(meta_b64))
    note("metadata_b64", bytes(meta_b64).decode("ascii"))
    if meta.get("mode") == "asymmetric":
        return decrypt_recipient(meta, payload, recipient)
    if slot is not None:
        dek = unlock_slot(meta, slot[0], slot[1])
        return _decrypt_with_key(meta, enc, v, dek, meta_b64, payload, hidden, dek_ready=True)
    last = None
    for key in derive_key_candidates(password, meta, cascade=bool(enc.get("cascade"))):
        try:
            return _decrypt_with_key(meta, enc, v, key, meta_b64, payload, hidden)
        except Exception as e:
            last = e
    raise last


def _decrypt_with_key(meta, enc, v, key, meta_b64, payload, hidden, dek_ready=False):
    if is_pqc_hybrid(enc.get("algorithm", "")):
        aad = bytes(meta_b64) if meta.get("aead_binding") else None
        return decrypt_pqc_hybrid(meta, key, payload_decode(payload), aad)
    if enc.get("wrapped_dek"):
        key = key if dek_ready else unwrap_dek(meta, key)
        aad = envelope_aad(meta)
    elif meta.get("aead_binding"):
        aad = bytes(meta_b64)
    else:
        aad = None
    note("aad_len", None if aad is None else len(aad))
    if meta.get("streaming", {}).get("enabled"):
        return decrypt_stream(payload, key, aad if aad is not None else bytes(meta_b64), meta)
    blob = payload if hidden else payload_decode(payload)
    if enc.get("cascade"):
        return cascade_decrypt(
            key,
            base64.b64decode(enc["cascade_salt"]),
            enc["cipher_chain"],
            enc.get("hkdf_hash", "sha256"),
            v,
            blob,
            aad,
            enc.get("xchacha_nonce_format", 1),
        )
    return decrypt_single(enc["algorithm"], key, blob, aad, meta)


if __name__ == "__main__":
    ok = 0
    fail = 0
    dump = "--dump-intermediates" in sys.argv
    for spec in [a for a in sys.argv[1:] if a != "--dump-intermediates"]:
        path, pw, *rest = spec.split("::")
        second = rest[0].encode() if rest and rest[0] else None
        expect = rest[1] if len(rest) > 1 and rest[1] else None
        slot = None
        if len(rest) > 2 and rest[2]:
            st, cred = rest[2].split("=", 1)
            slot = (st, cred.encode())
        try:
            pt = decrypt_file(path, pw.encode(), second, slot)
            good = (open(expect, "rb").read() == pt) if expect else True
            print(
                ("OK  " if good else "BAD ") + os.path.basename(path),
                "" if good else "(plaintext mismatch)",
            )
            ok += good
            fail += not good
            if dump:  # --dump-intermediates: key material in the clear, fixtures only
                fd = os.open(
                    path + ".intermediates.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                )
                with os.fdopen(fd, "w") as fh:
                    json.dump(INTER, fh, indent=1)
        except Exception as e:
            fail += 1
            print("FAIL", os.path.basename(path), type(e).__name__, str(e)[:100])
    print(f"== {ok} ok, {fail} failed")
