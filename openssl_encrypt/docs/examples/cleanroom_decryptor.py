#!/usr/bin/env python3
"""Clean-room decryptor written ONLY from the FORMAT.md draft (no openssl_encrypt imports
except the RandomX library reference and liboqs, which the spec designates as libraries).
Prints every intermediate so the worked examples can be pasted into the spec."""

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
        assert (
            base64.b64encode(bytes([(c >> 16) & 255, (c >> 8) & 255, c & 255])) == crc
        ), "CRC-24 mismatch"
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
    assert header_len <= 64 * 1024 * 1024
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
            cur = HASHES[h](cur)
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
            assert sc is not None or v < 14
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
                if h in ("sha256", "sha3_256", "sha512", "sha3_512"):
                    out = HASHES[h](bytes(buf))
                elif h == "blake2b":
                    k = sha256(salt + str(i).encode()) if i == 0 or v < 7 else bytes(buf[:32])
                    out = hashlib.blake2b(bytes(buf), key=k[:32], digest_size=64).digest()
                elif h == "blake3":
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
        if not (
            isinstance(cfg, dict)
            and (cfg.get("enabled") or (k == "pbkdf2" and cfg.get("rounds", 0) > 0))
        ):
            continue
        if k != "pbkdf2":
            key_stretch = True
        elif variant == "loud":
            key_stretch = True  # pbkdf2 counts as stretching only in the loud variant
        rounds = cfg.get("rounds", 1)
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
                p = balloon_m(
                    p,
                    repr(rs(i, p)),
                    cfg.get("space_cost", 65536),
                    cfg.get("time_cost", 3),
                    cfg.get("parallelism", 4),
                )
            elif k == "scrypt":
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
                p = PBKDF2HMAC(
                    algorithm=hashes.SHA256(), length=L, salt=rs(i, p), iterations=1
                ).derive(p)
        acc.append(N(p, L))
        note(f"acc.{k}", acc[-1])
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
                key = base64.b64encode(sha256(K))
        else:
            key = base64.urlsafe_b64encode(K) if alg == "fernet" else K
        if alg.startswith("threefish"):
            key = hkdf(
                key, salt, f"{alg}-key-expansion".encode(), 64 if alg.endswith("512") else 128
            )
        return key


def derive_key(password, meta, pepper=None, cascade=False):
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
            yield finalize(K, alg, salt, False, ks)
    else:
        yield derive_key(password, meta, pepper, cascade)


# ---------- §6/§7 ----------
def envelope_aad(meta):
    import copy

    r = copy.deepcopy(meta)
    r.pop("derivation_config", None)
    for k in ("wrapped_dek", "dek_slots", "dek_slots_mac", "dek_slot_count"):
        r.get("encryption", {}).pop(k, None)
    return json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def decrypt_single(alg, key, blob, aad, meta):
    enc = meta["encryption"]
    if alg == "aes-gcm":
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    if alg == "aes-gcm-siv":
        return AESGCMSIV(key).decrypt(blob[:12], blob[12:], aad)
    if alg == "aes-siv":
        return AESSIV(key).decrypt(blob[16:], [aad] if aad is not None else None)
    if alg == "chacha20-poly1305":
        return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], aad)
    if alg == "xchacha20-poly1305":
        if enc.get("xchacha_nonce_format", 1) == 2:
            return xchacha_aead_decrypt(key, blob[:24], blob[24:], aad)
        n12 = hkdf(key, blob[:16], blob[16:24], 12) if len(blob) > 24 else blob[:12]
        return ChaCha20Poly1305(key).decrypt(n12, blob[24:], aad)
    if alg == "fernet":
        return Fernet(key).decrypt(blob)
    raise NotImplementedError(alg)


NONCE = {
    "aes-256-gcm": 12,
    "aes-gcm": 12,
    "aes-256-gcm-siv": 12,
    "aes-256-siv": 16,
    "chacha20-poly1305": 12,
    "xchacha20-poly1305": 24,
}
KEYSZ = {
    "aes-256-gcm": 32,
    "aes-gcm": 32,
    "aes-256-gcm-siv": 32,
    "aes-256-siv": 64,
    "chacha20-poly1305": 32,
    "xchacha20-poly1305": 32,
}
CANON = {
    "aes-256-gcm": "aes-gcm",
    "aes-gcm": "aes-gcm",
    "aes-256-gcm-siv": "aes-gcm-siv",
    "aes-256-siv": "aes-siv",
    "chacha20-poly1305": "chacha20-poly1305",
    "xchacha20-poly1305": "xchacha20-poly1305",
}
HK = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}


def cascade_decrypt(master_key, master_salt, chain, hkdf_hash, v, data, aad, xnf, chunk=None):
    H = HK[hkdf_hash]
    prev = b""
    layers = []
    salt = master_salt + chunk if chunk else master_salt
    for i, c in enumerate(chain):
        ls = hkdf(salt, None, b"cascade:salt:" + str(i).encode(), 32, H) if v >= 12 else salt
        k = hkdf(master_key, ls, b"cascade:key:" + c.encode() + prev, KEYSZ[c], H)
        n = hkdf(master_key, ls, b"cascade:nonce:" + c.encode() + prev, NONCE[c], H)
        prev = k[:16]
        layers.append((c, k, n))
        note(f"cascade.layer{i}.key", k)
        note(f"cascade.layer{i}.salt", ls)
    for i in range(len(chain) - 1, -1, -1):
        c, k, _ = layers[i]
        a = aad if (v >= 12 or i == 0) else None
        data = decrypt_single(CANON[c], k, data, a, {"encryption": {"xchacha_nonce_format": xnf}})
    return data


def decrypt_stream(payload, key, aad_prefix, meta):
    st = meta["streaming"]
    alg = meta["encryption"]["algorithm"]
    enc = meta["encryption"]
    assert payload[:4] == b"OESC" and struct.unpack("<I", payload[4:8])[0] == 1
    count = st["chunk_count"]
    assert struct.unpack("<I", payload[-36:-32])[0] == count
    trailer = payload[-32:]
    prefix = base64.b64decode(st["nonce_prefix"])
    pos = 8
    tags = []
    out = b""
    ns = (
        24
        if (alg == "xchacha20-poly1305" and enc.get("xchacha_nonce_format", 1) == 2)
        else (12 if alg != "aes-siv" else 16)
    )
    for i in range(count):
        idx, ln = struct.unpack("<II", payload[pos : pos + 8])
        assert idx == i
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
            )
        else:
            out += decrypt_single(alg, key, nonce + ct, aad, meta)
    assert pos == len(payload) - 36
    hk = hkdf(key, None, b"openssl_encrypt-streaming-hmac-key", 32)
    note("stream.hmac_key", hk)
    assert hmac.compare_digest(
        hmac.new(hk, b"".join(tags), hashlib.sha256).digest(), trailer
    ), "trailer HMAC"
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
        dek = cascade_decrypt(
            wk,
            b"oesc.envelope.cascade-wrap.salt1",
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
    if (cnt is not None and cnt > 0) or (cnt is None and slots):
        assert cnt is None or len(slots) == cnt
        assert hmac.compare_digest(
            hmac.new(mk, canon, hashlib.sha256).digest(), base64.b64decode(enc["dek_slots_mac"])
        ), "slot MAC"
    note("envelope.dek", dek)
    return dek


def decrypt_file(path, password, second_password=None):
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
    meta = json.loads(header)
    enc = meta["encryption"]
    v = meta["format_version"]
    note("metadata_b64_len", len(meta_b64))
    last = None
    for key in derive_key_candidates(password, meta, cascade=bool(enc.get("cascade"))):
        try:
            return _decrypt_with_key(meta, enc, v, key, meta_b64, payload, hidden)
        except Exception as e:
            last = e
    raise last


def _decrypt_with_key(meta, enc, v, key, meta_b64, payload, hidden):
    if enc.get("wrapped_dek"):
        key = unwrap_dek(meta, key)
        aad = envelope_aad(meta)
    elif meta.get("aead_binding"):
        aad = bytes(meta_b64)
    else:
        aad = None
    note("aad_len", None if aad is None else len(aad))
    if meta.get("streaming", {}).get("enabled"):
        return decrypt_stream(payload, key, aad if aad is not None else bytes(meta_b64), meta)
    blob = payload if hidden else base64.b64decode(payload)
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
    for spec in sys.argv[1:]:
        path, pw, *rest = spec.split("::")
        second = rest[0].encode() if rest and rest[0] else None
        expect = rest[1] if len(rest) > 1 else None
        try:
            pt = decrypt_file(path, pw.encode(), second)
            good = (open(expect, "rb").read() == pt) if expect else True
            print(
                ("OK  " if good else "BAD ") + os.path.basename(path),
                "" if good else "(plaintext mismatch)",
            )
            ok += good
            fail += not good
            json.dump(INTER, open(path + ".intermediates.json", "w"), indent=1)
        except Exception as e:
            fail += 1
            print("FAIL", os.path.basename(path), type(e).__name__, str(e)[:100])
    print(f"== {ok} ok, {fail} failed")
