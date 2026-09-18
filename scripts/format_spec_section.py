#!/usr/bin/env python3
"""Render a FORMAT.md §13 worked-vector section for a fixture (maintainers).

Runs the clean-room decryptor (docs/examples/cleanroom_decryptor.py) on the
fixture, which records every intermediate value the specification names, and
prints the Markdown section in the layout §13 uses: heading, file line, the
decoded metadata (brevity rule: ``encrypted_at``, zero-round hash stages and
disabled KDF entries omitted), the literal ``metadata_b64`` header text, the
intermediate-value table and the plaintext line.

Usage:
    python scripts/format_spec_section.py 13.28 "title" path password [options]

Options:
    --second PW            second password (keyed hidden container)
    --slot TYPE=CRED       recovery slot: passphrase=..., recovery_code=..., pqc=<private key file>,
                           shamir=<share.json>,<share.json>[,...]
    --recipient JSON       §9.2 key material: {"key_id", "kem_algorithm", "private_key_file",
                           "sender_sig_algorithm", "sender_sig_public_file"}
    --plaintext FILE       expected plaintext (default: plain.txt next to the fixture)
    --omit KEY[,KEY...]    intermediate keys to leave out of the table

The script never touches the fixture. DO NOT regenerate vectors to make a
failing test pass.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CLEANROOM = os.path.join(
    HERE, "..", "openssl_encrypt", "docs", "examples", "cleanroom_decryptor.py"
)


def _load_cleanroom():
    spec = importlib.util.spec_from_file_location("cleanroom_decryptor", CLEANROOM)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _trim(obj, limit=256):
    """Replace long Base64 strings (embedded keys, wraps, signatures) by a size marker."""
    if isinstance(obj, dict):
        return {k: _trim(v, limit) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_trim(v, limit) for v in obj]
    if isinstance(obj, str) and len(obj) > limit:
        return f"<b64, {len(base64.b64decode(obj))} bytes>"
    return obj


def _brief_metadata(meta: dict) -> dict:
    """Apply the §13 brevity rule (the file itself keeps every field)."""
    m = _trim(json.loads(json.dumps(meta)))
    m.pop("encrypted_at", None)
    dc = m.get("derivation_config") or {}
    hc = dc.get("hash_config")
    if isinstance(hc, dict):
        dc["hash_config"] = {
            k: v for k, v in hc.items() if (v.get("rounds", 0) if isinstance(v, dict) else v) > 0
        }
    kc = dc.get("kdf_config")
    if isinstance(kc, dict):
        dc["kdf_config"] = {
            k: v
            for k, v in kc.items()
            if not isinstance(v, dict) or v.get("enabled") or v.get("rounds", 0) > 0
        }
    return m


def _read_metadata(cr, data: bytes, second):
    if data.lstrip().startswith(b"-----BEGIN OPENSSL-ENCRYPT "):
        data = cr.dearmor(data)
    if len(data) >= 60 and not cr.looks_standard(data):
        header, _ = cr.open_hidden(data, second)
        return json.loads(header)
    return json.loads(base64.b64decode(data.split(b":", 1)[0]))


def _slot(spec: str):
    stype, cred = spec.split("=", 1)
    if stype == "pqc":
        return (stype, open(cred, "rb").read())
    if stype == "shamir":
        return (stype, [json.load(open(p)) for p in cred.split(",")])
    return (stype, cred.encode())


def _recipient(spec: str):
    r = json.loads(spec)
    r["private_key"] = open(r.pop("private_key_file"), "rb").read()
    r["sender_sig_public"] = open(r.pop("sender_sig_public_file"), "rb").read()
    return r


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("number")
    ap.add_argument("title")
    ap.add_argument("path")
    ap.add_argument(
        "password", help="'-' for a file without a password (recipient mode)"
    )  # nosec B105
    ap.add_argument("--second")
    ap.add_argument("--slot")
    ap.add_argument("--recipient")
    ap.add_argument("--plaintext")
    ap.add_argument("--omit", default="")
    a = ap.parse_args(argv)

    fixtures_root = os.path.realpath(
        os.path.join(HERE, "..", "openssl_encrypt", "unittests", "testfiles")
    )
    if not os.path.realpath(a.path).startswith(fixtures_root + os.sep):
        print(
            "refusing: this tool prints cleartext key material and only accepts files under "
            "openssl_encrypt/unittests/testfiles/",
            file=sys.stderr,
        )
        return 2
    print(
        "note: the section below contains the fixture's password and derived key material",
        file=sys.stderr,
    )
    cr = _load_cleanroom()
    data = open(a.path, "rb").read()
    second = a.second.encode() if a.second else None
    password = b"" if a.password == "-" else a.password.encode("utf-8")  # nosec B105
    pt = cr.decrypt_file(
        a.path,
        password,
        second,
        _slot(a.slot) if a.slot else None,
        _recipient(a.recipient) if a.recipient else None,
    )
    expected_path = a.plaintext or os.path.join(os.path.dirname(a.path), "plain.txt")
    if os.path.exists(expected_path):
        if open(expected_path, "rb").read() != pt:
            print("plaintext mismatch", file=sys.stderr)
            return 1
    meta = _read_metadata(cr, data, second)
    inter = dict(cr.INTER)
    omit = {k for k in a.omit.split(",") if k}
    rel = os.path.relpath(a.path, os.path.join(HERE, ".."))
    pw_text = "(not used)" if a.password == "-" else a.password  # nosec B105
    print(f"### {a.number} {a.title}")
    line = f"File: `{rel}`; password `{pw_text}`; size {len(data)} bytes."
    if a.second:
        line += f" Second password `{a.second}`."
    if a.slot:
        line += f" Recovery slot `{a.slot.split('=', 1)[0]}`."
    print(line)
    print(
        "Metadata (decoded; `encrypted_at`, zero-round hash stages and disabled KDF entries omitted "
        "for brevity — the file itself contains them and they are part of the AAD bytes):"
    )
    print()
    print("```json")
    print(json.dumps(_brief_metadata(meta), indent=1, ensure_ascii=False))
    print("```")
    mb64 = inter.pop("metadata_b64", None)
    if mb64 and len(mb64) > 4000:
        print(
            f"Literal header: {len(mb64)} bytes of Base64 (embedded key material); take it from the file."
        )
        print()
        mb64 = None
    if mb64:
        print("Literal header (`metadata_b64`, the §6.1 AAD bytes):")
        print()
        print("```")
        print(mb64)
        print("```")
    print("Intermediate values (hex):")
    print()
    print("| value | bytes |")
    print("|---|---|")
    for k, v in inter.items():
        if k in omit or k == "metadata_b64_len":
            continue
        print(f"| `{k}` | `{v}` |")
    print()
    print(f"Plaintext ({len(pt)} bytes): `{pt!r}`; SHA-256 `{hashlib.sha256(pt).hexdigest()}`.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
