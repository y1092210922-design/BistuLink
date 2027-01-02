#!/usr/bin/env python3
"""Sign BistuLink.exe with local Windows CNG ECDSA P-256 key and emit update-manifest.json."""

import argparse
import ctypes
import hashlib
import json
import os
import sys

DEFAULT_KEY_PATH = r"C:\Users\Administrator\.yh-private\bistulink-update-key.cng.json"
REPO = "y1092210922-design/BistuLink"

bcrypt = ctypes.WinDLL("bcrypt.dll")
BCRYPT_ECDSA_P256_ALGORITHM = "ECDSA_P256"
BCRYPT_ECCPRIVATE_BLOB = "ECCPRIVATEBLOB"
BCRYPT_ECCPUBLIC_BLOB = "ECCPUBLICBLOB"


def cng_check(status: int, name: str) -> None:
    if status != 0:
        raise RuntimeError(f"{name} failed: 0x{status & 0xFFFFFFFF:08X}")


def sign_payload_cng(payload_bytes: bytes, priv_blob: bytes, pub_blob: bytes) -> str:
    digest = hashlib.sha256(payload_bytes).digest()

    hAlg = ctypes.c_void_p()
    cng_check(bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(hAlg), BCRYPT_ECDSA_P256_ALGORITHM, None, 0), "OpenAlg")

    hPriv = ctypes.c_void_p()
    priv_buf = ctypes.create_string_buffer(priv_blob, len(priv_blob))
    cng_check(bcrypt.BCryptImportKeyPair(hAlg, None, BCRYPT_ECCPRIVATE_BLOB, ctypes.byref(hPriv), priv_buf, len(priv_blob), 0), "ImportPriv")

    digest_buf = ctypes.create_string_buffer(digest, len(digest))
    sig_len = ctypes.c_ulong(0)
    cng_check(bcrypt.BCryptSignHash(hPriv, None, digest_buf, len(digest), None, 0, ctypes.byref(sig_len), 0), "SignSize")
    sig_buf = ctypes.create_string_buffer(sig_len.value)
    cng_check(bcrypt.BCryptSignHash(hPriv, None, digest_buf, len(digest), sig_buf, sig_len.value, ctypes.byref(sig_len), 0), "SignHash")
    sig_raw = sig_buf.raw[:sig_len.value]
    bcrypt.BCryptDestroyKey(hPriv)

    # Self-verify immediately against the public blob
    hPub = ctypes.c_void_p()
    pub_buf = ctypes.create_string_buffer(pub_blob, len(pub_blob))
    cng_check(bcrypt.BCryptImportKeyPair(hAlg, None, BCRYPT_ECCPUBLIC_BLOB, ctypes.byref(hPub), pub_buf, len(pub_blob), 0), "ImportPub")
    cng_check(bcrypt.BCryptVerifySignature(hPub, None, digest_buf, len(digest), sig_buf, sig_len.value, 0), "VerifySelf")
    bcrypt.BCryptDestroyKey(hPub)
    bcrypt.BCryptCloseAlgorithmProvider(hAlg, 0)

    if len(sig_raw) != 64:
        raise RuntimeError(f"Unexpected signature length: {len(sig_raw)}")
    return sig_raw.hex()


def main() -> int:
    p = argparse.ArgumentParser(description="Sign BistuLink update-manifest.json using local ECDSA P-256 CNG key")
    p.add_argument("--version", required=True, help="Release version without v prefix, e.g. 1.2.0")
    p.add_argument("--exe", default=os.path.join("dist", "BistuLink.exe"), help="Path to BistuLink.exe")
    p.add_argument("--notes", required=True, help="Short 1-line changelog note shown in UI")
    p.add_argument("--mirror-url", default="", help="Optional HTTPS mirror download URL")
    p.add_argument("--key", default=DEFAULT_KEY_PATH, help="Private CNG key JSON path (outside git repo)")
    p.add_argument("--out", default="update-manifest.json", help="Output manifest path")
    args = p.parse_args()

    if not os.path.isfile(args.exe):
        print(f"[ERROR] exe not found: {args.exe}", file=sys.stderr)
        return 1
    if not os.path.isfile(args.key):
        print(f"[ERROR] private signing key not found: {args.key}", file=sys.stderr)
        return 1

    with open(args.key, "r", encoding="utf-8") as f:
        key_rec = json.load(f)
    priv_blob = bytes.fromhex(key_rec["private_blob_hex"])
    pub_blob = bytes.fromhex(key_rec["public_blob_hex"])

    with open(args.exe, "rb") as f:
        data = f.read()
    size = len(data)
    sha256_hex = hashlib.sha256(data).hexdigest().lower()

    version = args.version.lstrip("vV").strip()
    release_url = f"https://github.com/{REPO}/releases/tag/v{version}"
    download_url = f"https://github.com/{REPO}/releases/download/v{version}/BistuLink.exe"
    mirror_url = args.mirror_url.strip()
    notes = args.notes.strip()

    # v1 签名保持向后兼容（确保 v1.2.0 / v1.2.1 老版本客户端可平滑升级）
    canonical_v1 = f"BistuLink-Update-v1\nversion={version}\nsha256={sha256_hex}\nsize={size}".encode("utf-8")
    sig_v1_hex = sign_payload_cng(canonical_v1, priv_blob, pub_blob)

    # v2 全字段签名（覆盖 release_url / download_url / mirror_url / notes，防主分支或 CDN 篡改钓鱼）
    canonical_v2 = (
        f"BistuLink-Update-v2\n"
        f"version={version}\n"
        f"sha256={sha256_hex}\n"
        f"size={size}\n"
        f"download_url={download_url}\n"
        f"mirror_url={mirror_url}\n"
        f"release_url={release_url}\n"
        f"notes={notes}"
    ).encode("utf-8")
    sig_v2_hex = sign_payload_cng(canonical_v2, priv_blob, pub_blob)

    manifest = {
        "version": version,
        "release_url": release_url,
        "download_url": download_url,
        "mirror_url": mirror_url,
        "sha256": sha256_hex,
        "size": size,
        "notes": notes,
        "signature": sig_v1_hex,
        "signature_v2": sig_v2_hex,
    }
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
        f.write("\n")

    print(f"[OK] Signed {args.out}: v{version} | {size} bytes | sha256={sha256_hex} | v1+v2 self-verify=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
