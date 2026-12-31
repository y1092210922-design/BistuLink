#!/usr/bin/env python3
"""Fetch pinned Microsoft.Web.WebView2 static C++ SDK from NuGet into vendor/webview2/ with SHA-256 verification."""

import hashlib
import os
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DST = os.path.join(ROOT, "vendor", "webview2")

# 锁定官方 NuGet 静态库版本与 .nupkg SHA-256，确保构建 100% 可复现与供应链完整 [AUD-06]
WEBVIEW2_VERSION = "1.0.4443.33"
EXPECTED_SHA256 = "a570cb0767db31c525040c4f889aa32cedbd71ff92d5fc2e0e98b85f9530d44b"

WANTED = {
    "build/native/include/WebView2.h": os.path.join(DST, "include", "WebView2.h"),
    "build/native/include/WebView2EnvironmentOptions.h": os.path.join(
        DST, "include", "WebView2EnvironmentOptions.h"
    ),
    "build/native/x64/WebView2LoaderStatic.lib": os.path.join(
        DST, "x64", "WebView2LoaderStatic.lib"
    ),
}


def main() -> int:
    os.makedirs(DST, exist_ok=True)
    ver = WEBVIEW2_VERSION
    nupkg_url = (
        f"https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/"
        f"{ver}/microsoft.web.webview2.{ver}.nupkg"
    )
    nupkg_path = os.path.join(DST, f"microsoft.web.webview2.{ver}.nupkg")

    print(f"[1/3] Downloading pinned WebView2 SDK {ver} ...")
    with urllib.request.urlopen(nupkg_url, timeout=60) as resp:
        data = resp.read()
    print(f"      Downloaded {len(data) / (1024 * 1024):.2f} MB")

    print("[2/3] Verifying SHA-256 integrity ...")
    actual_sha = hashlib.sha256(data).hexdigest().lower()
    if actual_sha != EXPECTED_SHA256.lower():
        print(
            f"[ERROR] SHA-256 mismatch for Microsoft.Web.WebView2 {ver}!\n"
            f"        Expected: {EXPECTED_SHA256}\n"
            f"        Actual:   {actual_sha}",
            file=sys.stderr,
        )
        return 1
    print(f"      SHA-256 OK: {actual_sha}")

    with open(nupkg_path, "wb") as f:
        f.write(data)

    print("[3/3] Extracting headers and x64 static library ...")
    with zipfile.ZipFile(nupkg_path) as zf:
        for src_name, out_path in WANTED.items():
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            with zf.open(src_name) as sf, open(out_path, "wb") as tf:
                tf.write(sf.read())
            print(f"      -> {os.path.relpath(out_path, ROOT)} ({os.path.getsize(out_path)} bytes)")

    os.remove(nupkg_path)
    print(f"[OK] WebView2 static SDK {ver} verified & ready. Run build.bat to compile BistuLink.exe.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
