#!/usr/bin/env python3
"""Fetch official Microsoft.Web.WebView2 static C++ SDK from NuGet into vendor/webview2/."""

import json
import os
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DST = os.path.join(ROOT, "vendor", "webview2")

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
    idx_url = "https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/index.json"
    print(f"[1/3] Querying latest stable WebView2 SDK from NuGet...")
    with urllib.request.urlopen(idx_url, timeout=20) as resp:
        versions = json.loads(resp.read().decode("utf-8"))["versions"]
    stable = [v for v in versions if "-" not in v]
    ver = stable[-1]
    print(f"      Found version: {ver}")

    nupkg_url = (
        f"https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/"
        f"{ver}/microsoft.web.webview2.{ver}.nupkg"
    )
    nupkg_path = os.path.join(DST, f"microsoft.web.webview2.{ver}.nupkg")
    print(f"[2/3] Downloading {nupkg_url} ...")
    with urllib.request.urlopen(nupkg_url, timeout=60) as resp:
        data = resp.read()
    with open(nupkg_path, "wb") as f:
        f.write(data)
    print(f"      Downloaded {len(data) / (1024 * 1024):.2f} MB")

    print(f"[3/3] Extracting headers and x64 static library...")
    with zipfile.ZipFile(nupkg_path) as zf:
        for src_name, out_path in WANTED.items():
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            with zf.open(src_name) as sf, open(out_path, "wb") as tf:
                tf.write(sf.read())
            print(f"      -> {os.path.relpath(out_path, ROOT)} ({os.path.getsize(out_path)} bytes)")

    os.remove(nupkg_path)
    print("[OK] WebView2 static SDK is ready. Run build.bat to compile BistuLink.exe.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
