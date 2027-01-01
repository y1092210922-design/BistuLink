# Changelog

All notable changes to **BistuLink (信科连)** are documented in this file.

## [1.2.1] - 2027-01-01

### Added
- **Native Geist Monochrome Tray Popover (`src/tray_app.cpp`)**: Replaced legacy Win32 `TrackPopupMenu` and `MessageBoxW` dialogs with a double-buffered GDI popover (Win11 rounded corners, light/dark adaptive, 0ms open, zero WebView2 memory), streamlined to 6 actions with inline confirmation for Hide Tray and Logout, and automatic system tray tooltip suppression while open.
- **One-time Post-Update "What's New" Card (`ui/index.html`, `src/tray_app.cpp`)**: Shown once upon `--cleanup-old` restart after an in-place update.
- **0ms Native Win32 Splash Backdrop (`src/tray_app.cpp`, `src/webview_host.cpp`)**: Renders a DPI-aware Geist grid + anti-aliased logo immediately on window open and reveals WebView2 seamlessly on `NavigationCompleted`.
- **Wi-Fi Network Name Display (`src/net_engine.cpp`, `ui/index.html`)**: Resolves active Wi-Fi network name by matching physical NIC `AdapterId` GUID via native COM `INetworkListManager` (60s TTL cache keyed on `(if_index, ip)`), without invoking `wlanapi.dll`.
- **DNS Cache Flush & Route-Debounce Cap (`src/net_engine.cpp`, `src/portal_drcom.cpp`, `src/daemon.cpp`)**: Dynamically calls `dnsapi.dll!DnsFlushResolverCache` after login/reconnect and caps kernel route-change debounce at 4s.
- **Auto-Start Self-Healing & Persistent Hide-Tray (`src/daemon.cpp`, `src/tray_app.cpp`)**: Automatically repairs `HKCU\...\Run` only when the previous target executable no longer exists (preventing secondary copies from hijacking a valid path); persists `HideTrayIcon` across `--minimized` reboots.

### Changed
- **Memory Reclamation on Window Close**: Runs `CoFreeUnusedLibrariesEx`, `HeapCompact`, and `SetProcessWorkingSetSize(-1, -1)` immediately and 1.5s after WebView2 teardown (~2–3 MB steady-state private working set, 0 WebView2 child processes).
- **Updater Mirror Priority (`src/updater.cpp`)**: Prioritizes `cdn.jsdelivr.net` for `update-manifest.json` with `raw.githubusercontent.com` and GitHub Releases as fallbacks (still enforced by ECDSA P-256 + SHA-256 verification).

### Testing
- Expanded automated suite to **105 passing checks** (103 offline + 2 live physical NIC probes), compiled cleanly under MSVC `/W4` with 0 warnings.

## [1.2.0] - 2026-12-31

### Fixed
- **WebView2 blank settings window regression (from v1.1.1)**: Newer WebView2 runtimes emit `data:text/html;...` in `NavigationStarting` for `NavigateToString()`, which was cancelled by the `about:blank`-only check in `v1.1.1`. Replaced with a one-shot non-user-initiated initial load lock (permanently locked on `NavigationCompleted`), `ICoreWebView2Controller4::put_AllowExternalDrop(FALSE)`, and `about:blank` / `data:text/html` source validation.

### Added
- **Minimal signed in-place updater (`src/updater.cpp`, `scripts/sign_update_manifest.py`)**:
  - Zero tray balloons; silent background check at most once every 24h when online (multi-source HTTPS with system proxy support), plus a subtle footer **「检查更新」** trigger.
  - When a newer version is available, displays a single compact monochrome banner inside the main window (`发现新版本` + 1-line note + **「立即更新」** + `×` ignore).
  - Uses native Windows CNG (`bcrypt.dll`) for **ECDSA P-256 signature verification + SHA-256 integrity + PE x64 header check + SemVer anti-downgrade + HTTPS-only URL guard**.
  - Performs zero-script, zero-console Windows rename-in-place replacement (`BistuLink.exe` → `.old`, `.new` → `BistuLink.exe`, launch with `--cleanup-old`) with automatic rollback on failure and graceful fallback to browser download on read-only directories.
- **20 new offline updater unit tests** (`tests/test_core.cpp`, total **87 offline / 89 live**).

## [1.1.1] - 2026-12-31

### Security
- **[AUD-01] Full-path Captive Portal & DNS poisoning defense**:
  - Block credential submission when NCSI detects hijacking (`HTTP 200` unexpected page or relative `302`) without a trusted Dr.COM portal URL.
  - Enforce `HasDrComPortalFingerprint` on **all** portals (both static configured and dynamic 302 portals) before sending credentials or persisting `portal-ip.cache`.
  - Disable blind fallback to port 80 when Dr.COM fingerprint verification has not passed; enforce `no_redirect = true` on all login/logout requests so malicious gateways cannot 302-forward plaintext credentials.
- **[AUD-06] Reproducible supply chain**: Pin `Microsoft.Web.WebView2` static SDK version (`1.0.4443.33`) and verify `.nupkg` SHA-256 in `scripts/fetch_webview2_sdk.py`; set top-level `permissions: { contents: read }` in GitHub Actions CI.
- **[AUD-09] WebView2 origin & navigation lockdown**: Disable `AreHostObjectsAllowed`, intercept `NavigationStarting` (allow `about:blank` only) and `NewWindowRequested`, and verify `get_Source() == "about:blank"` on every `WebMessageReceived`.
- **[AUD-12 / AUD-15] Memory & log privacy hardening**: Zero sensitive HTTP request buffers and UI message JSON copies via `SecureZeroMemory`; mask standalone/parameter MAC addresses in exported diagnostic logs.

### Fixed
- **[AUD-02] Manual logout auto-reconnect conflict**: Pause background auto-reconnect immediately after manual logout (`PauseAuthByUser`) and push `已手动注销` state to tray/UI, preventing re-login within 30s.
- **[AUD-03] Cross-host portal cache leak**: Strict per-host lookup in `ReadCachedPortalIp` (never return another host's IP on miss).
- **[AUD-04] Duplicate auth on Save**: Consolidate "Save & Connect" into the daemon single-entry check (`UpdateDaemonConfigAndCheck`), eliminating duplicate gateway submissions and UI/tray state desync.
- **[AUD-07] Physical-NIC strict invariant**: Do not fall back to unbound WinHTTP when a valid physical NIC fails pure HTTP requests, avoiding TUN escape and doubled timeouts.
- **[AUD-08] Fast interruptible exit / shutdown**: Replace blocking `Sleep` and long `select` calls with shutdown-aware waits so app exit and Windows `WM_ENDSESSION` finish within ~300ms.
- **[AUD-11] Crash-safe config persistence & tray feedback**: Add `FlushFileBuffers` before atomic replace in `WriteFileAtomicUtf8`; add tray balloon notifications for diagnosis export, autostart errors, and tray-triggered logout.
- **[AUD-13 / AUD-14] Build & edge-case cleanup**: Remove hardcoded local VS path in `build.bat`/`run_tests.bat`, clear stale `auth_host` on preset/portal URL changes, upgrade compiler warnings to `/W4`, support FQDN trailing-dot and `<=253` length checks in DNS builder, and use dynamic buffer in `GetModuleFileNameW` for `longPathAware`.

### Performance
- **[AUD-10]** Switch `IsChunkedBodyComplete` to zero-copy incremental $O(N)$ scanning, add in-memory cache for `portal-ip.cache`, and score physical NIC routing using the active configured portal host.

### Testing
- **[AUD-05]** Add local `127.0.0.1` loopback Mock HTTP integration tests covering NCSI hijacking, DNS poisoning/fingerprint blocking, login 302 refusal, ePortal 4.0→classic POST fallback, deterministic wrong-password circuit breaker, cache domain isolation, DPAPI round-trip/plaintext migration, chunked HTTP parsing, and manual logout pause state.

## [1.1.0] - 2026-12-31
- Modular C++17 architecture (`common`, `net_engine`, `portal_drcom`, `daemon`, `webview_host`, `tray_app`).
- Physical-NIC UDP DNS + `IP_UNICAST_IF` + Windows Schannel (SSPI) strict TLS 1.2/1.3 probe.
- Win11 light/dark adaptive Geist Monochrome UI, Per-Monitor V2 DPI, DPAPI + `OptionalEntropy`, `SecureString`, `RetryMax` circuit breaker, exponential offline backoff, and PE `/GS /guard:cf /CETCOMPAT` hardening.

## [1.0.x] - 2026-12-27 ~ 2026-12-30
- Initial single-file Win32 + on-demand WebView2 BISTU / Dr.COM campus network daemon.
