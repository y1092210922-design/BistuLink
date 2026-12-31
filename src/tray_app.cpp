#include "core.h"
#include "resource.h"
#include "webview_host.h"

#include <dbghelp.h>
#include <dwmapi.h>
#include <objbase.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace {

using namespace bistulink;

constexpr wchar_t kHiddenClass[]       = L"BistuLinkTrayHiddenClass";
constexpr wchar_t kSettingsClass[]     = L"BistuLinkSettingsWindowClass";
constexpr wchar_t kGithubUrl[]         = L"https://github.com/y1092210922-design/BistuLink";
constexpr wchar_t kWebView2Download[]  = L"https://developer.microsoft.com/zh-cn/microsoft-edge/webview2/";

constexpr UINT WM_APP_TRAY          = WM_APP + 1;
constexpr UINT WM_APP_STATE_PUSH    = WM_APP + 2;
constexpr UINT WM_APP_SHOW_SETTINGS = WM_APP + 3;
constexpr UINT WM_APP_POST_JSON     = WM_APP + 4;
constexpr UINT WM_APP_FINISH_UPDATE = WM_APP + 5;

UINT g_wm_taskbar_created = 0;

constexpr UINT IDM_STATUS_INFO  = 2001;
constexpr UINT IDM_OPEN_UI      = 2002;
constexpr UINT IDM_CHECK_NOW    = 2003;
constexpr UINT IDM_FORCE_LOGIN  = 2004;
constexpr UINT IDM_AUTO_START   = 2005;
constexpr UINT IDM_EXPORT_DIAG  = 2006;
constexpr UINT IDM_OPEN_DIR     = 2007;
constexpr UINT IDM_EXIT         = 2008;
constexpr UINT IDM_HIDE_TRAY    = 2009;
constexpr UINT IDM_LOGOUT       = 2010;

HINSTANCE g_hInst = nullptr;
HWND g_hHiddenWnd = nullptr;
HWND g_hSettingsWnd = nullptr;
HANDLE g_hMutex = nullptr;
NOTIFYICONDATAW g_nid{};
bool g_tray_added = false;
bool g_tray_hidden = false;
bool g_dark_mode = false;

HICON g_icon_online = nullptr;
HICON g_icon_warn = nullptr;
HICON g_icon_offline = nullptr;
HICON g_icon_app = nullptr;

std::unique_ptr<WebViewHost> g_webview;
Config g_cfg;
std::mutex g_cfg_mutex;
std::atomic<uint64_t> g_probe_seq{0};

std::mutex g_update_mutex;
UpdateCheckResult g_latest_update;
std::atomic<bool> g_update_busy{false};
std::atomic<bool> g_auto_update_triggered{false};

// ---------------------------------------------------------------------
// Crash MiniDump Fallback (Dynamic dbghelp.dll, zero extra runtime deps)
// ---------------------------------------------------------------------
LONG WINAPI OnUnhandledCrash(EXCEPTION_POINTERS* ep) {
    using MiniDumpWriteDumpFn = BOOL(WINAPI*)(HANDLE, DWORD, HANDLE, MINIDUMP_TYPE,
                                              PMINIDUMP_EXCEPTION_INFORMATION,
                                              PMINIDUMP_USER_STREAM_INFORMATION,
                                              PMINIDUMP_CALLBACK_INFORMATION);
    HMODULE hDbg = LoadLibraryW(L"dbghelp.dll");
    if (hDbg) {
        auto pWrite = reinterpret_cast<MiniDumpWriteDumpFn>(GetProcAddress(hDbg, "MiniDumpWriteDump"));
        if (pWrite) {
            SYSTEMTIME st{};
            GetLocalTime(&st);
            wchar_t fname[128]{};
            swprintf_s(fname, L"\\crash-%04u%02u%02u-%02u%02u%02u.dmp",
                       st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            std::wstring path = GetDataDir() + fname;
            HANDLE hf = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hf != INVALID_HANDLE_VALUE) {
                MINIDUMP_EXCEPTION_INFORMATION mei{};
                mei.ThreadId = GetCurrentThreadId();
                mei.ExceptionPointers = ep;
                mei.ClientPointers = FALSE;
                pWrite(GetCurrentProcess(), GetCurrentProcessId(), hf, MiniDumpNormal, &mei, nullptr, nullptr);
                CloseHandle(hf);
            }
        }
        FreeLibrary(hDbg);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

// ---------------------------------------------------------------------
// Multi-Monitor DPI Helper (Dynamic shcore.dll, Win8.1/10/11 safe)
// ---------------------------------------------------------------------
UINT GetDpiForMonitorSafe(HMONITOR hMon) {
    using GetDpiForMonitorFn = HRESULT(WINAPI*)(HMONITOR, int, UINT*, UINT*);
    HMODULE hShcore = LoadLibraryW(L"shcore.dll");
    if (hShcore) {
        auto fn = reinterpret_cast<GetDpiForMonitorFn>(GetProcAddress(hShcore, "GetDpiForMonitor"));
        UINT dx = 96, dy = 96;
        if (fn && SUCCEEDED(fn(hMon, 0 /* MDT_EFFECTIVE_DPI */, &dx, &dy)) && dx >= 96) {
            FreeLibrary(hShcore);
            return dx;
        }
        FreeLibrary(hShcore);
    }
    return GetDpiForSystem();
}

void ApplyWindowTheme(HWND hwnd, bool dark) {
    if (!hwnd || !IsWindow(hwnd)) return;
    BOOL use_dark = dark ? TRUE : FALSE;
    DwmSetWindowAttribute(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &use_dark, sizeof(use_dark));

    COLORREF cap = dark ? RGB(17, 17, 17) : RGB(255, 255, 255);
    COLORREF txt = dark ? RGB(237, 237, 237) : RGB(23, 23, 23);
    COLORREF bdr = dark ? RGB(38, 38, 38) : RGB(234, 234, 234);
    DWORD corner = 2; // DWMWCP_ROUND
    DwmSetWindowAttribute(hwnd, 35, &cap, sizeof(cap));
    DwmSetWindowAttribute(hwnd, 36, &txt, sizeof(txt));
    DwmSetWindowAttribute(hwnd, 34, &bdr, sizeof(bdr));
    DwmSetWindowAttribute(hwnd, 33, &corner, sizeof(corner));
}

// ---------------------------------------------------------------------
// Procedural Anti-Aliased Geist Monochrome Status Icon
// ---------------------------------------------------------------------
HICON CreateStatusIcon(COLORREF dot_rgb, bool app_badge) {
    constexpr int S = 32;
    BITMAPV5HEADER bi{};
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = S;
    bi.bV5Height = -S;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask   = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask  = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;

    void* bits = nullptr;
    HDC hdc = GetDC(nullptr);
    HBITMAP hColor = CreateDIBSection(hdc, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, hdc);
    if (!hColor || !bits) return LoadIconW(nullptr, IDI_APPLICATION);

    auto* px = static_cast<unsigned int*>(bits);
    std::memset(px, 0, S * S * sizeof(unsigned int));

    int dr = GetRValue(dot_rgb), dg = GetGValue(dot_rgb), db = GetBValue(dot_rgb);
    const double cx = (S - 1) * 0.5;
    const double cy = (S - 1) * 0.5;

    for (int y = 0; y < S; ++y) {
        for (int x = 0; x < S; ++x) {
            if (app_badge) {
                double rx = std::abs(x - cx) - 10.0;
                double ry = std::abs(y - cy) - 10.0;
                double d = std::hypot(std::max(rx, 0.0), std::max(ry, 0.0)) + std::min(std::max(rx, ry), 0.0) - 5.0;
                if (d < 0.7) {
                    double alpha = std::clamp(0.7 - d, 0.0, 1.0);
                    int a = static_cast<int>(alpha * 255.0);
                    double tx = (x - cx) / 8.5;
                    double ty = (y - (cy + 1.0)) / 8.5;
                    bool in_outer = (ty <= 0.65 && ty >= -0.85 && std::abs(tx) <= (ty + 0.85) * 0.62);
                    bool in_inner = (ty <= 0.40 && ty >= -0.42 && std::abs(tx) <= (ty + 0.42) * 0.62);
                    int v = (in_outer && !in_inner) ? 255 : 23;
                    px[y * S + x] = (static_cast<unsigned int>(a) << 24) | (v << 16) | (v << 8) | v;
                }
            } else {
                double dist = std::hypot(x - cx, y - cy);
                if (dist < 14.5) {
                    double outer_a = std::clamp(14.5 - dist, 0.0, 1.0);
                    int a = static_cast<int>(outer_a * 255.0);
                    int r = 23, g = 23, b = 23;
                    if (dist < 11.2) { r = 255; g = 255; b = 255; }
                    if (dist < 7.8)  { r = dr;  g = dg;  b = db;  }
                    px[y * S + x] = (static_cast<unsigned int>(a) << 24) | (r << 16) | (g << 8) | b;
                }
            }
        }
    }

    HBITMAP hMask = CreateBitmap(S, S, 1, 1, nullptr);
    ICONINFO ii{};
    ii.fIcon = TRUE;
    ii.hbmColor = hColor;
    ii.hbmMask = hMask;
    HICON hIcon = CreateIconIndirect(&ii);
    DeleteObject(hColor);
    DeleteObject(hMask);
    return hIcon ? hIcon : LoadIconW(nullptr, IDI_APPLICATION);
}

std::string LoadEmbeddedHtml() {
    HRSRC hRes = FindResourceW(g_hInst, MAKEINTRESOURCEW(IDR_UI_HTML), RT_RCDATA);
    if (!hRes) return "<html><body>Missing UI resource</body></html>";
    HGLOBAL hMem = LoadResource(g_hInst, hRes);
    if (!hMem) return "<html><body>Failed to load UI resource</body></html>";
    DWORD sz = SizeofResource(g_hInst, hRes);
    const char* ptr = static_cast<const char*>(LockResource(hMem));
    if (!ptr || sz == 0) return "<html><body>Empty UI resource</body></html>";
    return std::string(ptr, sz);
}

void PostJsonToUiThread(const std::string& json) {
    if (!g_hHiddenWnd || !IsWindow(g_hHiddenWnd)) return;
    auto* heap_str = new std::string(json);
    if (!PostMessageW(g_hHiddenWnd, WM_APP_POST_JSON, 0, reinterpret_cast<LPARAM>(heap_str))) {
        delete heap_str;
    }
}

bool EnsureTrayIconAdded() {
    if (g_tray_hidden) return false;
    if (g_tray_added) return true;
    if (!g_hHiddenWnd || !IsWindow(g_hHiddenWnd)) return false;
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_hHiddenWnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    g_nid.uCallbackMessage = WM_APP_TRAY;
    if (!g_nid.hIcon) g_nid.hIcon = g_icon_warn;
    if (g_nid.szTip[0] == L'\0') {
        wcsncpy_s(g_nid.szTip, L"BistuLink · 正在检测网络…", _TRUNCATE);
    }
    g_tray_added = (Shell_NotifyIconW(NIM_ADD, &g_nid) == TRUE);
    return g_tray_added;
}

void HideTrayIconToBackground() {
    int ans = MessageBoxW(
        g_hSettingsWnd,
        L"隐藏托盘图标后，BistuLink 仍会在后台静默守护校园网。\n\n需要修改配置或退出时，只需再次双击运行 BistuLink.exe 即可立即唤回托盘图标和设置窗口。\n\n确认隐藏托盘图标吗？",
        L"BistuLink · 隐藏托盘图标",
        MB_ICONINFORMATION | MB_OKCANCEL | MB_DEFBUTTON2);
    if (ans != IDOK) return;

    g_tray_hidden = true;
    if (g_tray_added) {
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        g_tray_added = false;
    }
    WriteLog("用户已确认隐藏任务栏托盘图标（后台守护继续运行，再次双击 BistuLink.exe 可唤回）。");
}

void UpdateTrayIconAndTip(const RuntimeSnapshot& snap) {
    if (!EnsureTrayIconAdded()) return;
    HICON ic = g_icon_offline;
    if (snap.state == ConnState::Online) ic = g_icon_online;
    else if (snap.state == ConnState::Reconnecting) ic = g_icon_warn;

    std::string tip = "BistuLink · " + (snap.state_text.empty() ? "检测中" : snap.state_text);
    if (snap.net.has_valid_ip) {
        tip += " · " + snap.net.adapter_name + " (" + snap.net.ip + ")";
    }
    std::wstring wtip = Utf8ToWide(tip);
    if (wtip.size() >= _countof(g_nid.szTip)) wtip.resize(_countof(g_nid.szTip) - 1);

    g_nid.uFlags = NIF_ICON | NIF_TIP;
    g_nid.hIcon = ic;
    wcsncpy_s(g_nid.szTip, wtip.c_str(), _TRUNCATE);
    if (!Shell_NotifyIconW(NIM_MODIFY, &g_nid)) {
        g_tray_added = false;
        EnsureTrayIconAdded();
    }
}

void ShowTrayBalloon(const wchar_t* title, const wchar_t* body, DWORD info_flags = NIIF_INFO) {
    if (EnsureTrayIconAdded()) {
        NOTIFYICONDATAW bn = g_nid;
        bn.uFlags = NIF_INFO;
        bn.dwInfoFlags = info_flags;
        wcsncpy_s(bn.szInfoTitle, title ? title : L"BistuLink", _TRUNCATE);
        wcsncpy_s(bn.szInfo, body ? body : L"", _TRUNCATE);
        if (Shell_NotifyIconW(NIM_MODIFY, &bn)) return;
    }
    if (info_flags == NIIF_ERROR || info_flags == NIIF_WARNING) {
        MessageBoxW(g_hSettingsWnd, body ? body : L"", title ? title : L"BistuLink",
                    (info_flags == NIIF_ERROR ? MB_ICONERROR : MB_ICONWARNING) | MB_OK);
    }
}

std::string BuildUpdateStateJson(const UpdateCheckResult& r, bool manual) {
    bool show_banner = r.ok && r.has_update && (manual || !r.ignored);
    std::string out = "{\"type\":\"updateState\",\"manual\":";
    out += (manual ? "true" : "false");
    out += ",\"ok\":";
    out += (r.ok ? "true" : "false");
    out += ",\"hasUpdate\":";
    out += (show_banner ? "true" : "false");
    out += ",\"version\":\"" + JsonEscape(r.manifest.version) + "\"";
    out += ",\"notes\":\"" + JsonEscape(r.manifest.notes) + "\"";
    out += ",\"releaseUrl\":\"" + JsonEscape(r.manifest.release_url) + "\"";
    out += ",\"message\":\"" + JsonEscape(r.message) + "\"}";
    return out;
}

void PushUpdateStateToWebView() {
    if (!g_webview || !g_webview->IsReady()) return;
    UpdateCheckResult copy;
    {
        std::lock_guard<std::mutex> lk(g_update_mutex);
        copy = g_latest_update;
    }
    if (copy.ok && copy.has_update && !copy.ignored) {
        g_webview->PostJson(BuildUpdateStateJson(copy, false));
    }
}

void PushStateToWebView() {
    if (!g_webview || !g_webview->IsReady()) return;
    Config cfg_copy;
    {
        std::lock_guard<std::mutex> lk(g_cfg_mutex);
        cfg_copy = g_cfg;
    }
    RuntimeSnapshot snap = GetCurrentSnapshot();
    g_webview->PostJson(BuildUiStateJson(cfg_copy, snap, g_dark_mode));
    PushUpdateStateToWebView();
}

void StartSilentUpdateCheckIfDue() {
    if (g_auto_update_triggered.exchange(true)) return;
    if (!ShouldAutoCheckUpdateNow()) return;
    if (g_update_busy.exchange(true)) return;
    EnqueueUiWorkerTask([]() {
        UpdateCheckResult r = CheckForUpdate(false);
        if (r.ok && r.has_update && !r.ignored) {
            {
                std::lock_guard<std::mutex> lk(g_update_mutex);
                g_latest_update = r;
            }
            WriteLog("后台检测到新版本 v" + r.manifest.version + "（已静默暂存，打开主窗口后显示更新条）。");
            PostJsonToUiThread(BuildUpdateStateJson(r, false));
        }
        g_update_busy.store(false);
    });
}

void TriggerManualLogout(bool from_ui) {
    int ans = MessageBoxW(
        g_hSettingsWnd,
        L"确认向校园网网关发送注销下线请求吗？\n\n注销后当前设备将断开校园网外网连接（适用于多设备切换账号或顶号场景）。",
        L"BistuLink · 注销下线确认",
        MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON2);
    if (ans != IDYES) {
        if (from_ui) {
            PostJsonToUiThread("{\"type\":\"logoutResult\",\"ok\":false,\"cancelled\":true,\"message\":\"已取消注销。\"}");
        }
        return;
    }

    Config cfg_copy;
    {
        std::lock_guard<std::mutex> lk(g_cfg_mutex);
        cfg_copy = g_cfg;
    }
    EnqueueUiWorkerTask([cfg_copy, from_ui]() {
        ActionResult ar = LogoutOnce(cfg_copy);
        if (ar.ok) {
            // 注销成功后立即暂停后台自动重连并同步状态为已手动注销，杜绝 30 秒内后台“复活顶号” [AUD-02]
            PauseAuthByUser("已手动注销校园网（自动重连已暂停，点击「解除暂停并重试」或切换网络恢复）。");
        }
        if (from_ui) {
            std::string resp = std::string("{\"type\":\"logoutResult\",\"ok\":") + (ar.ok ? "true" : "false") +
                               ",\"message\":\"" + JsonEscape(ar.message) + "\"}";
            PostJsonToUiThread(resp);
        } else {
            ShowTrayBalloon(L"BistuLink · 注销下线",
                            Utf8ToWide(ar.ok ? "已发送校园网注销请求，并已暂停后台自动重连。" : ar.message).c_str(),
                            ar.ok ? NIIF_INFO : NIIF_WARNING);
        }
    });
}

void HandleUiMessage(const std::string& json_utf8) {
    std::vector<std::pair<std::string, std::string>> kv;
    auto scrub_kv = [&]() {
        for (auto& p : kv) {
            if (p.first == "password" && !p.second.empty()) {
                SecureZeroMemory(&p.second[0], p.second.size());
                p.second.clear();
            }
        }
    };
    if (!ParseFlatJson(json_utf8, kv)) return;
    std::string type = GetJsonVal(kv, "type");

    if (type == "init") {
        scrub_kv();
        PushStateToWebView();
        return;
    }

    if (type == "checkNow") {
        bool force = (GetJsonVal(kv, "force") == "true");
        RequestDaemonCheckNow(force);
        return;
    }

    if (type == "resumeAuth") {
        ClearAuthPause();
        RequestDaemonCheckNow(true);
        return;
    }

    if (type == "logout") {
        TriggerManualLogout(true);
        return;
    }

    if (type == "trustPortal") {
        std::string host = GetJsonVal(kv, "host", "");
        if (host.empty()) return;
        Config next_cfg;
        {
            std::lock_guard<std::mutex> lk(g_cfg_mutex);
            if (std::find(g_cfg.trusted_portal_hosts.begin(), g_cfg.trusted_portal_hosts.end(), host) ==
                g_cfg.trusted_portal_hosts.end()) {
                g_cfg.trusted_portal_hosts.push_back(host);
            }
            next_cfg = g_cfg;
        }
        std::string err;
        if (SaveConfig(next_cfg, err)) {
            WriteLog("用户已将门户主机 " + host + " 加入可信白名单。");
            UpdateDaemonConfig(next_cfg, true);
            RequestDaemonCheckNow(true);
            PostJsonToUiThread("{\"type\":\"trustResult\",\"ok\":true,\"message\":\"已信任 " + JsonEscape(host) + "，正在重新连接…\"}");
        } else {
            PostJsonToUiThread("{\"type\":\"trustResult\",\"ok\":false,\"message\":\"" + JsonEscape(err) + "\"}");
        }
        return;
    }

    if (type == "openDataDir") {
        ShellExecuteW(nullptr, L"open", GetDataDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        return;
    }

    if (type == "openGithub") {
        ShellExecuteW(nullptr, L"open", kGithubUrl, nullptr, nullptr, SW_SHOWNORMAL);
        return;
    }

    if (type == "checkUpdate") {
        if (g_update_busy.exchange(true)) {
            PostJsonToUiThread("{\"type\":\"updateState\",\"manual\":true,\"ok\":false,\"hasUpdate\":false,\"message\":\"正在检查或下载更新，请稍候…\"}");
            return;
        }
        EnqueueUiWorkerTask([]() {
            UpdateCheckResult r = CheckForUpdate(true);
            if (r.ok && r.has_update) {
                std::lock_guard<std::mutex> lk(g_update_mutex);
                g_latest_update = r;
                g_latest_update.ignored = false;
            }
            PostJsonToUiThread(BuildUpdateStateJson(r, true));
            g_update_busy.store(false);
        });
        return;
    }

    if (type == "ignoreUpdate") {
        std::string ver = GetJsonVal(kv, "version", "");
        if (!ver.empty()) {
            SetIgnoredUpdateVersion(ver);
            std::lock_guard<std::mutex> lk(g_update_mutex);
            if (g_latest_update.manifest.version == ver) g_latest_update.ignored = true;
        }
        PostJsonToUiThread("{\"type\":\"updateState\",\"manual\":false,\"ok\":true,\"hasUpdate\":false,\"message\":\"\"}");
        return;
    }

    if (type == "openUpdateUrl") {
        std::string url = GetJsonVal(kv, "url", "");
        if (IsSafeHttpsUrl(url)) {
            ShellExecuteW(nullptr, L"open", Utf8ToWide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else {
            ShellExecuteW(nullptr, L"open", (std::wstring(kGithubUrl) + L"/releases").c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
        return;
    }

    if (type == "applyUpdate") {
        UpdateManifest m;
        {
            std::lock_guard<std::mutex> lk(g_update_mutex);
            m = g_latest_update.manifest;
        }
        if (!m.valid) {
            PostJsonToUiThread("{\"type\":\"updateResult\",\"ok\":false,\"needManual\":false,\"message\":\"请先检查更新。\"}");
            return;
        }
        if (g_update_busy.exchange(true)) return;
        EnqueueUiWorkerTask([m]() {
            std::wstring staged_path;
            UpdateApplyResult ar = DownloadVerifyAndPrepareUpdate(m, staged_path, [](int pct, const std::string& stage) {
                std::string pmsg = "{\"type\":\"updateProgress\",\"percent\":" + std::to_string(pct) +
                                   ",\"stage\":\"" + JsonEscape(stage) + "\"}";
                PostJsonToUiThread(pmsg);
            });
            if (!ar.ok) {
                g_update_busy.store(false);
                std::string resp = std::string("{\"type\":\"updateResult\",\"ok\":false,\"needManual\":") +
                                   (ar.need_manual_download ? "true" : "false") +
                                   ",\"releaseUrl\":\"" + JsonEscape(ar.release_url) + "\"" +
                                   ",\"message\":\"" + JsonEscape(ar.message) + "\"}";
                PostJsonToUiThread(resp);
                return;
            }
            PostJsonToUiThread("{\"type\":\"updateProgress\",\"percent\":100,\"stage\":\"校验通过，正在重启…\"}");
            auto* heap_path = new std::wstring(staged_path);
            if (!PostMessageW(g_hHiddenWnd, WM_APP_FINISH_UPDATE, 0, reinterpret_cast<LPARAM>(heap_path))) {
                delete heap_path;
                g_update_busy.store(false);
            }
        });
        return;
    }

    if (type == "exportDiag") {
        Config cfg_copy;
        {
            std::lock_guard<std::mutex> lk(g_cfg_mutex);
            cfg_copy = g_cfg;
        }
        RuntimeSnapshot snap = GetCurrentSnapshot();
        std::string out_path;
        ActionResult ar = ExportMaskedDiagnosis(cfg_copy, snap, out_path);
        std::string resp = std::string("{\"type\":\"diagResult\",\"ok\":") + (ar.ok ? "true" : "false") +
                           ",\"message\":\"" + JsonEscape(ar.message) + "\"}";
        PostJsonToUiThread(resp);
        return;
    }

    if (type == "probe") {
        std::string url = GetJsonVal(kv, "portalUrl", "http://lan.bistu.edu.cn/");
        int port = std::atoi(GetJsonVal(kv, "port", "801").c_str());
        uint64_t seq = g_probe_seq.fetch_add(1) + 1;
        EnqueueUiWorkerTask([url, port, seq]() {
            if (g_probe_seq.load() != seq) return;
            ProbeResult pr = ProbePortal(url, port > 0 ? port : 801, 80);
            if (g_probe_seq.load() != seq) return;
            std::string resp = std::string("{\"type\":\"probeResult\",\"ok\":") + (pr.ok ? "true" : "false") +
                               ",\"detectedPort\":" + std::to_string(pr.detected_port) +
                               ",\"message\":\"" + JsonEscape(pr.message) + "\"}";
            PostJsonToUiThread(resp);
        });
        return;
    }

    if (type == "save") {
        Config next_cfg;
        {
            std::lock_guard<std::mutex> lk(g_cfg_mutex);
            next_cfg = g_cfg;
        }
        std::string old_preset = next_cfg.preset;
        std::string old_portal = next_cfg.portal_url;

        next_cfg.preset = GetJsonVal(kv, "preset", "bistu");
        next_cfg.username = GetJsonVal(kv, "username", next_cfg.username);
        std::string new_pwd = GetJsonVal(kv, "password", "");
        if (!new_pwd.empty()) {
            next_cfg.password = new_pwd;
            SecureZeroMemory(&new_pwd[0], new_pwd.size());
        }
        scrub_kv();

        next_cfg.service = GetJsonVal(kv, "service", "1");
        next_cfg.suffix = GetJsonVal(kv, "suffix", "");
        next_cfg.portal_url = GetJsonVal(kv, "portalUrl", "http://lan.bistu.edu.cn/");
        // 切换高校预设或修改门户地址时同步清空旧 auth_host，防止残留旧认证主机 [AUD-13]
        if (next_cfg.preset != old_preset || next_cfg.portal_url != old_portal) {
            next_cfg.auth_host.clear();
        }
        int port = std::atoi(GetJsonVal(kv, "port", "801").c_str());
        next_cfg.port = port > 0 ? port : 801;
        next_cfg.auto_start = (GetJsonVal(kv, "autoStart") == "true");
        next_cfg.auto_reconnect = (GetJsonVal(kv, "autoReconnect") != "false");
        next_cfg.has_saved_config = (!next_cfg.username.empty() && !next_cfg.password.empty());

        std::string err;
        if (!SaveConfig(next_cfg, err)) {
            std::string resp = "{\"type\":\"saveResult\",\"ok\":false,\"message\":\"" + JsonEscape(err) + "\"}";
            PostJsonToUiThread(resp);
            return;
        }

        std::string reg_err;
        if (!SetAutoStartEnabled(next_cfg.auto_start, reg_err)) {
            WriteLog(reg_err, "WARN");
            next_cfg.auto_start = IsAutoStartEnabled();
        }

        {
            std::lock_guard<std::mutex> lk(g_cfg_mutex);
            g_cfg = next_cfg;
        }

        // 收敛为守护线程单入口执行首次检测/认证并统一更新全局快照，消除双认证与状态撕裂 [AUD-04]
        UpdateDaemonConfigAndCheck(next_cfg, [reg_err](const ActionResult& ar) {
            std::string msg = ar.ok ? ("已保存 · " + ar.message) : ("配置已保存，但" + ar.message);
            if (!reg_err.empty()) msg += "（自启设置提示：" + reg_err + "）";
            std::string resp = std::string("{\"type\":\"saveResult\",\"ok\":") + (ar.ok ? "true" : "false") +
                               ",\"message\":\"" + JsonEscape(msg) + "\"}";
            PostJsonToUiThread(resp);
        });
        return;
    }
    scrub_kv();
}

void CloseSettingsWindowAndReleaseWebView() {
    if (g_webview) {
        g_webview->Destroy();
        g_webview.reset();
    }
    if (g_hSettingsWnd && IsWindow(g_hSettingsWnd)) {
        DestroyWindow(g_hSettingsWnd);
        g_hSettingsWnd = nullptr;
    }
}

void PromptInstallWebView2(const std::string& detail_err) {
    std::wstring msg = Utf8ToWide(detail_err +
        "\n\n后台校园网守护已在右下角托盘正常运行。\n点击「是」将打开微软官方 Edge WebView2 运行时下载页面，安装后即可打开设置界面。");
    int ans = MessageBoxW(g_hSettingsWnd, msg.c_str(), L"BistuLink · 缺少 WebView2 运行时", MB_ICONWARNING | MB_YESNO);
    if (ans == IDYES) {
        ShellExecuteW(nullptr, L"open", kWebView2Download, nullptr, nullptr, SW_SHOWNORMAL);
    }
}

void OpenOrFocusSettingsWindow() {
    if (g_hSettingsWnd && IsWindow(g_hSettingsWnd)) {
        ShowWindow(g_hSettingsWnd, SW_RESTORE);
        SetForegroundWindow(g_hSettingsWnd);
        PushStateToWebView();
        return;
    }

    g_dark_mode = IsSystemDarkMode();

    // 多屏异分 DPI 精准定位：取当前鼠标所在屏幕的工作区与真实 DPI
    POINT cursor{};
    GetCursorPos(&cursor);
    HMONITOR hMon = MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    RECT wa{};
    if (GetMonitorInfoW(hMon, &mi)) wa = mi.rcWork;
    else SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);

    UINT dpi = GetDpiForMonitorSafe(hMon);
    auto sc = [&](int px) { return MulDiv(px, static_cast<int>(dpi), 96); };
    int w = sc(458);
    int h = sc(694);
    int max_h = (wa.bottom - wa.top) - sc(40);
    if (h > max_h) h = max_h;
    int x = wa.left + ((wa.right - wa.left) - w) / 2;
    int y = wa.top + ((wa.bottom - wa.top) - h) / 2;

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_THICKFRAME;
    g_hSettingsWnd = CreateWindowExW(
        0, kSettingsClass, L"BistuLink · 信科连", style,
        x, y, w, h, nullptr, nullptr, g_hInst, nullptr);
    if (!g_hSettingsWnd) return;

    ApplyWindowTheme(g_hSettingsWnd, g_dark_mode);
    SendMessageW(g_hSettingsWnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(g_icon_app));
    SendMessageW(g_hSettingsWnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(g_icon_app));

    ShowWindow(g_hSettingsWnd, SW_SHOWNORMAL);
    UpdateWindow(g_hSettingsWnd);
    SetForegroundWindow(g_hSettingsWnd);

    std::wstring cache_dir = GetDataDir() + L"\\webview2_cache";
    CreateDirectoryW(cache_dir.c_str(), nullptr);

    g_webview = std::make_unique<WebViewHost>();
    bool started = g_webview->Attach(
        g_hSettingsWnd,
        cache_dir,
        LoadEmbeddedHtml(),
        g_dark_mode,
        [](const std::string& json) { HandleUiMessage(json); },
        [](bool ok, const std::string& err) {
            if (!ok) PromptInstallWebView2(err);
        });
    if (!started) {
        PromptInstallWebView2("无法启动 WebView2 设置界面。");
    }
}

void ShowTrayContextMenu() {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;

    RuntimeSnapshot snap = GetCurrentSnapshot();
    std::string status_line = "状态：" + (snap.state_text.empty() ? "检测中" : snap.state_text);
    if (snap.net.has_valid_ip) status_line += " · " + snap.net.adapter_name + " (" + snap.net.ip + ")";

    AppendMenuW(menu, MF_STRING | MF_GRAYED, IDM_STATUS_INFO, Utf8ToWide(status_line).c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_OPEN_UI, L"打开设置与状态");
    SetMenuDefaultItem(menu, IDM_OPEN_UI, FALSE);
    AppendMenuW(menu, MF_STRING, IDM_CHECK_NOW, L"立即检测 / 连接");
    AppendMenuW(menu, MF_STRING, IDM_FORCE_LOGIN, L"强制重新认证");
    AppendMenuW(menu, MF_STRING, IDM_LOGOUT, L"注销校园网下线");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING | (IsAutoStartEnabled() ? MF_CHECKED : MF_UNCHECKED), IDM_AUTO_START, L"开机自动启动");
    AppendMenuW(menu, MF_STRING, IDM_EXPORT_DIAG, L"导出脱敏诊断（复制剪贴板）");
    AppendMenuW(menu, MF_STRING, IDM_OPEN_DIR, L"打开配置与日志目录");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_HIDE_TRAY, L"隐藏托盘图标（双击程序可唤回）");
    AppendMenuW(menu, MF_STRING, IDM_EXIT, L"退出 BistuLink");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(g_hHiddenWnd);
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_hHiddenWnd, nullptr);
    DestroyMenu(menu);

    switch (cmd) {
        case IDM_OPEN_UI:
            OpenOrFocusSettingsWindow();
            break;
        case IDM_CHECK_NOW:
            RequestDaemonCheckNow(false);
            break;
        case IDM_FORCE_LOGIN:
            RequestDaemonCheckNow(true);
            break;
        case IDM_LOGOUT:
            TriggerManualLogout(false);
            break;
        case IDM_AUTO_START: {
            bool next = !IsAutoStartEnabled();
            std::string err;
            if (!SetAutoStartEnabled(next, err)) {
                WriteLog(err, "WARN");
                ShowTrayBalloon(L"BistuLink · 开机自启设置失败", Utf8ToWide(err).c_str(), NIIF_ERROR);
                next = IsAutoStartEnabled();
            }
            {
                std::lock_guard<std::mutex> lk(g_cfg_mutex);
                g_cfg.auto_start = next;
            }
            PushStateToWebView();
            break;
        }
        case IDM_EXPORT_DIAG: {
            Config cfg_copy;
            {
                std::lock_guard<std::mutex> lk(g_cfg_mutex);
                cfg_copy = g_cfg;
            }
            std::string p;
            ActionResult ar = ExportMaskedDiagnosis(cfg_copy, GetCurrentSnapshot(), p);
            ShowTrayBalloon(L"BistuLink · 脱敏诊断导出",
                            Utf8ToWide(ar.message).c_str(),
                            ar.ok ? NIIF_INFO : NIIF_ERROR);
            break;
        }
        case IDM_OPEN_DIR:
            ShellExecuteW(nullptr, L"open", GetDataDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            break;
        case IDM_HIDE_TRAY:
            HideTrayIconToBackground();
            break;
        case IDM_EXIT:
            CloseSettingsWindowAndReleaseWebView();
            PostQuitMessage(0);
            break;
        default:
            break;
    }
}

LRESULT CALLBACK SettingsWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ERASEBKGND: {
            HDC hdc = reinterpret_cast<HDC>(wp);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            HBRUSH br = CreateSolidBrush(g_dark_mode ? RGB(10, 10, 10) : RGB(250, 250, 250));
            FillRect(hdc, &rc, br);
            DeleteObject(br);
            return 1;
        }
        case WM_SIZE:
            if (g_webview) g_webview->ResizeToParent();
            return 0;
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lp);
            if (suggested) {
                SetWindowPos(hwnd, nullptr,
                             suggested->left, suggested->top,
                             suggested->right - suggested->left,
                             suggested->bottom - suggested->top,
                             SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if (g_webview) g_webview->ResizeToParent();
            return 0;
        }
        case WM_SETTINGCHANGE: {
            if (lp && wcscmp(reinterpret_cast<LPCWSTR>(lp), L"ImmersiveColorSet") == 0) {
                bool next_dark = IsSystemDarkMode();
                if (next_dark != g_dark_mode) {
                    g_dark_mode = next_dark;
                    ApplyWindowTheme(hwnd, g_dark_mode);
                    if (g_webview) g_webview->SetDarkMode(g_dark_mode);
                    InvalidateRect(hwnd, nullptr, TRUE);
                    PushStateToWebView();
                }
            }
            return 0;
        }
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
            UINT dpi = GetDpiForWindow(hwnd);
            mmi->ptMinTrackSize.x = MulDiv(400, static_cast<int>(dpi), 96);
            mmi->ptMinTrackSize.y = MulDiv(520, static_cast<int>(dpi), 96);
            return 0;
        }
        case WM_CLOSE:
            // 关闭窗口立即彻底销毁 WebView2，恢复 ~3MB 纯原生托盘常驻
            CloseSettingsWindowAndReleaseWebView();
            return 0;
        case WM_DESTROY:
            if (g_webview) {
                g_webview->Destroy();
                g_webview.reset();
            }
            g_hSettingsWnd = nullptr;
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

LRESULT CALLBACK HiddenWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (g_wm_taskbar_created != 0 && msg == g_wm_taskbar_created) {
        g_tray_added = false;
        EnsureTrayIconAdded();
        UpdateTrayIconAndTip(GetCurrentSnapshot());
        return 0;
    }
    switch (msg) {
        case WM_POWERBROADCAST:
            if (wp == PBT_APMRESUMEAUTOMATIC || wp == PBT_APMRESUMESUSPEND) {
                NotifySystemResume();
            }
            return TRUE;
        case WM_SETTINGCHANGE:
            if (lp && wcscmp(reinterpret_cast<LPCWSTR>(lp), L"ImmersiveColorSet") == 0) {
                bool next_dark = IsSystemDarkMode();
                if (next_dark != g_dark_mode) {
                    g_dark_mode = next_dark;
                    if (g_hSettingsWnd && IsWindow(g_hSettingsWnd)) {
                        ApplyWindowTheme(g_hSettingsWnd, g_dark_mode);
                        if (g_webview) g_webview->SetDarkMode(g_dark_mode);
                        PushStateToWebView();
                    }
                }
            }
            return 0;
        case WM_APP_TRAY:
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                OpenOrFocusSettingsWindow();
            } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                ShowTrayContextMenu();
            }
            return 0;
        case WM_APP_SHOW_SETTINGS:
            if (g_tray_hidden) {
                g_tray_hidden = false;
                EnsureTrayIconAdded();
                UpdateTrayIconAndTip(GetCurrentSnapshot());
            }
            OpenOrFocusSettingsWindow();
            return 0;
        case WM_APP_STATE_PUSH: {
            RuntimeSnapshot snap = GetCurrentSnapshot();
            UpdateTrayIconAndTip(snap);
            PushStateToWebView();
            if (snap.state == ConnState::Online) {
                StartSilentUpdateCheckIfDue();
            }
            return 0;
        }
        case WM_APP_FINISH_UPDATE: {
            auto* staged = reinterpret_cast<std::wstring*>(lp);
            if (!staged) return 0;
            std::wstring staged_path = *staged;
            delete staged;

            StopDaemon();
            CloseSettingsWindowAndReleaseWebView();
            if (g_hMutex) {
                ReleaseMutex(g_hMutex);
                CloseHandle(g_hMutex);
                g_hMutex = nullptr;
            }

            std::string swap_err;
            if (SwapAndLaunchUpdatedExe(staged_path, GetExePath(), swap_err)) {
                PostQuitMessage(0);
            } else {
                DeleteFileW(staged_path.c_str());
                g_hMutex = CreateMutexW(nullptr, TRUE, L"Local\\BistuLinkSingleInstanceMutex");
                g_update_busy.store(false);
                StartDaemon(g_cfg, [](const RuntimeSnapshot&) {
                    if (g_hHiddenWnd && IsWindow(g_hHiddenWnd)) {
                        PostMessageW(g_hHiddenWnd, WM_APP_STATE_PUSH, 0, 0);
                    }
                });
                MessageBoxW(nullptr, Utf8ToWide("原地替换失败：" + swap_err).c_str(),
                            L"BistuLink · 更新失败", MB_ICONWARNING | MB_OK);
                OpenOrFocusSettingsWindow();
            }
            return 0;
        }
        case WM_APP_POST_JSON: {
            auto* str = reinterpret_cast<std::string*>(lp);
            if (str) {
                if (g_webview && g_webview->IsReady()) g_webview->PostJson(*str);
                delete str;
            }
            return 0;
        }
        case WM_ENDSESSION:
        case WM_CLOSE:
            CloseSettingsWindowAndReleaseWebView();
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    g_hInst = hInst;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    InitCorePaths();
    SetUnhandledExceptionFilter(OnUnhandledCrash);

    bool start_minimized = false;
    bool cleanup_old = false;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--minimized" || a == L"--tray" || a == L"-minimized") start_minimized = true;
        if (a == L"--cleanup-old") cleanup_old = true;
    }
    if (argv) LocalFree(argv);

    CleanupOldExeIfPresent(cleanup_old);

    g_hMutex = CreateMutexW(nullptr, TRUE, L"Local\\BistuLinkSingleInstanceMutex");
    if (g_hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(g_hMutex);
        g_hMutex = nullptr;
        if (!start_minimized) {
            HWND existing = FindWindowW(kHiddenClass, nullptr);
            if (existing) PostMessageW(existing, WM_APP_SHOW_SETTINGS, 0, 0);
        }
        WSACleanup();
        CoUninitialize();
        return 0;
    }

    g_dark_mode = IsSystemDarkMode();
    g_icon_online  = CreateStatusIcon(RGB(0, 166, 86), false);
    g_icon_warn    = CreateStatusIcon(RGB(217, 119, 6), false);
    g_icon_offline = CreateStatusIcon(RGB(229, 72, 77), false);
    g_icon_app     = static_cast<HICON>(LoadImageW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED));
    if (!g_icon_app) g_icon_app = CreateStatusIcon(RGB(23, 23, 23), true);

    WNDCLASSEXW wc_hidden{};
    wc_hidden.cbSize = sizeof(wc_hidden);
    wc_hidden.lpfnWndProc = HiddenWndProc;
    wc_hidden.hInstance = hInst;
    wc_hidden.lpszClassName = kHiddenClass;
    RegisterClassExW(&wc_hidden);

    WNDCLASSEXW wc_set{};
    wc_set.cbSize = sizeof(wc_set);
    wc_set.lpfnWndProc = SettingsWndProc;
    wc_set.hInstance = hInst;
    wc_set.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc_set.hbrBackground = nullptr; // 由 WM_ERASEBKGND 按深浅色实时绘制
    wc_set.hIcon = g_icon_app;
    wc_set.hIconSm = static_cast<HICON>(LoadImageW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
                                                   GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED));
    wc_set.lpszClassName = kSettingsClass;
    RegisterClassExW(&wc_set);

    g_wm_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");

    // 不可见顶层窗口：可接收 TaskbarCreated 广播、WM_POWERBROADCAST 休眠唤醒与 WM_SETTINGCHANGE
    g_hHiddenWnd = CreateWindowExW(0, kHiddenClass, L"BistuLinkTray", WS_POPUP, 0, 0, 0, 0, nullptr, nullptr, hInst, nullptr);

    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_hHiddenWnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    g_nid.uCallbackMessage = WM_APP_TRAY;
    g_nid.hIcon = g_icon_warn;
    wcsncpy_s(g_nid.szTip, L"BistuLink · 正在检测网络…", _TRUNCATE);
    EnsureTrayIconAdded();

    {
        std::lock_guard<std::mutex> lk(g_cfg_mutex);
        LoadConfig(g_cfg);
    }

    WriteLog("BistuLink v" BISTULINK_VERSION_STR " 启动（物理口 UDP DNS + IP_UNICAST_IF + Schannel TLS + 302 信任边界 + Geist 深浅色界面）。");

    StartDaemon(g_cfg, [](const RuntimeSnapshot&) {
        if (g_hHiddenWnd && IsWindow(g_hHiddenWnd)) {
            PostMessageW(g_hHiddenWnd, WM_APP_STATE_PUSH, 0, 0);
        }
    });

    if (!start_minimized || !g_cfg.has_saved_config) {
        OpenOrFocusSettingsWindow();
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    StopDaemon();
    CloseSettingsWindowAndReleaseWebView();

    if (g_tray_added) {
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        g_tray_added = false;
    }
    if (g_hHiddenWnd) DestroyWindow(g_hHiddenWnd);
    if (g_icon_online) DestroyIcon(g_icon_online);
    if (g_icon_warn) DestroyIcon(g_icon_warn);
    if (g_icon_offline) DestroyIcon(g_icon_offline);
    if (g_hMutex) {
        ReleaseMutex(g_hMutex);
        CloseHandle(g_hMutex);
        g_hMutex = nullptr;
    }
    WSACleanup();
    CoUninitialize();
    return 0;
}
