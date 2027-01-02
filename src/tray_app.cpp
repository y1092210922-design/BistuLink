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
constexpr wchar_t kTrayPopupClass[]    = L"BistuLinkTrayPopupClass";
constexpr wchar_t kGithubUrl[]         = L"https://github.com/y1092210922-design/BistuLink";
constexpr wchar_t kWebView2Download[]  = L"https://developer.microsoft.com/zh-cn/microsoft-edge/webview2/";

constexpr UINT WM_APP_TRAY                  = WM_APP + 1;
constexpr UINT WM_APP_STATE_PUSH            = WM_APP + 2;
constexpr UINT WM_APP_SHOW_SETTINGS         = WM_APP + 3;
constexpr UINT WM_APP_POST_JSON             = WM_APP + 4;
constexpr UINT WM_APP_FINISH_UPDATE         = WM_APP + 5;
constexpr UINT WM_APP_SHOW_BALLOON          = WM_APP + 6;
constexpr UINT WM_APP_CONFIRM_LOGOUT        = WM_APP + 7;

struct BalloonPayload {
    std::wstring title;
    std::wstring body;
    DWORD flags = NIIF_INFO;
};

struct FinishUpdatePayload {
    std::wstring staged_path;
    HANDLE lock_handle = INVALID_HANDLE_VALUE;
};

constexpr UINT_PTR IDT_TRIM_MEM     = 9001;

UINT g_wm_taskbar_created = 0;

HINSTANCE g_hInst = nullptr;
HWND g_hHiddenWnd = nullptr;
HWND g_hSettingsWnd = nullptr;
HWND g_hTrayPopupWnd = nullptr;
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
std::atomic<ULONGLONG> g_last_auto_update_attempt_tick{0};
bool g_show_whats_new = false;

// ---------------------------------------------------------------------
// Crash MiniDump Fallback (Dynamic dbghelp.dll, zero extra runtime deps)
// ---------------------------------------------------------------------
LONG WINAPI OnUnhandledCrash(EXCEPTION_POINTERS* ep) {
    using MiniDumpWriteDumpFn = BOOL(WINAPI*)(HANDLE, DWORD, HANDLE, MINIDUMP_TYPE,
                                              PMINIDUMP_EXCEPTION_INFORMATION,
                                              PMINIDUMP_USER_STREAM_INFORMATION,
                                              PMINIDUMP_CALLBACK_INFORMATION);
    HMODULE hDbg = LoadLibraryExW(L"dbghelp.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (hDbg) {
        auto pWrite = reinterpret_cast<MiniDumpWriteDumpFn>(GetProcAddress(hDbg, "MiniDumpWriteDump"));
        if (pWrite) {
            SYSTEMTIME st{};
            GetLocalTime(&st);
            wchar_t fname[128]{};
            swprintf_s(fname, L"\\crash-%04u%02u%02u-%02u%02u%02u.dmp",
                       st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            // 崩溃转储写入 %LOCALAPPDATA%\BistuLink，避免随 Roaming 配置跨机漫游
            std::wstring path = GetLocalDataDir() + fname;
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
    HMODULE hShcore = LoadLibraryExW(L"shcore.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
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

void ExecuteHideTrayIcon() {
    g_tray_hidden = true;
    if (g_tray_added) {
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        g_tray_added = false;
    }
    Config cfg_copy;
    {
        std::lock_guard<std::mutex> lk(g_cfg_mutex);
        g_cfg.hide_tray_icon = true;
        cfg_copy = g_cfg;
    }
    std::string save_err;
    if (!SaveConfig(cfg_copy, save_err)) {
        WriteLog("保存隐藏托盘偏好失败：" + save_err, "WARN");
    }
    WriteLog("用户已确认隐藏任务栏托盘图标（已持久化，重启保持隐藏，再次双击 BistuLink.exe 可唤回）。");
}

void SuppressTrayTooltipWhilePopupOpen() {
    if (!g_tray_added || g_tray_hidden) return;
    g_nid.uFlags = NIF_TIP;
    g_nid.szTip[0] = L'\0';
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

void UpdateTrayIconAndTip(const RuntimeSnapshot& snap) {
    if (!EnsureTrayIconAdded()) return;
    HICON ic = g_icon_offline;
    if (snap.state == ConnState::Online) ic = g_icon_online;
    else if (snap.state == ConnState::Reconnecting) ic = g_icon_warn;

    g_nid.uFlags = NIF_ICON | NIF_TIP;
    g_nid.hIcon = ic;

    // 右键浮窗打开期间保持系统托盘 Tooltip 为空，防止黑条遮挡底部的“退出”按钮
    if (g_hTrayPopupWnd && IsWindow(g_hTrayPopupWnd)) {
        g_nid.szTip[0] = L'\0';
    } else {
        std::string tip = "BistuLink · " + (snap.state_text.empty() ? "检测中" : snap.state_text);
        if (snap.net.has_valid_ip) {
            std::string net_lbl = snap.net.adapter_name;
            if (!snap.net.ssid.empty()) net_lbl += " · " + snap.net.ssid;
            tip += " · " + net_lbl + " (" + snap.net.ip + ")";
        }
        std::wstring wtip = Utf8ToWide(tip);
        if (wtip.size() >= _countof(g_nid.szTip)) wtip.resize(_countof(g_nid.szTip) - 1);
        wcsncpy_s(g_nid.szTip, wtip.c_str(), _TRUNCATE);
    }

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
    if (g_show_whats_new) {
        g_webview->PostJson("{\"type\":\"whatsNew\",\"version\":\"" BISTULINK_VERSION_STR "\"}");
    }
}

void PostTrayBalloonFromAnyThread(const std::wstring& title, const std::wstring& body, DWORD flags = NIIF_INFO) {
    if (!g_hHiddenWnd || !IsWindow(g_hHiddenWnd)) return;
    auto* p = new BalloonPayload{title, body, flags};
    if (!PostMessageW(g_hHiddenWnd, WM_APP_SHOW_BALLOON, 0, reinterpret_cast<LPARAM>(p))) {
        delete p;
    }
}

void StartSilentUpdateCheckIfDue() {
    // 先判断是否已满 24h 自动检查周期，再做内存尝试节流（失败后 30 分钟冷却，成功后由落盘时间戳控 24h），
    // 确保长驻多天不重启的进程也能每日自动触发检查
    if (!ShouldAutoCheckUpdateNow()) return;
    ULONGLONG now_tick = GetTickCount64();
    ULONGLONG prev_tick = g_last_auto_update_attempt_tick.load();
    if (prev_tick != 0 && (now_tick - prev_tick) < 1800000ULL) return;
    if (!g_last_auto_update_attempt_tick.compare_exchange_strong(prev_tick, now_tick)) return;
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

void ExecuteLogoutAsync(bool from_ui) {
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
            PostTrayBalloonFromAnyThread(
                L"BistuLink · 注销下线",
                Utf8ToWide(ar.ok ? "已注销校园网并暂停后台自动重连。" : ar.message),
                ar.ok ? NIIF_INFO : NIIF_WARNING);
        }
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
    ExecuteLogoutAsync(from_ui);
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
        // 异步投递到主消息循环再弹原生确认，避免在 WebView2 回调内启动模态泵导致重入销毁
        if (g_hHiddenWnd && IsWindow(g_hHiddenWnd)) {
            PostMessageW(g_hHiddenWnd, WM_APP_CONFIRM_LOGOUT, 1, 0);
        }
        return;
    }

    if (type == "trustPortal") {
        if (GetJsonVal(kv, "confirmed") != "true") {
            PostJsonToUiThread("{\"type\":\"trustResult\",\"ok\":false,\"message\":\"请先点击「确定信任」完成二次确认。\"}");
            return;
        }
        std::string host = GetJsonVal(kv, "host", "");
        RuntimeSnapshot snap = GetCurrentSnapshot();
        auto to_low = [](std::string s) {
            for (char& c : s) {
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            }
            return s;
        };
        std::string norm_req = to_low(host);
        std::string norm_cur = to_low(snap.untrusted_portal_host);
        if (!IsSafePortalHostName(norm_req) || norm_cur.empty() || norm_req != norm_cur || snap.untrusted_portal_url.empty()) {
            PostJsonToUiThread("{\"type\":\"trustResult\",\"ok\":false,\"message\":\"当前没有匹配的待信任门户主机，已拒绝操作。\"}");
            return;
        }
        Config next_cfg;
        {
            std::lock_guard<std::mutex> lk(g_cfg_mutex);
            if (std::find(g_cfg.trusted_portal_hosts.begin(), g_cfg.trusted_portal_hosts.end(), norm_cur) ==
                g_cfg.trusted_portal_hosts.end()) {
                g_cfg.trusted_portal_hosts.push_back(norm_cur);
            }
            next_cfg = g_cfg;
        }
        std::string err;
        if (SaveConfig(next_cfg, err)) {
            WriteLog("用户经界面原地二次确认将门户主机 " + norm_cur + " 加入可信白名单。");
            UpdateDaemonConfig(next_cfg, true);
            RequestDaemonCheckNow(true);
            PushStateToWebView();
            PostJsonToUiThread("{\"type\":\"trustResult\",\"ok\":true,\"message\":\"已信任 " + JsonEscape(norm_cur) + "，正在重新连接…\"}");
        } else {
            PostJsonToUiThread("{\"type\":\"trustResult\",\"ok\":false,\"message\":\"" + JsonEscape(err) + "\"}");
        }
        return;
    }

    if (type == "clearTrustedPortals") {
        if (GetJsonVal(kv, "confirmed") != "true") {
            PostJsonToUiThread("{\"type\":\"trustResult\",\"ok\":false,\"message\":\"请先点击「确定清空」完成二次确认。\"}");
            return;
        }
        Config next_cfg;
        bool had_any = false;
        {
            std::lock_guard<std::mutex> lk(g_cfg_mutex);
            had_any = !g_cfg.trusted_portal_hosts.empty();
            g_cfg.trusted_portal_hosts.clear();
            next_cfg = g_cfg;
        }
        if (!had_any) {
            PostJsonToUiThread("{\"type\":\"trustResult\",\"ok\":true,\"message\":\"当前没有自定义信任门户记录。\"}");
            return;
        }
        std::string err;
        if (SaveConfig(next_cfg, err)) {
            WriteLog("用户已清空全部自定义可信门户白名单。");
            UpdateDaemonConfig(next_cfg, false);
            PushStateToWebView();
            PostJsonToUiThread("{\"type\":\"trustResult\",\"ok\":true,\"message\":\"已清空自定义信任门户白名单。\"}");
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

    if (type == "dismissWhatsNew") {
        g_show_whats_new = false;
        return;
    }

    if (type == "openUpdateUrl") {
        std::string url = GetJsonVal(kv, "url", "");
        if (IsOfficialReleaseUrl(url)) {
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
            HANDLE lock_handle = INVALID_HANDLE_VALUE;
            UpdateApplyResult ar = DownloadVerifyAndPrepareUpdate(m, staged_path, [](int pct, const std::string& stage) {
                std::string pmsg = "{\"type\":\"updateProgress\",\"percent\":" + std::to_string(pct) +
                                   ",\"stage\":\"" + JsonEscape(stage) + "\"}";
                PostJsonToUiThread(pmsg);
            }, &lock_handle);
            if (!ar.ok) {
                if (lock_handle != INVALID_HANDLE_VALUE) CloseHandle(lock_handle);
                g_update_busy.store(false);
                std::string resp = std::string("{\"type\":\"updateResult\",\"ok\":false,\"needManual\":") +
                                   (ar.need_manual_download ? "true" : "false") +
                                   ",\"releaseUrl\":\"" + JsonEscape(ar.release_url) + "\"" +
                                   ",\"message\":\"" + JsonEscape(ar.message) + "\"}";
                PostJsonToUiThread(resp);
                return;
            }
            PostJsonToUiThread("{\"type\":\"updateProgress\",\"percent\":100,\"stage\":\"校验通过，正在重启…\"}");
            auto* heap_payload = new FinishUpdatePayload{staged_path, lock_handle};
            if (!PostMessageW(g_hHiddenWnd, WM_APP_FINISH_UPDATE, 0, reinterpret_cast<LPARAM>(heap_payload))) {
                if (heap_payload->lock_handle != INVALID_HANDLE_VALUE) CloseHandle(heap_payload->lock_handle);
                delete heap_payload;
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

void TrimProcessMemoryAfterWebViewClose() {
    CoFreeUnusedLibrariesEx(0, 0);
    HeapCompact(GetProcessHeap(), 0);
    SetProcessWorkingSetSize(GetCurrentProcess(), static_cast<SIZE_T>(-1), static_cast<SIZE_T>(-1));
}

void CloseSettingsWindowAndReleaseWebView() {
    g_show_whats_new = false;
    bool had_ui = (g_webview != nullptr) || (g_hSettingsWnd != nullptr);
    if (g_webview) {
        g_webview->Destroy();
        g_webview.reset();
    }
    if (g_hSettingsWnd && IsWindow(g_hSettingsWnd)) {
        DestroyWindow(g_hSettingsWnd);
        g_hSettingsWnd = nullptr;
    }
    if (had_ui) {
        TrimProcessMemoryAfterWebViewClose();
        // 1.5s 后再做一次收尾回收，等 WebView2 COM 异步释放彻底落地
        if (g_hHiddenWnd && IsWindow(g_hHiddenWnd)) {
            SetTimer(g_hHiddenWnd, IDT_TRIM_MEM, 1500, nullptr);
        }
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
    if (g_hHiddenWnd && IsWindow(g_hHiddenWnd)) {
        KillTimer(g_hHiddenWnd, IDT_TRIM_MEM);
    }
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

// ---------------------------------------------------------------------
// 纯 Win32 原生双缓冲 GDI 极简 Geist 托盘右键浮窗（含原地隐藏/注销确认）
// 零 WebView2 内存开销、0ms 秒出、Win11 硬件圆角 + 深浅色自适应
// ---------------------------------------------------------------------
enum class TrayPopupMode { Menu, ConfirmHide, ConfirmLogout };

struct TrayPopupHit {
    int id = 0;
    RECT rc{};
};

struct TrayPopupState {
    TrayPopupMode mode = TrayPopupMode::Menu;
    int hover_id = 0;
    bool tracking_leave = false;
    bool auto_start = false;
    RuntimeSnapshot snap;
    int anchor_x = 0;
    int anchor_bottom = 0;
    RECT work_area{};
    UINT dpi = 96;
    std::vector<TrayPopupHit> hits;
};

TrayPopupState g_tp;

constexpr int TP_HEAD       = 101;
constexpr int TP_OPEN       = 102;
constexpr int TP_CHECK      = 103;
constexpr int TP_AUTOSTART  = 104;
constexpr int TP_LOGOUT     = 105;
constexpr int TP_HIDE       = 106;
constexpr int TP_EXIT       = 107;
constexpr int TP_CF_BACK    = 201;
constexpr int TP_CF_CONFIRM = 202;

int TpScale(int px) {
    return MulDiv(px, static_cast<int>(g_tp.dpi), 96);
}

void CloseTrayPopup(bool restore_tip = true) {
    HWND old_pop = g_hTrayPopupWnd;
    g_hTrayPopupWnd = nullptr;
    if (old_pop && IsWindow(old_pop)) {
        DestroyWindow(old_pop);
    }
    if (restore_tip && g_tray_added && !g_tray_hidden) {
        UpdateTrayIconAndTip(GetCurrentSnapshot());
    }
}

void ApplyTrayPopupDwm(HWND hwnd, bool dark) {
    BOOL d = dark ? TRUE : FALSE;
    DwmSetWindowAttribute(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &d, sizeof(d));
    DWORD corner = 2; /* DWMWCP_ROUND */
    DwmSetWindowAttribute(hwnd, 33 /* DWMWA_WINDOW_CORNER_PREFERENCE */, &corner, sizeof(corner));
    COLORREF border = dark ? RGB(42, 42, 42) : RGB(220, 220, 220);
    DwmSetWindowAttribute(hwnd, 34 /* DWMWA_BORDER_COLOR */, &border, sizeof(border));
}

void ComputeTrayPopupLayoutAndResize(HWND hwnd) {
    g_tp.hits.clear();
    const int w = TpScale(220);
    const int pad = TpScale(6);
    int h = 0;

    if (g_tp.mode == TrayPopupMode::Menu) {
        int y = pad;
        const int head_h = TpScale(44);
        g_tp.hits.push_back({TP_HEAD, {pad, y, w - pad, y + head_h}});
        y += head_h + TpScale(9);

        const int row_h = TpScale(30);
        g_tp.hits.push_back({TP_OPEN, {pad, y, w - pad, y + row_h}}); y += row_h + TpScale(2);
        g_tp.hits.push_back({TP_CHECK, {pad, y, w - pad, y + row_h}}); y += row_h + TpScale(2);
        g_tp.hits.push_back({TP_AUTOSTART, {pad, y, w - pad, y + row_h}}); y += row_h + TpScale(9);

        g_tp.hits.push_back({TP_LOGOUT, {pad, y, w - pad, y + row_h}}); y += row_h + TpScale(2);
        g_tp.hits.push_back({TP_HIDE, {pad, y, w - pad, y + row_h}}); y += row_h + TpScale(2);
        g_tp.hits.push_back({TP_EXIT, {pad, y, w - pad, y + row_h}}); y += row_h;
        h = y + pad;
    } else {
        h = TpScale(128);
        const int m = TpScale(14);
        const int btn_h = TpScale(28);
        const int btn_y = h - m - btn_h;
        const int ok_w = TpScale(74);
        const int back_w = TpScale(54);
        const int gap = TpScale(6);
        int ok_x = w - m - ok_w;
        int back_x = ok_x - gap - back_w;
        g_tp.hits.push_back({TP_CF_BACK, {back_x, btn_y, back_x + back_w, btn_y + btn_h}});
        g_tp.hits.push_back({TP_CF_CONFIRM, {ok_x, btn_y, ok_x + ok_w, btn_y + btn_h}});
    }

    const int margin = TpScale(8);
    int x = g_tp.anchor_x - w / 2;
    if (x + w > g_tp.work_area.right - margin) x = g_tp.work_area.right - margin - w;
    if (x < g_tp.work_area.left + margin) x = g_tp.work_area.left + margin;
    int y = g_tp.anchor_bottom - h;
    if (y < g_tp.work_area.top + margin) y = g_tp.work_area.top + margin;

    SetWindowPos(hwnd, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE);
}

void FillRoundRectGdi(HDC hdc, const RECT& r, int radius, COLORREF fill, COLORREF stroke, bool has_stroke) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = has_stroke ? CreatePen(PS_SOLID, 1, stroke) : static_cast<HPEN>(GetStockObject(NULL_PEN));
    HGDIOBJ old_br = SelectObject(hdc, br);
    HGDIOBJ old_pen = SelectObject(hdc, pen);
    int extra = has_stroke ? 0 : 1;
    RoundRect(hdc, r.left, r.top, r.right + extra, r.bottom + extra, radius, radius);
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(br);
    if (has_stroke) DeleteObject(pen);
}

void PaintTrayPopup(HWND hwnd, HDC hdc) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) return;

    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
    HGDIOBJ old_bmp = SelectObject(mem, bmp);

    const bool dark = g_dark_mode;
    const COLORREF col_bg        = dark ? RGB(22, 22, 22)    : RGB(255, 255, 255);
    const COLORREF col_ink       = dark ? RGB(237, 237, 237) : RGB(23, 23, 23);
    const COLORREF col_muted     = dark ? RGB(153, 153, 153) : RGB(102, 102, 102);
    const COLORREF col_faint     = dark ? RGB(112, 112, 112) : RGB(143, 143, 143);
    const COLORREF col_line      = dark ? RGB(38, 38, 38)    : RGB(235, 235, 235);
    const COLORREF col_hover     = dark ? RGB(36, 36, 36)    : RGB(242, 242, 242);
    const COLORREF col_danger_bg = dark ? RGB(54, 24, 26)    : RGB(253, 236, 237);
    const COLORREF col_danger_fg = dark ? RGB(255, 107, 111) : RGB(199, 44, 50);
    const COLORREF col_btn_bg    = dark ? RGB(237, 237, 237) : RGB(23, 23, 23);
    const COLORREF col_btn_hv    = dark ? RGB(212, 212, 212) : RGB(51, 51, 51);
    const COLORREF col_btn_fg    = dark ? RGB(10, 10, 10)    : RGB(255, 255, 255);
    const COLORREF col_ghost_bd  = dark ? RGB(56, 56, 56)    : RGB(218, 218, 218);
    const COLORREF col_sw_off    = dark ? RGB(48, 48, 48)    : RGB(226, 226, 226);

    HBRUSH bg_br = CreateSolidBrush(col_bg);
    FillRect(mem, &rc, bg_br);
    DeleteObject(bg_br);

    HFONT f_semi = CreateFontW(-TpScale(12), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
    HFONT f_reg  = CreateFontW(-TpScale(12), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
    HFONT f_sub  = CreateFontW(-TpScale(11), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");
    HFONT f_mono = CreateFontW(-TpScale(11), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    SetBkMode(mem, TRANSPARENT);
    const int rad = TpScale(6);

    auto draw_sep = [&](int y) {
        HPEN pen = CreatePen(PS_SOLID, 1, col_line);
        HGDIOBJ op = SelectObject(mem, pen);
        MoveToEx(mem, TpScale(8), y, nullptr);
        LineTo(mem, w - TpScale(8), y);
        SelectObject(mem, op);
        DeleteObject(pen);
    };

    if (g_tp.mode == TrayPopupMode::Menu) {
        for (const auto& hit : g_tp.hits) {
            bool hovered = (g_tp.hover_id == hit.id);
            if (hovered) {
                FillRoundRectGdi(mem, hit.rc, rad,
                                 hit.id == TP_EXIT ? col_danger_bg : col_hover,
                                 0, false);
            }

            if (hit.id == TP_HEAD) {
                COLORREF dot_col = RGB(229, 72, 77);
                if (g_tp.snap.state == ConnState::Online) dot_col = RGB(0, 166, 86);
                else if (g_tp.snap.state == ConnState::Reconnecting) dot_col = RGB(217, 119, 6);

                int d = TpScale(7);
                int dx = hit.rc.left + TpScale(10);
                int dy = hit.rc.top + TpScale(10);
                HBRUSH dbr = CreateSolidBrush(dot_col);
                HGDIOBJ ob = SelectObject(mem, dbr);
                HGDIOBJ op = SelectObject(mem, GetStockObject(NULL_PEN));
                Ellipse(mem, dx, dy, dx + d + 1, dy + d + 1);
                SelectObject(mem, ob);
                SelectObject(mem, op);
                DeleteObject(dbr);

                std::wstring st_txt = Utf8ToWide(g_tp.snap.state_text.empty() ? "检测中" : g_tp.snap.state_text);
                RECT r_st = {dx + d + TpScale(7), hit.rc.top + TpScale(5), hit.rc.right - TpScale(76), hit.rc.top + TpScale(23)};
                HGDIOBJ of = SelectObject(mem, f_semi);
                SetTextColor(mem, col_ink);
                DrawTextW(mem, st_txt.c_str(), -1, &r_st, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

                std::string net_tag = g_tp.snap.net.has_valid_ip
                    ? (!g_tp.snap.net.ssid.empty() ? g_tp.snap.net.ssid : g_tp.snap.net.adapter_name)
                    : "--";
                std::wstring wnet = Utf8ToWide(net_tag);
                RECT r_net = {hit.rc.right - TpScale(84), hit.rc.top + TpScale(5), hit.rc.right - TpScale(10), hit.rc.top + TpScale(23)};
                SelectObject(mem, f_sub);
                SetTextColor(mem, col_muted);
                DrawTextW(mem, wnet.c_str(), -1, &r_net, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

                std::wstring wip = Utf8ToWide(g_tp.snap.net.has_valid_ip ? g_tp.snap.net.ip : "等待物理网卡…");
                RECT r_ip = {dx + d + TpScale(7), hit.rc.top + TpScale(23), hit.rc.right - TpScale(10), hit.rc.bottom - TpScale(3)};
                SelectObject(mem, f_mono);
                SetTextColor(mem, col_faint);
                DrawTextW(mem, wip.c_str(), -1, &r_ip, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                SelectObject(mem, of);

                draw_sep(hit.rc.bottom + TpScale(4));
            } else {
                const wchar_t* label = L"";
                bool bold = false;
                bool has_chevron = false;
                bool is_switch = false;
                if (hit.id == TP_OPEN) { label = L"打开设置"; bold = true; }
                else if (hit.id == TP_CHECK) { label = L"立即检测"; }
                else if (hit.id == TP_AUTOSTART) { label = L"开机自启"; is_switch = true; }
                else if (hit.id == TP_LOGOUT) { label = L"注销下线"; has_chevron = true; }
                else if (hit.id == TP_HIDE) { label = L"隐藏托盘"; has_chevron = true; }
                else if (hit.id == TP_EXIT) { label = L"退出"; }

                RECT r_txt = {hit.rc.left + TpScale(10), hit.rc.top, hit.rc.right - TpScale(36), hit.rc.bottom};
                HGDIOBJ of = SelectObject(mem, bold ? f_semi : f_reg);
                SetTextColor(mem, (hit.id == TP_EXIT && hovered) ? col_danger_fg : col_ink);
                DrawTextW(mem, label, -1, &r_txt, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                if (has_chevron) {
                    RECT r_ch = {hit.rc.right - TpScale(24), hit.rc.top, hit.rc.right - TpScale(10), hit.rc.bottom};
                    SelectObject(mem, f_sub);
                    SetTextColor(mem, col_faint);
                    DrawTextW(mem, L"›", -1, &r_ch, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
                } else if (is_switch) {
                    int sw_w = TpScale(26);
                    int sw_h = TpScale(15);
                    int sx = hit.rc.right - TpScale(10) - sw_w;
                    int sy = hit.rc.top + ((hit.rc.bottom - hit.rc.top) - sw_h) / 2;
                    RECT r_sw = {sx, sy, sx + sw_w, sy + sw_h};
                    FillRoundRectGdi(mem, r_sw, sw_h, g_tp.auto_start ? col_btn_bg : col_sw_off, 0, false);

                    int k = TpScale(11);
                    int kp = TpScale(2);
                    int kx = g_tp.auto_start ? (sx + sw_w - kp - k) : (sx + kp);
                    int ky = sy + kp;
                    COLORREF kcol = g_tp.auto_start ? col_btn_fg : (dark ? RGB(160, 160, 160) : RGB(255, 255, 255));
                    HBRUSH kbr = CreateSolidBrush(kcol);
                    HGDIOBJ ob = SelectObject(mem, kbr);
                    HGDIOBJ op = SelectObject(mem, GetStockObject(NULL_PEN));
                    Ellipse(mem, kx, ky, kx + k + 1, ky + k + 1);
                    SelectObject(mem, ob);
                    SelectObject(mem, op);
                    DeleteObject(kbr);
                }
                SelectObject(mem, of);

                if (hit.id == TP_AUTOSTART) {
                    draw_sep(hit.rc.bottom + TpScale(4));
                }
            }
        }
    } else {
        const bool is_hide = (g_tp.mode == TrayPopupMode::ConfirmHide);
        const wchar_t* title = is_hide ? L"隐藏托盘图标" : L"注销校园网下线";
        const wchar_t* desc  = is_hide
            ? L"后台将继续守护校园网，再次双击 BistuLink.exe 可唤回。"
            : L"将断开当前设备外网并暂停自动重连，适用于切换账号。";
        const wchar_t* ok_txt = is_hide ? L"确认隐藏" : L"确认注销";

        const int m = TpScale(14);
        RECT r_t = {m, TpScale(13), w - m, TpScale(33)};
        HGDIOBJ of = SelectObject(mem, f_semi);
        SetTextColor(mem, col_ink);
        DrawTextW(mem, title, -1, &r_t, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        RECT r_d = {m, TpScale(38), w - m, TpScale(80)};
        SelectObject(mem, f_sub);
        SetTextColor(mem, col_muted);
        DrawTextW(mem, desc, -1, &r_d, DT_LEFT | DT_TOP | DT_WORDBREAK);

        for (const auto& hit : g_tp.hits) {
            bool hovered = (g_tp.hover_id == hit.id);
            if (hit.id == TP_CF_BACK) {
                FillRoundRectGdi(mem, hit.rc, TpScale(6), hovered ? col_hover : col_bg, col_ghost_bd, true);
                SelectObject(mem, f_sub);
                SetTextColor(mem, col_ink);
                RECT rt = hit.rc;
                DrawTextW(mem, L"返回", -1, &rt, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            } else if (hit.id == TP_CF_CONFIRM) {
                FillRoundRectGdi(mem, hit.rc, TpScale(6), hovered ? col_btn_hv : col_btn_bg, 0, false);
                SelectObject(mem, f_semi);
                SetTextColor(mem, col_btn_fg);
                RECT rt = hit.rc;
                DrawTextW(mem, ok_txt, -1, &rt, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            }
        }
        SelectObject(mem, of);
    }

    DeleteObject(f_semi);
    DeleteObject(f_reg);
    DeleteObject(f_sub);
    DeleteObject(f_mono);

    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem);
}

int HitTestTrayPopup(int x, int y) {
    POINT pt{x, y};
    for (const auto& hit : g_tp.hits) {
        if (PtInRect(&hit.rc, pt)) return hit.id;
    }
    return 0;
}

void HandleTrayPopupClick(HWND hwnd, int id) {
    if (id == 0) return;
    switch (id) {
        case TP_HEAD:
        case TP_OPEN:
            CloseTrayPopup();
            OpenOrFocusSettingsWindow();
            break;
        case TP_CHECK:
            CloseTrayPopup();
            RequestDaemonCheckNow(false);
            break;
        case TP_AUTOSTART: {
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
            g_tp.auto_start = next;
            PushStateToWebView();
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        }
        case TP_LOGOUT:
            g_tp.mode = TrayPopupMode::ConfirmLogout;
            g_tp.hover_id = 0;
            ComputeTrayPopupLayoutAndResize(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case TP_HIDE:
            g_tp.mode = TrayPopupMode::ConfirmHide;
            g_tp.hover_id = 0;
            ComputeTrayPopupLayoutAndResize(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case TP_EXIT:
            CloseTrayPopup();
            CloseSettingsWindowAndReleaseWebView();
            PostQuitMessage(0);
            break;
        case TP_CF_BACK:
            g_tp.mode = TrayPopupMode::Menu;
            g_tp.hover_id = 0;
            ComputeTrayPopupLayoutAndResize(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case TP_CF_CONFIRM: {
            TrayPopupMode confirmed = g_tp.mode;
            CloseTrayPopup();
            if (confirmed == TrayPopupMode::ConfirmHide) {
                ExecuteHideTrayIcon();
            } else if (confirmed == TrayPopupMode::ConfirmLogout) {
                ExecuteLogoutAsync(false);
            }
            break;
        }
        default:
            break;
    }
}

LRESULT CALLBACK TrayPopupWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            PaintTrayPopup(hwnd, hdc);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_SETCURSOR:
            if (LOWORD(lp) == HTCLIENT) {
                SetCursor(LoadCursorW(nullptr, g_tp.hover_id != 0 ? IDC_HAND : IDC_ARROW));
                return TRUE;
            }
            break;
        case WM_MOUSEMOVE: {
            if (!g_tp.tracking_leave) {
                TRACKMOUSEEVENT tme{};
                tme.cbSize = sizeof(tme);
                tme.dwFlags = TME_LEAVE;
                tme.hwndTrack = hwnd;
                TrackMouseEvent(&tme);
                g_tp.tracking_leave = true;
            }
            int x = static_cast<short>(LOWORD(lp));
            int y = static_cast<short>(HIWORD(lp));
            int next = HitTestTrayPopup(x, y);
            if (next != g_tp.hover_id) {
                g_tp.hover_id = next;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_MOUSELEAVE:
            g_tp.tracking_leave = false;
            if (g_tp.hover_id != 0) {
                g_tp.hover_id = 0;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_LBUTTONUP: {
            int x = static_cast<short>(LOWORD(lp));
            int y = static_cast<short>(HIWORD(lp));
            HandleTrayPopupClick(hwnd, HitTestTrayPopup(x, y));
            return 0;
        }
        case WM_KEYDOWN:
            if (wp == VK_ESCAPE) {
                if (g_tp.mode != TrayPopupMode::Menu) {
                    HandleTrayPopupClick(hwnd, TP_CF_BACK);
                } else {
                    CloseTrayPopup();
                }
                return 0;
            }
            if (wp == VK_RETURN && g_tp.mode != TrayPopupMode::Menu) {
                HandleTrayPopupClick(hwnd, TP_CF_CONFIRM);
                return 0;
            }
            break;
        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE) {
                CloseTrayPopup();
            }
            return 0;
        case WM_DESTROY:
            g_hTrayPopupWnd = nullptr;
            g_tp.tracking_leave = false;
            g_tp.hover_id = 0;
            return 0;
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void ShowTrayContextMenu() {
    CloseTrayPopup(false);
    SuppressTrayTooltipWhilePopupOpen();

    POINT pt{};
    GetCursorPos(&pt);
    HMONITOR hMon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    RECT wa{};
    if (GetMonitorInfoW(hMon, &mi)) wa = mi.rcWork;
    else SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);

    g_tp = TrayPopupState{};
    g_tp.mode = TrayPopupMode::Menu;
    g_tp.snap = GetCurrentSnapshot();
    g_tp.auto_start = IsAutoStartEnabled();
    g_tp.dpi = GetDpiForMonitorSafe(hMon);
    g_tp.work_area = wa;
    g_tp.anchor_x = pt.x;
    g_tp.anchor_bottom = std::min<int>(pt.y, wa.bottom - TpScale(8));

    g_hTrayPopupWnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        kTrayPopupClass,
        L"BistuLinkTrayMenu",
        WS_POPUP,
        0, 0, 10, 10,
        g_hHiddenWnd, nullptr, g_hInst, nullptr);
    if (!g_hTrayPopupWnd) return;

    ApplyTrayPopupDwm(g_hTrayPopupWnd, g_dark_mode);
    ComputeTrayPopupLayoutAndResize(g_hTrayPopupWnd);
    ShowWindow(g_hTrayPopupWnd, SW_SHOWNORMAL);
    SetForegroundWindow(g_hTrayPopupWnd);
    UpdateWindow(g_hTrayPopupWnd);
}

void PaintSplashBackdrop(HWND hwnd, HDC hdc, bool dark) {
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) return;

    UINT dpi = GetDpiForWindow(hwnd);
    if (dpi < 96) dpi = 96;
    auto sc = [&](int px) { return MulDiv(px, static_cast<int>(dpi), 96); };

    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
    HGDIOBJ old_bmp = SelectObject(mem, bmp);

    COLORREF bg_col   = dark ? RGB(10, 10, 10)    : RGB(250, 250, 250);
    COLORREF grid_col = dark ? RGB(22, 22, 22)    : RGB(240, 240, 240);
    COLORREF fg_col   = dark ? RGB(237, 237, 237) : RGB(23, 23, 23);
    COLORREF sub_col  = dark ? RGB(115, 115, 115) : RGB(143, 143, 143);

    HBRUSH bg_br = CreateSolidBrush(bg_col);
    FillRect(mem, &rc, bg_br);
    DeleteObject(bg_br);

    // 24px Geist 细纹网格
    int step = std::max(12, sc(24));
    HPEN grid_pen = CreatePen(PS_SOLID, 1, grid_col);
    HGDIOBJ old_pen = SelectObject(mem, grid_pen);
    for (int x = step; x < w; x += step) {
        MoveToEx(mem, x, 0, nullptr);
        LineTo(mem, x, h);
    }
    for (int y = step; y < h; y += step) {
        MoveToEx(mem, 0, y, nullptr);
        LineTo(mem, w, y);
    }
    SelectObject(mem, old_pen);
    DeleteObject(grid_pen);

    // 抗锯齿 SDF 居中圆角方块 + 极简空心三角 Logo（与 Geist 品牌一致，零锯齿）
    int bs = sc(48);
    int bx = (w - bs) / 2;
    int by = (h / 2) - sc(46);

    BITMAPV5HEADER bi{};
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = bs;
    bi.bV5Height = -bs;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask   = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask  = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;

    void* bits = nullptr;
    HBITMAP hBadge = CreateDIBSection(mem, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS, &bits, nullptr, 0);
    if (hBadge && bits) {
        auto* px = static_cast<unsigned int*>(bits);
        const double cx = (bs - 1) * 0.5;
        const double cy = (bs - 1) * 0.5;
        const double half = bs * 0.46;
        const double rad = bs * 0.22;
        const int bg_r = GetRValue(bg_col), bg_g = GetGValue(bg_col), bg_b = GetBValue(bg_col);
        const int bd_v = dark ? 237 : 23;
        const int tr_v = dark ? 10 : 255;

        for (int y = 0; y < bs; ++y) {
            for (int x = 0; x < bs; ++x) {
                double rx = std::abs(x - cx) - (half - rad);
                double ry = std::abs(y - cy) - (half - rad);
                double d = std::hypot(std::max(rx, 0.0), std::max(ry, 0.0)) + std::min(std::max(rx, ry), 0.0) - rad;
                double a = std::clamp(0.75 - d, 0.0, 1.0);

                // 三角形归一化坐标
                double tx = (x - cx) / (bs * 0.25);
                double ty = (y - (cy + bs * 0.025)) / (bs * 0.25);
                bool in_outer = (ty <= 0.68 && ty >= -0.86 && std::abs(tx) <= (ty + 0.86) * 0.60);
                bool in_inner = (ty <= 0.44 && ty >= -0.42 && std::abs(tx) <= (ty + 0.42) * 0.60);
                int fg_v = (in_outer && !in_inner) ? tr_v : bd_v;

                int r = static_cast<int>(fg_v * a + bg_r * (1.0 - a));
                int g = static_cast<int>(fg_v * a + bg_g * (1.0 - a));
                int b = static_cast<int>(fg_v * a + bg_b * (1.0 - a));
                px[y * bs + x] = (0xFFu << 24) | (static_cast<unsigned int>(r) << 16) |
                                 (static_cast<unsigned int>(g) << 8) | static_cast<unsigned int>(b);
            }
        }
        HDC bdc = CreateCompatibleDC(mem);
        HGDIOBJ old_b = SelectObject(bdc, hBadge);
        BitBlt(mem, bx, by, bs, bs, bdc, 0, 0, SRCCOPY);
        SelectObject(bdc, old_b);
        DeleteDC(bdc);
        DeleteObject(hBadge);
    }

    SetBkMode(mem, TRANSPARENT);
    HFONT f_title = CreateFontW(-sc(15), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    HFONT f_sub = CreateFontW(-sc(12), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Microsoft YaHei UI");

    HGDIOBJ old_f = SelectObject(mem, f_title);
    SetTextColor(mem, fg_col);
    RECT rt{0, by + bs + sc(12), w, by + bs + sc(34)};
    DrawTextW(mem, L"BistuLink", -1, &rt, DT_CENTER | DT_SINGLELINE | DT_VCENTER);

    SelectObject(mem, f_sub);
    SetTextColor(mem, sub_col);
    RECT rs{0, by + bs + sc(35), w, by + bs + sc(55)};
    DrawTextW(mem, L"正在载入界面…", -1, &rs, DT_CENTER | DT_SINGLELINE | DT_VCENTER);

    SelectObject(mem, old_f);
    DeleteObject(f_title);
    DeleteObject(f_sub);

    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem);
}

LRESULT CALLBACK SettingsWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            PaintSplashBackdrop(hwnd, hdc, g_dark_mode);
            EndPaint(hwnd, &ps);
            return 0;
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
                Config cfg_copy;
                {
                    std::lock_guard<std::mutex> lk(g_cfg_mutex);
                    g_cfg.hide_tray_icon = false;
                    cfg_copy = g_cfg;
                }
                std::string save_err;
                SaveConfig(cfg_copy, save_err);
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
            auto* payload = reinterpret_cast<FinishUpdatePayload*>(lp);
            if (!payload) return 0;
            std::wstring staged_path = payload->staged_path;
            HANDLE lock_handle = payload->lock_handle;
            delete payload;

            bool daemon_clean = StopDaemon();
            CloseSettingsWindowAndReleaseWebView();
            if (!daemon_clean) {
                if (lock_handle != INVALID_HANDLE_VALUE) CloseHandle(lock_handle);
                DeleteFileW(staged_path.c_str());
                MessageBoxW(nullptr,
                            L"后台网络任务未能及时结束，为安全已中止本次原地替换，请重新打开软件后再试。",
                            L"BistuLink · 更新已中止", MB_ICONWARNING | MB_OK);
                ExitProcess(0);
            }
            if (g_hMutex) {
                ReleaseMutex(g_hMutex);
                CloseHandle(g_hMutex);
                g_hMutex = nullptr;
            }

            std::string swap_err;
            if (SwapAndLaunchUpdatedExe(staged_path, GetExePath(), swap_err, &lock_handle)) {
                PostQuitMessage(0);
            } else {
                if (lock_handle != INVALID_HANDLE_VALUE) CloseHandle(lock_handle);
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
        case WM_APP_SHOW_BALLOON: {
            auto* p = reinterpret_cast<BalloonPayload*>(lp);
            if (p) {
                ShowTrayBalloon(p->title.c_str(), p->body.c_str(), p->flags);
                delete p;
            }
            return 0;
        }
        case WM_APP_CONFIRM_LOGOUT: {
            TriggerManualLogout(wp != 0);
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
        case WM_TIMER:
            if (wp == IDT_TRIM_MEM) {
                KillTimer(hwnd, IDT_TRIM_MEM);
                if (!g_hSettingsWnd && !g_webview) {
                    TrimProcessMemoryAfterWebViewClose();
                }
            }
            return 0;
        case WM_ENDSESSION:
            if (wp == FALSE) return 0;
            CloseTrayPopup();
            CloseSettingsWindowAndReleaseWebView();
            PostQuitMessage(0);
            return 0;
        case WM_CLOSE:
            CloseTrayPopup();
            CloseSettingsWindowAndReleaseWebView();
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    // 尽早锁定默认 DLL 搜索路径仅限 System32，防“下载目录”等场景下的同目录 DLL 预加载劫持
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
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
    if (cleanup_old) g_show_whats_new = true;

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

    WNDCLASSEXW wc_pop{};
    wc_pop.cbSize = sizeof(wc_pop);
    wc_pop.style = CS_DROPSHADOW;
    wc_pop.lpfnWndProc = TrayPopupWndProc;
    wc_pop.hInstance = hInst;
    wc_pop.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc_pop.lpszClassName = kTrayPopupClass;
    RegisterClassExW(&wc_pop);

    g_wm_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");

    // 不可见顶层窗口：可接收 TaskbarCreated 广播、WM_POWERBROADCAST 休眠唤醒与 WM_SETTINGCHANGE
    g_hHiddenWnd = CreateWindowExW(0, kHiddenClass, L"BistuLinkTray", WS_POPUP, 0, 0, 0, 0, nullptr, nullptr, hInst, nullptr);

    {
        std::lock_guard<std::mutex> lk(g_cfg_mutex);
        LoadConfig(g_cfg);
        // 仅在静默自启（--minimized）时延续隐藏托盘偏好；用户主动双击启动时自动唤回图标与窗口，防止找不到程序
        if (g_cfg.hide_tray_icon) {
            if (start_minimized) {
                g_tray_hidden = true;
            } else {
                g_cfg.hide_tray_icon = false;
                g_tray_hidden = false;
                std::string save_err;
                SaveConfig(g_cfg, save_err);
            }
        }
    }

    // 若已开自启但 exe 被用户移到新目录（如从下载拖到桌面），启动时自动纠偏注册表路径
    SyncAutoStartPathIfMoved();

    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_hHiddenWnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    g_nid.uCallbackMessage = WM_APP_TRAY;
    g_nid.hIcon = g_icon_warn;
    wcsncpy_s(g_nid.szTip, L"BistuLink · 正在检测网络…", _TRUNCATE);
    EnsureTrayIconAdded();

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

    bool clean_stop = StopDaemon();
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
    if (!clean_stop) {
        // 有残余阻塞线程超时 detach 时直接结束进程，避免 C++ 全局静态析构触发 UAF
        ExitProcess(0);
    }
    WSACleanup();
    CoUninitialize();
    return 0;
}
