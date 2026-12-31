#include "core.h"
#include "resource.h"
#include "webview_host.h"

#include <dwmapi.h>
#include <objbase.h>
#include <shellapi.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace {

using namespace bistulink;

constexpr wchar_t kHiddenClass[]   = L"BistuLinkTrayHiddenClass";
constexpr wchar_t kSettingsClass[] = L"BistuLinkSettingsWindowClass";
constexpr wchar_t kGithubUrl[]     = L"https://github.com/y1092210922-design/BistuLink";

constexpr UINT WM_APP_TRAY          = WM_APP + 1;
constexpr UINT WM_APP_STATE_PUSH    = WM_APP + 2;
constexpr UINT WM_APP_SHOW_SETTINGS = WM_APP + 3;
constexpr UINT WM_APP_POST_JSON     = WM_APP + 4;

UINT g_wm_taskbar_created = 0;

constexpr UINT IDM_STATUS_INFO  = 2001;
constexpr UINT IDM_OPEN_UI      = 2002;
constexpr UINT IDM_CHECK_NOW    = 2003;
constexpr UINT IDM_FORCE_LOGIN  = 2004;
constexpr UINT IDM_AUTO_START   = 2005;
constexpr UINT IDM_EXPORT_DIAG  = 2006;
constexpr UINT IDM_OPEN_DIR     = 2007;
constexpr UINT IDM_HIDE_TRAY    = 2009;
constexpr UINT IDM_EXIT         = 2008;

HINSTANCE g_hInst = nullptr;
HWND g_hHiddenWnd = nullptr;
HWND g_hSettingsWnd = nullptr;
NOTIFYICONDATAW g_nid{};
bool g_tray_added = false;
bool g_tray_hidden = false;

HICON g_icon_online = nullptr;
HICON g_icon_warn = nullptr;
HICON g_icon_offline = nullptr;
HICON g_icon_app = nullptr;

std::unique_ptr<WebViewHost> g_webview;
Config g_cfg;
std::mutex g_cfg_mutex;

// ---------------------------------------------------------------------
// Procedural Anti-Aliased Geist Monochrome Status Icon (Zero .ico file)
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
                // Rounded dark square #171717 with crisp white Geist triangle inside
                double rx = std::abs(x - cx) - 10.0;
                double ry = std::abs(y - cy) - 10.0;
                double d = std::hypot(std::max(rx, 0.0), std::max(ry, 0.0)) + std::min(std::max(rx, ry), 0.0) - 5.0;
                if (d < 0.7) {
                    double alpha = std::clamp(0.7 - d, 0.0, 1.0);
                    int a = static_cast<int>(alpha * 255.0);
                    // Minimal triangle stroke check
                    double tx = (x - cx) / 8.5;
                    double ty = (y - (cy + 1.0)) / 8.5;
                    bool in_outer = (ty <= 0.65 && ty >= -0.85 && std::abs(tx) <= (ty + 0.85) * 0.62);
                    bool in_inner = (ty <= 0.40 && ty >= -0.42 && std::abs(tx) <= (ty + 0.42) * 0.62);
                    int r = (in_outer && !in_inner) ? 255 : 23;
                    int g = (in_outer && !in_inner) ? 255 : 23;
                    int b = (in_outer && !in_inner) ? 255 : 23;
                    px[y * S + x] = (static_cast<unsigned int>(a) << 24) | (r << 16) | (g << 8) | b;
                }
            } else {
                // Clean #171717 circular badge + pure semantic status dot (no gradients)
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
    g_tray_hidden = true;
    if (g_tray_added) {
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        g_tray_added = false;
    }
    WriteLog("用户已隐藏任务栏托盘图标（后台守护继续运行，再次双击 BistuLink.exe 可唤回）。");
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

void PushStateToWebView() {
    if (!g_webview || !g_webview->IsReady()) return;
    Config cfg_copy;
    {
        std::lock_guard<std::mutex> lk(g_cfg_mutex);
        cfg_copy = g_cfg;
    }
    RuntimeSnapshot snap = GetCurrentSnapshot();
    g_webview->PostJson(BuildUiStateJson(cfg_copy, snap));
}

void HandleUiMessage(const std::string& json_utf8) {
    std::vector<std::pair<std::string, std::string>> kv;
    if (!ParseFlatJson(json_utf8, kv)) return;
    std::string type = GetJsonVal(kv, "type");

    if (type == "init") {
        PushStateToWebView();
        return;
    }

    if (type == "checkNow") {
        bool force = (GetJsonVal(kv, "force") == "true");
        RequestDaemonCheckNow(force);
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
        std::thread([url, port]() {
            ProbeResult pr = ProbePortal(url, port > 0 ? port : 801, 80);
            std::string resp = std::string("{\"type\":\"probeResult\",\"ok\":") + (pr.ok ? "true" : "false") +
                               ",\"detectedPort\":" + std::to_string(pr.detected_port) +
                               ",\"message\":\"" + JsonEscape(pr.message) + "\"}";
            PostJsonToUiThread(resp);
        }).detach();
        return;
    }

    if (type == "save") {
        Config next_cfg;
        {
            std::lock_guard<std::mutex> lk(g_cfg_mutex);
            next_cfg = g_cfg;
        }
        next_cfg.preset = GetJsonVal(kv, "preset", "bistu");
        next_cfg.username = GetJsonVal(kv, "username", next_cfg.username);
        std::string new_pwd = GetJsonVal(kv, "password", "");
        if (!new_pwd.empty()) next_cfg.password = new_pwd;
        next_cfg.service = GetJsonVal(kv, "service", "1");
        next_cfg.suffix = GetJsonVal(kv, "suffix", "");
        next_cfg.portal_url = GetJsonVal(kv, "portalUrl", "http://lan.bistu.edu.cn/");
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
        }

        {
            std::lock_guard<std::mutex> lk(g_cfg_mutex);
            g_cfg = next_cfg;
        }
        UpdateDaemonConfig(next_cfg);

        // 后台线程执行一次直连校验/认证（若已在线直接提示无需重登，绝不断网）
        std::thread([next_cfg]() {
            ActionResult ar = CheckOrConnectOnce(next_cfg, false);
            std::string msg = ar.ok ? ("已保存 · " + ar.message) : ("配置已保存，但" + ar.message);
            std::string resp = std::string("{\"type\":\"saveResult\",\"ok\":") + (ar.ok ? "true" : "false") +
                               ",\"message\":\"" + JsonEscape(msg) + "\"}";
            PostJsonToUiThread(resp);
            RequestDaemonCheckNow(false);
        }).detach();
        return;
    }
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

void OpenOrFocusSettingsWindow() {
    if (g_hSettingsWnd && IsWindow(g_hSettingsWnd)) {
        ShowWindow(g_hSettingsWnd, SW_RESTORE);
        SetForegroundWindow(g_hSettingsWnd);
        PushStateToWebView();
        return;
    }

    // 按当前主屏 DPI 计算舒适窗口尺寸（逻辑 448×668，一屏装下无裁切）
    UINT dpi = GetDpiForSystem();
    auto sc = [&](int px) { return MulDiv(px, static_cast<int>(dpi), 96); };
    int w = sc(456);
    int h = sc(686);

    RECT wa{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int max_h = (wa.bottom - wa.top) - sc(40);
    if (h > max_h) h = max_h;
    int x = wa.left + ((wa.right - wa.left) - w) / 2;
    int y = wa.top + ((wa.bottom - wa.top) - h) / 2;

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_THICKFRAME;
    g_hSettingsWnd = CreateWindowExW(
        0, kSettingsClass, L"BistuLink · 信科连", style,
        x, y, w, h, nullptr, nullptr, g_hInst, nullptr);
    if (!g_hSettingsWnd) return;

    // Win11 纯白标题栏与圆角匹配 #14 Geist 零渐变设计语言
    COLORREF cap = RGB(255, 255, 255);
    COLORREF txt = RGB(23, 23, 23);
    COLORREF bdr = RGB(234, 234, 234);
    DWORD corner = 2; // DWMWCP_ROUND
    DwmSetWindowAttribute(g_hSettingsWnd, 35, &cap, sizeof(cap));
    DwmSetWindowAttribute(g_hSettingsWnd, 36, &txt, sizeof(txt));
    DwmSetWindowAttribute(g_hSettingsWnd, 34, &bdr, sizeof(bdr));
    DwmSetWindowAttribute(g_hSettingsWnd, 33, &corner, sizeof(corner));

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
        [](const std::string& json) { HandleUiMessage(json); },
        [](bool ok, const std::string& err) {
            if (!ok) {
                std::wstring msg = Utf8ToWide(err + "\n\n请安装微软官方 Edge WebView2 运行时，或直接编辑 %AppData%\\BistuLink\\config.json。");
                MessageBoxW(g_hSettingsWnd, msg.c_str(), L"BistuLink 提示", MB_ICONWARNING | MB_OK);
            }
        });
    if (!started) {
        MessageBoxW(g_hSettingsWnd,
                    L"无法启动 WebView2 设置界面，请确认系统已安装 Microsoft Edge WebView2 Runtime。\n后台校园网守护仍在右下角托盘正常运行。",
                    L"BistuLink 提示", MB_ICONWARNING | MB_OK);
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
        case IDM_AUTO_START: {
            bool next = !IsAutoStartEnabled();
            std::string err;
            SetAutoStartEnabled(next, err);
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
            ExportMaskedDiagnosis(cfg_copy, GetCurrentSnapshot(), p);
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
        case WM_SIZE:
            if (g_webview) g_webview->ResizeToParent();
            return 0;
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
            UINT dpi = GetDpiForWindow(hwnd);
            mmi->ptMinTrackSize.x = MulDiv(400, static_cast<int>(dpi), 96);
            mmi->ptMinTrackSize.y = MulDiv(520, static_cast<int>(dpi), 96);
            return 0;
        }
        case WM_CLOSE:
            // 关闭窗口立即彻底销毁 WebView2，恢复 ~3MB 纯原生托盘常驻！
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
        // Explorer 重启或开机任务栏晚就绪时自动重建托盘图标
        g_tray_added = false;
        EnsureTrayIconAdded();
        UpdateTrayIconAndTip(GetCurrentSnapshot());
        return 0;
    }
    switch (msg) {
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

    bool start_minimized = false;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--minimized" || a == L"--tray" || a == L"-minimized") start_minimized = true;
    }
    if (argv) LocalFree(argv);

    // 单实例控制：若已在运行，直接唤醒已有实例的设置窗并退出
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\BistuLinkSingleInstanceMutex");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(hMutex);
        if (!start_minimized) {
            HWND existing = FindWindowW(kHiddenClass, nullptr);
            if (existing) PostMessageW(existing, WM_APP_SHOW_SETTINGS, 0, 0);
        }
        WSACleanup();
        CoUninitialize();
        return 0;
    }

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
    wc_set.hbrBackground = CreateSolidBrush(RGB(250, 250, 250));
    wc_set.hIcon = g_icon_app;
    wc_set.hIconSm = static_cast<HICON>(LoadImageW(hInst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
                                                   GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED));
    wc_set.lpszClassName = kSettingsClass;
    RegisterClassExW(&wc_set);

    g_wm_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");

    // 使用不可见顶层窗口（而非 HWND_MESSAGE），确保能收到 TaskbarCreated 广播重建托盘图标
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

    WriteLog("BistuLink v1.0.4 启动（物理口 IP_UNICAST_IF 直通 + NCSI 302 捕获 + HTTPS 强校验 + Geist 界面）。");

    StartDaemon(g_cfg, [](const RuntimeSnapshot&) {
        if (g_hHiddenWnd && IsWindow(g_hHiddenWnd)) {
            PostMessageW(g_hHiddenWnd, WM_APP_STATE_PUSH, 0, 0);
        }
    });

    // 非静默自启模式，或首次运行尚未配置账号密码时，自动打开设置窗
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
    if (hMutex) {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);
    }
    WSACleanup();
    CoUninitialize();
    return 0;
}
