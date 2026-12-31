#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <functional>
#include <string>
#include <vector>

namespace bistulink {

enum class ConnState {
    Online = 0,
    Reconnecting = 1,
    Offline = 2
};

struct Config {
    std::string preset = "bistu";
    std::string username;
    std::string service = "1";         // "1"=校园用户, "2"=@dx, "3"=@lt, "custom"
    std::string suffix;
    std::string password;              // in-memory plaintext (never written to disk in plain)
    std::string portal_url = "http://lan.bistu.edu.cn/";
    std::string auth_host;
    int port = 801;
    int port_fallback = 80;
    std::string check_https_url_1 = "https://www.aliyun.com/";
    std::string check_https_url_2 = "https://www.baidu.com/";
    std::string check_url_204 = "http://connect.rom.miui.com/generate_204";
    std::string check_url = "http://www.msftconnecttest.com/connecttest.txt";
    std::string check_text = "Microsoft Connect Test";
    int interval_sec = 30;
    int retry_max = 5;
    bool auto_reconnect = true;
    bool auto_start = true;            // synced with HKCU\...\Run
    bool has_saved_config = false;

    std::string EffectiveLoginUser() const;
};

struct NetIdentity {
    bool has_valid_ip = false;
    bool is_campus_segment = false;
    bool is_wifi = false;
    bool is_kernel_best = false;
    unsigned long if_index = 0;
    std::string ip;
    std::string mac;
    std::string adapter_name;
    std::string adapter_desc;
    std::string fingerprint;
};

struct RuntimeSnapshot {
    ConnState state = ConnState::Offline;
    std::string state_text;
    std::string last_action;
    NetIdentity net;
    bool portal_reachable = false;
    bool portal_online = false;
    std::string portal_ip;
    bool auto_start_enabled = false;
};

struct ProbeResult {
    bool ok = false;
    std::string portal_ip;
    int detected_port = 801;
    bool port_open = false;
    bool fallback_open = false;
    std::string mode_hint;
    std::string message;
};

struct ActionResult {
    bool ok = false;
    std::string message;
};

// Path & Lifecycle
void InitCorePaths();
std::wstring GetDataDir();
std::wstring GetLogPath();
std::wstring GetExePath();

// UTF-8 / Wide / JSON helpers
std::wstring Utf8ToWide(const std::string& s);
std::string WideToUtf8(const std::wstring& w);
std::string JsonEscape(const std::string& s);
bool ParseFlatJson(const std::string& text, std::vector<std::pair<std::string, std::string>>& out_pairs);
std::string GetJsonVal(const std::vector<std::pair<std::string, std::string>>& pairs, const std::string& key, const std::string& def = "");

// Logging
void WriteLog(const std::string& msg, const char* level = "INFO");
std::vector<std::string> ReadRecentLogs(size_t max_lines = 12);

// Config & AutoStart (HKCU\...\Run, zero UAC)
bool LoadConfig(Config& cfg);
bool SaveConfig(const Config& cfg, std::string& err_msg);
bool IsAutoStartEnabled();
bool SetAutoStartEnabled(bool enable, std::string& err_msg);

// Network & Campus Auth Engine
NetIdentity GetActiveCampusIdentity();
bool TestOnline(const Config& cfg, int t1_ms = 3500, int t2_ms = 4500, std::string* out_reason = nullptr);
ProbeResult ProbePortal(const std::string& portal_url, int default_port = 801, int fallback_port = 80);
ActionResult CheckOrConnectOnce(const Config& cfg, bool force_login);
ActionResult ExportMaskedDiagnosis(const Config& cfg, const RuntimeSnapshot& snap, std::string& out_report_path);

// Background Kernel-Event Daemon (Zero WMI, Zero Busy-Wait)
using StateCallback = std::function<void(const RuntimeSnapshot&)>;
void StartDaemon(const Config& initial_cfg, StateCallback on_state);
void UpdateDaemonConfig(const Config& cfg);
void RequestDaemonCheckNow(bool force_login);
void StopDaemon();
RuntimeSnapshot GetCurrentSnapshot();

// Build JSON payload for WebView2 UI
std::string BuildUiStateJson(const Config& cfg, const RuntimeSnapshot& snap);

} // namespace bistulink
