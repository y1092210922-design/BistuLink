#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#define BISTULINK_VERSION_STR "1.2.2"
#define BISTULINK_VERSION_WSTR L"1.2.2"

namespace bistulink {

// 析构/覆盖时自动 SecureZeroMemory 清零的内存敏感字符串容器
class SecureString {
public:
    SecureString() = default;
    explicit SecureString(const std::string& s) : data_(s) {}
    explicit SecureString(std::string&& s) : data_(std::move(s)) {}
    SecureString(const SecureString& other) : data_(other.data_) {}
    SecureString(SecureString&& other) noexcept : data_(std::move(other.data_)) {
        other.Clear();
    }
    ~SecureString() { Clear(); }

    SecureString& operator=(const SecureString& other) {
        if (this != &other) {
            Clear();
            data_ = other.data_;
        }
        return *this;
    }

    SecureString& operator=(SecureString&& other) noexcept {
        if (this != &other) {
            Clear();
            data_ = std::move(other.data_);
            other.Clear();
        }
        return *this;
    }

    SecureString& operator=(const std::string& s) {
        Clear();
        data_ = s;
        return *this;
    }

    void Clear() {
        if (!data_.empty()) {
            SecureZeroMemory(&data_[0], data_.size());
            data_.clear();
        }
        data_.shrink_to_fit();
    }

    const std::string& str() const { return data_; }
    const char* c_str() const { return data_.c_str(); }
    bool empty() const { return data_.empty(); }
    size_t size() const { return data_.size(); }

private:
    std::string data_;
};

enum class ConnState {
    Online = 0,
    Reconnecting = 1,
    Offline = 2
};

enum class AuthPauseKind {
    None = 0,
    ManualLogout = 1,
    FatalCredential = 2,
    UntrustedPortal = 3,
    RetryExhausted = 4
};

struct Config {
    std::string preset = "bistu";
    std::string username;
    std::string service = "1";         // "1"=校园用户, "2"=@dx, "3"=@lt, "4"=@cmcc
    std::string suffix;
    SecureString password;             // 内存加密清零保护，磁盘绝不存明文
    std::string portal_url = "http://lan.bistu.edu.cn/";
    std::string auth_host;
    int port = 801;
    int port_fallback = 80;
    std::string check_https_url_1 = "https://www.aliyun.com/";
    std::string check_https_url_2 = "https://www.baidu.com/";
    std::string check_url_204 = "http://connect.rom.miui.com/generate_204";
    std::string check_url = "http://www.msftconnecttest.com/connecttest.txt";
    std::string check_text = "Microsoft Connect Test";
    std::vector<std::string> trusted_portal_hosts;
    int interval_sec = 30;
    int retry_max = 5;
    bool auto_reconnect = true;
    bool auto_start = true;            // synced with HKCU\...\Run
    bool hide_tray_icon = false;       // 持久化隐藏托盘状态（双击程序可自动唤回）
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
    std::string ssid;                  // 仅 Wi-Fi 物理口安全读取，用于展示与日志，不作拦截条件
    std::vector<std::string> dns_servers;
    std::string fingerprint;
};

struct NcsiProbeResult {
    bool passed = false;
    bool hijacked = false;
    bool trusted_portal = false;
    std::string portal_url;
    std::string portal_host;
    std::string reason;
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
    bool auth_paused = false;
    AuthPauseKind auth_pause_kind = AuthPauseKind::None;
    std::string auth_pause_reason;
    std::string untrusted_portal_host;
    std::string untrusted_portal_url;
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
    bool deterministic_auth_error = false;
    bool untrusted_portal = false;
    std::string untrusted_host;
    std::string untrusted_url;
    std::string message;
};

// Path & Lifecycle
void InitCorePaths();
std::wstring GetDataDir();
std::wstring GetLocalDataDir();
std::wstring GetLogPath();
std::wstring GetExePath();
bool IsSystemDarkMode();

// UTF-8 / Wide / JSON / Pure testable helpers
std::wstring Utf8ToWide(const std::string& s);
std::string WideToUtf8(const std::wstring& w);
std::string JsonEscape(const std::string& s);
bool ParseFlatJson(const std::string& text, std::vector<std::pair<std::string, std::string>>& out_pairs);
std::vector<std::string> ParseJsonStringArray(const std::string& json_array);
std::string GetJsonVal(const std::vector<std::pair<std::string, std::string>>& pairs, const std::string& key, const std::string& def = "");
std::string DecodeChunkedBody(const std::string& body);
bool IsRealLanOrPublicIp(const std::string& ip);
bool IsValidPhysicalClientIp(const std::string& ip);
bool IsSafePortalHostName(const std::string& host);
std::string ExtractRootDomain(const std::string& host);
bool IsTrustedDynamicPortalHost(const std::string& candidate_host, const Config& cfg);
bool HasDrComPortalFingerprint(const std::string& html);
bool ParseDrComLogoutResponse(int status, const std::string& raw_body, std::string* out_reason = nullptr);
bool IsDeterministicAuthFailure(const std::string& msg, const std::string& raw_html);
std::string MaskUsername(const std::string& u);
std::string MaskMac(const std::string& mac);
std::string SanitizeLogLineForExport(const std::string& line, const std::string& username);
std::vector<uint8_t> BuildDnsQueryPacket(const std::string& host, uint16_t tx_id);
bool ParseDnsARecordResponse(const uint8_t* data, size_t len, uint16_t expected_tx_id,
                             std::string& out_ip, const std::string& expected_host = "");

// Logging
void WriteLog(const std::string& msg, const char* level = "INFO");
std::vector<std::string> ReadRecentLogs(size_t max_lines = 12);

// Config & AutoStart (HKCU\...\Run, zero UAC)
bool LoadConfig(Config& cfg);
bool SaveConfig(const Config& cfg, std::string& err_msg);
bool IsAutoStartEnabled();
bool SetAutoStartEnabled(bool enable, std::string& err_msg);
std::wstring ExtractAutoStartExePath(const std::wstring& cmd);
bool ShouldSyncAutoStartRegistry(const std::wstring& reg_cmd, const std::wstring& current_exe);
bool SyncAutoStartPathIfMoved(bool* out_updated = nullptr);

// Network & Campus Auth Engine
bool FlushSystemDnsCache();
std::string SanitizeSsidBytes(const uint8_t* data, size_t len);
NetIdentity GetActiveCampusIdentity();
bool TestOnline(const Config& cfg, int t1_ms = 3500, int t2_ms = 4500,
                std::string* out_reason = nullptr, NcsiProbeResult* out_ncsi = nullptr);
ProbeResult ProbePortal(const std::string& portal_url, int default_port = 801, int fallback_port = 80);
ActionResult CheckOrConnectOnce(const Config& cfg, bool force_login, const NcsiProbeResult* reused_ncsi = nullptr);
ActionResult LogoutOnce(const Config& cfg);
ActionResult ExportMaskedDiagnosis(const Config& cfg, const RuntimeSnapshot& snap, std::string& out_report_path);

// Background Kernel-Event Daemon & Controlled UI Worker (Zero detach, Zero busy-wait)
using StateCallback = std::function<void(const RuntimeSnapshot&)>;
using ActionCallback = std::function<void(const ActionResult&)>;
void StartDaemon(const Config& initial_cfg, StateCallback on_state);
void UpdateDaemonConfig(const Config& cfg, bool reset_auth_pause = true);
void UpdateDaemonConfigAndCheck(const Config& cfg, ActionCallback on_done);
void PauseAuthByUser(const std::string& reason);
void RequestDaemonCheckNow(bool force_login);
void NotifySystemResume();
void ClearAuthPause();
void EnqueueUiWorkerTask(std::function<void()> task);
bool StopDaemon();
RuntimeSnapshot GetCurrentSnapshot();

// Build JSON payload for WebView2 UI
std::string BuildUiStateJson(const Config& cfg, const RuntimeSnapshot& snap, bool dark_mode);

// Signed In-Place Updater (updater.cpp, Windows CNG ECDSA P-256 + SHA-256)
struct UpdateManifest {
    bool valid = false;
    std::string version;
    std::string release_url;
    std::string download_url;
    std::string mirror_url;
    std::string sha256;
    uint64_t size = 0;
    std::string notes;
    std::string signature_hex;
    std::string signature_v2_hex;
};

struct UpdateCheckResult {
    bool ok = false;
    bool has_update = false;
    bool ignored = false;
    std::string current_version = BISTULINK_VERSION_STR;
    UpdateManifest manifest;
    std::string message;
};

struct UpdateApplyResult {
    bool ok = false;
    bool need_manual_download = false;
    std::string release_url;
    std::string message;
};

int CompareSemVer(const std::string& a, const std::string& b);
bool IsSafeHttpsUrl(const std::string& url);
bool IsOfficialReleaseUrl(const std::string& url);
std::string BuildCanonicalUpdatePayload(const std::string& version, const std::string& sha256_lower, uint64_t size);
std::string BuildCanonicalUpdatePayloadV2(const UpdateManifest& m);
bool ComputeSha256Hex(const uint8_t* data, size_t len, std::string& out_hex);
bool ComputeFileSha256Hex(const std::wstring& path, std::string& out_hex, uint64_t* out_size = nullptr);
bool VerifyUpdateSignatureHex(const std::string& payload, const std::string& sig_hex,
                              const std::string& pub_xy_hex = "");
bool ParseUpdateManifestJson(const std::string& json_text, UpdateManifest& out_manifest, std::string* out_err = nullptr);
bool VerifyUpdateManifest(const UpdateManifest& m, std::string* out_err = nullptr,
                          const std::string& pub_xy_hex = "");
bool VerifyPeX64Header(const std::wstring& exe_path);
void CleanupOldExeIfPresent(bool wait_briefly = false);
std::string GetIgnoredUpdateVersion();
bool SetIgnoredUpdateVersion(const std::string& version);
bool ShouldAutoCheckUpdateNow();
void MarkUpdateCheckedNow();
UpdateCheckResult CheckForUpdate(bool manual = false);
using UpdateProgressCallback = std::function<void(int percent, const std::string& stage_text)>;
UpdateApplyResult DownloadVerifyAndPrepareUpdate(const UpdateManifest& m,
                                                 std::wstring& out_staged_path,
                                                 UpdateProgressCallback on_progress = nullptr,
                                                 HANDLE* out_lock_handle = nullptr);
bool RenameLockedFileByHandle(HANDLE hFile, const std::wstring& new_full_path,
                              bool replace_if_exists, DWORD* out_err = nullptr);
bool SwapAndLaunchUpdatedExe(const std::wstring& staged_new_path,
                             const std::wstring& target_exe_path,
                             std::string& out_err,
                             HANDLE* in_out_lock_handle = nullptr);

} // namespace bistulink
