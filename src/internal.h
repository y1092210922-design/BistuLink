#pragma once

#include "core.h"

#include <atomic>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace bistulink::detail {

struct HttpResult {
    int status = 0;
    DWORD win_err = 0;
    std::string raw;
    std::string location;
    std::string effective_url;
    std::string content_type;
    std::string error;
};

struct ParsedUrl {
    bool valid = false;
    bool is_https = false;
    std::string scheme;
    std::string host;
    int port = 80;
    std::string path_query = "/";
};

struct ResolvedHost {
    std::string host_name;
    std::string connect_host;
    std::string resolved_ip;
    bool used_cache = false;
    bool dns_ok = false;
};

struct PortalState {
    bool online = false;
    bool reachable = false;
    bool used_cache = false;
    bool has_drcom_fingerprint = false;
    std::string challenge;
    std::string portal_text;
    std::string portal_ip;
};

struct AuthServer {
    std::string host;
    std::string connect_host;
    std::string resolved_ip;
    int port = 801;
    bool used_cache = false;
    bool reachable = false;
};

// Shared paths & synchronization
extern std::wstring g_exe_path;
extern std::wstring g_data_dir;
extern std::wstring g_local_data_dir;
extern std::wstring g_config_path;
extern std::wstring g_log_path;
extern std::wstring g_log_old_path;
extern std::wstring g_cache_path;
extern std::mutex g_auth_mutex;
extern std::atomic<bool> g_shutdown_requested;
extern std::atomic<bool> g_manual_logout_pause_active;

// Interruptible shutdown-aware sleep, WinHTTP abort & test hooks
void ResetShutdownFlag();
void SignalShutdownFlag();
void RegisterActiveWinHttpHandle(void* handle);
bool UnregisterActiveWinHttpHandle(void* handle);
void AbortActiveWinHttpHandles();
bool InterruptibleSleepMs(DWORD ms);
void SetLoopbackTestMode(bool enable);
bool IsLoopbackTestMode();
void SetActivePortalHostForRouting(const std::string& host);
void ResetHostCacheForTest();
void SetCorePathsForTest(const std::wstring& data_dir);

// Common string / encoding / file / DPAPI helpers (common.cpp)
std::string CodePageToUtf8(const std::string& bytes, UINT cp);
std::string Utf8ToGbk(const std::string& s);
std::string ToLowerAscii(std::string s);
std::string Trim(const std::string& s);
bool ContainsI(const std::string& hay, const std::string& needle);
std::string ReplaceAll(std::string s, const std::string& from, const std::string& to);
std::string UrlEncode(const std::string& s);
std::string DecodeHttpBytes(const std::string& bytes, const std::string& content_type);
std::string FormatResponsePreview(const std::string& text, size_t max_len = 160);
bool ReadFileBytes(const std::wstring& path, std::string& out);
bool WriteFileUtf8(const std::wstring& path, const std::string& content, bool flush_to_disk = false);
bool WriteFileAtomicUtf8(const std::wstring& path, const std::string& content);
bool ParseJsonpObject(const std::string& text, std::map<std::string, std::string>& kv);
bool EncryptDpapiPassword(const std::string& plain_utf8, std::string& out_hex);
bool DecryptDpapiPassword(const std::string& hex, std::string& out_utf8, bool* out_legacy_no_entropy = nullptr);

// Network engine helpers (net_engine.cpp)
ParsedUrl ParseUrl(const std::string& url);
std::string BuildEndpointUrl(const std::string& scheme, const std::string& host, int port, const std::string& pq);
std::string BuildHostHeader(const std::string& host, const std::string& scheme, int port);
bool ParseIpv4Octets(const std::string& ip, int o[4]);
bool IsBistuSegment(const std::string& ip);
bool IsTenNet(const std::string& ip);
bool BindSocketToPhysicalNic(SOCKET s, unsigned long if_index, const std::string& local_ip);
bool ResolveHostViaPhysicalDns(const std::string& host, const NetIdentity& nic, int timeout_ms, std::string& out_ip);
std::string ReadCachedPortalIp(const std::string& host = "");
void SaveCachedPortalIp(const std::string& host, const std::string& ip);
ResolvedHost ResolveHostWithCache(const std::string& host_name, bool allow_save_cache = false);
bool TestTcpPort(const std::string& target, int port, int timeout_ms = 2000);
HttpResult InvokeDirectHttp(const std::string& url,
                            const std::string& method = "GET",
                            const std::string& body = "",
                            const std::string& content_type = "",
                            const std::string& referer = "",
                            const std::string& host_header = "",
                            int timeout_ms = 5500,
                            bool no_redirect = false);
bool ProbeStrictHttps(const std::string& url, int timeout_ms, std::string& out_err);

// Portal helpers (portal_drcom.cpp)
std::string ExtractJsParam(const std::string& html, const std::string& key);
std::string ExtractUrlWithToken(const std::string& html, const std::string& token);
NcsiProbeResult ProbeNcsiAndDiscoverPortal(const Config& cfg, int timeout_ms);
PortalState GetPortalState(const Config& cfg);
AuthServer ResolveAuthServer(const Config& cfg, const std::string& portal_html, bool allow_port80_fallback = false);
void ResetHijackStreak();

} // namespace bistulink::detail
