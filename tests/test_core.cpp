#include "../src/core.h"
#include "../src/internal.h"

#include <bcrypt.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace bistulink;

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_fail;
        std::cerr << "[FAIL] " << name << "\n";
    }
}

// ---------------------------------------------------------------------
// 1. 纯函数单元测试（JSON / Chunked / IP 过滤 / 信任边界 / 脱敏 / DNS / SecureString）
// ---------------------------------------------------------------------
void TestJsonAndSurrogatePairs() {
    std::string j = "{\"k\":\"\\u4e2d\\u6587\",\"emoji\":\"\\uD83D\\uDE80\",\"arr\":[\"wlan.bistu.edu.cn\",\"10.144.0.3\"],\"flag\":true}";
    std::vector<std::pair<std::string, std::string>> kv;
    Check(ParseFlatJson(j, kv), "ParseFlatJson valid object");
    Check(GetJsonVal(kv, "k") == "\xE4\xB8\xAD\xE6\x96\x87", "JSON \\uXXXX BMP decoding (中文)");
    // U+1F680 🚀 -> UTF-8 F0 9F 9A 80
    Check(GetJsonVal(kv, "emoji") == "\xF0\x9F\x9A\x80", "JSON UTF-16 surrogate pair decoding (🚀)");
    Check(GetJsonVal(kv, "flag") == "true", "JSON boolean value");

    auto arr = ParseJsonStringArray(GetJsonVal(kv, "arr"));
    Check(arr.size() == 2 && arr[0] == "wlan.bistu.edu.cn" && arr[1] == "10.144.0.3", "ParseJsonStringArray");
}

void TestChunkedDecoding() {
    std::string raw = "4\r\nWiki\r\n5;ext=1\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\n";
    std::string decoded = DecodeChunkedBody(raw);
    Check(decoded == "Wikipedia in\r\n\r\nchunks.", "DecodeChunkedBody with extensions and CRLF");
}

void TestIpSegmentFiltering() {
    Check(IsValidPhysicalClientIp("100.64.12.34"), "Allow CGNAT 100.64.0.0/10 campus network");
    Check(IsValidPhysicalClientIp("10.0.0.55"), "Allow 10.0.0.0/24 generic Dr.COM subnet");
    Check(IsValidPhysicalClientIp("10.153.233.71"), "Allow BISTU 10.153.x.x");
    Check(!IsValidPhysicalClientIp("127.0.0.1"), "Reject loopback 127.0.0.1");
    Check(!IsValidPhysicalClientIp("169.254.10.2"), "Reject APIPA 169.254.x.x");
    Check(!IsValidPhysicalClientIp("198.18.0.1"), "Reject Clash Fake-IP 198.18.x.x");
    Check(!IsValidPhysicalClientIp("198.19.255.1"), "Reject Clash Fake-IP 198.19.x.x");
}

void TestDynamicPortalTrustBoundary() {
    Config cfg;
    cfg.portal_url = "http://lan.bistu.edu.cn/";
    cfg.trusted_portal_hosts = {"portal.custom-uni.edu.cn"};

    Check(ExtractRootDomain("lan.bistu.edu.cn") == "bistu.edu.cn", "Root domain multi-TLD .edu.cn");
    Check(ExtractRootDomain("wlan.bistu.edu.cn") == "bistu.edu.cn", "Root domain wlan.bistu.edu.cn");
    Check(ExtractRootDomain("10.144.0.3").empty(), "IPv4 has no root domain");

    Check(IsTrustedDynamicPortalHost("lan.bistu.edu.cn", cfg), "Trust configured portal host");
    Check(IsTrustedDynamicPortalHost("wlan.bistu.edu.cn", cfg), "Trust same-root campus WLAN portal");
    Check(IsTrustedDynamicPortalHost("portal.custom-uni.edu.cn", cfg), "Trust explicit whitelist host");

    Check(!IsTrustedDynamicPortalHost("attacker.example", cfg), "Block phishing domain");
    Check(!IsTrustedDynamicPortalHost("bistu.edu.cn.evil.com", cfg), "Block lookalike phishing domain");
    Check(!IsTrustedDynamicPortalHost("192.168.1.1", cfg), "Block untrusted hotel/cafe IP");
    Check(!IsTrustedDynamicPortalHost("10.144.0.99", cfg), "Block untrusted arbitrary IP");
    Check(!IsTrustedDynamicPortalHost("www.msftconnecttest.com", cfg), "Ignore NCSI probe domain");

    Check(HasDrComPortalFingerprint("<script>var authloginport=801;</script>"), "Detect Dr.COM fingerprint");
    Check(!HasDrComPortalFingerprint("<html><body>Starbucks Free WiFi Login</body></html>"), "Reject non-Dr.COM hotel page");
}

void TestDeterministicAuthFailureAndMasking() {
    Check(IsDeterministicAuthFailure("账号或密码错误", ""), "Detect Chinese wrong password");
    Check(IsDeterministicAuthFailure("ldap auth error", ""), "Detect LDAP auth error");
    Check(IsDeterministicAuthFailure("", "location='Dr.COMWebLoginID_2.htm'"), "Detect Dr.COMWebLoginID_2.htm");
    Check(!IsDeterministicAuthFailure("Portal协议认证成功！", ""), "Do not treat success message as wrong password");

    Check(MaskUsername("2025010011") == "20******11", "MaskUsername 10-digit student ID");
    Check(MaskMac("ACF23CF2AF27") == "AC:F2:3C:**:**:**", "MaskMac keeps OUI prefix only");

    std::string log = "[2026-12-31 12:30:00] GET /login?user_account=2025010011&user_password=123&wlan_user_mac=ACF23CF2AF27&ip=10.123.1.1 mac=AA:BB:CC:DD:EE:FF";
    std::string safe = SanitizeLogLineForExport(log, "2025010011");
    Check(safe.find("2025010011") == std::string::npos, "Sanitize removes username");
    Check(safe.find("user_password=******") != std::string::npos, "Sanitize masks user_password param");
    Check(safe.find("10.123.1.1") != std::string::npos, "Sanitize preserves IP without short-password corruption");
    Check(safe.find("12:30:00") != std::string::npos, "Sanitize preserves timestamp");
    Check(safe.find("ACF23CF2AF27") == std::string::npos && safe.find("AC:F2:3C:**:**:**") != std::string::npos,
          "Sanitize masks wlan_user_mac query param [AUD-15]");
    Check(safe.find("AA:BB:CC:DD:EE:FF") == std::string::npos && safe.find("AA:BB:CC:**:**:**") != std::string::npos,
          "Sanitize masks standalone colon MAC in log body [AUD-15]");
}

void TestDnsPacketBuildAndParse() {
    auto pkt = BuildDnsQueryPacket("www.aliyun.com", 0x1234);
    Check(pkt.size() > 20 && pkt[0] == 0x12 && pkt[1] == 0x34, "BuildDnsQueryPacket header & tx_id");

    // [AUD-14] FQDN 末尾 '.' 自动剔除 & 长度 > 253 拒收
    auto fqdn_pkt = BuildDnsQueryPacket("www.aliyun.com.", 0x1234);
    Check(fqdn_pkt == pkt, "BuildDnsQueryPacket strips trailing FQDN dot [AUD-14]");
    std::string too_long = std::string(60, 'a') + "." + std::string(60, 'b') + "." +
                           std::string(60, 'c') + "." + std::string(60, 'd') + "." + std::string(20, 'e');
    Check(BuildDnsQueryPacket(too_long, 0x1234).empty(), "BuildDnsQueryPacket rejects host > 253 bytes [AUD-14]");

    std::vector<uint8_t> resp = pkt;
    resp[2] = 0x81; resp[3] = 0x80;
    resp[6] = 0x00; resp[7] = 0x01;
    const uint8_t ans[] = {
        0xC0, 0x0C,
        0x00, 0x01,
        0x00, 0x01,
        0x00, 0x00, 0x00, 0x3C,
        0x00, 0x04,
        223, 5, 5, 5
    };
    resp.insert(resp.end(), std::begin(ans), std::end(ans));

    std::string ip;
    Check(ParseDnsARecordResponse(resp.data(), resp.size(), 0x1234, ip, "www.aliyun.com") && ip == "223.5.5.5",
          "ParseDnsARecordResponse extracts real A record with QNAME verification");
    Check(ParseDnsARecordResponse(resp.data(), resp.size(), 0x1234, ip, "WWW.ALIYUN.COM.") && ip == "223.5.5.5",
          "ParseDnsARecordResponse QNAME check is case-insensitive and strips trailing dot");
    std::string mismatch_ip;
    Check(!ParseDnsARecordResponse(resp.data(), resp.size(), 0x1234, mismatch_ip, "lan.bistu.edu.cn"),
          "ParseDnsARecordResponse rejects mismatched QNAME response");

    resp[resp.size() - 4] = 198;
    resp[resp.size() - 3] = 18;
    resp[resp.size() - 2] = 0;
    resp[resp.size() - 1] = 12;
    std::string fake_ip;
    Check(!ParseDnsARecordResponse(resp.data(), resp.size(), 0x1234, fake_ip, "www.aliyun.com"),
          "ParseDnsARecordResponse rejects Fake-IP 198.18.x.x");
}

void TestSecureStringZeroing() {
    SecureString s("SuperSecretPass123");
    Check(s.size() == 18 && s.str() == "SuperSecretPass123", "SecureString stores value");
    s.Clear();
    Check(s.empty() && s.size() == 0, "SecureString clears cleanly");
}

// ---------------------------------------------------------------------
// 2. 临时沙盒数据目录测试：缓存域名隔离、DPAPI 往返 & 明文迁移、原子写盘
// ---------------------------------------------------------------------
std::wstring CreateTempTestDir() {
    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring dir = std::wstring(tmp) + L"BistuLinkTest_" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

void RemoveTempTestDir(const std::wstring& dir) {
    WIN32_FIND_DATAW fd{};
    std::wstring pat = dir + L"\\*";
    HANDLE hf = FindFirstFileW(pat.c_str(), &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            DeleteFileW((dir + L"\\" + fd.cFileName).c_str());
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir.c_str());
}

void TestPortalCacheIsolationAndDpapiPersistence(const std::wstring& test_dir) {
    detail::SetCorePathsForTest(test_dir);
    detail::ResetHostCacheForTest();

    // [AUD-03] 缓存严格按域名隔离，绝不跨域名串台
    detail::SaveCachedPortalIp("lan.bistu.edu.cn", "10.144.0.3");
    detail::SaveCachedPortalIp("wlan.bistu.edu.cn", "10.144.0.8");
    Check(detail::ReadCachedPortalIp("lan.bistu.edu.cn") == "10.144.0.3", "Cache hit lan.bistu.edu.cn");
    Check(detail::ReadCachedPortalIp("wlan.bistu.edu.cn") == "10.144.0.8", "Cache hit wlan.bistu.edu.cn");
    Check(detail::ReadCachedPortalIp("other.university.edu.cn").empty(),
          "Cache miss returns empty without cross-host leak [AUD-03]");

    // 验证重读磁盘后内存缓存一致性
    detail::ResetHostCacheForTest();
    Check(detail::ReadCachedPortalIp("wlan.bistu.edu.cn") == "10.144.0.8" &&
          detail::ReadCachedPortalIp("unknown.edu.cn").empty(),
          "Cache reload from disk preserves host isolation");

    // [AUD-05 / AUD-11] DPAPI + OptionalEntropy 往返与原子写盘
    Config c;
    c.preset = "bistu";
    c.username = "2025010011";
    c.password = "P@ssw0rd!2026";
    c.trusted_portal_hosts = {"wlan.bistu.edu.cn"};
    std::string err;
    Check(SaveConfig(c, err), "SaveConfig atomic write + DPAPI encrypt succeeds");

    std::string disk_json;
    Check(detail::ReadFileBytes(test_dir + L"\\config.json", disk_json), "Read config.json from disk");
    Check(disk_json.find("P@ssw0rd!2026") == std::string::npos && disk_json.find("PasswordProtected") != std::string::npos,
          "Disk config.json contains no plaintext password");

    Config loaded;
    Check(LoadConfig(loaded) && loaded.password.str() == "P@ssw0rd!2026" &&
          loaded.trusted_portal_hosts.size() == 1 && loaded.trusted_portal_hosts[0] == "wlan.bistu.edu.cn",
          "LoadConfig DPAPI decrypt & TrustedPortalHosts round-trip");

    // 旧明文 Password 字段自动迁移加密并擦除磁盘明文
    std::string legacy_json = "{\r\n  \"Username\": \"2025010011\",\r\n  \"Password\": \"LegacyPlain99\",\r\n  \"PortalUrl\": \"http://lan.bistu.edu.cn/\"\r\n}\r\n";
    Check(detail::WriteFileAtomicUtf8(test_dir + L"\\config.json", legacy_json), "Write legacy plaintext config");
    Config migrated;
    Check(LoadConfig(migrated) && migrated.password.str() == "LegacyPlain99", "LoadConfig reads legacy plaintext");
    std::string migrated_disk;
    detail::ReadFileBytes(test_dir + L"\\config.json", migrated_disk);
    Check(migrated_disk.find("LegacyPlain99") == std::string::npos && migrated_disk.find("\"Password\": \"\"") != std::string::npos,
          "LoadConfig auto-migrates and wipes plaintext password on disk");
}

// ---------------------------------------------------------------------
// 3. 本地 127.0.0.1 Loopback Mock HTTP Server 集成测试 [AUD-01 / AUD-02 / AUD-05 / AUD-10]
// ---------------------------------------------------------------------
class LoopbackMockHttpServer {
public:
    using Handler = std::function<std::string(const std::string& method, const std::string& path, const std::string& req)>;

    bool Start(Handler handler) {
        handler_ = std::move(handler);
        listen_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen_sock_ == INVALID_SOCKET) return false;

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0; // OS 自动分配空闲端口
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (bind(listen_sock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
            return false;
        }
        int alen = sizeof(addr);
        getsockname(listen_sock_, reinterpret_cast<sockaddr*>(&addr), &alen);
        port_ = ntohs(addr.sin_port);

        if (listen(listen_sock_, 16) != 0) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
            return false;
        }
        running_.store(true);
        th_ = std::thread([this]() { ServeLoop(); });
        return true;
    }

    void Stop() {
        running_.store(false);
        if (listen_sock_ != INVALID_SOCKET) {
            closesocket(listen_sock_);
            listen_sock_ = INVALID_SOCKET;
        }
        if (th_.joinable()) th_.join();
    }

    ~LoopbackMockHttpServer() { Stop(); }
    int port() const { return port_; }

private:
    void ServeLoop() {
        while (running_.load()) {
            fd_set rfds{};
            FD_ZERO(&rfds);
            FD_SET(listen_sock_, &rfds);
            timeval tv{0, 100000}; // 100ms
            int r = select(0, &rfds, nullptr, nullptr, &tv);
            if (r <= 0) continue;

            SOCKET c = accept(listen_sock_, nullptr, nullptr);
            if (c == INVALID_SOCKET) continue;

            DWORD rto = 1500;
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rto), sizeof(rto));
            std::string req;
            char buf[2048];
            int n = recv(c, buf, sizeof(buf), 0);
            if (n > 0) req.assign(buf, static_cast<size_t>(n));

            std::string method, path;
            {
                std::istringstream iss(req);
                iss >> method >> path;
            }
            std::string resp = handler_ ? handler_(method, path, req)
                                        : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(c, resp.data(), static_cast<int>(resp.size()), 0);
            closesocket(c);
        }
    }

    SOCKET listen_sock_ = INVALID_SOCKET;
    int port_ = 0;
    std::atomic<bool> running_{false};
    std::thread th_;
    Handler handler_;
};

void TestLoopbackIntegrationFlows(const std::wstring& test_dir) {
    detail::SetCorePathsForTest(test_dir);
    detail::ResetShutdownFlag();
    detail::SetLoopbackTestMode(true);

    // 场景 A: 酒店/咖啡厅 200 非预期登录页劫持 -> 必须拦截且 0 次提交凭据 [AUD-01]
    {
        std::atomic<int> cred_hits{0};
        LoopbackMockHttpServer srv;
        bool started = srv.Start([&](const std::string&, const std::string& path, const std::string&) -> std::string {
            if (path.find("/eportal") != std::string::npos) cred_hits.fetch_add(1);
            if (path == "/ncsi") {
                std::string body = "<html><body><h1>Welcome to Coffee Wi-Fi</h1></body></html>";
                return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " +
                       std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            }
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        });
        Check(started, "Mock server A started");

        Config cfg;
        cfg.username = "2025010011";
        cfg.password = "SecretPwd";
        cfg.check_url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/ncsi";
        cfg.portal_url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/";
        cfg.port = srv.port();
        cfg.port_fallback = 0;

        ActionResult ar = CheckOrConnectOnce(cfg, true);
        Check(!ar.ok && ar.untrusted_portal, "[AUD-01] Block NCSI 200 non-Dr.COM hotel captive portal");
        Check(cred_hits.load() == 0, "[AUD-01] Zero credentials sent on NCSI 200 hijack");
        srv.Stop();
    }

    // 场景 B: 相对路径 302 劫持 (Location: /login) -> 必须拦截且 0 次提交凭据 [AUD-01]
    {
        std::atomic<int> cred_hits{0};
        LoopbackMockHttpServer srv;
        srv.Start([&](const std::string&, const std::string& path, const std::string&) -> std::string {
            if (path.find("/eportal") != std::string::npos) cred_hits.fetch_add(1);
            if (path == "/ncsi") {
                return "HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        });

        Config cfg;
        cfg.username = "2025010011";
        cfg.password = "SecretPwd";
        cfg.check_url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/ncsi";
        cfg.portal_url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/";
        cfg.port = srv.port();
        cfg.port_fallback = 0;

        ActionResult ar = CheckOrConnectOnce(cfg, true);
        Check(!ar.ok && ar.untrusted_portal, "[AUD-01] Block NCSI relative 302 hijack");
        Check(cred_hits.load() == 0, "[AUD-01] Zero credentials sent on relative 302 hijack");
        srv.Stop();
    }

    // 场景 C: 恶意热点阻断 NCSI + DNS 投毒静态门户（返回无 Dr.COM 指纹页）-> 拦截且 0 次发凭据 [AUD-01]
    {
        std::atomic<int> cred_hits{0};
        LoopbackMockHttpServer srv;
        srv.Start([&](const std::string&, const std::string& path, const std::string&) -> std::string {
            if (path.find("/eportal") != std::string::npos) cred_hits.fetch_add(1);
            if (path == "/ncsi") {
                return "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            std::string body = "<html><body>Router Admin Login</body></html>";
            return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " +
                   std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        });

        Config cfg;
        cfg.username = "2025010011";
        cfg.password = "SecretPwd";
        cfg.check_url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/ncsi";
        cfg.portal_url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/";
        cfg.port = srv.port();
        cfg.port_fallback = 0;

        ActionResult ar = CheckOrConnectOnce(cfg, true);
        Check(!ar.ok && ar.untrusted_portal, "[AUD-01] Block static portal without Dr.COM fingerprint");
        Check(cred_hits.load() == 0, "[AUD-01] Zero credentials sent to poisoned static portal");
        srv.Stop();
    }

    // 场景 D: 合法 Dr.COM 指纹 -> 登录接口 302 拒绝跟随 + ePortal 404 回退经典 POST + 错密码立即熔断
    {
        std::atomic<int> steal_hits{0};
        std::atomic<int> post_hits{0};
        std::atomic<bool> return_login_302{true};

        LoopbackMockHttpServer srv;
        srv.Start([&](const std::string& method, const std::string& path, const std::string&) -> std::string {
            if (path == "/ncsi") {
                return "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            if (path == "/steal") {
                steal_hits.fetch_add(1);
                return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            }
            if (path == "/") {
                std::string body = "<html><script>var authloginport=" + std::to_string(srv.port()) + ";</script><body>Dr.COM ePortal</body></html>";
                return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " +
                       std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            }
            if (path.rfind("/eportal/portal/login", 0) == 0) {
                if (return_login_302.load()) {
                    return "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:" + std::to_string(srv.port()) +
                           "/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }
                return "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            }
            if (method == "POST" && path.rfind("/eportal/?c=ACSetting&a=Login", 0) == 0) {
                post_hits.fetch_add(1);
                std::string body = "<html><script>location='Dr.COMWebLoginID_2.htm';</script></html>";
                return "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " +
                       std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            }
            if (path == "/chunked") {
                return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                       "5\r\nHello\r\n6\r\n Bistu\r\n0\r\n\r\n";
            }
            return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        });

        Config cfg;
        cfg.username = "2025010011";
        cfg.password = "WrongPwd";
        cfg.check_url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/ncsi";
        cfg.portal_url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/";
        cfg.port = srv.port();
        cfg.port_fallback = 0;

        // 1) 登录接口返回 302 跳转时拒绝跟随，/steal 零命中（走真实 CheckOrConnectOnce 主链路 + InvokeDirectHttp）
        return_login_302.store(true);
        detail::HttpResult r302 = detail::InvokeDirectHttp(
            "http://127.0.0.1:" + std::to_string(srv.port()) + "/eportal/portal/login?user_password=123",
            "GET", "", "", "", "", 2000, true);
        Check(r302.status == 302 && steal_hits.load() == 0, "[AUD-01] Login request refuses 302 redirect (zero credential forwarding)");

        // 2) ePortal 4.0 404 -> 自动回退经典 POST -> 识别 Dr.COMWebLoginID_2.htm 立即确定性熔断
        return_login_302.store(false);
        ActionResult ar = CheckOrConnectOnce(cfg, true);
        Check(post_hits.load() == 1 && !ar.ok && ar.deterministic_auth_error,
              "[AUD-05] ePortal 404 fallback to classic POST & deterministic wrong-password circuit breaker");

        // 3) Chunked 零拷贝增量解析端到端校验 [AUD-10]
        detail::HttpResult rch = detail::InvokeDirectHttp(
            "http://127.0.0.1:" + std::to_string(srv.port()) + "/chunked",
            "GET", "", "", "", "", 2000, true);
        Check(rch.status == 200 && rch.raw == "Hello Bistu",
              "[AUD-10] Zero-copy incremental chunked HTTP response parsing");

        // 4) 手动注销暂停后，锁后复检必须直接中止非强制自动认证（零发包防复活顶号）
        PauseAuthByUser("已手动注销校园网测试");
        RuntimeSnapshot snap = GetCurrentSnapshot();
        Check(snap.state == ConnState::Offline && snap.auth_paused &&
                  snap.auth_pause_kind == AuthPauseKind::ManualLogout && snap.state_text == "已手动注销",
              "[AUD-02] PauseAuthByUser sets ManualLogout enum and Offline snapshot");

        int before_hits = post_hits.load();
        ActionResult paused_ar = CheckOrConnectOnce(cfg, false);
        Check(!paused_ar.ok && post_hits.load() == before_hits,
              "CheckOrConnectOnce aborts auto-connect after lock when ManualLogout pause is active");
        detail::g_manual_logout_pause_active.store(false);

        srv.Stop();
    }

    // 场景 E: 注销应答真实解析与门户主机名校验
    {
        std::string rsn;
        Check(ParseDrComLogoutResponse(200, "cb1234({\"result\":\"1\",\"msg\":\"注销成功\"})", &rsn),
              "Logout parser accepts JSONP result=1");
        Check(!ParseDrComLogoutResponse(200, "cb1234({\"result\":\"0\",\"msg\":\"用户不在线\"})", &rsn),
              "Logout parser rejects JSONP result=0");
        Check(!ParseDrComLogoutResponse(404, "Not Found", &rsn),
              "Logout parser rejects HTTP 404");
        Check(!ParseDrComLogoutResponse(500, "Internal Server Error", &rsn),
              "Logout parser rejects HTTP 500");
        Check(ParseDrComLogoutResponse(200, "<html>Dr.COMWebLoginID_0.htm 已注销</html>", &rsn),
              "Logout parser accepts classic /F.htm logout confirmation");
        Check(!ParseDrComLogoutResponse(200, "<html>logout success error failed</html>", &rsn),
              "Logout parser prioritizes error keywords over success keywords");
        Check(!ParseDrComLogoutResponse(200, "<html>welcome coffee portal</html>", &rsn),
              "Logout parser rejects unknown non-logout HTML");

        Check(IsSafePortalHostName("lan.bistu.edu.cn"), "IsSafePortalHostName accepts valid domain");
        Check(IsSafePortalHostName("10.144.0.3"), "IsSafePortalHostName accepts valid IPv4");
        Check(!IsSafePortalHostName("evil.com/login"), "IsSafePortalHostName rejects path slash");
        Check(!IsSafePortalHostName("bad host"), "IsSafePortalHostName rejects whitespace");
        Check(!IsSafePortalHostName(""), "IsSafePortalHostName rejects empty");
    }

    detail::SetLoopbackTestMode(false);
}

bool GenerateTestEcdsaKeyAndSignPair(const std::string& payload1, const std::string& payload2,
                                     std::string& out_pub_xy_hex,
                                     std::string& out_sig1_hex, std::string& out_sig2_hex) {
    out_pub_xy_hex.clear();
    out_sig1_hex.clear();
    out_sig2_hex.clear();
    auto to_hex = [](const uint8_t* p, size_t n) {
        static const char kH[] = "0123456789abcdef";
        std::string r;
        r.reserve(n * 2);
        for (size_t i = 0; i < n; ++i) {
            r.push_back(kH[(p[i] >> 4) & 0xF]);
            r.push_back(kH[p[i] & 0xF]);
        }
        return r;
    };

    auto sign_one = [&](BCRYPT_KEY_HANDLE hKey, const std::string& payload, std::string& out_sig) -> bool {
        std::string sha_hex;
        if (!ComputeSha256Hex(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(), sha_hex)) return false;
        uint8_t digest[32]{};
        for (size_t i = 0; i < 32; ++i) {
            unsigned int b = 0;
            sscanf_s(sha_hex.c_str() + i * 2, "%2x", &b);
            digest[i] = static_cast<uint8_t>(b);
        }
        ULONG cb_sig = 0;
        if (BCryptSignHash(hKey, nullptr, digest, 32, nullptr, 0, &cb_sig, 0) != 0 || cb_sig != 64) return false;
        std::vector<uint8_t> sig(cb_sig);
        if (BCryptSignHash(hKey, nullptr, digest, 32, sig.data(), cb_sig, &cb_sig, 0) != 0) return false;
        out_sig = to_hex(sig.data(), cb_sig);
        return true;
    };

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptGenerateKeyPair(hAlg, &hKey, 256, 0) == 0 && BCryptFinalizeKeyPair(hKey, 0) == 0) {
            ULONG cb_pub = 0;
            if (BCryptExportKey(hKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cb_pub, 0) == 0 && cb_pub == 72) {
                std::vector<uint8_t> pub_blob(cb_pub);
                if (BCryptExportKey(hKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, pub_blob.data(), cb_pub, &cb_pub, 0) == 0) {
                    out_pub_xy_hex = to_hex(pub_blob.data() + 8, 64);
                    ok = sign_one(hKey, payload1, out_sig1_hex) && sign_one(hKey, payload2, out_sig2_hex);
                }
            }
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

void TestUpdaterCryptoAndManifest(const std::wstring& test_dir) {
    detail::SetCorePathsForTest(test_dir);

    Check(CompareSemVer("1.1.1", "1.2.0") < 0, "SemVer: 1.1.1 < 1.2.0");
    Check(CompareSemVer("1.2.0", "1.10.0") < 0, "SemVer: 1.2.0 < 1.10.0");
    Check(CompareSemVer("v1.2.0", "1.2.0") == 0, "SemVer: v1.2.0 == 1.2.0");
    Check(CompareSemVer("1.2.2", "1.2.1") > 0, "SemVer: 1.2.2 > 1.2.1");

    Check(IsSafeHttpsUrl("https://github.com/y1092210922-design/BistuLink/releases"), "Updater URL guard allows HTTPS");
    Check(!IsSafeHttpsUrl("http://github.com/x.exe"), "Updater URL guard blocks HTTP");
    Check(!IsSafeHttpsUrl("javascript:alert(1)"), "Updater URL guard blocks javascript:");
    Check(!IsSafeHttpsUrl("file:///C:/Windows/cmd.exe"), "Updater URL guard blocks file://");

    Check(IsOfficialReleaseUrl("https://github.com/y1092210922-design/BistuLink/releases/tag/v1.2.2"),
          "IsOfficialReleaseUrl accepts official GitHub tag URL");
    Check(!IsOfficialReleaseUrl("https://evil.example/y1092210922-design/BistuLink/releases"),
          "IsOfficialReleaseUrl rejects non-GitHub domain");
    Check(!IsOfficialReleaseUrl("https://github.com/other-user/BistuLink/releases"),
          "IsOfficialReleaseUrl rejects other GitHub repo");
    Check(!IsOfficialReleaseUrl("https://github.com/y1092210922-design/BistuLink/../../evil"),
          "IsOfficialReleaseUrl rejects path traversal");
    Check(!IsOfficialReleaseUrl("https://github.com/y1092210922-design/BistuLink/@evil.com"),
          "IsOfficialReleaseUrl rejects @ confusion");

    std::string sha_abc;
    Check(ComputeSha256Hex(reinterpret_cast<const uint8_t*>("abc"), 3, sha_abc) &&
              sha_abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "CNG SHA-256 matches FIPS test vector for 'abc'");

    std::string fake_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    uint64_t fake_sz = 612352ULL;
    UpdateManifest base_m;
    base_m.valid = true;
    base_m.version = "1.3.0";
    base_m.release_url = "https://github.com/y1092210922-design/BistuLink/releases/tag/v1.3.0";
    base_m.download_url = "https://github.com/y1092210922-design/BistuLink/releases/download/v1.3.0/BistuLink.exe";
    base_m.mirror_url = "";
    base_m.sha256 = fake_sha;
    base_m.size = fake_sz;
    base_m.notes = "测试版更新说明";

    std::string canonical_v1 = BuildCanonicalUpdatePayload(base_m.version, base_m.sha256, base_m.size);
    std::string canonical_v2 = BuildCanonicalUpdatePayloadV2(base_m);
    std::string pub_hex, sig1_hex, sig2_hex;
    Check(GenerateTestEcdsaKeyAndSignPair(canonical_v1, canonical_v2, pub_hex, sig1_hex, sig2_hex),
          "CNG ECDSA P-256 test keygen + v1/v2 dual sign");

    std::string manifest_json =
        "{\n"
        "  \"version\": \"1.3.0\",\n"
        "  \"release_url\": \"https://github.com/y1092210922-design/BistuLink/releases/tag/v1.3.0\",\n"
        "  \"download_url\": \"https://github.com/y1092210922-design/BistuLink/releases/download/v1.3.0/BistuLink.exe\",\n"
        "  \"mirror_url\": \"\",\n"
        "  \"sha256\": \"" + fake_sha + "\",\n"
        "  \"size\": " + std::to_string(fake_sz) + ",\n"
        "  \"notes\": \"测试版更新说明\",\n"
        "  \"signature\": \"" + sig1_hex + "\",\n"
        "  \"signature_v2\": \"" + sig2_hex + "\"\n"
        "}\n";

    UpdateManifest m;
    std::string err;
    Check(ParseUpdateManifestJson(manifest_json, m, &err) && VerifyUpdateManifest(m, &err, pub_hex),
          "Updater manifest parse + CNG ECDSA v1+v2 dual signature verify passes");

    UpdateManifest missing_v2 = m;
    missing_v2.signature_v2_hex.clear();
    Check(!VerifyUpdateManifest(missing_v2, &err, pub_hex),
          "Updater rejects manifest missing v2 full-field signature");

    UpdateManifest tampered_release = m;
    tampered_release.release_url = "https://github.com/y1092210922-design/BistuLink/releases/tag/v9.9.9";
    Check(!VerifyUpdateManifest(tampered_release, &err, pub_hex),
          "Updater v2 signature rejects tampered release_url");

    UpdateManifest tampered_notes = m;
    tampered_notes.notes = "请访问钓鱼网站下载";
    Check(!VerifyUpdateManifest(tampered_notes, &err, pub_hex),
          "Updater v2 signature rejects tampered notes");

    UpdateManifest tampered_dl = m;
    tampered_dl.download_url = "https://evil.example/BistuLink.exe";
    Check(!VerifyUpdateManifest(tampered_dl, &err, pub_hex),
          "Updater v2 signature rejects tampered download_url");

    UpdateManifest tampered_size = m;
    tampered_size.size = fake_sz + 16ULL; // 仍在合法 64KB..16MB 范围内，确保由签名拦截
    Check(!VerifyUpdateManifest(tampered_size, &err, pub_hex),
          "Updater signature rejects in-range tampered size");

    UpdateManifest tampered_ver = m;
    tampered_ver.version = "1.3.1";
    Check(!VerifyUpdateManifest(tampered_ver, &err, pub_hex),
          "Updater rejects manifest with tampered version");

    UpdateManifest tampered_sig = m;
    tampered_sig.signature_hex[0] = (tampered_sig.signature_hex[0] == 'a') ? 'b' : 'a';
    Check(!VerifyUpdateManifest(tampered_sig, &err, pub_hex),
          "Updater rejects manifest with 1-char tampered v1 signature");

    UpdateManifest http_dl = m;
    http_dl.download_url = "http://evil.example/BistuLink.exe";
    Check(!VerifyUpdateManifest(http_dl, &err, pub_hex),
          "Updater rejects non-HTTPS download URL");

    UpdateManifest huge_m = m;
    huge_m.size = 50ULL * 1024ULL * 1024ULL;
    Check(!VerifyUpdateManifest(huge_m, &err, pub_hex),
          "Updater rejects oversized binary (> 16 MB)");

    // 防 TOCTOU 路径掉包锁实测：GENERIC_READ | DELETE + 仅 FILE_SHARE_READ（不给写也不给删/改名），
    // 外部无法写、无法 rename 掉包、无法 delete，但持锁句柄自身可用 FileRenameInfo 原子改名
    std::wstring staged_test = test_dir + L"\\toctou.new";
    std::wstring decoy_test = test_dir + L"\\toctou.decoy";
    std::wstring moved_test = test_dir + L"\\toctou.exe";
    detail::WriteFileAtomicUtf8(staged_test, "verified-binary-bytes");
    HANDLE hLock = CreateFileW(staged_test.c_str(), GENERIC_READ | DELETE, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    Check(hLock != INVALID_HANDLE_VALUE, "TOCTOU anti-swap handle lock acquires cleanly");
    if (hLock != INVALID_HANDLE_VALUE) {
        HANDLE hTamper = CreateFileW(staged_test.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                     nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD tamper_err = GetLastError();
        Check(hTamper == INVALID_HANDLE_VALUE && tamper_err == ERROR_SHARING_VIOLATION,
              "TOCTOU lock blocks external write with ERROR_SHARING_VIOLATION");
        if (hTamper != INVALID_HANDLE_VALUE) CloseHandle(hTamper);

        BOOL ext_move = MoveFileExW(staged_test.c_str(), decoy_test.c_str(), MOVEFILE_REPLACE_EXISTING);
        DWORD move_err = GetLastError();
        Check(ext_move == 0 && move_err == ERROR_SHARING_VIOLATION,
              "TOCTOU lock blocks external path-rename swap with ERROR_SHARING_VIOLATION");

        BOOL ext_del = DeleteFileW(staged_test.c_str());
        DWORD del_err = GetLastError();
        Check(ext_del == 0 && del_err == ERROR_SHARING_VIOLATION,
              "TOCTOU lock blocks external delete with ERROR_SHARING_VIOLATION");

        DWORD ren_err = 0;
        Check(RenameLockedFileByHandle(hLock, moved_test, true, &ren_err),
              "TOCTOU lock permits atomic handle-based FileRenameInfo rename");
        CloseHandle(hLock);

        std::string renamed_bytes;
        Check(detail::ReadFileBytes(moved_test, renamed_bytes) && renamed_bytes == "verified-binary-bytes",
              "Handle-renamed binary preserves exact verified bytes");
        DeleteFileW(moved_test.c_str());
        DeleteFileW(decoy_test.c_str());
    }

    // PE x64 头校验：当前测试进程 EXE 合法，纯文本文件非法
    wchar_t self_exe[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self_exe, MAX_PATH);
    Check(VerifyPeX64Header(self_exe), "PE x64 header validation accepts current x64 test executable");
    std::wstring bad_exe = test_dir + L"\\fake.exe";
    detail::WriteFileAtomicUtf8(bad_exe, "not a pe binary");
    Check(!VerifyPeX64Header(bad_exe), "PE x64 header validation rejects non-PE file");

    // 更新状态（24h 节流 + 忽略版本）落盘往返
    Check(ShouldAutoCheckUpdateNow(), "Fresh update state allows initial auto-check");
    MarkUpdateCheckedNow();
    Check(!ShouldAutoCheckUpdateNow(), "MarkUpdateCheckedNow throttles auto-check within 24h");
    Check(SetIgnoredUpdateVersion("1.3.0") && GetIgnoredUpdateVersion() == "1.3.0",
          "Ignored update version persists across reads");
}

void TestSsidSanitizationAndHideTrayPersistence(const std::wstring& test_dir) {
    detail::SetCorePathsForTest(test_dir);

    const char* s1 = "BISTU-5G";
    Check(SanitizeSsidBytes(reinterpret_cast<const uint8_t*>(s1), std::strlen(s1)) == "BISTU-5G",
          "SSID sanitize preserves ASCII SSID");

    const char* s2 = "北信科校园网";
    Check(SanitizeSsidBytes(reinterpret_cast<const uint8_t*>(s2), std::strlen(s2)) == "北信科校园网",
          "SSID sanitize preserves UTF-8 Chinese SSID");

    const uint8_t gbk_bistu[] = {0xB1, 0xB1, 0xD0, 0xC5, 0xBF, 0xC6}; // "北信科" in GBK
    Check(SanitizeSsidBytes(gbk_bistu, sizeof(gbk_bistu)) == "北信科",
          "SSID sanitize converts legacy GBK SSID to UTF-8");

    const uint8_t dirty[] = {'B', 'I', 'S', 'T', 'U', 0x01, '\r', '\n', 0x00, 0x00};
    Check(SanitizeSsidBytes(dirty, sizeof(dirty)) == "BISTU",
          "SSID sanitize strips control chars and trailing NULs");

    std::string over40(40, 'A');
    Check(SanitizeSsidBytes(reinterpret_cast<const uint8_t*>(over40.data()), over40.size()).size() == 32,
          "SSID sanitize clamps length to 32 bytes (802.11 limit)");

    Check(SanitizeSsidBytes(nullptr, 0).empty(), "SSID sanitize handles null/empty safely");

    Config cfg;
    cfg.username = "2025010001";
    cfg.password = "Secret123";
    cfg.hide_tray_icon = true;
    std::string err;
    Check(SaveConfig(cfg, err), "SaveConfig with HideTrayIcon=true succeeds");
    Config loaded;
    Check(LoadConfig(loaded) && loaded.hide_tray_icon, "LoadConfig restores HideTrayIcon=true");

    cfg.hide_tray_icon = false;
    Check(SaveConfig(cfg, err) && LoadConfig(loaded) && !loaded.hide_tray_icon,
          "LoadConfig restores HideTrayIcon=false");

    Check(FlushSystemDnsCache(), "Dynamic dnsapi.dll DnsFlushResolverCache executes cleanly");

    // 开机自启路径解析与防劫持纠偏逻辑（纯文件检测，零注册表副作用）
    Check(ExtractAutoStartExePath(L"\"C:\\Users\\Alice\\Desktop\\BistuLink.exe\" --minimized") ==
              L"C:\\Users\\Alice\\Desktop\\BistuLink.exe",
          "ExtractAutoStartExePath parses quoted command with args");
    Check(ExtractAutoStartExePath(L"C:\\Program Files\\BistuLink\\BistuLink.exe --minimized") ==
              L"C:\\Program Files\\BistuLink\\BistuLink.exe",
          "ExtractAutoStartExePath parses unquoted path containing spaces");
    Check(ExtractAutoStartExePath(L"  \"D:\\Tools\\BistuLink.exe\"  ") == L"D:\\Tools\\BistuLink.exe",
          "ExtractAutoStartExePath trims surrounding whitespace");

    std::wstring existing_old = test_dir + L"\\permanent_bistulink.exe";
    std::wstring secondary_copy = test_dir + L"\\downloads_copy.exe";
    std::wstring missing_old = test_dir + L"\\moved_away_bistulink.exe";
    detail::WriteFileAtomicUtf8(existing_old, "placeholder");
    Check(!ShouldSyncAutoStartRegistry(L"\"" + existing_old + L"\" --minimized", existing_old),
          "ShouldSyncAutoStartRegistry skips when path already matches");
    Check(!ShouldSyncAutoStartRegistry(L"\"" + existing_old + L"\" --minimized", secondary_copy),
          "ShouldSyncAutoStartRegistry does NOT hijack valid existing permanent target");
    Check(ShouldSyncAutoStartRegistry(L"\"" + missing_old + L"\" --minimized", secondary_copy),
          "ShouldSyncAutoStartRegistry heals registry when old target was moved or deleted");
}

} // namespace

int main(int argc, char** argv) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    TestJsonAndSurrogatePairs();
    TestChunkedDecoding();
    TestIpSegmentFiltering();
    TestDynamicPortalTrustBoundary();
    TestDeterministicAuthFailureAndMasking();
    TestDnsPacketBuildAndParse();
    TestSecureStringZeroing();

    std::wstring test_dir = CreateTempTestDir();
    TestPortalCacheIsolationAndDpapiPersistence(test_dir);
    TestLoopbackIntegrationFlows(test_dir);
    TestUpdaterCryptoAndManifest(test_dir);
    TestSsidSanitizationAndHideTrayPersistence(test_dir);
    RemoveTempTestDir(test_dir);

    // 可选只读在线探针自检（传入 --live-probe 时验证物理口 UDP DNS + Schannel TLS，绝不断网）
    bool run_live = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--live-probe") == 0) run_live = true;
    }
    if (run_live) {
        InitCorePaths();
        NetIdentity nic = GetActiveCampusIdentity();
        std::cout << "[LIVE] Active NIC: " << nic.adapter_name
                  << " SSID=" << (nic.ssid.empty() ? "(none)" : nic.ssid)
                  << " IP=" << nic.ip
                  << " ifIndex=" << nic.if_index << " DNS count=" << nic.dns_servers.size() << "\n";
        Config cfg;
        std::string reason;
        NcsiProbeResult ncsi;
        bool online = TestOnline(cfg, 3500, 4500, &reason, &ncsi);
        std::cout << "[LIVE] TestOnline=" << (online ? "TRUE" : "FALSE")
                  << " ncsi.passed=" << (ncsi.passed ? "true" : "false")
                  << " reason=" << (reason.empty() ? "(none)" : reason) << "\n";
        Check(nic.has_valid_ip, "Live check detects physical NIC");
        Check(online, "Live check physical UDP DNS + Schannel TLS strict probe");
    }

    WSACleanup();
    std::cout << "\nSummary: " << g_pass << " passed, " << g_fail << " failed.\n";
    return g_fail == 0 ? 0 : 1;
}
