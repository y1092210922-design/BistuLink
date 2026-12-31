#include "../src/core.h"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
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
    // 放行真实高校 CGNAT 100.64.x.x 和通用 Dr.COM 10.0.0.x
    Check(IsValidPhysicalClientIp("100.64.12.34"), "Allow CGNAT 100.64.0.0/10 campus network");
    Check(IsValidPhysicalClientIp("10.0.0.55"), "Allow 10.0.0.0/24 generic Dr.COM subnet");
    Check(IsValidPhysicalClientIp("10.153.233.71"), "Allow BISTU 10.153.x.x");
    // 拦截环回、链路本地与 Fake-IP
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

    // 同根域与白名单放行
    Check(IsTrustedDynamicPortalHost("lan.bistu.edu.cn", cfg), "Trust configured portal host");
    Check(IsTrustedDynamicPortalHost("wlan.bistu.edu.cn", cfg), "Trust same-root campus WLAN portal");
    Check(IsTrustedDynamicPortalHost("portal.custom-uni.edu.cn", cfg), "Trust explicit whitelist host");

    // 陌生咖啡厅/酒店/钓鱼热点全部拦截（P0-1 核心防线）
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

    // 验证不会因短密码污染时间戳，仅脱敏 URL 参数与学号
    std::string log = "[2026-12-31 12:30:00] GET /login?user_account=2025010011&user_password=123&ip=10.123.1.1";
    std::string safe = SanitizeLogLineForExport(log, "2025010011");
    Check(safe.find("2025010011") == std::string::npos, "Sanitize removes username");
    Check(safe.find("user_password=******") != std::string::npos, "Sanitize masks user_password param");
    Check(safe.find("10.123.1.1") != std::string::npos, "Sanitize preserves IP without short-password corruption");
    Check(safe.find("12:30:00") != std::string::npos, "Sanitize preserves timestamp");
}

void TestDnsPacketBuildAndParse() {
    auto pkt = BuildDnsQueryPacket("www.aliyun.com", 0x1234);
    Check(pkt.size() > 20 && pkt[0] == 0x12 && pkt[1] == 0x34, "BuildDnsQueryPacket header & tx_id");

    // 构造标准 DNS 响应包（含压缩指针 0xC0 0x0C + A 记录 223.5.5.5）
    std::vector<uint8_t> resp = pkt;
    resp[2] = 0x81; resp[3] = 0x80; // QR=1, RD=1, RA=1, NOERROR
    resp[6] = 0x00; resp[7] = 0x01; // ANCOUNT=1
    const uint8_t ans[] = {
        0xC0, 0x0C,             // Name pointer to offset 12
        0x00, 0x01,             // TYPE A
        0x00, 0x01,             // CLASS IN
        0x00, 0x00, 0x00, 0x3C, // TTL 60
        0x00, 0x04,             // RDLENGTH 4
        223, 5, 5, 5            // IP 223.5.5.5
    };
    resp.insert(resp.end(), std::begin(ans), std::end(ans));

    std::string ip;
    Check(ParseDnsARecordResponse(resp.data(), resp.size(), 0x1234, ip) && ip == "223.5.5.5",
          "ParseDnsARecordResponse extracts real A record");

    // 将 A 记录篡改为 Clash Fake-IP 198.18.0.12，必须拒收
    resp[resp.size() - 4] = 198;
    resp[resp.size() - 3] = 18;
    resp[resp.size() - 2] = 0;
    resp[resp.size() - 1] = 12;
    std::string fake_ip;
    Check(!ParseDnsARecordResponse(resp.data(), resp.size(), 0x1234, fake_ip),
          "ParseDnsARecordResponse rejects Fake-IP 198.18.x.x");
}

void TestSecureStringZeroing() {
    SecureString s("SuperSecretPass123");
    Check(s.size() == 18 && s.str() == "SuperSecretPass123", "SecureString stores value");
    s.Clear();
    Check(s.empty() && s.size() == 0, "SecureString clears cleanly");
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

    // 可选只读在线探针自检（传入 --live-probe 时验证物理口 UDP DNS + Schannel TLS，绝不断网）
    bool run_live = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--live-probe") == 0) run_live = true;
    }
    if (run_live) {
        InitCorePaths();
        NetIdentity nic = GetActiveCampusIdentity();
        std::cout << "[LIVE] Active NIC: " << nic.adapter_name << " IP=" << nic.ip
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
