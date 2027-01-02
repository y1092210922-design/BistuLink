#define SECURITY_WIN32

#include "internal.h"

#include <bcrypt.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <netlistmgr.h>
#include <objbase.h>
#include <schannel.h>
#include <security.h>
#include <wincrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <sstream>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace bistulink {

namespace {

constexpr int64_t kPortalCacheTtlSec = 7 * 24 * 3600; // 7 天自动过期

struct HostCacheEntry {
    std::string ip;
    int64_t updated_at = 0;
};

std::mutex g_cache_mutex;
bool g_cache_loaded = false;
std::map<std::string, HostCacheEntry> g_cache_mem;

std::atomic<bool> g_loopback_test_mode{false};
std::mutex g_routing_host_mutex;
std::string g_routing_portal_host = "lan.bistu.edu.cn";

std::mutex g_winhttp_mutex;
std::vector<HINTERNET> g_active_winhttp_handles;

struct ScopedWinHttpSession {
    HINTERNET h = nullptr;
    explicit ScopedWinHttpSession(HINTERNET handle) : h(handle) {
        if (h) detail::RegisterActiveWinHttpHandle(h);
    }
    ~ScopedWinHttpSession() {
        if (h && detail::UnregisterActiveWinHttpHandle(h)) {
            WinHttpCloseHandle(h);
        }
    }
};

bool IsLoopbackIpv4(const std::string& ip) {
    return ip == "127.0.0.1";
}

int RemainingMs(ULONGLONG deadline) {
    ULONGLONG now = GetTickCount64();
    if (now >= deadline) return 0;
    ULONGLONG diff = deadline - now;
    return (diff > 60000ULL) ? 60000 : static_cast<int>(diff);
}

bool SocketWait(SOCKET s, bool for_write, int timeout_ms) {
    if (timeout_ms <= 0 || detail::g_shutdown_requested.load()) return false;
    ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeout_ms);
    while (!detail::g_shutdown_requested.load()) {
        int rem = RemainingMs(deadline);
        if (rem <= 0) return false;
        int slice = std::min(rem, 200);
        fd_set rfds{}, wfds{}, efds{};
        FD_ZERO(&rfds); FD_ZERO(&wfds); FD_ZERO(&efds);
        if (for_write) FD_SET(s, &wfds);
        else FD_SET(s, &rfds);
        FD_SET(s, &efds);
        timeval tv{slice / 1000, (slice % 1000) * 1000};
        int r = select(0, for_write ? nullptr : &rfds, for_write ? &wfds : nullptr, &efds, &tv);
        if (r < 0) return false;
        if (r > 0) {
            if (FD_ISSET(s, &efds)) return false;
            return for_write ? (FD_ISSET(s, &wfds) != 0) : (FD_ISSET(s, &rfds) != 0);
        }
    }
    return false;
}

bool SendAllDeadline(SOCKET s, const char* data, size_t len, ULONGLONG deadline) {
    size_t sent = 0;
    while (sent < len) {
        int rem = RemainingMs(deadline);
        if (rem <= 0) return false;
        int n = send(s, data + sent, static_cast<int>(len - sent), 0);
        if (n > 0) {
            sent += static_cast<size_t>(n);
        } else if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            if (!SocketWait(s, true, rem)) return false;
        } else {
            return false;
        }
    }
    return true;
}

int RecvSomeDeadline(SOCKET s, char* buf, int cap, ULONGLONG deadline) {
    while (true) {
        int rem = RemainingMs(deadline);
        if (rem <= 0) return -2; // timeout
        int n = recv(s, buf, cap, 0);
        if (n > 0) return n;
        if (n == 0) return 0; // EOF
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            if (!SocketWait(s, false, rem)) return -2;
            continue;
        }
        return -1;
    }
}

SOCKET ConnectPhysicalTcp(const std::string& ip, int port, const NetIdentity& nic, ULONGLONG deadline) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<u_short>(port));
    if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) return INVALID_SOCKET;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;

    bool skip_nic_bind = (g_loopback_test_mode.load() && IsLoopbackIpv4(ip));
    if (!skip_nic_bind && nic.has_valid_ip && nic.if_index > 0) {
        detail::BindSocketToPhysicalNic(s, nic.if_index, nic.ip);
    }

    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    int rc = connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (rc == 0) return s;

    if (WSAGetLastError() == WSAEWOULDBLOCK) {
        int rem = RemainingMs(deadline);
        if (rem > 0 && SocketWait(s, true, rem)) {
            int serr = 0, slen = sizeof(serr);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&serr), &slen) == 0 && serr == 0) {
                return s;
            }
        }
    }
    closesocket(s);
    return INVALID_SOCKET;
}

// 零拷贝增量 Chunked 结束判定：记住已完整扫过的 chunk 边界 scan_pos，O(N) 避免 O(N^2) 拷贝
bool IsChunkedBodyComplete(const char* data, size_t len, size_t& scan_pos) {
    auto find_seq = [&](size_t from, const char* seq, size_t seq_len) -> size_t {
        if (from + seq_len > len) return std::string::npos;
        for (size_t i = from; i + seq_len <= len; ++i) {
            if (std::memcmp(data + i, seq, seq_len) == 0) return i;
        }
        return std::string::npos;
    };

    size_t pos = scan_pos;
    while (pos < len) {
        size_t crlf = find_seq(pos, "\r\n", 2);
        if (crlf == std::string::npos) return false;
        std::string hex(data + pos, crlf - pos);
        size_t semi = hex.find(';');
        if (semi != std::string::npos) hex.resize(semi);
        size_t chunk_sz = 0;
        try {
            chunk_sz = std::stoul(detail::Trim(hex), nullptr, 16);
        } catch (...) {
            return false;
        }
        size_t data_start = crlf + 2;
        if (chunk_sz == 0) {
            // 终结块后应至少有 \r\n（允许可选 trailer + \r\n\r\n）
            if (data_start + 2 <= len && data[data_start] == '\r' && data[data_start + 1] == '\n') {
                scan_pos = data_start + 2;
                return true;
            }
            if (find_seq(data_start, "\r\n\r\n", 4) != std::string::npos) {
                scan_pos = len;
                return true;
            }
            return false;
        }
        if (data_start + chunk_sz + 2 > len) return false;
        pos = data_start + chunk_sz + 2;
        scan_pos = pos;
    }
    return false;
}

std::string ResolveRedirectUrl(const detail::ParsedUrl& base, const std::string& loc) {
    std::string t = detail::Trim(loc);
    if (t.empty()) return "";
    if (detail::ContainsI(t, "http://") || detail::ContainsI(t, "https://")) {
        if (t.rfind("http://", 0) == 0 || t.rfind("https://", 0) == 0 ||
            detail::ToLowerAscii(t.substr(0, 7)) == "http://" ||
            detail::ToLowerAscii(t.substr(0, 8)) == "https://") {
            return t;
        }
    }
    if (t.rfind("//", 0) == 0) return base.scheme + ":" + t;
    if (t[0] == '/') return detail::BuildEndpointUrl(base.scheme, base.host, base.port, t);
    std::string base_dir = base.path_query;
    size_t q = base_dir.find('?');
    if (q != std::string::npos) base_dir = base_dir.substr(0, q);
    size_t sl = base_dir.rfind('/');
    base_dir = (sl != std::string::npos) ? base_dir.substr(0, sl + 1) : "/";
    return detail::BuildEndpointUrl(base.scheme, base.host, base.port, base_dir + t);
}

bool IsVirtualAdapterName(const std::string& text) {
    static const char* kPats[] = {
        "virtual", "hyper-v", "wintun", "clash", "mihomo", "flclash", "sing-box",
        "nekobox", "v2ray", "tailscale", "wireguard", "tap-", "tun", "utun",
        "vmware", "virtualbox", "loopback", "zerotier", "vethernet", "sangfor",
        "openvpn", "bluetooth", "npcap", "teredo", "isatap", "miniport",
        "kernel debug", "wsl", "docker", "radmin", "hamachi", "meta"
    };
    std::string low = detail::ToLowerAscii(text);
    for (const char* p : kPats) {
        if (low.find(p) != std::string::npos) return true;
    }
    return false;
}

bool IsVirtualMacOui(const std::string& mac) {
    if (mac.size() < 6) return true;
    static const char* kOuis[] = {"00155D", "005056", "000C29", "000569", "0A0027", "001C42", "525400"};
    for (const char* o : kOuis) {
        if (mac.compare(0, 6, o) == 0) return true;
    }
    return false;
}

DWORD QueryBestInterfaceIndex(const char* ipv4_str) {
    IN_ADDR addr{};
    if (inet_pton(AF_INET, ipv4_str, &addr) != 1) return 0;
    DWORD idx = 0;
    return (GetBestInterface(addr.S_un.S_addr, &idx) == NO_ERROR) ? idx : 0;
}

void EnsureHostCacheLoadedLocked() {
    if (g_cache_loaded) return;
    g_cache_loaded = true;
    g_cache_mem.clear();
    std::string raw;
    if (!detail::ReadFileBytes(detail::g_cache_path, raw)) return;
    int64_t now_ts = static_cast<int64_t>(std::time(nullptr));
    std::istringstream iss(raw);
    std::string line;
    while (std::getline(iss, line)) {
        line = detail::Trim(line);
        if (line.empty()) continue;
        size_t p1 = line.find('|');
        if (p1 == std::string::npos) {
            // 兼容旧版单 IP 缓存，挂在 "*" 兜底键下
            if (IsRealLanOrPublicIp(line)) {
                g_cache_mem["*"] = HostCacheEntry{line, now_ts};
            }
            continue;
        }
        size_t p2 = line.find('|', p1 + 1);
        std::string host = detail::ToLowerAscii(detail::Trim(line.substr(0, p1)));
        std::string ip = detail::Trim(p2 == std::string::npos ? line.substr(p1 + 1) : line.substr(p1 + 1, p2 - p1 - 1));
        int64_t ts = (p2 == std::string::npos) ? now_ts : std::atoll(line.substr(p2 + 1).c_str());
        if (!host.empty() && IsRealLanOrPublicIp(ip)) {
            if (ts <= 0 || (now_ts - ts) <= kPortalCacheTtlSec) {
                g_cache_mem[host] = HostCacheEntry{ip, ts > 0 ? ts : now_ts};
            }
        }
    }
}

void SaveHostCacheMapLocked() {
    std::ostringstream oss;
    for (const auto& kv : g_cache_mem) {
        if (kv.first == "*") continue;
        oss << kv.first << "|" << kv.second.ip << "|" << kv.second.updated_at << "\r\n";
    }
    detail::WriteFileAtomicUtf8(detail::g_cache_path, oss.str());
}

bool IsWinHttpTlsError(DWORD err) {
    return err == ERROR_WINHTTP_SECURE_FAILURE ||
           err == ERROR_WINHTTP_SECURE_CERT_CN_INVALID ||
           err == ERROR_WINHTTP_SECURE_INVALID_CA ||
           err == ERROR_WINHTTP_SECURE_CERT_DATE_INVALID ||
           err == ERROR_WINHTTP_SECURE_CERT_REVOKED ||
           err == ERROR_WINHTTP_SECURE_INVALID_CERT ||
           err == ERROR_WINHTTP_SECURE_CHANNEL_ERROR;
}

// ---------------------------------------------------------------------
// 物理口 Schannel (SSPI) TLS 1.2/1.3 严格证书链校验 + HTTPS HEAD 探针
// 彻底穿透 Clash / Mihomo / FlClash TUN + Fake-IP，零第三方库
// ---------------------------------------------------------------------
bool ProbeStrictHttpsPhysical(const std::string& url, const NetIdentity& nic, int timeout_ms, std::string& out_err) {
    detail::ParsedUrl pu = detail::ParseUrl(url);
    if (!pu.valid || !pu.is_https || pu.host.empty()) {
        out_err = "HTTPS URL 无效";
        return false;
    }

    ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(std::max(1500, timeout_ms));
    std::string target_ip;
    if (IsRealLanOrPublicIp(pu.host)) {
        target_ip = pu.host;
    } else if (!detail::ResolveHostViaPhysicalDns(pu.host, nic, std::min(1500, timeout_ms / 2), target_ip)) {
        out_err = "物理口 DNS 解析 " + pu.host + " 失败";
        return false;
    }

    SOCKET s = ConnectPhysicalTcp(target_ip, pu.port, nic, deadline);
    if (s == INVALID_SOCKET) {
        out_err = "物理口 TCP 连接 " + pu.host + ":" + std::to_string(pu.port) + " 失败";
        return false;
    }

    SCHANNEL_CRED sc{};
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION |
                 SCH_CRED_IGNORE_NO_REVOCATION_CHECK | SCH_CRED_IGNORE_REVOCATION_OFFLINE;

    CredHandle hCred{};
    TimeStamp ts{};
    SECURITY_STATUS ss = AcquireCredentialsHandleW(
        nullptr, const_cast<LPWSTR>(UNISP_NAME_W), SECPKG_CRED_OUTBOUND,
        nullptr, &sc, nullptr, nullptr, &hCred, &ts);
    if (ss != SEC_E_OK) {
        closesocket(s);
        out_err = "Schannel 初始化凭据失败";
        return false;
    }

    CtxtHandle hCtx{};
    bool has_ctx = false;
    auto cleanup = [&]() {
        if (has_ctx) DeleteSecurityContext(&hCtx);
        FreeCredentialsHandle(&hCred);
        closesocket(s);
    };

    std::wstring wHost = Utf8ToWide(pu.host);
    DWORD req_flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                      ISC_REQ_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM |
                      ISC_REQ_USE_SUPPLIED_CREDS;
    DWORD ctx_attr = 0;

    // 1. 发起 ClientHello（携带 SNI）
    SecBuffer out_bufs[1]{};
    out_bufs[0].BufferType = SECBUFFER_TOKEN;
    SecBufferDesc out_desc{SECBUFFER_VERSION, 1, out_bufs};

    ss = InitializeSecurityContextW(&hCred, nullptr, const_cast<LPWSTR>(wHost.c_str()),
                                    req_flags, 0, 0, nullptr, 0, &hCtx, &out_desc, &ctx_attr, &ts);
    if (ss != SEC_I_CONTINUE_NEEDED) {
        if (out_bufs[0].pvBuffer) FreeContextBuffer(out_bufs[0].pvBuffer);
        cleanup();
        out_err = "Schannel ClientHello 失败";
        return false;
    }
    has_ctx = true;

    if (out_bufs[0].cbBuffer > 0 && out_bufs[0].pvBuffer) {
        bool sent_ok = SendAllDeadline(s, static_cast<const char*>(out_bufs[0].pvBuffer), out_bufs[0].cbBuffer, deadline);
        FreeContextBuffer(out_bufs[0].pvBuffer);
        if (!sent_ok) {
            cleanup();
            out_err = "Schannel 发送 ClientHello 超时";
            return false;
        }
    }

    // 2. 完成 TLS 握手循环
    std::vector<char> io_buf;
    io_buf.reserve(16384);
    char tmp[8192];

    while (ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_INCOMPLETE_MESSAGE) {
        if (io_buf.empty() || ss == SEC_E_INCOMPLETE_MESSAGE) {
            int n = RecvSomeDeadline(s, tmp, sizeof(tmp), deadline);
            if (n <= 0) {
                cleanup();
                out_err = (n == -2) ? "物理口 TLS 握手超时" : "物理口 TLS 握手被重置(疑似网关劫持)";
                return false;
            }
            io_buf.insert(io_buf.end(), tmp, tmp + n);
            if (io_buf.size() > 256 * 1024) {
                cleanup();
                out_err = "TLS 握手报文异常过大";
                return false;
            }
        }

        SecBuffer in_bufs[2]{};
        in_bufs[0].pvBuffer = io_buf.data();
        in_bufs[0].cbBuffer = static_cast<unsigned long>(io_buf.size());
        in_bufs[0].BufferType = SECBUFFER_TOKEN;
        in_bufs[1].BufferType = SECBUFFER_EMPTY;
        SecBufferDesc in_desc{SECBUFFER_VERSION, 2, in_bufs};

        out_bufs[0].pvBuffer = nullptr;
        out_bufs[0].cbBuffer = 0;
        out_bufs[0].BufferType = SECBUFFER_TOKEN;

        ss = InitializeSecurityContextW(&hCred, &hCtx, const_cast<LPWSTR>(wHost.c_str()),
                                        req_flags, 0, 0, &in_desc, 0, nullptr, &out_desc, &ctx_attr, &ts);

        if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED ||
            (FAILED(ss) && (ctx_attr & ISC_RET_EXTENDED_ERROR))) {
            if (out_bufs[0].cbBuffer > 0 && out_bufs[0].pvBuffer) {
                bool sent_ok = SendAllDeadline(s, static_cast<const char*>(out_bufs[0].pvBuffer), out_bufs[0].cbBuffer, deadline);
                FreeContextBuffer(out_bufs[0].pvBuffer);
                if (!sent_ok) {
                    cleanup();
                    out_err = "TLS 握手发包超时";
                    return false;
                }
            }
        } else if (out_bufs[0].pvBuffer) {
            FreeContextBuffer(out_bufs[0].pvBuffer);
        }

        if (ss == SEC_E_INCOMPLETE_MESSAGE) continue;

        if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED) {
            if (in_bufs[1].BufferType == SECBUFFER_EXTRA && in_bufs[1].cbBuffer > 0) {
                size_t keep = in_bufs[1].cbBuffer;
                if (keep < io_buf.size()) {
                    std::memmove(io_buf.data(), io_buf.data() + (io_buf.size() - keep), keep);
                    io_buf.resize(keep);
                }
            } else {
                io_buf.clear();
            }
            continue;
        }

        cleanup();
        out_err = "HTTPS TLS 握手失败(疑似网关劫持)";
        return false;
    }

    // 3. 严格证书链 + 主机名(CN/SAN)校验（绝不跳过任何证书错误）
    PCCERT_CONTEXT pCert = nullptr;
    ss = QueryContextAttributesW(&hCtx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &pCert);
    if (ss != SEC_E_OK || !pCert) {
        cleanup();
        out_err = "HTTPS 证书校验失败(无法读取服务端证书)";
        return false;
    }

    CERT_CHAIN_PARA chain_para{};
    chain_para.cbSize = sizeof(chain_para);
    PCCERT_CHAIN_CONTEXT pChain = nullptr;
    BOOL chain_ok = CertGetCertificateChain(nullptr, pCert, nullptr, pCert->hCertStore, &chain_para, 0, nullptr, &pChain);
    if (!chain_ok || !pChain) {
        CertFreeCertificateContext(pCert);
        cleanup();
        out_err = "HTTPS 证书校验失败(无法构建证书链)";
        return false;
    }

    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl_para{};
    ssl_para.cbStruct = sizeof(ssl_para);
    ssl_para.dwAuthType = AUTHTYPE_SERVER;
    ssl_para.pwszServerName = const_cast<LPWSTR>(wHost.c_str());

    CERT_CHAIN_POLICY_PARA pol_para{};
    pol_para.cbSize = sizeof(pol_para);
    pol_para.pvExtraPolicyPara = &ssl_para;

    CERT_CHAIN_POLICY_STATUS pol_status{};
    pol_status.cbSize = sizeof(pol_status);

    BOOL pol_ok = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, pChain, &pol_para, &pol_status);
    DWORD cert_err = pol_status.dwError;
    CertFreeCertificateChain(pChain);
    CertFreeCertificateContext(pCert);

    if (!pol_ok || cert_err != 0) {
        cleanup();
        char hex_buf[32];
        std::snprintf(hex_buf, sizeof(hex_buf), "0x%08lX", static_cast<unsigned long>(cert_err));
        out_err = std::string("HTTPS 证书校验失败(疑似校园网劫持, cert=") + hex_buf + ")";
        return false;
    }

    // 4. 发送加密 HEAD 请求并校验真实 HTTP 状态行
    SecPkgContext_StreamSizes sizes{};
    if (QueryContextAttributesW(&hCtx, SECPKG_ATTR_STREAM_SIZES, &sizes) != SEC_E_OK) {
        cleanup();
        out_err = "Schannel StreamSizes 查询失败";
        return false;
    }

    std::string http_req = "HEAD " + pu.path_query + " HTTP/1.1\r\nHost: " +
                           detail::BuildHostHeader(pu.host, "https", pu.port) +
                           "\r\nUser-Agent: BistuLink/" BISTULINK_VERSION_STR
                           "\r\nConnection: close\r\n\r\n";

    std::vector<char> enc_buf(sizes.cbHeader + http_req.size() + sizes.cbTrailer);
    std::memcpy(enc_buf.data() + sizes.cbHeader, http_req.data(), http_req.size());

    SecBuffer enc_sbs[4]{};
    enc_sbs[0].pvBuffer = enc_buf.data();
    enc_sbs[0].cbBuffer = sizes.cbHeader;
    enc_sbs[0].BufferType = SECBUFFER_STREAM_HEADER;
    enc_sbs[1].pvBuffer = enc_buf.data() + sizes.cbHeader;
    enc_sbs[1].cbBuffer = static_cast<unsigned long>(http_req.size());
    enc_sbs[1].BufferType = SECBUFFER_DATA;
    enc_sbs[2].pvBuffer = enc_buf.data() + sizes.cbHeader + http_req.size();
    enc_sbs[2].cbBuffer = sizes.cbTrailer;
    enc_sbs[2].BufferType = SECBUFFER_STREAM_TRAILER;
    enc_sbs[3].BufferType = SECBUFFER_EMPTY;
    SecBufferDesc enc_desc{SECBUFFER_VERSION, 4, enc_sbs};

    if (EncryptMessage(&hCtx, 0, &enc_desc, 0) != SEC_E_OK) {
        cleanup();
        out_err = "Schannel 加密请求失败";
        return false;
    }

    size_t enc_total = enc_sbs[0].cbBuffer + enc_sbs[1].cbBuffer + enc_sbs[2].cbBuffer;
    if (!SendAllDeadline(s, enc_buf.data(), enc_total, deadline)) {
        cleanup();
        out_err = "HTTPS 请求发送超时";
        return false;
    }

    // 5. 解密首包响应，读取状态码
    std::string plain_resp;
    while (plain_resp.find("\r\n") == std::string::npos && plain_resp.size() < 8192) {
        if (io_buf.empty()) {
            int n = RecvSomeDeadline(s, tmp, sizeof(tmp), deadline);
            if (n <= 0) break;
            io_buf.insert(io_buf.end(), tmp, tmp + n);
        }

        SecBuffer dec_sbs[4]{};
        dec_sbs[0].pvBuffer = io_buf.data();
        dec_sbs[0].cbBuffer = static_cast<unsigned long>(io_buf.size());
        dec_sbs[0].BufferType = SECBUFFER_DATA;
        dec_sbs[1].BufferType = SECBUFFER_EMPTY;
        dec_sbs[2].BufferType = SECBUFFER_EMPTY;
        dec_sbs[3].BufferType = SECBUFFER_EMPTY;
        SecBufferDesc dec_desc{SECBUFFER_VERSION, 4, dec_sbs};

        ss = DecryptMessage(&hCtx, &dec_desc, 0, nullptr);
        if (ss == SEC_E_INCOMPLETE_MESSAGE) {
            int n = RecvSomeDeadline(s, tmp, sizeof(tmp), deadline);
            if (n <= 0) break;
            io_buf.insert(io_buf.end(), tmp, tmp + n);
            continue;
        }
        if (ss != SEC_E_OK && ss != SEC_I_CONTEXT_EXPIRED && ss != SEC_I_RENEGOTIATE) {
            break;
        }

        SecBuffer* extra = nullptr;
        for (int i = 0; i < 4; ++i) {
            if (dec_sbs[i].BufferType == SECBUFFER_DATA && dec_sbs[i].cbBuffer > 0) {
                plain_resp.append(static_cast<const char*>(dec_sbs[i].pvBuffer), dec_sbs[i].cbBuffer);
            } else if (dec_sbs[i].BufferType == SECBUFFER_EXTRA && dec_sbs[i].cbBuffer > 0) {
                extra = &dec_sbs[i];
            }
        }
        if (extra) {
            size_t keep = extra->cbBuffer;
            std::memmove(io_buf.data(), extra->pvBuffer, keep);
            io_buf.resize(keep);
        } else {
            io_buf.clear();
        }
        if (ss == SEC_I_CONTEXT_EXPIRED) break;
    }

    cleanup();

    size_t sp1 = plain_resp.find(' ');
    int status = (sp1 != std::string::npos) ? std::atoi(plain_resp.c_str() + sp1 + 1) : 0;
    if (status == 200 || status == 204 || status == 301 || status == 302) {
        // 已通过严格证书链+SNI验证且对端正常响应 HTTP（如 aliyun/baidu 偶发 301/302 到 www 仍属于真实已验证站点）
        return true;
    }
    if (status > 0) {
        out_err = "物理口 HTTPS 收到异常状态码 HTTP " + std::to_string(status);
    } else {
        out_err = "物理口 HTTPS 响应为空或超时";
    }
    return false;
}

} // namespace

// ---------------------------------------------------------------------
// Pure Testable Network Helpers (Public in core.h)
// ---------------------------------------------------------------------
bool IsRealLanOrPublicIp(const std::string& ip) {
    int o[4]{};
    if (!detail::ParseIpv4Octets(ip, o)) return false;
    if (o[0] == 0 || o[0] == 127) return false;
    if (o[0] == 169 && o[1] == 254) return false;
    if (o[0] == 198 && (o[1] == 18 || o[1] == 19)) return false; // RFC 2544 / Clash Fake-IP
    return true;
}

bool IsValidPhysicalClientIp(const std::string& ip) {
    // 放行 100.64.0.0/10（大量高校真实 CGNAT 校园网）与 10.0.0.0/24（通用 Dr.COM 预设网段）
    // 虚拟网卡由 TunnelType + 适配器特征 + OUI 识别排除，不再粗暴误杀合法内网段
    return IsRealLanOrPublicIp(ip);
}

std::string DecodeChunkedBody(const std::string& body) {
    std::string out;
    size_t pos = 0;
    while (pos < body.size()) {
        size_t crlf = body.find("\r\n", pos);
        if (crlf == std::string::npos) break;
        std::string hex = body.substr(pos, crlf - pos);
        size_t semi = hex.find(';');
        if (semi != std::string::npos) hex = hex.substr(0, semi);
        size_t chunk_sz = 0;
        try {
            chunk_sz = std::stoul(detail::Trim(hex), nullptr, 16);
        } catch (...) {
            break;
        }
        pos = crlf + 2;
        if (chunk_sz == 0) break;
        if (pos + chunk_sz > body.size()) {
            out.append(body.data() + pos, body.size() - pos);
            break;
        }
        out.append(body.data() + pos, chunk_sz);
        pos += chunk_sz;
        if (pos + 2 <= body.size() && body[pos] == '\r' && body[pos + 1] == '\n') pos += 2;
    }
    return out;
}

std::vector<uint8_t> BuildDnsQueryPacket(const std::string& host, uint16_t tx_id) {
    std::string clean = detail::Trim(host);
    while (!clean.empty() && clean.back() == '.') clean.pop_back();
    if (clean.empty() || clean.size() > 253) return {};

    std::vector<uint8_t> pkt;
    pkt.reserve(64);
    // DNS Header (12 bytes): ID, Flags=0x0100 (RD=1), QDCOUNT=1, AN/NS/AR=0
    pkt.push_back(static_cast<uint8_t>((tx_id >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(tx_id & 0xFF));
    pkt.push_back(0x01); pkt.push_back(0x00);
    pkt.push_back(0x00); pkt.push_back(0x01);
    pkt.push_back(0x00); pkt.push_back(0x00);
    pkt.push_back(0x00); pkt.push_back(0x00);
    pkt.push_back(0x00); pkt.push_back(0x00);

    size_t start = 0;
    while (start < clean.size()) {
        size_t dot = clean.find('.', start);
        size_t end = (dot == std::string::npos) ? clean.size() : dot;
        size_t len = end - start;
        if (len == 0 || len > 63) return {};
        pkt.push_back(static_cast<uint8_t>(len));
        for (size_t i = start; i < end; ++i) pkt.push_back(static_cast<uint8_t>(clean[i]));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    pkt.push_back(0x00); // root label
    pkt.push_back(0x00); pkt.push_back(0x01); // QTYPE = A
    pkt.push_back(0x00); pkt.push_back(0x01); // QCLASS = IN
    return pkt;
}

bool ParseDnsARecordResponse(const uint8_t* data, size_t len, uint16_t expected_tx_id,
                             std::string& out_ip, const std::string& expected_host) {
    if (!data || len < 12) return false;
    uint16_t id = static_cast<uint16_t>((data[0] << 8) | data[1]);
    if (id != expected_tx_id) return false;
    uint16_t flags = static_cast<uint16_t>((data[2] << 8) | data[3]);
    if ((flags & 0x8000) == 0) return false; // must be response
    if ((flags & 0x000F) != 0) return false; // RCODE must be NOERROR

    uint16_t qdcount = static_cast<uint16_t>((data[4] << 8) | data[5]);
    uint16_t ancount = static_cast<uint16_t>((data[6] << 8) | data[7]);
    if (ancount == 0) return false;
    if (!expected_host.empty() && qdcount == 0) return false;

    auto decode_name = [&](size_t& off, std::string* out_name) -> bool {
        if (out_name) out_name->clear();
        size_t cur = off;
        bool jumped = false;
        int steps = 0;
        while (cur < len) {
            uint8_t l = data[cur];
            if (l == 0) {
                if (!jumped) off = cur + 1;
                return true;
            }
            if ((l & 0xC0) == 0xC0) {
                if (cur + 2 > len) return false;
                uint16_t ptr = static_cast<uint16_t>(((l & 0x3F) << 8) | data[cur + 1]);
                if (ptr >= len) return false;
                if (!jumped) {
                    off = cur + 2;
                    jumped = true;
                }
                cur = ptr;
                if (++steps > 64) return false;
                continue;
            }
            if ((l & 0xC0) != 0) return false;
            if (cur + 1 + l > len) return false;
            if (out_name) {
                if (!out_name->empty()) out_name->push_back('.');
                out_name->append(reinterpret_cast<const char*>(data + cur + 1), l);
            }
            cur += 1 + l;
            if (++steps > 64) return false;
        }
        return false;
    };

    std::string norm_expected = detail::ToLowerAscii(detail::Trim(expected_host));
    while (!norm_expected.empty() && norm_expected.back() == '.') norm_expected.pop_back();

    size_t off = 12;
    bool q_matched = norm_expected.empty();
    for (uint16_t q = 0; q < qdcount; ++q) {
        std::string qname;
        if (!decode_name(off, norm_expected.empty() ? nullptr : &qname) || off + 4 > len) return false;
        uint16_t qtype = static_cast<uint16_t>((data[off] << 8) | data[off + 1]);
        uint16_t qclass = static_cast<uint16_t>((data[off + 2] << 8) | data[off + 3]);
        off += 4;
        if (!norm_expected.empty() && q == 0) {
            std::string lq = detail::ToLowerAscii(qname);
            while (!lq.empty() && lq.back() == '.') lq.pop_back();
            if (lq == norm_expected && qtype == 1 && qclass == 1) {
                q_matched = true;
            }
        }
    }
    if (!q_matched) return false;

    for (uint16_t a = 0; a < ancount; ++a) {
        if (!decode_name(off, nullptr) || off + 10 > len) return false;
        uint16_t rtype = static_cast<uint16_t>((data[off] << 8) | data[off + 1]);
        uint16_t rclass = static_cast<uint16_t>((data[off + 2] << 8) | data[off + 3]);
        uint16_t rdlen = static_cast<uint16_t>((data[off + 8] << 8) | data[off + 9]);
        off += 10;
        if (off + rdlen > len) return false;
        if (rtype == 1 && rclass == 1 && rdlen == 4) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                          data[off], data[off + 1], data[off + 2], data[off + 3]);
            std::string ip(buf);
            if (IsRealLanOrPublicIp(ip)) {
                out_ip = ip;
                return true;
            }
        }
        off += rdlen;
    }
    return false;
}

namespace detail {

bool ParseIpv4Octets(const std::string& ip, int o[4]) {
    unsigned int a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (sscanf_s(ip.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra, 1u) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    o[0] = static_cast<int>(a); o[1] = static_cast<int>(b);
    o[2] = static_cast<int>(c); o[3] = static_cast<int>(d);
    return true;
}

bool IsBistuSegment(const std::string& ip) {
    int o[4]{};
    if (!ParseIpv4Octets(ip, o)) return false;
    return (o[0] == 10 && o[1] >= 144 && o[1] <= 159);
}

bool IsTenNet(const std::string& ip) {
    int o[4]{};
    if (!ParseIpv4Octets(ip, o)) return false;
    return (o[0] == 10);
}

ParsedUrl ParseUrl(const std::string& url) {
    ParsedUrl u;
    std::wstring wu = Utf8ToWide(url);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t scheme[16]{}, host[256]{}, path[2048]{}, extra[2048]{};
    uc.lpszScheme = scheme; uc.dwSchemeLength = _countof(scheme);
    uc.lpszHostName = host; uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path; uc.dwUrlPathLength = _countof(path);
    uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = _countof(extra);
    if (!WinHttpCrackUrl(wu.c_str(), static_cast<DWORD>(wu.size()), 0, &uc)) return u;
    u.valid = true;
    u.scheme = ToLowerAscii(WideToUtf8(std::wstring(uc.lpszScheme, uc.dwSchemeLength)));
    u.is_https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    u.host = WideToUtf8(std::wstring(uc.lpszHostName, uc.dwHostNameLength));
    u.port = uc.nPort;
    std::string p = WideToUtf8(std::wstring(uc.lpszUrlPath, uc.dwUrlPathLength));
    std::string e = WideToUtf8(std::wstring(uc.lpszExtraInfo, uc.dwExtraInfoLength));
    u.path_query = (p.empty() ? "/" : p) + e;
    return u;
}

std::string BuildEndpointUrl(const std::string& scheme, const std::string& host, int port, const std::string& pq) {
    bool is_def = ((scheme == "http" && port == 80) || (scheme == "https" && port == 443) || port <= 0);
    std::string p = (!pq.empty() && pq[0] == '/') ? pq : ("/" + pq);
    if (is_def) return scheme + "://" + host + p;
    return scheme + "://" + host + ":" + std::to_string(port) + p;
}

std::string BuildHostHeader(const std::string& host, const std::string& scheme, int port) {
    bool is_def = ((scheme == "http" && port == 80) || (scheme == "https" && port == 443) || port <= 0);
    return is_def ? host : (host + ":" + std::to_string(port));
}

bool BindSocketToPhysicalNic(SOCKET s, unsigned long if_index, const std::string& local_ip) {
    bool ok = false;
    if (if_index > 0) {
        DWORD net_if = htonl(static_cast<DWORD>(if_index));
        if (setsockopt(s, IPPROTO_IP, IP_UNICAST_IF,
                       reinterpret_cast<const char*>(&net_if), sizeof(net_if)) == 0) {
            ok = true;
        }
    }
    if (!local_ip.empty()) {
        sockaddr_in baddr{};
        baddr.sin_family = AF_INET;
        baddr.sin_port = 0;
        if (inet_pton(AF_INET, local_ip.c_str(), &baddr.sin_addr) == 1) {
            if (bind(s, reinterpret_cast<sockaddr*>(&baddr), sizeof(baddr)) == 0) {
                ok = true;
            }
        }
    }
    return ok;
}

void SetLoopbackTestMode(bool enable) {
    g_loopback_test_mode.store(enable);
}

bool IsLoopbackTestMode() {
    return g_loopback_test_mode.load();
}

void SetActivePortalHostForRouting(const std::string& host) {
    std::string h = ToLowerAscii(Trim(host));
    std::lock_guard<std::mutex> lk(g_routing_host_mutex);
    g_routing_portal_host = h.empty() ? "lan.bistu.edu.cn" : h;
}

void ResetHostCacheForTest() {
    std::lock_guard<std::mutex> lk(g_cache_mutex);
    g_cache_loaded = false;
    g_cache_mem.clear();
}

void RegisterActiveWinHttpHandle(void* handle) {
    if (!handle) return;
    std::lock_guard<std::mutex> lk(g_winhttp_mutex);
    g_active_winhttp_handles.push_back(static_cast<HINTERNET>(handle));
}

bool UnregisterActiveWinHttpHandle(void* handle) {
    if (!handle) return false;
    std::lock_guard<std::mutex> lk(g_winhttp_mutex);
    auto it = std::find(g_active_winhttp_handles.begin(), g_active_winhttp_handles.end(), static_cast<HINTERNET>(handle));
    if (it == g_active_winhttp_handles.end()) return false;
    g_active_winhttp_handles.erase(it);
    return true;
}

void AbortActiveWinHttpHandles() {
    std::vector<HINTERNET> to_close;
    {
        std::lock_guard<std::mutex> lk(g_winhttp_mutex);
        to_close.swap(g_active_winhttp_handles);
    }
    for (HINTERNET h : to_close) {
        if (h) WinHttpCloseHandle(h);
    }
}

bool ResolveHostViaPhysicalDns(const std::string& host, const NetIdentity& nic, int timeout_ms, std::string& out_ip) {
    out_ip.clear();
    if (host.empty()) return false;
    if (g_loopback_test_mode.load() && IsLoopbackIpv4(host)) {
        out_ip = host;
        return true;
    }
    if (IsRealLanOrPublicIp(host)) {
        out_ip = host;
        return true;
    }

    // 1. 优先向物理网卡 DHCP 分配的真实 DNS（外加国内公共兜底）通过 IP_UNICAST_IF 直发 UDP 53 查询，绕过 TUN Fake-IP
    if (nic.has_valid_ip && nic.if_index > 0) {
        std::vector<std::string> servers = nic.dns_servers;
        auto add_unique = [&](const char* ip) {
            if (std::find(servers.begin(), servers.end(), ip) == servers.end()) servers.emplace_back(ip);
        };
        add_unique("223.5.5.5");
        add_unique("114.114.114.114");

        ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(std::max(800, timeout_ms));

        for (size_t idx = 0; idx < servers.size() && idx < 4; ++idx) {
            int rem = RemainingMs(deadline);
            if (rem <= 0 || g_shutdown_requested.load()) break;
            int per_try = std::min(rem, 900);

            uint16_t tx_id = 0;
            if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&tx_id), sizeof(tx_id),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0 || tx_id == 0) {
                tx_id = static_cast<uint16_t>(((GetTickCount64() ^ GetCurrentThreadId() ^ (idx * 7919ULL)) & 0xFFFF) | 1);
            }
            std::vector<uint8_t> query = BuildDnsQueryPacket(host, tx_id);
            if (query.empty()) break;

            SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (s == INVALID_SOCKET) continue;
            BindSocketToPhysicalNic(s, nic.if_index, nic.ip);
            u_long nb = 1;
            ioctlsocket(s, FIONBIO, &nb);

            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_port = htons(53);
            if (inet_pton(AF_INET, servers[idx].c_str(), &dst.sin_addr) != 1) {
                closesocket(s);
                continue;
            }

            sendto(s, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()),
                   0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));

            ULONGLONG try_deadline = GetTickCount64() + static_cast<ULONGLONG>(per_try);
            while (!g_shutdown_requested.load()) {
                int wait_ms = RemainingMs(try_deadline);
                if (wait_ms <= 0) break;
                if (!SocketWait(s, false, wait_ms)) break;
                uint8_t rbuf[512]{};
                sockaddr_in from{};
                int from_len = sizeof(from);
                int n = recvfrom(s, reinterpret_cast<char*>(rbuf), sizeof(rbuf), 0,
                                 reinterpret_cast<sockaddr*>(&from), &from_len);
                if (n <= 12) continue;
                // 严格校验回包源 IP 与源端口(53)，防第三方伪造 UDP 回包
                if (from.sin_family != AF_INET ||
                    from.sin_addr.s_addr != dst.sin_addr.s_addr ||
                    ntohs(from.sin_port) != 53) {
                    continue;
                }
                if (ParseDnsARecordResponse(rbuf, static_cast<size_t>(n), tx_id, out_ip, host)) {
                    closesocket(s);
                    return true;
                }
            }
            closesocket(s);
        }
    }

    // 2. 回退系统 getaddrinfo，但严格拒绝 Fake-IP (198.18.x.x / 198.19.x.x)
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* addrs = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &addrs) == 0 && addrs) {
        for (addrinfo* p = addrs; p != nullptr; p = p->ai_next) {
            auto* sin = reinterpret_cast<sockaddr_in*>(p->ai_addr);
            char buf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
                std::string ip(buf);
                if (IsRealLanOrPublicIp(ip)) {
                    out_ip = ip;
                    freeaddrinfo(addrs);
                    return true;
                }
            }
        }
        freeaddrinfo(addrs);
    }
    return false;
}

std::string ReadCachedPortalIp(const std::string& host) {
    std::lock_guard<std::mutex> lk(g_cache_mutex);
    EnsureHostCacheLoadedLocked();
    int64_t now_ts = static_cast<int64_t>(std::time(nullptr));
    auto valid_entry = [&](const std::string& k) -> std::string {
        auto it = g_cache_mem.find(k);
        if (it == g_cache_mem.end()) return "";
        if (it->second.updated_at > 0 && (now_ts - it->second.updated_at) > kPortalCacheTtlSec) {
            g_cache_mem.erase(it);
            return "";
        }
        return it->second.ip;
    };

    if (!host.empty()) {
        std::string key = ToLowerAscii(Trim(host));
        std::string ip = valid_entry(key);
        if (!ip.empty()) return ip;
        // 严格域名隔离 [AUD-03]：仅默认北信科域名兼容历史单 IP 键 "*"，绝不跨域名串台返回其他主机 IP
        if (key == "lan.bistu.edu.cn") return valid_entry("*");
        return "";
    }
    std::string def_ip = valid_entry("lan.bistu.edu.cn");
    if (!def_ip.empty()) return def_ip;
    return valid_entry("*");
}

void SaveCachedPortalIp(const std::string& host, const std::string& ip) {
    if (host.empty() || !IsRealLanOrPublicIp(ip)) return;
    std::string key = ToLowerAscii(Trim(host));
    std::lock_guard<std::mutex> lk(g_cache_mutex);
    EnsureHostCacheLoadedLocked();
    int64_t now_ts = static_cast<int64_t>(std::time(nullptr));
    auto it = g_cache_mem.find(key);
    if (it != g_cache_mem.end() && it->second.ip == ip && (now_ts - it->second.updated_at) < 3600) {
        return;
    }
    g_cache_mem[key] = HostCacheEntry{ip, now_ts};
    SaveHostCacheMapLocked();
}

ResolvedHost ResolveHostWithCache(const std::string& host_name, bool allow_save_cache) {
    ResolvedHost rh;
    rh.host_name = host_name;
    if (host_name.empty()) return rh;
    if ((g_loopback_test_mode.load() && IsLoopbackIpv4(host_name)) || IsRealLanOrPublicIp(host_name)) {
        rh.connect_host = host_name;
        rh.resolved_ip = host_name;
        rh.dns_ok = true;
        return rh;
    }

    NetIdentity nic = GetActiveCampusIdentity();
    std::string ip;
    if (ResolveHostViaPhysicalDns(host_name, nic, 2000, ip)) {
        rh.resolved_ip = ip;
        rh.connect_host = ip; // 直接使用已验证非 Fake-IP 的真实物理 IP，避免重复解析踩坑
        rh.dns_ok = true;
        if (allow_save_cache) {
            SaveCachedPortalIp(host_name, ip);
        }
        return rh;
    }

    std::string cached = ReadCachedPortalIp(host_name);
    if (!cached.empty()) {
        rh.connect_host = cached;
        rh.resolved_ip = cached;
        rh.used_cache = true;
    }
    return rh;
}

bool TestTcpPort(const std::string& target, int port, int timeout_ms) {
    if (target.empty() || port <= 0) return false;
    NetIdentity nic = GetActiveCampusIdentity();
    std::string ip;
    if (!ResolveHostViaPhysicalDns(target, nic, std::min(timeout_ms, 1500), ip)) return false;
    ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(std::max(500, timeout_ms));
    SOCKET s = ConnectPhysicalTcp(ip, port, nic, deadline);
    if (s == INVALID_SOCKET) return false;
    closesocket(s);
    return true;
}

// 加固原生 Winsock2 物理口直通 HTTP/1.1：Total Deadline + Content-Length/Chunked 提前收尾 + 受控 302 跟随
static HttpResult InvokeBoundHttpSingle(const std::string& url,
                                        const NetIdentity& nic,
                                        const std::string& method,
                                        const std::string& body,
                                        const std::string& content_type,
                                        const std::string& referer,
                                        const std::string& host_header,
                                        ULONGLONG deadline) {
    HttpResult res;
    res.effective_url = url;
    ParsedUrl pu = ParseUrl(url);
    if (!pu.valid || pu.is_https) { res.error = "BoundHTTP only supports HTTP"; return res; }

    std::string ip;
    int dns_budget = std::min(RemainingMs(deadline), 1800);
    if (!ResolveHostViaPhysicalDns(pu.host, nic, dns_budget, ip)) {
        res.error = "Physical DNS resolve failed";
        return res;
    }

    SOCKET s = ConnectPhysicalTcp(ip, pu.port, nic, deadline);
    if (s == INVALID_SOCKET) {
        res.win_err = WSAGetLastError();
        res.error = "BoundHTTP connect failed";
        return res;
    }

    std::string effective_host = host_header.empty() ? BuildHostHeader(pu.host, "http", pu.port) : host_header;
    std::ostringstream req;
    req << method << " " << pu.path_query << " HTTP/1.1\r\n"
        << "Host: " << effective_host << "\r\n"
        << "User-Agent: BistuLink/" BISTULINK_VERSION_STR "\r\n"
        << "Accept: */*\r\n";
    if (!referer.empty()) req << "Referer: " << referer << "\r\n";
    if (!content_type.empty()) req << "Content-Type: " << content_type << "\r\n";
    if (!body.empty()) req << "Content-Length: " << body.size() << "\r\n";
    req << "Connection: close\r\n\r\n";
    std::string req_str = req.str();
    if (!body.empty()) req_str.append(body);

    bool sent_ok = SendAllDeadline(s, req_str.data(), req_str.size(), deadline);
    if (!req_str.empty()) SecureZeroMemory(&req_str[0], req_str.size());
    if (!sent_ok) {
        res.win_err = WSAGetLastError();
        res.error = "BoundHTTP send failed";
        closesocket(s);
        return res;
    }

    std::string resp;
    char buf[4096];
    size_t hdr_end = std::string::npos;
    long long content_len = -1;
    bool is_chunked = false;
    bool parsed_headers = false;
    size_t chunk_scan_pos = 0;

    while (resp.size() < 2 * 1024 * 1024) {
        int n = RecvSomeDeadline(s, buf, sizeof(buf), deadline);
        if (n <= 0) break;
        resp.append(buf, static_cast<size_t>(n));

        if (!parsed_headers) {
            hdr_end = resp.find("\r\n\r\n");
            if (hdr_end != std::string::npos) {
                parsed_headers = true;
                std::istringstream hs(resp.substr(0, hdr_end));
                std::string line;
                if (std::getline(hs, line)) {
                    if (!line.empty() && line.back() == '\r') line.pop_back();
                    size_t sp1 = line.find(' ');
                    if (sp1 != std::string::npos) res.status = std::atoi(line.c_str() + sp1 + 1);
                }
                while (std::getline(hs, line)) {
                    if (!line.empty() && line.back() == '\r') line.pop_back();
                    size_t col = line.find(':');
                    if (col == std::string::npos) continue;
                    std::string k = ToLowerAscii(Trim(line.substr(0, col)));
                    std::string v = Trim(line.substr(col + 1));
                    if (k == "content-type") res.content_type = v;
                    else if (k == "location") res.location = v;
                    else if (k == "content-length") content_len = std::atoll(v.c_str());
                    else if (k == "transfer-encoding" && ContainsI(v, "chunked")) is_chunked = true;
                }
                // HEAD 或 204/304 无消息体，立刻收尾消除 Keep-Alive 傻等
                if (method == "HEAD" || res.status == 204 || res.status == 304) break;
            }
        }

        if (parsed_headers) {
            size_t body_got = resp.size() - (hdr_end + 4);
            if (content_len >= 0 && body_got >= static_cast<size_t>(content_len)) break;
            if (is_chunked && IsChunkedBodyComplete(resp.data() + hdr_end + 4, body_got, chunk_scan_pos)) break;
        }
    }
    closesocket(s);

    if (!parsed_headers) {
        res.error = "BoundHTTP malformed response";
        return res;
    }

    std::string raw_body = resp.substr(hdr_end + 4);
    if (content_len >= 0 && raw_body.size() > static_cast<size_t>(content_len)) {
        raw_body.resize(static_cast<size_t>(content_len));
    }
    if (is_chunked) raw_body = DecodeChunkedBody(raw_body);
    res.raw = DecodeHttpBytes(raw_body, res.content_type);
    return res;
}

static HttpResult InvokeBoundHttp(const std::string& url,
                                  const NetIdentity& nic,
                                  const std::string& method,
                                  const std::string& body,
                                  const std::string& content_type,
                                  const std::string& referer,
                                  const std::string& host_header,
                                  int timeout_ms,
                                  bool no_redirect) {
    ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(std::max(1000, timeout_ms));
    std::string cur_url = url;
    std::string cur_method = method;
    std::string cur_body = body;
    std::string cur_ct = content_type;
    std::string cur_host = host_header;

    constexpr int kMaxRedirects = 4;
    for (int hop = 0; hop <= kMaxRedirects; ++hop) {
        HttpResult r = InvokeBoundHttpSingle(cur_url, nic, cur_method, cur_body, cur_ct, referer, cur_host, deadline);
        if (no_redirect || r.status <= 0) return r;

        bool is_redir = (r.status == 301 || r.status == 302 || r.status == 303 || r.status == 307 || r.status == 308);
        if (!is_redir || r.location.empty() || hop == kMaxRedirects) return r;

        ParsedUrl base_pu = ParseUrl(cur_url);
        std::string next_url = ResolveRedirectUrl(base_pu, r.location);
        ParsedUrl next_pu = ParseUrl(next_url);
        if (!next_pu.valid || next_pu.is_https) return r;

        cur_url = next_url;
        cur_host.clear(); // 跳转后使用新目标 Host
        if (r.status == 303 || ((r.status == 301 || r.status == 302) && cur_method == "POST")) {
            cur_method = "GET";
            cur_body.clear();
            cur_ct.clear();
        }
    }
    return HttpResult{};
}

HttpResult InvokeDirectHttp(const std::string& url,
                            const std::string& method,
                            const std::string& body,
                            const std::string& content_type,
                            const std::string& referer,
                            const std::string& host_header,
                            int timeout_ms,
                            bool no_redirect) {
    HttpResult res;
    res.effective_url = url;
    ParsedUrl pu = ParseUrl(url);
    if (!pu.valid) { res.error = "Invalid URL"; return res; }

    // 纯 HTTP 请求走原生 Winsock2 物理口直通；检测到有效物理网卡时绝不回退未绑定 WinHTTP [AUD-07]
    if (!pu.is_https) {
        NetIdentity nic = GetActiveCampusIdentity();
        if (g_loopback_test_mode.load() && IsLoopbackIpv4(pu.host)) {
            return InvokeBoundHttp(url, nic, method, body, content_type, referer, host_header, timeout_ms, no_redirect);
        }
        if (nic.has_valid_ip && nic.if_index > 0) {
            return InvokeBoundHttp(url, nic, method, body, content_type, referer, host_header, timeout_ms, no_redirect);
        }
    }

    HINTERNET hSession = WinHttpOpen(L"BistuLink/" BISTULINK_VERSION_WSTR, WINHTTP_ACCESS_TYPE_NO_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) { res.error = "WinHttpOpen failed"; return res; }
    ScopedWinHttpSession session_guard(hSession);
    WinHttpSetTimeouts(hSession, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

    std::wstring wHost = Utf8ToWide(pu.host);
    HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), static_cast<INTERNET_PORT>(pu.port), 0);
    if (!hConnect) {
        res.error = "WinHttpConnect failed";
        return res;
    }

    std::wstring wMethod = Utf8ToWide(method);
    std::wstring wPath = Utf8ToWide(pu.path_query);
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, wMethod.c_str(), wPath.c_str(),
                                            nullptr, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            pu.is_https ? WINHTTP_FLAG_SECURE : 0);
    if (!hRequest) {
        res.error = "WinHttpOpenRequest failed";
        WinHttpCloseHandle(hConnect);
        return res;
    }
    ScopedWinHttpSession req_guard(hRequest);

    DWORD redir = no_redirect ? WINHTTP_OPTION_REDIRECT_POLICY_NEVER : WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));

    std::wstring headers;
    if (!host_header.empty()) headers += L"Host: " + Utf8ToWide(host_header) + L"\r\n";
    if (!referer.empty()) headers += L"Referer: " + Utf8ToWide(referer) + L"\r\n";
    if (!content_type.empty()) headers += L"Content-Type: " + Utf8ToWide(content_type) + L"\r\n";
    headers += L"Connection: close\r\n";

    LPVOID body_ptr = body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data());
    DWORD body_len = static_cast<DWORD>(body.size());

    if (!WinHttpSendRequest(hRequest, headers.c_str(), static_cast<DWORD>(headers.size()),
                            body_ptr, body_len, body_len, 0) ||
        !WinHttpReceiveResponse(hRequest, nullptr)) {
        res.win_err = GetLastError();
        res.error = "WinHTTP error " + std::to_string(res.win_err);
        WinHttpCloseHandle(hConnect);
        return res;
    }

    DWORD status = 0, status_sz = sizeof(status);
    if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX)) {
        res.status = static_cast<int>(status);
    }

    auto qh = [&](DWORD lvl) -> std::string {
        DWORD sz = 0;
        WinHttpQueryHeaders(hRequest, lvl, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &sz, WINHTTP_NO_HEADER_INDEX);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || sz == 0) return "";
        std::wstring buf(sz / sizeof(wchar_t), L'\0');
        if (!WinHttpQueryHeaders(hRequest, lvl, WINHTTP_HEADER_NAME_BY_INDEX, &buf[0], &sz, WINHTTP_NO_HEADER_INDEX)) return "";
        while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
        return WideToUtf8(buf);
    };
    res.content_type = qh(WINHTTP_QUERY_CONTENT_TYPE);
    res.location = qh(WINHTTP_QUERY_LOCATION);

    std::string raw_bytes;
    while (true) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail) || avail == 0) break;
        size_t old_sz = raw_bytes.size();
        if (old_sz > 2 * 1024 * 1024) break;
        raw_bytes.resize(old_sz + avail);
        DWORD rd = 0;
        if (!WinHttpReadData(hRequest, &raw_bytes[old_sz], avail, &rd) || rd == 0) {
            raw_bytes.resize(old_sz);
            break;
        }
        raw_bytes.resize(old_sz + rd);
    }
    res.raw = DecodeHttpBytes(raw_bytes, res.content_type);

    WinHttpCloseHandle(hConnect);
    return res;
}

bool ProbeStrictHttps(const std::string& url, int timeout_ms, std::string& out_err) {
    if (url.empty()) return false;

    // 1. 优先走物理口全链路（物理口 UDP DNS + IP_UNICAST_IF + Schannel 严格证书链校验），彻底穿透 TUN 与 Fake-IP
    NetIdentity nic = GetActiveCampusIdentity();
    if (nic.has_valid_ip && nic.if_index > 0) {
        std::string phys_err;
        if (ProbeStrictHttpsPhysical(url, nic, timeout_ms, phys_err)) {
            return true;
        }
        out_err = phys_err;
        return false;
    }

    // 2. 无物理网卡信息时回退 WinHTTP NO_PROXY 严格校验（同样绝不忽略证书错误）
    HttpResult r = InvokeDirectHttp(url, "HEAD", "", "", "", "", timeout_ms, true);
    if (r.status == 200 || r.status == 204 || r.status == 301 || r.status == 302) return true;
    if (IsWinHttpTlsError(r.win_err)) {
        out_err = "HTTPS 证书校验失败(疑似校园网劫持, err=" + std::to_string(r.win_err) + ")";
    } else if (r.status > 0) {
        out_err = "HTTPS 收到异常状态码 HTTP " + std::to_string(r.status);
    } else {
        out_err = "HTTPS 直连失败(err=" + std::to_string(r.win_err) + ")";
    }
    return false;
}

} // namespace detail

std::string SanitizeSsidBytes(const uint8_t* data, size_t len) {
    if (!data || len == 0) return "";
    size_t n = std::min<size_t>(len, 32);
    while (n > 0 && data[n - 1] == 0) --n;
    if (n == 0) return "";

    std::string raw(reinterpret_cast<const char*>(data), n);
    // 校验是否为合法 UTF-8；若不是（部分老旧路由广播 GBK 中文 SSID），按系统代码页 936 回退转 UTF-8
    int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
    std::string utf8 = (wlen > 0) ? raw : detail::CodePageToUtf8(raw, 936);

    std::string clean;
    clean.reserve(utf8.size());
    for (unsigned char c : utf8) {
        if (c < 0x20 || c == 0x7F) continue;
        clean.push_back(static_cast<char>(c));
    }
    return detail::Trim(clean);
}

bool FlushSystemDnsCache() {
    using DnsFlushFn = BOOL(WINAPI*)();
    HMODULE hDns = LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!hDns) return false;
    auto fn = reinterpret_cast<DnsFlushFn>(GetProcAddress(hDns, "DnsFlushResolverCache"));
    bool ok = (fn != nullptr) && (fn() == TRUE);
    FreeLibrary(hDns);
    return ok;
}

namespace {

struct SsidCacheState {
    std::mutex mtx;
    unsigned long if_index = 0;
    std::string ip;
    std::string ssid;
    ULONGLONG tick_ms = 0;
    bool valid = false;
};

constexpr ULONGLONG kSsidCacheTtlMs = 60000ULL;

// 通过 Windows 原生 Network List Manager (INetworkListManager) 按物理网卡 GUID 读取当前连接网络名：
// 彻底避免调用 wlanapi.dll（在 Win11 24H2+ 会被系统划入位置隐私管控并导致任务栏定位图标闪烁）
std::string QueryWifiSsidByIfIndex(unsigned long if_index, const std::string& ip) {
    if (if_index == 0) return "";

    static SsidCacheState cache;
    const ULONGLONG now = GetTickCount64();
    {
        std::lock_guard<std::mutex> lk(cache.mtx);
        if (cache.valid && cache.if_index == if_index && cache.ip == ip &&
            now >= cache.tick_ms && (now - cache.tick_ms) < kSsidCacheTtlMs) {
            return cache.ssid;
        }
    }

    std::string ssid;
    NET_LUID luid{};
    GUID iface_guid{};
    if (ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(if_index), &luid) == NO_ERROR &&
        ConvertInterfaceLuidToGuid(&luid, &iface_guid) == NO_ERROR) {
        HRESULT hr_init = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        bool need_uninit = (hr_init == S_OK || hr_init == S_FALSE);
        if (SUCCEEDED(hr_init) || hr_init == RPC_E_CHANGED_MODE) {
            INetworkListManager* pNlm = nullptr;
            if (SUCCEEDED(CoCreateInstance(CLSID_NetworkListManager, nullptr, CLSCTX_ALL,
                                           IID_INetworkListManager,
                                           reinterpret_cast<void**>(&pNlm))) && pNlm) {
                IEnumNetworkConnections* pEnum = nullptr;
                if (SUCCEEDED(pNlm->GetNetworkConnections(&pEnum)) && pEnum) {
                    INetworkConnection* pConn = nullptr;
                    ULONG fetched = 0;
                    while (pEnum->Next(1, &pConn, &fetched) == S_OK && fetched == 1 && pConn) {
                        GUID conn_guid{};
                        if (SUCCEEDED(pConn->GetAdapterId(&conn_guid)) &&
                            InlineIsEqualGUID(conn_guid, iface_guid)) {
                            INetwork* pNet = nullptr;
                            if (SUCCEEDED(pConn->GetNetwork(&pNet)) && pNet) {
                                BSTR bname = nullptr;
                                if (SUCCEEDED(pNet->GetName(&bname)) && bname) {
                                    std::string utf8 = WideToUtf8(std::wstring(bname, SysStringLen(bname)));
                                    SysFreeString(bname);
                                    if (!utf8.empty()) {
                                        ssid = SanitizeSsidBytes(reinterpret_cast<const uint8_t*>(utf8.data()),
                                                                 utf8.size());
                                    }
                                }
                                pNet->Release();
                            }
                            pConn->Release();
                            break;
                        }
                        pConn->Release();
                    }
                    pEnum->Release();
                }
                pNlm->Release();
            }
            if (need_uninit) CoUninitialize();
        }
    }

    {
        std::lock_guard<std::mutex> lk(cache.mtx);
        cache.if_index = if_index;
        cache.ip = ip;
        cache.ssid = ssid;
        cache.tick_ms = GetTickCount64();
        cache.valid = true;
    }
    return ssid;
}

} // namespace

NetIdentity GetActiveCampusIdentity() {
    NetIdentity result;
    DWORD best_inet_if = QueryBestInterfaceIndex("223.5.5.5");
    std::string active_host;
    {
        std::lock_guard<std::mutex> lk(g_routing_host_mutex);
        active_host = g_routing_portal_host;
    }
    std::string cached_p = detail::ReadCachedPortalIp(active_host);
    DWORD best_portal_if = 0;
    if (!cached_p.empty()) {
        best_portal_if = QueryBestInterfaceIndex(cached_p.c_str());
    } else if (active_host == "lan.bistu.edu.cn") {
        best_portal_if = QueryBestInterfaceIndex("10.144.0.3");
    }

    ULONG buf_len = 48 * 1024;
    std::vector<BYTE> buf(buf_len);
    // 保留 DNS 服务器列表（不再跳过 GAA_FLAG_SKIP_DNS_SERVER），供物理口 UDP DNS 直发查询
    DWORD flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG ret = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(buf_len);
        ret = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_len);
    }
    if (ret != NO_ERROR) {
        result.fingerprint = "NONE";
        return result;
    }

    struct Cand { NetIdentity id; int score = 0; ULONG metric = 999999; };
    std::vector<Cand> cands;
    std::vector<std::string> all_ips;

    for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a != nullptr; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->TunnelType != TUNNEL_TYPE_NONE) continue;
        if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
        if (a->PhysicalAddressLength != 6) continue;

        std::string friendly = a->FriendlyName ? WideToUtf8(a->FriendlyName) : "";
        std::string desc = a->Description ? WideToUtf8(a->Description) : "";
        if (IsVirtualAdapterName(friendly + " " + desc)) continue;

        char mac_buf[16];
        std::snprintf(mac_buf, sizeof(mac_buf), "%02X%02X%02X%02X%02X%02X",
                      a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
                      a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
        std::string mac(mac_buf);
        if (IsVirtualMacOui(mac)) continue;

        bool has_gw = (a->FirstGatewayAddress != nullptr);
        bool is_wifi = (a->IfType == IF_TYPE_IEEE80211);

        std::vector<std::string> dns_list;
        for (auto* ds = a->FirstDnsServerAddress; ds != nullptr; ds = ds->Next) {
            if (!ds->Address.lpSockaddr || ds->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto* sin = reinterpret_cast<sockaddr_in*>(ds->Address.lpSockaddr);
            char dbuf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &sin->sin_addr, dbuf, sizeof(dbuf))) {
                std::string dip(dbuf);
                if (IsRealLanOrPublicIp(dip)) dns_list.push_back(dip);
            }
        }

        for (auto* ua = a->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
            char ip_buf[INET_ADDRSTRLEN]{};
            if (!inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf))) continue;
            std::string ip(ip_buf);
            if (!IsValidPhysicalClientIp(ip)) continue;

            all_ips.push_back(std::to_string(a->IfIndex) + ":" + ip);

            Cand c;
            c.id.has_valid_ip = true;
            c.id.is_campus_segment = detail::IsBistuSegment(ip) || detail::IsTenNet(ip);
            c.id.is_wifi = is_wifi;
            c.id.if_index = a->IfIndex;
            c.id.ip = ip;
            c.id.mac = mac;
            c.id.adapter_name = friendly;
            c.id.adapter_desc = desc;
            c.id.dns_servers = dns_list;
            c.metric = a->Ipv4Metric;

            if (best_inet_if != 0 && a->IfIndex == best_inet_if) { c.score = 1000; c.id.is_kernel_best = true; }
            else if (best_portal_if != 0 && a->IfIndex == best_portal_if) { c.score = 900; c.id.is_kernel_best = true; }
            else if (detail::IsBistuSegment(ip) && has_gw) c.score = 100;
            else if (detail::IsTenNet(ip) && has_gw) c.score = 80;
            else if (detail::IsBistuSegment(ip)) c.score = 60;
            else if (has_gw) c.score = 40;
            else c.score = 10;
            cands.push_back(std::move(c));
        }
    }

    if (cands.empty()) {
        if (g_loopback_test_mode.load()) {
            result.has_valid_ip = true;
            result.is_campus_segment = true;
            result.is_wifi = false;
            result.if_index = 1;
            result.ip = "10.153.0.99";
            result.mac = "001122334455";
            result.adapter_name = "LoopbackTestNIC";
            result.adapter_desc = "Loopback Integration Test Adapter";
            result.fingerprint = "TEST_LOOPBACK";
            return result;
        }
        result.fingerprint = "NONE";
        return result;
    }

    std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) {
        if (a.score != b.score) return a.score > b.score;
        if (a.metric != b.metric) return a.metric < b.metric;
        return a.id.if_index < b.id.if_index;
    });
    std::sort(all_ips.begin(), all_ips.end());

    result = cands[0].id;
    if (result.is_wifi && !g_loopback_test_mode.load()) {
        result.ssid = QueryWifiSsidByIfIndex(result.if_index, result.ip);
    }
    std::string fp = "BEST=" + std::to_string(best_inet_if) + "|ACT=" +
                     std::to_string(result.if_index) + ":" + result.ip;
    if (!result.ssid.empty()) fp += "|SSID=" + result.ssid;
    fp += "|ALL=";
    for (size_t i = 0; i < all_ips.size(); ++i) {
        if (i > 0) fp += ",";
        fp += all_ips[i];
    }
    result.fingerprint = fp;
    return result;
}

} // namespace bistulink
