#include "core.h"

#include <iphlpapi.h>
#include <netioapi.h>
#include <shlobj.h>
#include <wincrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <sstream>
#include <thread>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

namespace bistulink {

namespace {

constexpr DWORD kMaxLogBytes = 1024 * 1024; // 1 MB
constexpr wchar_t kRunRegPath[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kRunValueName[] = L"BistuLink";

std::wstring g_exe_path;
std::wstring g_data_dir;
std::wstring g_config_path;
std::wstring g_log_path;
std::wstring g_log_old_path;
std::wstring g_cache_path;

std::mutex g_log_mutex;
std::mutex g_daemon_mutex;
Config g_daemon_cfg;
RuntimeSnapshot g_snapshot;
StateCallback g_state_cb;

std::thread g_daemon_thread;
HANDLE g_wake_event = nullptr;
std::atomic<bool> g_daemon_running{false};
std::atomic<ULONGLONG> g_last_net_change_tick{0};
std::atomic<int> g_manual_req{0}; // 0=none, 1=check/connect, 2=force

struct HttpResult {
    int status = 0;
    DWORD win_err = 0;
    std::string raw;
    std::string location;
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

// ---------------------------------------------------------------------
// String / Encoding Helpers
// ---------------------------------------------------------------------
std::string CodePageToUtf8(const std::string& bytes, UINT cp) {
    if (bytes.empty()) return "";
    DWORD flags = (cp == CP_UTF8) ? MB_ERR_INVALID_CHARS : 0;
    int wn = MultiByteToWideChar(cp, flags, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
    if (wn <= 0) return "";
    std::wstring w(static_cast<size_t>(wn), L'\0');
    MultiByteToWideChar(cp, flags, bytes.data(), static_cast<int>(bytes.size()), &w[0], wn);
    return WideToUtf8(w);
}

std::string Utf8ToGbk(const std::string& s) {
    std::wstring w = Utf8ToWide(s);
    if (w.empty()) return "";
    int n = WideCharToMultiByte(936, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return s;
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(936, 0, w.data(), static_cast<int>(w.size()), &out[0], n, nullptr, nullptr);
    return out;
}

std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string Trim(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

bool ContainsI(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    return ToLowerAscii(hay).find(ToLowerAscii(needle)) != std::string::npos;
}

std::string ReplaceAll(std::string s, const std::string& from, const std::string& to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::string UrlEncode(const std::string& s) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 3);
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

std::string DecodeHttpBytes(const std::string& bytes, const std::string& content_type) {
    if (bytes.empty()) return "";
    std::string ct = ToLowerAscii(content_type);
    if (ct.find("utf-8") != std::string::npos || ct.find("utf8") != std::string::npos) {
        std::string u = CodePageToUtf8(bytes, CP_UTF8);
        if (!u.empty()) return u;
    }
    if (ct.find("gb2312") != std::string::npos || ct.find("gbk") != std::string::npos ||
        ct.find("gb18030") != std::string::npos || ct.find("936") != std::string::npos) {
        std::string g = CodePageToUtf8(bytes, 936);
        if (!g.empty()) return g;
    }
    std::string strict_u8 = CodePageToUtf8(bytes, CP_UTF8);
    if (!strict_u8.empty()) return strict_u8;
    std::string gbk = CodePageToUtf8(bytes, 936);
    return gbk.empty() ? bytes : gbk;
}

std::string FormatResponsePreview(const std::string& text, size_t max_len = 160) {
    if (text.empty()) return "(空应答)";
    std::string out;
    bool last_sp = false;
    for (char c : text) {
        if (c == '\r' || c == '\n' || c == '\t') {
            if (!last_sp) { out.push_back(' '); last_sp = true; }
        } else {
            out.push_back(c);
            last_sp = (c == ' ');
        }
        if (out.size() >= max_len) break;
    }
    out = Trim(out);
    if (text.size() > max_len) out += "...";
    return out.empty() ? "(空应答)" : out;
}

bool ReadFileBytes(const std::wstring& path, std::string& out) {
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart < 0 || sz.QuadPart > 8 * 1024 * 1024) {
        CloseHandle(hf);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD total = 0;
    while (total < out.size()) {
        DWORD chunk = 0;
        if (!ReadFile(hf, &out[total], static_cast<DWORD>(out.size() - total), &chunk, nullptr) || chunk == 0) break;
        total += chunk;
    }
    CloseHandle(hf);
    out.resize(total);
    return true;
}

bool WriteFileUtf8(const std::wstring& path, const std::string& content) {
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                            nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(hf, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
    CloseHandle(hf);
    return ok && written == content.size();
}

// ---------------------------------------------------------------------
// JSON String Parsing
// ---------------------------------------------------------------------
void AppendCodePointUtf8(std::string& out, unsigned int cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool ParseJsonString(const std::string& s, size_t& i, std::string& out) {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    out.clear();
    while (i < s.size()) {
        char c = s[i++];
        if (c == '"') return true;
        if (c == '\\') {
            if (i >= s.size()) return false;
            char e = s[i++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (i + 4 > s.size()) return false;
                    unsigned int cp = 0;
                    for (int k = 0; k < 4; ++k) {
                        char h = s[i++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= (h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                        else return false;
                    }
                    AppendCodePointUtf8(out, cp);
                    break;
                }
                default: out.push_back(e); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

void SkipWs(const std::string& s, size_t& i) {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
}

bool ParseJsonpObject(const std::string& text, std::map<std::string, std::string>& kv) {
    kv.clear();
    std::string t = Trim(text);
    if (t.empty()) return false;
    std::vector<std::pair<std::string, std::string>> pairs;
    if (ParseFlatJson(t, pairs)) {
        for (const auto& p : pairs) kv[p.first] = p.second;
        return true;
    }
    size_t l = t.find('(');
    size_t r = t.rfind(')');
    if (l != std::string::npos && r != std::string::npos && r > l) {
        std::string inner = Trim(t.substr(l + 1, r - l - 1));
        if (ParseFlatJson(inner, pairs)) {
            for (const auto& p : pairs) kv[p.first] = p.second;
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------
// DPAPI Encrypt / Decrypt (Compatible with PowerShell ConvertFrom-SecureString)
// ---------------------------------------------------------------------
std::string BytesToHexLower(const BYTE* data, size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = kHex[data[i] >> 4];
        out[2 * i + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

bool HexToBytes(const std::string& hex, std::vector<BYTE>& out) {
    std::string clean;
    clean.reserve(hex.size());
    for (char c : hex) {
        if (!std::isspace(static_cast<unsigned char>(c))) clean.push_back(c);
    }
    if (clean.empty() || (clean.size() % 2) != 0) return false;
    out.resize(clean.size() / 2);
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = hv(clean[2 * i]);
        int lo = hv(clean[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<BYTE>((hi << 4) | lo);
    }
    return true;
}

bool EncryptDpapiPassword(const std::string& plain_utf8, std::string& out_hex) {
    if (plain_utf8.empty()) {
        out_hex.clear();
        return true;
    }
    std::wstring w = Utf8ToWide(plain_utf8);
    DATA_BLOB in_blob{};
    in_blob.pbData = reinterpret_cast<BYTE*>(const_cast<wchar_t*>(w.data()));
    in_blob.cbData = static_cast<DWORD>(w.size() * sizeof(wchar_t));
    DATA_BLOB out_blob{};
    if (!CryptProtectData(&in_blob, L"BistuLink", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return false;
    }
    out_hex = BytesToHexLower(out_blob.pbData, out_blob.cbData);
    LocalFree(out_blob.pbData);
    return true;
}

bool DecryptDpapiPassword(const std::string& hex, std::string& out_utf8) {
    std::vector<BYTE> cipher;
    if (!HexToBytes(hex, cipher)) return false;
    DATA_BLOB in_blob{};
    in_blob.pbData = cipher.data();
    in_blob.cbData = static_cast<DWORD>(cipher.size());
    DATA_BLOB out_blob{};
    if (!CryptUnprotectData(&in_blob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return false;
    }
    bool ok = false;
    if (out_blob.pbData && out_blob.cbData >= 2 && (out_blob.cbData % 2) == 0) {
        std::wstring w(reinterpret_cast<const wchar_t*>(out_blob.pbData), out_blob.cbData / 2);
        while (!w.empty() && w.back() == L'\0') w.pop_back();
        out_utf8 = WideToUtf8(w);
        ok = !out_utf8.empty();
    } else if (out_blob.pbData && out_blob.cbData > 0) {
        out_utf8.assign(reinterpret_cast<const char*>(out_blob.pbData), out_blob.cbData);
        ok = !out_utf8.empty();
    }
    if (out_blob.pbData) {
        SecureZeroMemory(out_blob.pbData, out_blob.cbData);
        LocalFree(out_blob.pbData);
    }
    return ok;
}

// ---------------------------------------------------------------------
// WinHTTP Direct (NO_PROXY)
// ---------------------------------------------------------------------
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

// 商业级绕过 TUN 虚拟网卡：通过 IP_UNICAST_IF(htonl(ifIndex)) + bind(localIP) 强绑物理网卡出口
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
            chunk_sz = std::stoul(Trim(hex), nullptr, 16);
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

// 原生 Winsock2 物理口直通 HTTP/1.1 请求（专为 NCSI 探针与 Dr.COM 门户认证绕过 TUN 虚拟网卡设计）
HttpResult InvokeBoundHttp(const std::string& url,
                           unsigned long if_index,
                           const std::string& local_ip,
                           const std::string& method,
                           const std::string& body,
                           const std::string& content_type,
                           const std::string& referer,
                           const std::string& host_header,
                           int timeout_ms) {
    HttpResult res;
    ParsedUrl pu = ParseUrl(url);
    if (!pu.valid || pu.is_https) { res.error = "BoundHTTP only supports HTTP"; return res; }

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* addrs = nullptr;
    std::string pstr = std::to_string(pu.port);
    if (getaddrinfo(pu.host.c_str(), pstr.c_str(), &hints, &addrs) != 0 || !addrs) {
        res.win_err = WSAGetLastError();
        res.error = "DNS resolve failed";
        return res;
    }

    SOCKET s = INVALID_SOCKET;
    for (addrinfo* p = addrs; p != nullptr; p = p->ai_next) {
        SOCKET cand = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (cand == INVALID_SOCKET) continue;
        BindSocketToPhysicalNic(cand, if_index, local_ip);

        u_long nb = 1;
        ioctlsocket(cand, FIONBIO, &nb);
        int rc = connect(cand, p->ai_addr, static_cast<int>(p->ai_addrlen));
        bool connected = (rc == 0);
        if (!connected && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds{}, efds{};
            FD_ZERO(&wfds); FD_SET(cand, &wfds);
            FD_ZERO(&efds); FD_SET(cand, &efds);
            timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
            if (select(0, nullptr, &wfds, &efds, &tv) > 0 && FD_ISSET(cand, &wfds)) {
                int serr = 0, slen = sizeof(serr);
                if (getsockopt(cand, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&serr), &slen) == 0 && serr == 0) {
                    connected = true;
                }
            }
        }
        if (connected) {
            nb = 0;
            ioctlsocket(cand, FIONBIO, &nb);
            DWORD to = static_cast<DWORD>(std::max(1000, timeout_ms));
            setsockopt(cand, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
            setsockopt(cand, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&to), sizeof(to));
            s = cand;
            break;
        }
        closesocket(cand);
    }
    freeaddrinfo(addrs);

    if (s == INVALID_SOCKET) {
        res.win_err = WSAGetLastError();
        res.error = "BoundHTTP connect failed";
        return res;
    }

    std::string effective_host = host_header.empty() ? BuildHostHeader(pu.host, "http", pu.port) : host_header;
    std::ostringstream req;
    req << method << " " << pu.path_query << " HTTP/1.1\r\n"
        << "Host: " << effective_host << "\r\n"
        << "User-Agent: BistuLink/1.0.4\r\n"
        << "Accept: */*\r\n";
    if (!referer.empty()) req << "Referer: " << referer << "\r\n";
    if (!content_type.empty()) req << "Content-Type: " << content_type << "\r\n";
    if (!body.empty()) req << "Content-Length: " << body.size() << "\r\n";
    req << "Connection: close\r\n\r\n";
    std::string req_str = req.str();
    if (!body.empty()) req_str.append(body);

    size_t sent = 0;
    while (sent < req_str.size()) {
        int n = send(s, req_str.data() + sent, static_cast<int>(req_str.size() - sent), 0);
        if (n <= 0) {
            res.win_err = WSAGetLastError();
            res.error = "BoundHTTP send failed";
            closesocket(s);
            return res;
        }
        sent += static_cast<size_t>(n);
    }

    std::string resp;
    char buf[4096];
    while (resp.size() < 2 * 1024 * 1024) {
        int n = recv(s, buf, sizeof(buf), 0);
        if (n <= 0) break;
        resp.append(buf, static_cast<size_t>(n));
    }
    closesocket(s);

    size_t hdr_end = resp.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
        res.error = "BoundHTTP malformed response";
        return res;
    }

    std::string hdr_block = resp.substr(0, hdr_end);
    std::string raw_body = resp.substr(hdr_end + 4);
    bool is_chunked = false;

    std::istringstream hs(hdr_block);
    std::string line;
    if (std::getline(hs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t sp1 = line.find(' ');
        if (sp1 != std::string::npos) {
            res.status = std::atoi(line.c_str() + sp1 + 1);
        }
    }
    while (std::getline(hs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t col = line.find(':');
        if (col == std::string::npos) continue;
        std::string k = ToLowerAscii(Trim(line.substr(0, col)));
        std::string v = Trim(line.substr(col + 1));
        if (k == "content-type") res.content_type = v;
        else if (k == "location") res.location = v;
        else if (k == "transfer-encoding" && ContainsI(v, "chunked")) is_chunked = true;
    }

    if (is_chunked) raw_body = DecodeChunkedBody(raw_body);
    res.raw = DecodeHttpBytes(raw_body, res.content_type);
    return res;
}

HttpResult InvokeDirectHttp(const std::string& url,
                            const std::string& method = "GET",
                            const std::string& body = "",
                            const std::string& content_type = "",
                            const std::string& referer = "",
                            const std::string& host_header = "",
                            int timeout_ms = 5500,
                            bool no_redirect = false) {
    HttpResult res;
    ParsedUrl pu = ParseUrl(url);
    if (!pu.valid) { res.error = "Invalid URL"; return res; }

    // 纯 HTTP 请求优先走原生 Winsock2 物理口直通（IP_UNICAST_IF），绕过 TUN 虚拟网卡死锁
    if (!pu.is_https) {
        NetIdentity nic = bistulink::GetActiveCampusIdentity();
        if (nic.has_valid_ip && nic.if_index > 0) {
            HttpResult br = InvokeBoundHttp(url, nic.if_index, nic.ip, method, body, content_type, referer, host_header, timeout_ms);
            if (br.status > 0) return br;
        }
    }

    HINTERNET hSession = WinHttpOpen(L"BistuLink/1.0.4", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) { res.error = "WinHttpOpen failed"; return res; }
    WinHttpSetTimeouts(hSession, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

    std::wstring wHost = Utf8ToWide(pu.host);
    HINTERNET hConnect = WinHttpConnect(hSession, wHost.c_str(), static_cast<INTERNET_PORT>(pu.port), 0);
    if (!hConnect) {
        res.error = "WinHttpConnect failed";
        WinHttpCloseHandle(hSession);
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
        WinHttpCloseHandle(hSession);
        return res;
    }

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
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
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

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return res;
}

// ---------------------------------------------------------------------
// IP / DNS / Portal Cache / TCP Probe
// ---------------------------------------------------------------------
bool ParseIpv4Octets(const std::string& ip, int o[4]) {
    unsigned int a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (sscanf_s(ip.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra, 1u) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    o[0] = static_cast<int>(a); o[1] = static_cast<int>(b);
    o[2] = static_cast<int>(c); o[3] = static_cast<int>(d);
    return true;
}

bool IsRealLanOrPublicIp(const std::string& ip) {
    int o[4]{};
    if (!ParseIpv4Octets(ip, o)) return false;
    if (o[0] == 0 || o[0] == 127) return false;
    if (o[0] == 169 && o[1] == 254) return false;
    if (o[0] == 198 && (o[1] == 18 || o[1] == 19)) return false;
    return true;
}

bool IsValidPhysicalClientIp(const std::string& ip) {
    int o[4]{};
    if (!ParseIpv4Octets(ip, o)) return false;
    if (!IsRealLanOrPublicIp(ip)) return false;
    if (o[0] == 100 && o[1] >= 64 && o[1] <= 127) return false;
    if (o[0] == 10 && o[1] == 0 && o[2] == 0) return false;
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

std::string ReadCachedPortalIp() {
    std::string raw;
    if (!ReadFileBytes(g_cache_path, raw)) return "";
    std::string ip = Trim(raw);
    return IsRealLanOrPublicIp(ip) ? ip : "";
}

void SaveCachedPortalIp(const std::string& ip) {
    if (!IsRealLanOrPublicIp(ip)) return;
    if (ReadCachedPortalIp() != ip) WriteFileUtf8(g_cache_path, ip);
}

ResolvedHost ResolveHostWithCache(const std::string& host_name) {
    ResolvedHost rh;
    rh.host_name = host_name;
    if (host_name.empty()) return rh;
    if (IsRealLanOrPublicIp(host_name)) {
        rh.connect_host = host_name;
        rh.resolved_ip = host_name;
        rh.dns_ok = true;
        return rh;
    }

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host_name.c_str(), nullptr, &hints, &res) == 0 && res) {
        for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
            auto* sin = reinterpret_cast<sockaddr_in*>(p->ai_addr);
            char buf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
                std::string ip(buf);
                if (IsRealLanOrPublicIp(ip)) {
                    rh.resolved_ip = ip;
                    rh.connect_host = host_name;
                    rh.dns_ok = true;
                    SaveCachedPortalIp(ip);
                    break;
                }
            }
        }
        freeaddrinfo(res);
    }
    if (rh.dns_ok) return rh;

    std::string cached = ReadCachedPortalIp();
    if (!cached.empty()) {
        rh.connect_host = cached;
        rh.resolved_ip = cached;
        rh.used_cache = true;
    }
    return rh;
}

bool TestTcpPort(const std::string& target, int port, int timeout_ms = 2000) {
    if (target.empty() || port <= 0) return false;
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string pstr = std::to_string(port);
    if (getaddrinfo(target.c_str(), pstr.c_str(), &hints, &res) != 0 || !res) return false;
    NetIdentity nic = bistulink::GetActiveCampusIdentity();
    bool connected = false;
    for (addrinfo* p = res; p != nullptr && !connected; p = p->ai_next) {
        SOCKET s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        if (nic.has_valid_ip && nic.if_index > 0) {
            BindSocketToPhysicalNic(s, nic.if_index, nic.ip);
        }
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rc == 0) {
            connected = true;
        } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds{}, efds{};
            FD_ZERO(&wfds); FD_SET(s, &wfds);
            FD_ZERO(&efds); FD_SET(s, &efds);
            timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
            if (select(0, nullptr, &wfds, &efds, &tv) > 0 && FD_ISSET(s, &wfds)) {
                int err = 0, len = sizeof(err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0 && err == 0) {
                    connected = true;
                }
            }
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    return connected;
}

// ---------------------------------------------------------------------
// Portal Helpers
// ---------------------------------------------------------------------
std::string ExtractJsParam(const std::string& html, const std::string& key) {
    size_t pos = 0;
    while ((pos = html.find(key, pos)) != std::string::npos) {
        size_t p = pos + key.size();
        while (p < html.size() && (html[p] == ' ' || html[p] == '\t')) ++p;
        if (p < html.size() && html[p] == '=') {
            ++p;
            while (p < html.size() && (html[p] == ' ' || html[p] == '\t')) ++p;
            if (p < html.size() && (html[p] == '\'' || html[p] == '"')) {
                char q = html[p++];
                size_t end = html.find(q, p);
                if (end != std::string::npos) return Trim(html.substr(p, end - p));
            } else {
                size_t start = p;
                while (p < html.size() && std::isdigit(static_cast<unsigned char>(html[p]))) ++p;
                if (p > start) return html.substr(start, p - start);
            }
        }
        pos += key.size();
    }
    return "";
}

std::string ExtractUrlWithToken(const std::string& html, const std::string& token) {
    std::string low = ToLowerAscii(html);
    std::string tok = ToLowerAscii(token);
    size_t pos = low.find(tok);
    if (pos == std::string::npos) return "";
    size_t start = low.rfind("http", pos);
    if (start == std::string::npos || pos - start > 512) return "";
    size_t end = pos;
    while (end < html.size()) {
        char c = html[end];
        if (c == '\'' || c == '"' || c == '<' || c == '>' || std::isspace(static_cast<unsigned char>(c))) break;
        ++end;
    }
    return ReplaceAll(html.substr(start, end - start), "&amp;", "&");
}

PortalState GetPortalState(const Config& cfg) {
    PortalState st;
    ParsedUrl pu = ParseUrl(cfg.portal_url);
    if (!pu.valid) return st;

    ResolvedHost ep = ResolveHostWithCache(pu.host);
    st.used_cache = ep.used_cache;
    st.portal_ip = ep.resolved_ip;
    if (ep.connect_host.empty()) return st;

    std::string target = BuildEndpointUrl(pu.scheme, ep.connect_host, pu.port, pu.path_query);
    std::string host_hdr = ep.used_cache ? BuildHostHeader(ep.host_name, pu.scheme, pu.port) : "";

    HttpResult r = InvokeDirectHttp(target, "GET", "", "", "", host_hdr, 7000, false);
    st.portal_text = r.raw;
    st.reachable = (r.status == 200 && !r.raw.empty());
    if (!st.reachable) return st;

    if (r.raw.find("Dr.COMWebLoginID_1.htm") != std::string::npos ||
        r.raw.find("注销页") != std::string::npos) {
        st.online = true;
        NetIdentity nic = GetActiveCampusIdentity();
        if (nic.has_valid_ip) st.challenge = "wlanuserip=" + nic.ip;
        return st;
    }
    if (!ExtractJsParam(r.raw, "uid").empty() && r.raw.find("NID") != std::string::npos) {
        st.online = true;
        NetIdentity nic = GetActiveCampusIdentity();
        if (nic.has_valid_ip) st.challenge = "wlanuserip=" + nic.ip;
        return st;
    }

    std::string cand = r.location;
    if (cand.empty()) cand = ExtractUrlWithToken(r.raw, "wlanuserip");
    if (cand.empty()) cand = ExtractUrlWithToken(r.raw, "wlanacname");
    if (cand.empty()) cand = ExtractUrlWithToken(r.raw, "nasip");
    if (!cand.empty()) {
        cand = ReplaceAll(cand, "&amp;", "&");
        size_t q = cand.find('?');
        if (q != std::string::npos) cand = cand.substr(q + 1);
        st.challenge = cand;
    } else {
        NetIdentity nic = GetActiveCampusIdentity();
        if (nic.has_valid_ip) st.challenge = "wlanuserip=" + nic.ip;
    }
    return st;
}

AuthServer ResolveAuthServer(const Config& cfg, const std::string& portal_html) {
    AuthServer auth;
    auth.host = cfg.auth_host;
    if (auth.host.empty()) {
        ParsedUrl pu = ParseUrl(cfg.portal_url);
        if (pu.valid) auth.host = pu.host;
    }
    if (auth.host.empty()) auth.host = "lan.bistu.edu.cn";

    auth.port = cfg.port > 0 ? cfg.port : 801;
    if (!portal_html.empty()) {
        std::string p1 = ExtractJsParam(portal_html, "authloginport");
        if (!p1.empty() && std::atoi(p1.c_str()) > 0) auth.port = std::atoi(p1.c_str());
        else {
            std::string p2 = ExtractJsParam(portal_html, "epHTTPPort");
            if (!p2.empty() && std::atoi(p2.c_str()) > 0) auth.port = std::atoi(p2.c_str());
        }
    }

    ResolvedHost ep = ResolveHostWithCache(auth.host);
    if (ep.connect_host.empty()) return auth;
    auth.connect_host = ep.connect_host;
    auth.resolved_ip = ep.resolved_ip;
    auth.used_cache = ep.used_cache;

    if (TestTcpPort(auth.connect_host, auth.port)) {
        auth.reachable = true;
        return auth;
    }
    if (cfg.port_fallback > 0 && cfg.port_fallback != auth.port && TestTcpPort(auth.connect_host, cfg.port_fallback)) {
        auth.port = cfg.port_fallback;
        auth.reachable = true;
        return auth;
    }
    return auth;
}

bool IsVirtualAdapterName(const std::string& text) {
    static const char* kPats[] = {
        "virtual", "hyper-v", "wintun", "clash", "mihomo", "flclash",
        "tailscale", "wireguard", "tap-", "tun", "vmware", "virtualbox",
        "loopback", "zerotier", "vethernet", "sangfor", "openvpn",
        "bluetooth", "npcap", "teredo", "isatap", "miniport", "kernel debug"
    };
    std::string low = ToLowerAscii(text);
    for (const char* p : kPats) {
        if (low.find(p) != std::string::npos) return true;
    }
    return false;
}

bool IsVirtualMacOui(const std::string& mac) {
    if (mac.size() < 6) return true;
    static const char* kOuis[] = {"00155D", "005056", "000C29", "000569", "0A0027"};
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

void PublishSnapshot(const RuntimeSnapshot& snap) {
    StateCallback cb;
    {
        std::lock_guard<std::mutex> lk(g_daemon_mutex);
        g_snapshot = snap;
        cb = g_state_cb;
    }
    if (cb) cb(snap);
}

void SignalKernelChange() {
    g_last_net_change_tick.store(GetTickCount64());
    if (g_wake_event) SetEvent(g_wake_event);
}

VOID NETIOAPI_API_ OnRouteChange(PVOID, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) { SignalKernelChange(); }
VOID NETIOAPI_API_ OnIpIfaceChange(PVOID, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) { SignalKernelChange(); }
VOID NETIOAPI_API_ OnUnicastChange(PVOID, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) { SignalKernelChange(); }

std::string MaskUsername(const std::string& u) {
    if (u.size() <= 4) return "****";
    return u.substr(0, 2) + std::string(u.size() - 4, '*') + u.substr(u.size() - 2);
}

} // namespace

// ---------------------------------------------------------------------
// Public Implementations
// ---------------------------------------------------------------------
std::string Config::EffectiveLoginUser() const {
    std::string u = username;
    if (service == "2") u += "@dx";
    else if (service == "3") u += "@lt";
    else if (service == "4") u += "@cmcc";
    if (!suffix.empty()) u += suffix;
    return u;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool ParseFlatJson(const std::string& text, std::vector<std::pair<std::string, std::string>>& out_pairs) {
    out_pairs.clear();
    size_t i = 0;
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB && static_cast<unsigned char>(text[2]) == 0xBF) {
        i = 3;
    }
    SkipWs(text, i);
    if (i >= text.size() || text[i] != '{') return false;
    ++i;
    while (i < text.size()) {
        SkipWs(text, i);
        if (i < text.size() && text[i] == '}') return true;
        std::string key;
        if (!ParseJsonString(text, i, key)) return false;
        SkipWs(text, i);
        if (i >= text.size() || text[i] != ':') return false;
        ++i;
        SkipWs(text, i);
        if (i >= text.size()) return false;
        std::string val;
        if (text[i] == '"') {
            if (!ParseJsonString(text, i, val)) return false;
        } else if (text[i] == '{' || text[i] == '[') {
            char open = text[i], close = (open == '{') ? '}' : ']';
            int depth = 0; bool in_str = false;
            size_t start = i;
            while (i < text.size()) {
                char c = text[i++];
                if (in_str) {
                    if (c == '\\' && i < text.size()) ++i;
                    else if (c == '"') in_str = false;
                } else {
                    if (c == '"') in_str = true;
                    else if (c == open) ++depth;
                    else if (c == close && --depth == 0) break;
                }
            }
            val = text.substr(start, i - start);
        } else {
            size_t start = i;
            while (i < text.size() && text[i] != ',' && text[i] != '}' &&
                   text[i] != ' ' && text[i] != '\t' && text[i] != '\r' && text[i] != '\n') ++i;
            val = text.substr(start, i - start);
            if (val == "null") val.clear();
        }
        out_pairs.emplace_back(std::move(key), std::move(val));
        SkipWs(text, i);
        if (i < text.size() && text[i] == ',') { ++i; continue; }
        if (i < text.size() && text[i] == '}') return true;
        return false;
    }
    return false;
}

std::string GetJsonVal(const std::vector<std::pair<std::string, std::string>>& pairs, const std::string& key, const std::string& def) {
    for (const auto& p : pairs) {
        if (p.first == key) return p.second;
    }
    return def;
}

void InitCorePaths() {
    wchar_t exe_buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
    g_exe_path = exe_buf;

    wchar_t appdata[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, appdata)) && appdata[0] != L'\0') {
        g_data_dir = std::wstring(appdata) + L"\\BistuLink";
    } else {
        size_t sl = g_exe_path.find_last_of(L"\\/");
        g_data_dir = (sl != std::wstring::npos) ? g_exe_path.substr(0, sl) : L".";
    }
    CreateDirectoryW(g_data_dir.c_str(), nullptr);

    g_config_path = g_data_dir + L"\\config.json";
    g_log_path = g_data_dir + L"\\bistulink.log";
    g_log_old_path = g_data_dir + L"\\bistulink.log.old";
    g_cache_path = g_data_dir + L"\\portal-ip.cache";
}

std::wstring GetDataDir() { return g_data_dir; }
std::wstring GetLogPath() { return g_log_path; }
std::wstring GetExePath() { return g_exe_path; }

void WriteLog(const std::string& msg, const char* level) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char ts[32];
    std::snprintf(ts, sizeof(ts), "%04d-%02d-%02d %02d:%02d:%02d",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::string line = std::string("[") + ts + "] [" + level + "] " + msg;

    std::lock_guard<std::mutex> lk(g_log_mutex);
    if (g_log_path.empty()) return;
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(g_log_path.c_str(), GetFileExInfoStandard, &fad)) {
        ULONGLONG sz = (static_cast<ULONGLONG>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        if (sz > kMaxLogBytes) {
            MoveFileExW(g_log_path.c_str(), g_log_old_path.c_str(), MOVEFILE_REPLACE_EXISTING);
        }
    }
    HANDLE hf = CreateFileW(g_log_path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf != INVALID_HANDLE_VALUE) {
        std::string out = line + "\r\n";
        DWORD w = 0;
        WriteFile(hf, out.data(), static_cast<DWORD>(out.size()), &w, nullptr);
        CloseHandle(hf);
    }
}

std::vector<std::string> ReadRecentLogs(size_t max_lines) {
    std::vector<std::string> lines;
    std::string raw;
    {
        std::lock_guard<std::mutex> lk(g_log_mutex);
        if (!ReadFileBytes(g_log_path, raw)) return lines;
    }
    std::istringstream iss(raw);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.push_back(line);
    }
    if (lines.size() > max_lines) {
        lines.erase(lines.begin(), lines.begin() + (lines.size() - max_lines));
    }
    return lines;
}

bool IsAutoStartEnabled() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunRegPath, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    DWORD type = 0, sz = 0;
    LONG rc = RegQueryValueExW(hk, kRunValueName, nullptr, &type, nullptr, &sz);
    RegCloseKey(hk);
    return (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ) && sz > 2);
}

bool SetAutoStartEnabled(bool enable, std::string& err_msg) {
    HKEY hk = nullptr;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, kRunRegPath, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hk, nullptr);
    if (rc != ERROR_SUCCESS) {
        err_msg = "无法打开自启注册表项 (code=" + std::to_string(rc) + ")";
        return false;
    }
    if (enable) {
        std::wstring cmd = L"\"" + g_exe_path + L"\" --minimized";
        rc = RegSetValueExW(hk, kRunValueName, 0, REG_SZ,
                            reinterpret_cast<const BYTE*>(cmd.c_str()),
                            static_cast<DWORD>((cmd.size() + 1) * sizeof(wchar_t)));
    } else {
        rc = RegDeleteValueW(hk, kRunValueName);
        if (rc == ERROR_FILE_NOT_FOUND) rc = ERROR_SUCCESS;
    }
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS) {
        err_msg = "写入开机自启失败 (code=" + std::to_string(rc) + ")";
        return false;
    }
    return true;
}

bool LoadConfig(Config& cfg) {
    cfg.auto_start = IsAutoStartEnabled();
    std::string raw;
    if (!ReadFileBytes(g_config_path, raw)) {
        cfg.has_saved_config = false;
        return false;
    }
    std::vector<std::pair<std::string, std::string>> kv;
    if (!ParseFlatJson(raw, kv)) {
        cfg.has_saved_config = false;
        return false;
    }

    auto gs = [&](const char* k, const std::string& d = "") {
        std::string v = GetJsonVal(kv, k, "");
        return v.empty() ? d : v;
    };
    auto gi = [&](const char* k, int d) {
        std::string v = GetJsonVal(kv, k, "");
        if (v.empty()) return d;
        int n = std::atoi(v.c_str());
        return n > 0 ? n : d;
    };
    auto gb = [&](const char* k, bool d) {
        std::string v = ToLowerAscii(GetJsonVal(kv, k, ""));
        if (v == "true" || v == "1") return true;
        if (v == "false" || v == "0") return false;
        return d;
    };

    cfg.preset = gs("Preset", "bistu");
    cfg.username = gs("Username");
    cfg.service = gs("Service", "1");
    cfg.suffix = gs("Suffix", "");
    cfg.portal_url = gs("PortalUrl", "http://lan.bistu.edu.cn/");
    cfg.auth_host = gs("AuthHost", "");
    cfg.port = gi("Port", 801);
    cfg.port_fallback = gi("PortFallback", 80);
    cfg.check_https_url_1 = gs("CheckHttpsUrl1", "https://www.aliyun.com/");
    if (cfg.check_https_url_1 == "https://www.qq.com/") {
        // 自动迁移旧默认主探针，避开部分高校无线网对腾讯系的免流白名单
        cfg.check_https_url_1 = "https://www.aliyun.com/";
    }
    cfg.check_https_url_2 = gs("CheckHttpsUrl2", "https://www.baidu.com/");
    cfg.check_url_204 = gs("CheckUrl204", "http://connect.rom.miui.com/generate_204");
    cfg.check_url = gs("CheckUrl", "http://www.msftconnecttest.com/connecttest.txt");
    cfg.check_text = gs("CheckText", "Microsoft Connect Test");
    cfg.interval_sec = gi("IntervalSec", 30);
    cfg.retry_max = gi("RetryMax", 5);
    cfg.auto_reconnect = gb("AutoReconnect", true);

    std::string enc = gs("PasswordProtected");
    std::string pwd;
    if (!enc.empty()) DecryptDpapiPassword(enc, pwd);
    if (pwd.empty()) pwd = gs("Password");
    cfg.password = pwd;
    cfg.has_saved_config = (!Trim(cfg.username).empty() && !Trim(cfg.password).empty());
    return cfg.has_saved_config;
}

bool SaveConfig(const Config& cfg, std::string& err_msg) {
    std::string enc_pwd;
    if (!EncryptDpapiPassword(cfg.password, enc_pwd)) {
        err_msg = "Windows DPAPI 密码加密失败。";
        return false;
    }

    std::ostringstream oss;
    oss << "{\r\n"
        << "  \"Preset\": \"" << JsonEscape(cfg.preset) << "\",\r\n"
        << "  \"Username\": \"" << JsonEscape(cfg.username) << "\",\r\n"
        << "  \"Service\": \"" << JsonEscape(cfg.service) << "\",\r\n"
        << "  \"Suffix\": \"" << JsonEscape(cfg.suffix) << "\",\r\n"
        << "  \"PortalUrl\": \"" << JsonEscape(cfg.portal_url) << "\",\r\n"
        << "  \"AuthHost\": \"" << JsonEscape(cfg.auth_host) << "\",\r\n"
        << "  \"Port\": " << (cfg.port > 0 ? cfg.port : 801) << ",\r\n"
        << "  \"PortFallback\": " << (cfg.port_fallback > 0 ? cfg.port_fallback : 80) << ",\r\n"
        << "  \"CheckHttpsUrl1\": \"" << JsonEscape(cfg.check_https_url_1) << "\",\r\n"
        << "  \"CheckHttpsUrl2\": \"" << JsonEscape(cfg.check_https_url_2) << "\",\r\n"
        << "  \"CheckUrl204\": \"" << JsonEscape(cfg.check_url_204) << "\",\r\n"
        << "  \"CheckUrl\": \"" << JsonEscape(cfg.check_url) << "\",\r\n"
        << "  \"CheckText\": \"" << JsonEscape(cfg.check_text) << "\",\r\n"
        << "  \"IntervalSec\": " << std::max(10, cfg.interval_sec) << ",\r\n"
        << "  \"RetryMax\": " << std::max(1, cfg.retry_max) << ",\r\n"
        << "  \"AutoReconnect\": " << (cfg.auto_reconnect ? "true" : "false") << ",\r\n"
        << "  \"Password\": \"\",\r\n"
        << "  \"PasswordProtected\": \"" << enc_pwd << "\"\r\n"
        << "}\r\n";

    if (!WriteFileUtf8(g_config_path, oss.str())) {
        err_msg = "写入配置文件失败。";
        return false;
    }
    return true;
}

NetIdentity GetActiveCampusIdentity() {
    NetIdentity result;
    DWORD best_inet_if = QueryBestInterfaceIndex("223.5.5.5");
    std::string cached_p = ReadCachedPortalIp();
    DWORD best_portal_if = QueryBestInterfaceIndex(cached_p.empty() ? "10.144.0.3" : cached_p.c_str());

    ULONG buf_len = 32 * 1024;
    std::vector<BYTE> buf(buf_len);
    DWORD flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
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
            c.id.is_campus_segment = IsBistuSegment(ip) || IsTenNet(ip);
            c.id.is_wifi = is_wifi;
            c.id.if_index = a->IfIndex;
            c.id.ip = ip;
            c.id.mac = mac;
            c.id.adapter_name = friendly;
            c.id.adapter_desc = desc;
            c.metric = a->Ipv4Metric;

            if (best_inet_if != 0 && a->IfIndex == best_inet_if) { c.score = 1000; c.id.is_kernel_best = true; }
            else if (best_portal_if != 0 && a->IfIndex == best_portal_if) { c.score = 900; c.id.is_kernel_best = true; }
            else if (IsBistuSegment(ip) && has_gw) c.score = 100;
            else if (IsTenNet(ip) && has_gw) c.score = 80;
            else if (IsBistuSegment(ip)) c.score = 60;
            else if (has_gw) c.score = 40;
            else c.score = 10;
            cands.push_back(std::move(c));
        }
    }

    if (cands.empty()) {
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
    std::string fp = "BEST=" + std::to_string(best_inet_if) + "|ACT=" +
                     std::to_string(result.if_index) + ":" + result.ip + "|ALL=";
    for (size_t i = 0; i < all_ips.size(); ++i) {
        if (i > 0) fp += ",";
        fp += all_ips[i];
    }
    result.fingerprint = fp;
    return result;
}

static bool IsTlsSecurityError(DWORD err) {
    return err == ERROR_WINHTTP_SECURE_FAILURE ||
           err == ERROR_WINHTTP_SECURE_CERT_CN_INVALID ||
           err == ERROR_WINHTTP_SECURE_INVALID_CA ||
           err == ERROR_WINHTTP_SECURE_CERT_DATE_INVALID ||
           err == ERROR_WINHTTP_SECURE_CERT_REVOKED ||
           err == ERROR_WINHTTP_SECURE_INVALID_CERT ||
           err == ERROR_WINHTTP_SECURE_CHANNEL_ERROR;
}

static bool ProbeStrictHttps(const std::string& url, int timeout_ms, std::string& out_err) {
    if (url.empty()) return false;
    // WINHTTP_ACCESS_TYPE_NO_PROXY + default strict TLS validation (no SECURITY_FLAG_IGNORE_*) + no redirects.
    // Captive portal HTTPS hijacking (ERR_CERT_COMMON_NAME_INVALID / invalid CA) fails TLS handshake immediately.
    HttpResult r = InvokeDirectHttp(url, "HEAD", "", "", "", "", timeout_ms, true);
    if (r.status == 200 || r.status == 204) return true;
    if (IsTlsSecurityError(r.win_err)) {
        out_err = "HTTPS 证书校验失败(疑似校园网劫持, err=" + std::to_string(r.win_err) + ")";
    } else if (r.status > 0) {
        out_err = "HTTPS 收到异常状态码 HTTP " + std::to_string(r.status);
    } else {
        out_err = "HTTPS 直连失败(err=" + std::to_string(r.win_err) + ")";
    }
    return false;
}

struct NcsiProbeResult {
    bool passed = false;
    bool hijacked = false;
    std::string portal_url;
    std::string reason;
};

static std::string ExtractDynamicPortalBase(const std::string& candidate_url) {
    if (candidate_url.empty()) return "";
    ParsedUrl pu = ParseUrl(candidate_url);
    if (!pu.valid || pu.host.empty()) return "";
    std::string lh = ToLowerAscii(pu.host);
    if (lh.find("msftconnecttest.com") != std::string::npos ||
        lh.find("microsoft.com") != std::string::npos ||
        lh.find("apple.com") != std::string::npos) {
        return "";
    }
    return BuildEndpointUrl(pu.scheme, pu.host, pu.port, "/");
}

static NcsiProbeResult ProbeNcsiAndDiscoverPortal(const Config& cfg, int timeout_ms) {
    NcsiProbeResult nr;
    const std::string url = cfg.check_url.empty() ? "http://www.msftconnecttest.com/connecttest.txt" : cfg.check_url;
    const std::string expected = cfg.check_text.empty() ? "Microsoft Connect Test" : cfg.check_text;

    HttpResult r = InvokeDirectHttp(url, "GET", "", "", "", "", timeout_ms, true);
    if (r.status == 200) {
        std::string body = Trim(r.raw);
        if (body == expected) {
            nr.passed = true;
            return nr;
        }
        // 部分校园网直接返回 200 HTML 跳转脚本而非 302
        nr.hijacked = true;
        std::string cand = ExtractUrlWithToken(r.raw, "wlanuserip");
        if (cand.empty()) cand = ExtractUrlWithToken(r.raw, "eportal");
        if (cand.empty()) cand = ExtractUrlWithToken(r.raw, "bistu.edu.cn");
        nr.portal_url = ExtractDynamicPortalBase(cand);
        nr.reason = "NCSI 返回非预期正文（检测到校园网门户劫持）";
        return nr;
    }
    if (r.status == 301 || r.status == 302 || r.status == 303 || r.status == 307 || r.status == 308) {
        nr.hijacked = true;
        nr.portal_url = ExtractDynamicPortalBase(r.location);
        nr.reason = nr.portal_url.empty()
            ? ("NCSI 收到 HTTP " + std::to_string(r.status) + " 劫持跳转")
            : ("NCSI 捕获 302 门户跳转 → " + nr.portal_url);
        return nr;
    }
    return nr;
}

bool TestOnline(const Config& cfg, int t1_ms, int t2_ms, std::string* out_reason) {
    // 1. 物理口直通 NCSI 22字节精确探针：瞬间捕获 302 门户劫持，彻底避开腾讯白名单与 TUN 死锁
    NcsiProbeResult ncsi = ProbeNcsiAndDiscoverPortal(cfg, std::min(t1_ms, 2800));
    if (ncsi.hijacked) {
        if (out_reason) *out_reason = ncsi.reason;
        return false;
    }

    // 2. 严格 HTTPS 证书链复核（默认 aliyun.com + baidu.com），防范伪造 NCSI 响应与 HTTPS MITM 劫持
    std::string err1, err2;
    const std::string u1 = cfg.check_https_url_1.empty() ? "https://www.aliyun.com/" : cfg.check_https_url_1;
    const std::string u2 = cfg.check_https_url_2.empty() ? "https://www.baidu.com/" : cfg.check_https_url_2;

    if (ProbeStrictHttps(u1, t1_ms, err1)) {
        if (out_reason) out_reason->clear();
        return true;
    }
    if (u2 != u1 && ProbeStrictHttps(u2, t2_ms, err2)) {
        if (out_reason) out_reason->clear();
        return true;
    }
    if (out_reason) {
        *out_reason = !err1.empty() ? err1 : err2;
    }
    return false;
}

ProbeResult ProbePortal(const std::string& portal_url, int default_port, int fallback_port) {
    ProbeResult pr;
    pr.detected_port = default_port > 0 ? default_port : 801;

    ParsedUrl pu = ParseUrl(portal_url);
    if (!pu.valid || pu.host.empty()) {
        pr.message = "门户地址格式不正确，请以 http:// 开头。";
        return pr;
    }

    ResolvedHost ep = ResolveHostWithCache(pu.host);
    if (ep.connect_host.empty()) {
        pr.message = "无法解析门户主机 " + pu.host + "（请确认已连上校园网）。";
        return pr;
    }
    pr.portal_ip = ep.resolved_ip;

    std::string target = BuildEndpointUrl(pu.scheme, ep.connect_host, pu.port, pu.path_query);
    std::string hdr = ep.used_cache ? BuildHostHeader(ep.host_name, pu.scheme, pu.port) : "";
    HttpResult r = InvokeDirectHttp(target, "GET", "", "", "", hdr, 6000, false);
    if (r.status == 200 && !r.raw.empty()) {
        std::string p1 = ExtractJsParam(r.raw, "authloginport");
        if (!p1.empty() && std::atoi(p1.c_str()) > 0) pr.detected_port = std::atoi(p1.c_str());
        else {
            std::string p2 = ExtractJsParam(r.raw, "epHTTPPort");
            if (!p2.empty() && std::atoi(p2.c_str()) > 0) pr.detected_port = std::atoi(p2.c_str());
        }
        if (r.raw.find("Dr.COM") != std::string::npos || r.raw.find("eportal") != std::string::npos) {
            pr.mode_hint = "Dr.COM ePortal 4.0";
        } else {
            pr.mode_hint = "通用 Web 门户";
        }
    } else {
        pr.mode_hint = "仅端口探测";
    }

    pr.port_open = TestTcpPort(ep.connect_host, pr.detected_port, 2000);
    pr.fallback_open = (fallback_port > 0) ? TestTcpPort(ep.connect_host, fallback_port, 2000) : false;
    pr.ok = pr.port_open || pr.fallback_open;

    if (pr.ok) {
        int active_port = pr.port_open ? pr.detected_port : fallback_port;
        pr.detected_port = active_port;
        pr.message = "已识别 " + pr.mode_hint + " · " + pr.portal_ip + ":" +
                     std::to_string(active_port) + " 可达";
    } else {
        pr.message = "已解析 " + pr.portal_ip + "，但认证端口 " + std::to_string(pr.detected_port) +
                     " / " + std::to_string(fallback_port) + " 不可达";
    }
    return pr;
}

ActionResult CheckOrConnectOnce(const Config& cfg, bool force_login) {
    ActionResult ar;
    NetIdentity nic = GetActiveCampusIdentity();
    if (!nic.has_valid_ip) {
        ar.ok = false;
        ar.message = "未检测到已连通的 Wi-Fi 或以太网。";
        WriteLog(ar.message, "WARN");
        return ar;
    }

    std::string probe_err;
    if (!force_login && TestOnline(cfg, 3500, 4500, &probe_err)) {
        ar.ok = true;
        ar.message = "当前出口 HTTPS 直连在线（" + nic.adapter_name + " · " + nic.ip + "），无需重复登录。";
        return ar;
    }

    if (Trim(cfg.username).empty() || Trim(cfg.password).empty()) {
        ar.ok = false;
        ar.message = "请先填写学号和密码。";
        return ar;
    }

    // 动态门户纠错：通过物理口 NCSI 捕获真实 302 门户（如无线 wlan.bistu.edu.cn / 有线 lan.bistu.edu.cn）
    Config eff_cfg = cfg;
    NcsiProbeResult dyn = ProbeNcsiAndDiscoverPortal(cfg, 2500);
    if (!dyn.portal_url.empty()) {
        ParsedUrl cur_pu = ParseUrl(cfg.portal_url);
        ParsedUrl dyn_pu = ParseUrl(dyn.portal_url);
        if (dyn_pu.valid && ToLowerAscii(dyn_pu.host) != ToLowerAscii(cur_pu.host)) {
            WriteLog("动态捕获当前出口认证门户: " + dyn.portal_url + "（自动替代默认 " + cfg.portal_url + "）");
            eff_cfg.portal_url = dyn.portal_url;
            eff_cfg.auth_host = dyn_pu.host;
        }
    }

    PortalState st = GetPortalState(eff_cfg);
    if (st.online && !force_login) {
        WriteLog("外网直连校验未通过（" + (probe_err.empty() ? "外网不可达" : probe_err) +
                 "），但门户页仍显示已登录（疑似网关劫持或会话残留），强制为 " +
                 nic.adapter_name + " (" + nic.ip + ") 重新提交认证。", "WARN");
    }

    AuthServer auth = ResolveAuthServer(eff_cfg, st.portal_text);
    if (auth.connect_host.empty() || !auth.reachable) {
        ar.ok = false;
        ar.message = "校园网认证服务器当前不可达（可能未连校园网）。";
        WriteLog(ar.message, "WARN");
        return ar;
    }

    std::string user = cfg.EffectiveLoginUser();
    std::string cb = "cb" + std::to_string(1000 + (GetTickCount() % 8999));
    std::string hdr = auth.used_cache ? BuildHostHeader(auth.host, "http", auth.port) : "";

    static std::atomic<int> s_hijack_after_ok_streak{0};
    if (s_hijack_after_ok_streak.load() >= 2) {
        WriteLog("连续检测到网关口头成功但外网仍受限，先尝试注销残留会话再重新认证。", "WARN");
        std::string lq = "callback=" + cb +
                         "&login_method=1&user_account=drcom&user_password=123"
                         "&wlan_user_ip=" + UrlEncode(nic.ip) +
                         "&wlan_user_mac=" + nic.mac +
                         "&wlan_vlan_id=0&wlan_ac_ip=&wlan_ac_name=&jsVersion=4.X";
        std::string logout_url = BuildEndpointUrl("http", auth.connect_host, auth.port, "/eportal/portal/logout?" + lq);
        (void)InvokeDirectHttp(logout_url, "GET", "", "", cfg.portal_url, hdr, 5000, false);
        Sleep(600);
        s_hijack_after_ok_streak.store(0);
    }

    std::string q = "user_account=" + UrlEncode(user) +
                    "&user_password=" + UrlEncode(cfg.password) +
                    "&wlan_user_ip=" + UrlEncode(nic.ip) +
                    "&wlan_user_mac=" + nic.mac +
                    "&jsVersion=4.X&callback=" + cb;
    if (!st.challenge.empty()) q += "&" + st.challenge;
    std::string login_url = BuildEndpointUrl("http", auth.connect_host, auth.port, "/eportal/portal/login?" + q);

    WriteLog("发起认证: http://" + auth.host + ":" + std::to_string(auth.port) + "/eportal/portal/login 出口=" +
             nic.adapter_name + " (" + nic.ip + ")");

    HttpResult res = InvokeDirectHttp(login_url, "GET", "", "", cfg.portal_url, hdr, 10000, false);
    std::string html;
    int code = -1;
    std::string msg;
    bool used_modern = false;

    if (res.status > 0) {
        used_modern = true;
        html = res.raw;
        std::map<std::string, std::string> jkv;
        if (ParseJsonpObject(html, jkv)) {
            if (jkv.count("result") && !jkv["result"].empty()) {
                code = std::atoi(jkv["result"].c_str());
                if (jkv.count("msg")) msg = jkv["msg"];
            }
        }
    }

    if (used_modern && (res.status == 404 || (code == -1 && (ContainsI(msg, "404") || ContainsI(msg, "not found"))))) {
        std::string lp = "/eportal/?c=ACSetting&a=Login";
        if (!st.challenge.empty()) lp += "&" + st.challenge;
        std::string lurl = BuildEndpointUrl("http", auth.connect_host, auth.port, lp);
        std::string body = "DDDDD=" + UrlEncode(user) + "&upass=" + UrlEncode(cfg.password) +
                           "&R1=0&R2=0&R3=0&R6=0&para=00&0MKKey=123456&buttonClicked=&redirect_url=&err_flag=&username=&password=&user=&cmd=&Login=";
        HttpResult r2 = InvokeDirectHttp(lurl, "POST", Utf8ToGbk(body),
                                         "application/x-www-form-urlencoded", cfg.portal_url, hdr, 10000, false);
        if (r2.status > 0) {
            html = r2.raw;
            if (html.find("Dr.COMWebLoginID_3.htm") != std::string::npos) code = 1;
            else if (html.find("Dr.COMWebLoginID_2.htm") != std::string::npos) { code = 0; msg = "账号或密码错误"; }
        }
    }

    std::string next_url = ExtractUrlWithToken(html, "Dr.COMWebLoginID_");
    if (!next_url.empty()) (void)InvokeDirectHttp(next_url, "GET", "", "", "", "", 5000, false);

    // 认证后给网关最多 ~3.5 秒放行同步窗口，必须通过严格 HTTPS 校验才算真在线（绝不靠门户页缓存假亮绿灯）
    static const DWORD kVerifyDelaysMs[] = {800, 1200, 1500};
    std::string post_err;
    for (DWORD delay_ms : kVerifyDelaysMs) {
        Sleep(delay_ms);
        if (TestOnline(cfg, 3500, 4500, &post_err)) {
            s_hijack_after_ok_streak.store(0);
            ar.ok = true;
            ar.message = "认证成功 · " + nic.adapter_name + " (" + nic.ip + ") HTTPS 直连已放行。";
            WriteLog(ar.message);
            return ar;
        }
    }

    ar.ok = false;
    if (code == 1 || GetPortalState(cfg).online) {
        s_hijack_after_ok_streak.fetch_add(1);
        ar.message = "网关已接受认证，但外网仍受限（可能欠费或计费同步中：" +
                     (post_err.empty() ? "HTTPS 尚未放行" : post_err) + "）。";
    } else if (!msg.empty()) {
        s_hijack_after_ok_streak.store(0);
        ar.message = "认证未通过：" + msg;
    } else {
        s_hijack_after_ok_streak.store(0);
        ar.message = "认证未通过：" + FormatResponsePreview(html, 80);
    }
    WriteLog(ar.message, "ERROR");
    return ar;
}

ActionResult ExportMaskedDiagnosis(const Config& cfg, const RuntimeSnapshot& snap, std::string& out_report_path) {
    ActionResult ar;
    std::ostringstream oss;
    oss << "=== BistuLink 脱敏诊断报告 (v1.0.4) ===\r\n"
        << "Preset: " << cfg.preset << "\r\n"
        << "Account(Masked): " << MaskUsername(cfg.username) << " | Service: " << cfg.service
        << " | Suffix: " << cfg.suffix << " | PasswordLen: " << cfg.password.size() << "\r\n"
        << "PortalUrl: " << cfg.portal_url << " | Port: " << cfg.port << " (Fallback " << cfg.port_fallback << ")\r\n"
        << "HttpsProbes: " << cfg.check_https_url_1 << " | " << cfg.check_https_url_2 << "\r\n"
        << "AutoStart(HKCU): " << (IsAutoStartEnabled() ? "Enabled" : "Disabled")
        << " | AutoReconnect: " << (cfg.auto_reconnect ? "Enabled" : "Disabled") << "\r\n"
        << "ActiveAdapter: " << snap.net.adapter_name << (snap.net.is_wifi ? " [Wi-Fi]" : " [Ethernet]")
        << " | IP: " << snap.net.ip << " | MAC: " << snap.net.mac << "\r\n"
        << "Fingerprint: " << snap.net.fingerprint << "\r\n"
        << "State: " << snap.state_text << " | PortalIP: " << snap.portal_ip << "\r\n"
        << "\r\n--- Recent Logs ---\r\n";
    for (const auto& line : ReadRecentLogs(20)) {
        std::string safe = line;
        if (!cfg.username.empty()) safe = ReplaceAll(safe, cfg.username, MaskUsername(cfg.username));
        if (!cfg.password.empty()) safe = ReplaceAll(safe, cfg.password, "******");
        oss << safe << "\r\n";
    }

    std::wstring diag_path = g_data_dir + L"\\diagnosis-masked.txt";
    std::string report = oss.str();
    if (!WriteFileUtf8(diag_path, report)) {
        ar.ok = false;
        ar.message = "写入诊断文件失败。";
        return ar;
    }
    out_report_path = WideToUtf8(diag_path);

    // 顺手复制到系统剪贴板方便直接粘贴报障
    if (OpenClipboard(nullptr)) {
        EmptyClipboard();
        std::wstring wrep = Utf8ToWide(report);
        HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, (wrep.size() + 1) * sizeof(wchar_t));
        if (hMem) {
            void* p = GlobalLock(hMem);
            if (p) {
                std::memcpy(p, wrep.c_str(), (wrep.size() + 1) * sizeof(wchar_t));
                GlobalUnlock(hMem);
                SetClipboardData(CF_UNICODETEXT, hMem);
            } else {
                GlobalFree(hMem);
            }
        }
        CloseClipboard();
    }

    ar.ok = true;
    ar.message = "已导出脱敏诊断并复制到剪贴板。";
    return ar;
}

// ---------------------------------------------------------------------
// Daemon Loop (Kernel Callbacks + Active Egress Tracking)
// ---------------------------------------------------------------------
void DaemonThreadMain() {
    HANDLE hRoute = nullptr, hIface = nullptr, hUnicast = nullptr;
    NotifyRouteChange2(AF_INET, OnRouteChange, nullptr, FALSE, &hRoute);
    NotifyIpInterfaceChange(AF_INET, OnIpIfaceChange, nullptr, FALSE, &hIface);
    NotifyUnicastIpAddressChange(AF_INET, OnUnicastChange, nullptr, FALSE, &hUnicast);

    auto getCfg = []() -> Config {
        std::lock_guard<std::mutex> lk(g_daemon_mutex);
        return g_daemon_cfg;
    };

    Config cfg = getCfg();
    ParsedUrl pu = ParseUrl(cfg.portal_url);
    if (pu.valid) (void)ResolveHostWithCache(pu.host);

    NetIdentity last_nic = GetActiveCampusIdentity();
    RuntimeSnapshot snap;
    snap.net = last_nic;
    snap.portal_ip = ReadCachedPortalIp();
    snap.auto_start_enabled = IsAutoStartEnabled();

    if (!last_nic.has_valid_ip) {
        snap.state = ConnState::Offline;
        snap.state_text = "未连接网络";
        snap.last_action = "未检测到 Wi-Fi 或以太网，静默待命";
        PublishSnapshot(snap);
    } else if (TestOnline(cfg, 3500, 4500)) {
        snap.state = ConnState::Online;
        snap.portal_online = true;
        snap.portal_reachable = true;
        snap.state_text = "已在线";
        snap.last_action = "直连外网校验正常";
        PublishSnapshot(snap);
    } else if (cfg.auto_reconnect && cfg.has_saved_config) {
        snap.state = ConnState::Reconnecting;
        snap.state_text = "正在连接…";
        snap.last_action = "启动检测到未联网，正在自动认证";
        PublishSnapshot(snap);
        ActionResult ar = CheckOrConnectOnce(cfg, false);
        snap.state = ar.ok ? ConnState::Online : ConnState::Offline;
        snap.state_text = ar.ok ? "已在线" : "未连接";
        snap.last_action = ar.message;
        PublishSnapshot(snap);
    } else {
        snap.state = ConnState::Offline;
        snap.state_text = "未认证";
        snap.last_action = cfg.has_saved_config ? "当前出口无法上网" : "等待首次配置学号密码";
        PublishSnapshot(snap);
    }

    constexpr ULONGLONG kOfflineFastPollMs = 8000ULL;
    ULONGLONG poll_ms = static_cast<ULONGLONG>(std::max(10, cfg.interval_sec)) * 1000ULL;
    ULONGLONG next_poll = GetTickCount64() + (snap.state == ConnState::Online ? poll_ms : kOfflineFastPollMs);
    ULONGLONG next_login_retry = (snap.state == ConnState::Online) ? 0ULL : (GetTickCount64() + 30000ULL);
    ULONGLONG handled_tick = g_last_net_change_tick.load();

    while (g_daemon_running.load()) {
        WaitForSingleObject(g_wake_event, 2000);
        if (!g_daemon_running.load()) break;

        cfg = getCfg();
        poll_ms = static_cast<ULONGLONG>(std::max(10, cfg.interval_sec)) * 1000ULL;

        // 1. 手动触发立即检测/强制重连
        int mreq = g_manual_req.exchange(0);
        if (mreq > 0) {
            bool force = (mreq == 2);
            snap.net = GetActiveCampusIdentity();
            snap.auto_start_enabled = IsAutoStartEnabled();
            snap.state = ConnState::Reconnecting;
            snap.state_text = "正在检测…";
            snap.last_action = force ? "手动触发强制重新认证" : "手动触发直连检测";
            PublishSnapshot(snap);

            ActionResult ar = CheckOrConnectOnce(cfg, force);
            snap.net = GetActiveCampusIdentity();
            snap.portal_ip = ReadCachedPortalIp();
            snap.state = ar.ok ? ConnState::Online : ConnState::Offline;
            snap.state_text = ar.ok ? "已在线" : "未连接";
            snap.last_action = ar.message;
            PublishSnapshot(snap);
            next_login_retry = ar.ok ? 0ULL : (GetTickCount64() + 30000ULL);
            next_poll = GetTickCount64() + (ar.ok ? poll_ms : kOfflineFastPollMs);
            continue;
        }

        // 2. 内核网络回调或出口指纹变化（断/连 Wi-Fi、切以太网）
        ULONGLONG now = GetTickCount64();
        ULONGLONG latest = g_last_net_change_tick.load();
        bool kernel_changed = (latest != handled_tick);
        if (kernel_changed) {
            while (g_daemon_running.load() && (GetTickCount64() - g_last_net_change_tick.load() < 1500ULL)) {
                Sleep(200);
            }
            handled_tick = g_last_net_change_tick.load();
            now = GetTickCount64();
        }
        if (!g_daemon_running.load()) break;

        NetIdentity cur = GetActiveCampusIdentity();
        bool fp_changed = (cur.fingerprint != last_nic.fingerprint);

        if (kernel_changed || fp_changed) {
            bool switched = (cur.if_index != last_nic.if_index || cur.ip != last_nic.ip);
            last_nic = cur;
            snap.net = cur;
            snap.auto_start_enabled = IsAutoStartEnabled();

            if (!cur.has_valid_ip) {
                snap.state = ConnState::Offline;
                snap.state_text = "未连接网络";
                snap.last_action = "物理网络已断开，安静待命";
                PublishSnapshot(snap);
                next_poll = now + poll_ms;
                continue;
            }

            if (switched) {
                WriteLog("检测到网卡切换 → " + cur.adapter_name + (cur.is_wifi ? " [Wi-Fi]" : " [以太网]") + " " + cur.ip);
            }

            std::string net_err;
            if (TestOnline(cfg, 3000, 4000, &net_err)) {
                snap.state = ConnState::Online;
                snap.state_text = "已在线";
                snap.last_action = switched ? ("已切换至 " + cur.adapter_name + "，HTTPS 直连正常") : "HTTPS 直连外网正常";
                PublishSnapshot(snap);
                next_poll = GetTickCount64() + poll_ms;
            } else if (cfg.auto_reconnect && cfg.has_saved_config) {
                WriteLog("当前出口 " + cur.adapter_name + " (" + cur.ip + ") 外网检测未通过（" + net_err + "），触发自动认证。", "WARN");
                snap.state = ConnState::Reconnecting;
                snap.state_text = "重连中…";
                snap.last_action = cur.adapter_name + " 无法上网，正在自动认证";
                PublishSnapshot(snap);

                ActionResult ar = CheckOrConnectOnce(cfg, false);
                snap.portal_ip = ReadCachedPortalIp();
                snap.state = ar.ok ? ConnState::Online : ConnState::Offline;
                snap.state_text = ar.ok ? "已在线" : "未连接";
                snap.last_action = ar.message;
                PublishSnapshot(snap);
                next_login_retry = ar.ok ? 0ULL : (GetTickCount64() + 30000ULL);
                next_poll = GetTickCount64() + (ar.ok ? poll_ms : kOfflineFastPollMs);
            } else {
                snap.state = ConnState::Offline;
                snap.state_text = "未认证";
                snap.last_action = cur.adapter_name + " 无法上网";
                PublishSnapshot(snap);
                next_poll = GetTickCount64() + kOfflineFastPollMs;
            }
            continue;
        }

        // 3. 常规空闲巡检 + 离线 8 秒快探（充值恢复秒翻绿，重登仍保持 30 秒节流）
        if (now >= next_poll) {
            if (!cur.has_valid_ip) {
                next_poll = now + poll_ms;
                continue;
            }

            std::string poll_err;
            if (TestOnline(cfg, 4000, 5000, &poll_err)) {
                if (snap.state != ConnState::Online) {
                    snap.state = ConnState::Online;
                    snap.state_text = "已在线";
                    snap.last_action = "网络已恢复在线";
                    PublishSnapshot(snap);
                    WriteLog("检测到外网 HTTPS 直连已恢复在线。");
                }
                next_login_retry = 0ULL;
                next_poll = GetTickCount64() + poll_ms;
            } else if (snap.state != ConnState::Online) {
                // 离线态快探未恢复：仅到达 30 秒登录节流点时再重试提交认证
                if (cfg.auto_reconnect && cfg.has_saved_config && GetTickCount64() >= next_login_retry) {
                    WriteLog("离线周期重试：HTTPS 直连仍受限（" + poll_err + "），重新尝试认证。", "WARN");
                    snap.state = ConnState::Reconnecting;
                    snap.state_text = "重连中…";
                    snap.last_action = "检测到 HTTPS 直连仍受限，重新尝试认证";
                    PublishSnapshot(snap);
                    ActionResult ar = CheckOrConnectOnce(cfg, false);
                    snap.state = ar.ok ? ConnState::Online : ConnState::Offline;
                    snap.state_text = ar.ok ? "已在线" : "未连接";
                    snap.last_action = ar.message;
                    PublishSnapshot(snap);
                    next_login_retry = ar.ok ? 0ULL : (GetTickCount64() + 30000ULL);
                    next_poll = GetTickCount64() + (ar.ok ? poll_ms : kOfflineFastPollMs);
                } else {
                    next_poll = GetTickCount64() + kOfflineFastPollMs;
                }
            } else {
                // 在线态偶发抖动二次复检
                Sleep(2000);
                if (!g_daemon_running.load()) break;
                if (!TestOnline(cfg, 4000, 5000, &poll_err)) {
                    if (cfg.auto_reconnect && cfg.has_saved_config) {
                        WriteLog("巡检连续两次 HTTPS 直连失败（" + poll_err + "），触发自动重连。", "WARN");
                        snap.state = ConnState::Reconnecting;
                        snap.state_text = "断线重连中…";
                        snap.last_action = "检测到 HTTPS 直连受限，自动重连";
                        PublishSnapshot(snap);
                        ActionResult ar = CheckOrConnectOnce(cfg, false);
                        snap.state = ar.ok ? ConnState::Online : ConnState::Offline;
                        snap.state_text = ar.ok ? "已在线" : "未连接";
                        snap.last_action = ar.message;
                        PublishSnapshot(snap);
                        next_login_retry = ar.ok ? 0ULL : (GetTickCount64() + 30000ULL);
                        next_poll = GetTickCount64() + (ar.ok ? poll_ms : kOfflineFastPollMs);
                    } else {
                        snap.state = ConnState::Offline;
                        snap.state_text = "未连接";
                        snap.last_action = "当前出口无法上网";
                        PublishSnapshot(snap);
                        next_poll = GetTickCount64() + kOfflineFastPollMs;
                    }
                } else {
                    next_poll = GetTickCount64() + poll_ms;
                }
            }
        }
    }

    if (hRoute) CancelMibChangeNotify2(hRoute);
    if (hIface) CancelMibChangeNotify2(hIface);
    if (hUnicast) CancelMibChangeNotify2(hUnicast);
}

void StartDaemon(const Config& initial_cfg, StateCallback on_state) {
    if (g_daemon_running.load()) return;
    {
        std::lock_guard<std::mutex> lk(g_daemon_mutex);
        g_daemon_cfg = initial_cfg;
        g_state_cb = std::move(on_state);
    }
    g_wake_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_daemon_running.store(true);
    g_daemon_thread = std::thread(DaemonThreadMain);
}

void UpdateDaemonConfig(const Config& cfg) {
    {
        std::lock_guard<std::mutex> lk(g_daemon_mutex);
        g_daemon_cfg = cfg;
    }
    if (g_wake_event) SetEvent(g_wake_event);
}

void RequestDaemonCheckNow(bool force_login) {
    g_manual_req.store(force_login ? 2 : 1);
    if (g_wake_event) SetEvent(g_wake_event);
}

void StopDaemon() {
    if (!g_daemon_running.exchange(false)) return;
    if (g_wake_event) SetEvent(g_wake_event);
    if (g_daemon_thread.joinable()) g_daemon_thread.join();
    if (g_wake_event) {
        CloseHandle(g_wake_event);
        g_wake_event = nullptr;
    }
}

RuntimeSnapshot GetCurrentSnapshot() {
    std::lock_guard<std::mutex> lk(g_daemon_mutex);
    return g_snapshot;
}

std::string BuildUiStateJson(const Config& cfg, const RuntimeSnapshot& snap) {
    const char* st_key = "offline";
    if (snap.state == ConnState::Online) st_key = "online";
    else if (snap.state == ConnState::Reconnecting) st_key = "reconnecting";

    std::ostringstream oss;
    oss << "{"
        << "\"type\":\"state\","
        << "\"status\":\"" << st_key << "\","
        << "\"statusText\":\"" << JsonEscape(snap.state_text.empty() ? "检测中" : snap.state_text) << "\","
        << "\"lastAction\":\"" << JsonEscape(snap.last_action) << "\","
        << "\"net\":{"
        << "\"hasValidIp\":" << (snap.net.has_valid_ip ? "true" : "false") << ","
        << "\"isWifi\":" << (snap.net.is_wifi ? "true" : "false") << ","
        << "\"adapterName\":\"" << JsonEscape(snap.net.adapter_name) << "\","
        << "\"adapterDesc\":\"" << JsonEscape(snap.net.adapter_desc) << "\","
        << "\"ip\":\"" << JsonEscape(snap.net.ip) << "\","
        << "\"mac\":\"" << JsonEscape(snap.net.mac) << "\""
        << "},"
        << "\"config\":{"
        << "\"preset\":\"" << JsonEscape(cfg.preset) << "\","
        << "\"username\":\"" << JsonEscape(cfg.username) << "\","
        << "\"hasPassword\":" << (!cfg.password.empty() ? "true" : "false") << ","
        << "\"passwordLen\":" << cfg.password.size() << ","
        << "\"service\":\"" << JsonEscape(cfg.service) << "\","
        << "\"suffix\":\"" << JsonEscape(cfg.suffix) << "\","
        << "\"portalUrl\":\"" << JsonEscape(cfg.portal_url) << "\","
        << "\"port\":" << cfg.port << ","
        << "\"portFallback\":" << cfg.port_fallback << ","
        << "\"autoReconnect\":" << (cfg.auto_reconnect ? "true" : "false") << ","
        << "\"autoStart\":" << (IsAutoStartEnabled() ? "true" : "false")
        << "},"
        << "\"logs\":[";
    auto logs = ReadRecentLogs(6);
    for (size_t i = 0; i < logs.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << JsonEscape(logs[i]) << "\"";
    }
    oss << "]}";
    return oss.str();
}

} // namespace bistulink
