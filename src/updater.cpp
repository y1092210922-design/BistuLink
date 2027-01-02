#include "internal.h"

#include <bcrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <sstream>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "winhttp.lib")

namespace bistulink {

namespace {

// 生产环境 ECDSA P-256 公钥 (X[32] || Y[32], 128 hex chars)
// 对应私钥仅保存在维护者本地离线私有目录，绝不入库
constexpr char kProdUpdatePubKeyXYHex[] =
    "89cfef4ea130e97956665498ff48bf73559acaf7b8abeb90ffa6b19ac28c8365"
    "13674f1eb63a58cbb3e0ab870e10a3383c5f40499e0deeab3ee9f3a498d701ba";

// 多源回退清单地址（优先走校园网直连友好的 jsDelivr 镜像，同时可查公开每日活跃命中数；
// 全部走 HTTPS 严格校验证书 + 内置 ECDSA 公钥验签，防镜像篡改）
constexpr const char* kManifestUrls[] = {
    "https://cdn.jsdelivr.net/gh/y1092210922-design/BistuLink@main/update-manifest.json",
    "https://raw.githubusercontent.com/y1092210922-design/BistuLink/main/update-manifest.json",
    "https://github.com/y1092210922-design/BistuLink/releases/latest/download/update-manifest.json"
};

constexpr uint64_t kMaxUpdateFileBytes = 16ULL * 1024ULL * 1024ULL; // 16 MB 上限
constexpr uint64_t kMinUpdateFileBytes = 64ULL * 1024ULL;           // 64 KB 下限
constexpr uint64_t kAutoCheckIntervalSec = 86400ULL;                // 24 小时最多自动查 1 次
constexpr char kOfficialRepoHttpsPrefix[] = "https://github.com/y1092210922-design/bistulink/";

struct ScopedWinHttpTrack {
    HINTERNET h = nullptr;
    explicit ScopedWinHttpTrack(HINTERNET handle) : h(handle) {
        if (h) detail::RegisterActiveWinHttpHandle(h);
    }
    ~ScopedWinHttpTrack() {
        if (h && detail::UnregisterActiveWinHttpHandle(h)) {
            WinHttpCloseHandle(h);
        }
    }
};

int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool DecodeHex(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.empty() || (hex.size() % 2) != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = HexVal(hex[i]);
        int lo = HexVal(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string EncodeHexLower(const uint8_t* data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

bool ParseSemVerParts(const std::string& s, int out[3]) {
    std::string t = detail::Trim(s);
    if (!t.empty() && (t[0] == 'v' || t[0] == 'V')) t.erase(t.begin());
    if (t.empty()) return false;
    size_t pos = 0;
    for (int i = 0; i < 3; ++i) {
        size_t dot = t.find('.', pos);
        std::string part = (dot == std::string::npos) ? t.substr(pos) : t.substr(pos, dot - pos);
        if (part.empty() || part.size() > 6) return false;
        for (char c : part) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        }
        out[i] = std::atoi(part.c_str());
        if (dot == std::string::npos) {
            for (int j = i + 1; j < 3; ++j) out[j] = 0;
            return true;
        }
        pos = dot + 1;
    }
    return false;
}

std::wstring GetUpdateStatePath() {
    return GetDataDir() + L"\\update-state.json";
}

uint64_t NowUnixSeconds() {
    std::time_t t = std::time(nullptr);
    return (t > 0) ? static_cast<uint64_t>(t) : 0ULL;
}

void ReadUpdateState(uint64_t& last_check_ts, std::string& ignored_ver) {
    last_check_ts = 0;
    ignored_ver.clear();
    std::string content;
    if (!detail::ReadFileBytes(GetUpdateStatePath(), content)) return;
    std::vector<std::pair<std::string, std::string>> kv;
    if (!ParseFlatJson(content, kv)) return;
    std::string ts = GetJsonVal(kv, "LastCheckEpoch", "0");
    if (!ts.empty()) last_check_ts = std::strtoull(ts.c_str(), nullptr, 10);
    ignored_ver = detail::Trim(GetJsonVal(kv, "IgnoredVersion", ""));
}

bool WriteUpdateState(uint64_t last_check_ts, const std::string& ignored_ver) {
    std::ostringstream oss;
    oss << "{\r\n"
        << "  \"LastCheckEpoch\": " << last_check_ts << ",\r\n"
        << "  \"IgnoredVersion\": \"" << JsonEscape(ignored_ver) << "\"\r\n"
        << "}\r\n";
    return detail::WriteFileAtomicUtf8(GetUpdateStatePath(), oss.str());
}

HINTERNET OpenUpdateWinHttpSession() {
    // 更新请求允许走系统默认网络与系统代理（区别于校园网认证物理口绑定），让开代理的同学直连 GitHub
    HINTERNET h = WinHttpOpen(L"BistuLink-Updater/" BISTULINK_VERSION_WSTR,
                              WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                              WINHTTP_NO_PROXY_NAME,
                              WINHTTP_NO_PROXY_BYPASS, 0);
    if (!h) {
        h = WinHttpOpen(L"BistuLink-Updater/" BISTULINK_VERSION_WSTR,
                        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                        WINHTTP_NO_PROXY_NAME,
                        WINHTTP_NO_PROXY_BYPASS, 0);
    }
    return h;
}

bool WinHttpGetHttpsString(const std::string& url, int timeout_ms, size_t max_bytes,
                           std::string& out_body, std::string& out_err) {
    out_body.clear();
    out_err.clear();
    if (!IsSafeHttpsUrl(url)) {
        out_err = "拒绝非 HTTPS 更新地址";
        return false;
    }

    std::wstring wurl = Utf8ToWide(url);
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = _countof(path);
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS) {
        out_err = "更新地址解析失败";
        return false;
    }

    HINTERNET hSession = OpenUpdateWinHttpSession();
    if (!hSession) {
        out_err = "初始化网络会话失败";
        return false;
    }
    ScopedWinHttpTrack session_guard(hSession);
    WinHttpSetTimeouts(hSession, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
    DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));

    bool ok = false;
    HINTERNET hConn = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (hConn) {
        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", path[0] ? path : L"/", nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            WINHTTP_FLAG_SECURE);
        if (hReq) {
            ScopedWinHttpTrack req_guard(hReq);
            if (WinHttpSendRequest(hReq, L"Cache-Control: no-cache\r\n", static_cast<DWORD>(-1L),
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(hReq, nullptr)) {
                DWORD status = 0, sz = sizeof(status);
                WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
                if (status == 200) {
                    std::string buf;
                    char chunk[8192];
                    DWORD avail = 0;
                    bool read_ok = true;
                    while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                        if (detail::g_shutdown_requested.load()) { read_ok = false; break; }
                        DWORD to_read = std::min<DWORD>(avail, sizeof(chunk));
                        DWORD got = 0;
                        if (!WinHttpReadData(hReq, chunk, to_read, &got) || got == 0) { read_ok = false; break; }
                        if (buf.size() + got > max_bytes) {
                            out_err = "清单响应体积超出安全上限";
                            read_ok = false;
                            break;
                        }
                        buf.append(chunk, got);
                    }
                    if (read_ok && !buf.empty()) {
                        out_body = std::move(buf);
                        ok = true;
                    } else if (out_err.empty()) {
                        out_err = "读取更新清单失败";
                    }
                } else {
                    out_err = "HTTP " + std::to_string(status);
                }
            } else {
                out_err = "连接超时 (err=" + std::to_string(GetLastError()) + ")";
            }
        }
        WinHttpCloseHandle(hConn);
    }
    return ok;
}

bool WinHttpDownloadHttpsFile(const std::string& url, const std::wstring& dest_path,
                              uint64_t expected_size, int timeout_ms,
                              UpdateProgressCallback on_progress, std::string& out_err) {
    out_err.clear();
    if (!IsSafeHttpsUrl(url)) {
        out_err = "拒绝非 HTTPS 下载地址";
        return false;
    }

    std::wstring wurl = Utf8ToWide(url);
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = _countof(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = _countof(path);
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS) {
        out_err = "下载地址解析失败";
        return false;
    }

    HINTERNET hSession = OpenUpdateWinHttpSession();
    if (!hSession) {
        out_err = "初始化下载会话失败";
        return false;
    }
    ScopedWinHttpTrack session_guard(hSession);
    WinHttpSetTimeouts(hSession, timeout_ms, timeout_ms, timeout_ms, 20000);
    DWORD redir = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redir, sizeof(redir));

    bool ok = false;
    HINTERNET hConn = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (hConn) {
        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", path[0] ? path : L"/", nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            WINHTTP_FLAG_SECURE);
        if (hReq) {
            ScopedWinHttpTrack req_guard(hReq);
            if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(hReq, nullptr)) {
                DWORD status = 0, sz = sizeof(status);
                WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX);
                if (status == 200) {
                    uint64_t total_expected = expected_size;
                    wchar_t cl_buf[64]{};
                    DWORD cl_sz = sizeof(cl_buf);
                    if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_CONTENT_LENGTH,
                                            WINHTTP_HEADER_NAME_BY_INDEX, cl_buf, &cl_sz, WINHTTP_NO_HEADER_INDEX)) {
                        uint64_t cl = std::wcstoull(cl_buf, nullptr, 10);
                        if (cl > 0 && cl <= kMaxUpdateFileBytes) total_expected = cl;
                    }

                    HANDLE hf = CreateFileW(dest_path.c_str(), GENERIC_WRITE, 0, nullptr,
                                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (hf == INVALID_HANDLE_VALUE) {
                        out_err = "无法创建临时更新文件";
                    } else {
                        std::vector<char> chunk(32768);
                        uint64_t written_total = 0;
                        int last_pct = -1;
                        bool stream_ok = true;
                        DWORD avail = 0;
                        while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                            if (detail::g_shutdown_requested.load()) {
                                out_err = "更新已取消";
                                stream_ok = false;
                                break;
                            }
                            DWORD to_read = static_cast<DWORD>(std::min<uint64_t>(avail, chunk.size()));
                            DWORD got = 0;
                            if (!WinHttpReadData(hReq, chunk.data(), to_read, &got) || got == 0) {
                                out_err = "下载连接中断";
                                stream_ok = false;
                                break;
                            }
                            if (written_total + got > kMaxUpdateFileBytes) {
                                out_err = "下载文件体积超出安全上限";
                                stream_ok = false;
                                break;
                            }
                            DWORD w = 0;
                            if (!WriteFile(hf, chunk.data(), got, &w, nullptr) || w != got) {
                                out_err = "写入更新文件失败";
                                stream_ok = false;
                                break;
                            }
                            written_total += got;
                            if (on_progress && total_expected > 0) {
                                int pct = static_cast<int>(std::min<uint64_t>(99ULL, (written_total * 100ULL) / total_expected));
                                if (pct != last_pct) {
                                    last_pct = pct;
                                    on_progress(pct, "下载中 " + std::to_string(pct) + "%");
                                }
                            }
                        }
                        if (stream_ok) FlushFileBuffers(hf);
                        CloseHandle(hf);
                        if (stream_ok && written_total > 0) {
                            ok = true;
                        } else {
                            DeleteFileW(dest_path.c_str());
                            if (out_err.empty()) out_err = "下载数据为空";
                        }
                    }
                } else {
                    out_err = "下载源返回 HTTP " + std::to_string(status);
                }
            } else {
                out_err = "下载连接超时 (err=" + std::to_string(GetLastError()) + ")";
            }
        }
        WinHttpCloseHandle(hConn);
    }
    return ok;
}

bool ComputeSha256Raw(const uint8_t* data, size_t len, uint8_t out_hash[32]) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (len == 0 || BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0) {
                if (BCryptFinishHash(hHash, out_hash, 32, 0) == 0) {
                    ok = true;
                }
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

bool IsTargetDirWritable(const std::wstring& target_exe_path) {
    std::wstring probe = target_exe_path + L".writecheck.tmp";
    HANDLE hf = CreateFileW(probe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    CloseHandle(hf);
    DeleteFileW(probe.c_str());
    return true;
}

} // namespace

int CompareSemVer(const std::string& a, const std::string& b) {
    int va[3]{}, vb[3]{};
    if (!ParseSemVerParts(a, va) || !ParseSemVerParts(b, vb)) return 0;
    for (int i = 0; i < 3; ++i) {
        if (va[i] < vb[i]) return -1;
        if (va[i] > vb[i]) return 1;
    }
    return 0;
}

bool IsSafeHttpsUrl(const std::string& url) {
    std::string u = detail::Trim(url);
    if (u.size() < 10 || u.size() > 2048) return false;
    for (unsigned char c : u) {
        if (c <= 0x20 || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\') return false;
    }
    if (detail::ToLowerAscii(u.substr(0, 8)) != "https://") return false;
    detail::ParsedUrl pu = detail::ParseUrl(u);
    return pu.valid && pu.is_https && !pu.host.empty();
}

bool IsOfficialReleaseUrl(const std::string& url) {
    if (!IsSafeHttpsUrl(url)) return false;
    std::string u = detail::Trim(url);
    std::string low = detail::ToLowerAscii(u);
    if (low.find('@') != std::string::npos || low.find("..") != std::string::npos ||
        low.find("%2e") != std::string::npos) {
        return false;
    }
    if (low.rfind(kOfficialRepoHttpsPrefix, 0) != 0) return false;
    detail::ParsedUrl pu = detail::ParseUrl(u);
    return pu.valid && pu.is_https && detail::ToLowerAscii(pu.host) == "github.com" && pu.port == 443;
}

std::string BuildCanonicalUpdatePayload(const std::string& version, const std::string& sha256_lower, uint64_t size) {
    return "BistuLink-Update-v1\nversion=" + detail::Trim(version) +
           "\nsha256=" + detail::ToLowerAscii(detail::Trim(sha256_lower)) +
           "\nsize=" + std::to_string(size);
}

std::string BuildCanonicalUpdatePayloadV2(const UpdateManifest& m) {
    return "BistuLink-Update-v2\nversion=" + detail::Trim(m.version) +
           "\nsha256=" + detail::ToLowerAscii(detail::Trim(m.sha256)) +
           "\nsize=" + std::to_string(m.size) +
           "\ndownload_url=" + detail::Trim(m.download_url) +
           "\nmirror_url=" + detail::Trim(m.mirror_url) +
           "\nrelease_url=" + detail::Trim(m.release_url) +
           "\nnotes=" + detail::Trim(m.notes);
}

bool ComputeSha256Hex(const uint8_t* data, size_t len, std::string& out_hex) {
    uint8_t digest[32]{};
    if (!ComputeSha256Raw(data, len, digest)) return false;
    out_hex = EncodeHexLower(digest, sizeof(digest));
    return true;
}

bool ComputeHandleSha256Hex(HANDLE hf, std::string& out_hex, uint64_t* out_size) {
    out_hex.clear();
    if (out_size) *out_size = 0;
    if (hf == INVALID_HANDLE_VALUE || !hf) return false;
    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(hf, zero, nullptr, FILE_BEGIN)) return false;

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    uint64_t total = 0;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            std::vector<uint8_t> buf(65536);
            DWORD got = 0;
            bool read_ok = true;
            while (ReadFile(hf, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0) {
                if (BCryptHashData(hHash, buf.data(), got, 0) != 0) {
                    read_ok = false;
                    break;
                }
                total += got;
            }
            uint8_t digest[32]{};
            if (read_ok && BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0) {
                out_hex = EncodeHexLower(digest, sizeof(digest));
                if (out_size) *out_size = total;
                ok = true;
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

bool VerifyPeX64HeaderHandle(HANDLE hf) {
    if (hf == INVALID_HANDLE_VALUE || !hf) return false;
    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(hf, zero, nullptr, FILE_BEGIN)) return false;
    uint8_t head[1024]{};
    DWORD got = 0;
    if (!ReadFile(hf, head, sizeof(head), &got, nullptr) || got < 64) return false;
    if (head[0] != 'M' || head[1] != 'Z') return false;
    uint32_t pe_off = 0;
    std::memcpy(&pe_off, head + 60, sizeof(pe_off));
    if (pe_off < 64 || pe_off + 6 > got) return false;
    uint16_t machine = 0;
    std::memcpy(&machine, head + pe_off + 4, sizeof(machine));
    return (head[pe_off] == 'P' && head[pe_off + 1] == 'E' &&
            head[pe_off + 2] == 0 && head[pe_off + 3] == 0 &&
            machine == 0x8664 /* IMAGE_FILE_MACHINE_AMD64 */);
}

bool ComputeFileSha256Hex(const std::wstring& path, std::string& out_hex, uint64_t* out_size) {
    out_hex.clear();
    if (out_size) *out_size = 0;
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    bool ok = ComputeHandleSha256Hex(hf, out_hex, out_size);
    CloseHandle(hf);
    return ok;
}

bool VerifyUpdateSignatureHex(const std::string& payload, const std::string& sig_hex,
                              const std::string& pub_xy_hex) {
    const std::string& key_hex = pub_xy_hex.empty() ? std::string(kProdUpdatePubKeyXYHex) : pub_xy_hex;
    std::vector<uint8_t> pub_xy;
    std::vector<uint8_t> sig_raw;
    if (!DecodeHex(key_hex, pub_xy) || pub_xy.size() != 64) return false;
    if (!DecodeHex(detail::Trim(sig_hex), sig_raw) || sig_raw.size() != 64) return false;

    uint8_t digest[32]{};
    if (!ComputeSha256Raw(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(), digest)) {
        return false;
    }

    // 构造 Windows CNG BCRYPT_ECCPUBLIC_BLOB (header 8 bytes + X 32 bytes + Y 32 bytes)
    std::vector<uint8_t> blob(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
    auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
    hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr->cbKey = 32;
    std::memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), pub_xy.data(), 64);

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    bool valid = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &hKey,
                                blob.data(), static_cast<ULONG>(blob.size()), 0) == 0) {
            NTSTATUS st = BCryptVerifySignature(hKey, nullptr,
                                                digest, sizeof(digest),
                                                sig_raw.data(), static_cast<ULONG>(sig_raw.size()), 0);
            valid = (st == 0);
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return valid;
}

bool ParseUpdateManifestJson(const std::string& json_text, UpdateManifest& out_manifest, std::string* out_err) {
    out_manifest = UpdateManifest{};
    std::vector<std::pair<std::string, std::string>> kv;
    if (!ParseFlatJson(json_text, kv)) {
        if (out_err) *out_err = "更新清单 JSON 格式无效";
        return false;
    }
    out_manifest.version = detail::Trim(GetJsonVal(kv, "version"));
    out_manifest.release_url = detail::Trim(GetJsonVal(kv, "release_url"));
    out_manifest.download_url = detail::Trim(GetJsonVal(kv, "download_url"));
    out_manifest.mirror_url = detail::Trim(GetJsonVal(kv, "mirror_url"));
    out_manifest.sha256 = detail::ToLowerAscii(detail::Trim(GetJsonVal(kv, "sha256")));
    std::string sz_str = detail::Trim(GetJsonVal(kv, "size", "0"));
    out_manifest.size = sz_str.empty() ? 0ULL : std::strtoull(sz_str.c_str(), nullptr, 10);
    out_manifest.notes = detail::Trim(GetJsonVal(kv, "notes"));
    out_manifest.signature_hex = detail::ToLowerAscii(detail::Trim(GetJsonVal(kv, "signature")));
    out_manifest.signature_v2_hex = detail::ToLowerAscii(detail::Trim(GetJsonVal(kv, "signature_v2")));

    if (out_manifest.version.empty() || out_manifest.sha256.size() != 64 || out_manifest.size == 0) {
        if (out_err) *out_err = "更新清单缺少关键字段";
        return false;
    }
    out_manifest.valid = true;
    return true;
}

bool VerifyUpdateManifest(const UpdateManifest& m, std::string* out_err, const std::string& pub_xy_hex) {
    if (!m.valid) {
        if (out_err) *out_err = "更新清单未解析";
        return false;
    }
    int dummy[3]{};
    if (!ParseSemVerParts(m.version, dummy)) {
        if (out_err) *out_err = "更新清单版本号格式无效";
        return false;
    }
    if (m.size < kMinUpdateFileBytes || m.size > kMaxUpdateFileBytes) {
        if (out_err) *out_err = "更新包体积超出安全范围";
        return false;
    }
    std::vector<uint8_t> hash_bytes;
    if (m.sha256.size() != 64 || !DecodeHex(m.sha256, hash_bytes)) {
        if (out_err) *out_err = "更新清单 SHA-256 格式无效";
        return false;
    }
    if (!IsSafeHttpsUrl(m.download_url)) {
        if (out_err) *out_err = "更新下载链接必须为合法 HTTPS 地址";
        return false;
    }
    if (!IsOfficialReleaseUrl(m.release_url)) {
        if (out_err) *out_err = "更新发布页链接不在官方仓库域名白名单内";
        return false;
    }
    if (!m.mirror_url.empty() && !IsSafeHttpsUrl(m.mirror_url)) {
        if (out_err) *out_err = "备用镜像链接必须为合法 HTTPS 地址";
        return false;
    }
    // 强制同时校验 v1（二进制摘要）与 v2（全字段含 release_url/download_url/mirror_url/notes）ECDSA 签名
    std::string payload_v1 = BuildCanonicalUpdatePayload(m.version, m.sha256, m.size);
    if (!VerifyUpdateSignatureHex(payload_v1, m.signature_hex, pub_xy_hex)) {
        if (out_err) *out_err = "数字签名校验未通过（可能被劫持或篡改）";
        return false;
    }
    if (m.signature_v2_hex.empty()) {
        if (out_err) *out_err = "更新清单缺少全字段 v2 签名，已拒绝（防元数据篡改）";
        return false;
    }
    std::string payload_v2 = BuildCanonicalUpdatePayloadV2(m);
    if (!VerifyUpdateSignatureHex(payload_v2, m.signature_v2_hex, pub_xy_hex)) {
        if (out_err) *out_err = "全字段数字签名 (v2) 校验未通过，已拦截篡改清单";
        return false;
    }
    return true;
}

bool VerifyPeX64Header(const std::wstring& exe_path) {
    HANDLE hf = CreateFileW(exe_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    bool ok = VerifyPeX64HeaderHandle(hf);
    CloseHandle(hf);
    return ok;
}

void CleanupOldExeIfPresent(bool wait_briefly) {
    std::wstring exe = GetExePath();
    if (exe.empty()) return;
    std::wstring old_path = exe + L".old";
    if (GetFileAttributesW(old_path.c_str()) == INVALID_FILE_ATTRIBUTES) return;

    int attempts = wait_briefly ? 10 : 1;
    for (int i = 0; i < attempts; ++i) {
        if (DeleteFileW(old_path.c_str())) {
            WriteLog("已自动清理旧版本备份文件。");
            return;
        }
        if (i + 1 < attempts) Sleep(120);
    }
}

std::string GetIgnoredUpdateVersion() {
    uint64_t ts = 0;
    std::string ignored;
    ReadUpdateState(ts, ignored);
    return ignored;
}

bool SetIgnoredUpdateVersion(const std::string& version) {
    uint64_t ts = 0;
    std::string old_ignored;
    ReadUpdateState(ts, old_ignored);
    return WriteUpdateState(ts > 0 ? ts : NowUnixSeconds(), detail::Trim(version));
}

bool ShouldAutoCheckUpdateNow() {
    uint64_t ts = 0;
    std::string ignored;
    ReadUpdateState(ts, ignored);
    uint64_t now = NowUnixSeconds();
    if (now == 0 || ts == 0) return true;
    return (now >= ts) && ((now - ts) >= kAutoCheckIntervalSec);
}

void MarkUpdateCheckedNow() {
    uint64_t ts = 0;
    std::string ignored;
    ReadUpdateState(ts, ignored);
    WriteUpdateState(NowUnixSeconds(), ignored);
}

UpdateCheckResult CheckForUpdate(bool manual) {
    UpdateCheckResult res;
    res.current_version = BISTULINK_VERSION_STR;

    std::string raw_json;
    std::string last_err;
    bool fetched = false;
    for (const char* url : kManifestUrls) {
        if (detail::g_shutdown_requested.load()) break;
        if (WinHttpGetHttpsString(url, manual ? 6000 : 4500, 65536, raw_json, last_err)) {
            fetched = true;
            break;
        }
    }

    if (!fetched) {
        res.ok = false;
        res.message = "暂时无法连接更新源（" + (last_err.empty() ? "网络超时" : last_err) + "）";
        return res;
    }

    UpdateManifest m;
    std::string verr;
    if (!ParseUpdateManifestJson(raw_json, m, &verr) || !VerifyUpdateManifest(m, &verr)) {
        res.ok = false;
        res.message = "更新清单校验失败：" + verr;
        WriteLog(res.message, "WARN");
        return res;
    }

    // 仅在清单解析与双签名均校验通过后，才记录已检查时间戳（防止被劫持/残缺响应白白吃掉 24h 节流窗口）
    MarkUpdateCheckedNow();

    res.ok = true;
    res.manifest = m;
    int cmp = CompareSemVer(m.version, BISTULINK_VERSION_STR);
    if (cmp <= 0) {
        res.has_update = false;
        res.message = "当前已是最新版本 v" BISTULINK_VERSION_STR;
        return res;
    }

    std::string ignored = GetIgnoredUpdateVersion();
    if (!manual && !ignored.empty() && CompareSemVer(ignored, m.version) == 0) {
        res.has_update = true;
        res.ignored = true;
        res.message = "已忽略版本 v" + m.version;
        return res;
    }

    res.has_update = true;
    res.ignored = false;
    res.message = "发现新版本 v" + m.version;
    return res;
}

UpdateApplyResult DownloadVerifyAndPrepareUpdate(const UpdateManifest& m,
                                                 std::wstring& out_staged_path,
                                                 UpdateProgressCallback on_progress,
                                                 HANDLE* out_lock_handle) {
    UpdateApplyResult res;
    res.release_url = IsOfficialReleaseUrl(m.release_url) ? m.release_url : "";
    out_staged_path.clear();
    if (out_lock_handle) *out_lock_handle = INVALID_HANDLE_VALUE;

    std::string verr;
    if (!VerifyUpdateManifest(m, &verr)) {
        res.message = "清单签名无效：" + verr;
        return res;
    }
    if (CompareSemVer(m.version, BISTULINK_VERSION_STR) <= 0) {
        res.message = "目标版本不高于当前版本，拒绝降级覆盖。";
        return res;
    }

    std::wstring exe_path = GetExePath();
    if (exe_path.empty()) {
        res.need_manual_download = true;
        res.message = "无法定位当前程序路径，请前往下载页手动更新。";
        return res;
    }

    if (!IsTargetDirWritable(exe_path)) {
        res.need_manual_download = true;
        res.message = "当前目录无写入权限，请前往下载页手动替换。";
        return res;
    }

    std::wstring staged = exe_path + L".new";
    DeleteFileW(staged.c_str());

    std::vector<std::string> urls;
    urls.push_back(m.download_url);
    if (!m.mirror_url.empty() && m.mirror_url != m.download_url) {
        urls.push_back(m.mirror_url);
    }

    bool dl_ok = false;
    std::string dl_err;
    for (size_t i = 0; i < urls.size(); ++i) {
        if (on_progress) on_progress(0, i == 0 ? "正在连接下载源…" : "主源超时，切换备用源…");
        if (WinHttpDownloadHttpsFile(urls[i], staged, m.size, 8000, on_progress, dl_err)) {
            dl_ok = true;
            break;
        }
        if (detail::g_shutdown_requested.load()) break;
    }

    if (!dl_ok) {
        DeleteFileW(staged.c_str());
        res.need_manual_download = true;
        res.message = "下载失败（" + (dl_err.empty() ? "连接超时" : dl_err) + "）";
        return res;
    }

    if (on_progress) on_progress(100, "验签与完整性校验中…");

    // 以 GENERIC_READ | DELETE + 仅 FILE_SHARE_READ（绝不共享写也不共享删/改名）锁定 .new 内核文件对象：
    // 外部同权限进程既无法覆写也无法 rename/delete 做路径掉包；后续由本进程直接按句柄 FileRenameInfo 原子改名
    HANDLE hLock = CreateFileW(staged.c_str(), GENERIC_READ | DELETE, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hLock == INVALID_HANDLE_VALUE) {
        DeleteFileW(staged.c_str());
        res.message = "锁定待校验更新文件失败。";
        return res;
    }

    auto fail_cleanup = [&](const std::string& msg, const char* log_level) -> UpdateApplyResult {
        CloseHandle(hLock);
        DeleteFileW(staged.c_str());
        res.message = msg;
        if (log_level) WriteLog(res.message, log_level);
        return res;
    };

    std::string actual_sha;
    uint64_t actual_size = 0;
    if (!ComputeHandleSha256Hex(hLock, actual_sha, &actual_size)) {
        return fail_cleanup("读取下载文件哈希失败。", nullptr);
    }
    if (actual_size != m.size || detail::ToLowerAscii(actual_sha) != m.sha256) {
        return fail_cleanup("文件 SHA-256 完整性校验失败，已自动拦截删除。", "ERROR");
    }

    std::string payload_v1 = BuildCanonicalUpdatePayload(m.version, actual_sha, actual_size);
    if (!VerifyUpdateSignatureHex(payload_v1, m.signature_hex)) {
        return fail_cleanup("ECDSA 数字签名校验未通过，已拦截更新。", "ERROR");
    }

    UpdateManifest verified_m = m;
    verified_m.sha256 = detail::ToLowerAscii(actual_sha);
    verified_m.size = actual_size;
    if (!VerifyUpdateSignatureHex(BuildCanonicalUpdatePayloadV2(verified_m), m.signature_v2_hex)) {
        return fail_cleanup("ECDSA 全字段签名 (v2) 校验未通过，已拦截更新。", "ERROR");
    }

    if (!VerifyPeX64HeaderHandle(hLock)) {
        return fail_cleanup("下载文件不是有效的 Windows x64 可执行文件，已拦截。", "ERROR");
    }

    out_staged_path = staged;
    if (out_lock_handle) {
        *out_lock_handle = hLock;
    } else {
        CloseHandle(hLock);
    }
    res.ok = true;
    res.message = "校验通过，准备重启到 v" + m.version;
    return res;
}

bool RenameLockedFileByHandle(HANDLE hFile, const std::wstring& new_full_path,
                              bool replace_if_exists, DWORD* out_err) {
    if (out_err) *out_err = 0;
    if (!hFile || hFile == INVALID_HANDLE_VALUE || new_full_path.empty()) {
        if (out_err) *out_err = ERROR_INVALID_PARAMETER;
        return false;
    }
    const size_t name_bytes = new_full_path.size() * sizeof(wchar_t);
    const size_t total_bytes = offsetof(FILE_RENAME_INFO, FileName) + name_bytes + sizeof(wchar_t);
    std::vector<uint8_t> buf(total_bytes, 0);
    auto* info = reinterpret_cast<FILE_RENAME_INFO*>(buf.data());
    info->ReplaceIfExists = replace_if_exists ? TRUE : FALSE;
    info->RootDirectory = nullptr;
    info->FileNameLength = static_cast<DWORD>(name_bytes);
    std::memcpy(info->FileName, new_full_path.c_str(), name_bytes + sizeof(wchar_t));
    if (!SetFileInformationByHandle(hFile, FileRenameInfo, info, static_cast<DWORD>(buf.size()))) {
        if (out_err) *out_err = GetLastError();
        return false;
    }
    return true;
}

bool SwapAndLaunchUpdatedExe(const std::wstring& staged_new_path,
                             const std::wstring& target_exe_path,
                             std::string& out_err,
                             HANDLE* in_out_lock_handle) {
    out_err.clear();
    auto has_lock = [&]() -> bool {
        return in_out_lock_handle && *in_out_lock_handle != INVALID_HANDLE_VALUE && *in_out_lock_handle != nullptr;
    };
    auto release_lock = [&]() {
        if (has_lock()) {
            CloseHandle(*in_out_lock_handle);
            *in_out_lock_handle = INVALID_HANDLE_VALUE;
        }
    };

    std::wstring old_path = target_exe_path + L".old";
    DeleteFileW(old_path.c_str());

    // 1. 重命名当前正在运行的旧 exe 为 .old
    if (!MoveFileExW(target_exe_path.c_str(), old_path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        release_lock();
        out_err = "无法重命名当前程序文件 (err=" + std::to_string(GetLastError()) + ")";
        return false;
    }

    // 2. 直接按已验签锁死的内核文件句柄执行 FileRenameInfo 原子改名（彻底免疫外部路径 rename 掉包）
    DWORD rename_err = 0;
    bool moved_new = has_lock()
        ? RenameLockedFileByHandle(*in_out_lock_handle, target_exe_path, true, &rename_err)
        : (MoveFileExW(staged_new_path.c_str(), target_exe_path.c_str(), MOVEFILE_REPLACE_EXISTING) != 0);
    if (!moved_new) {
        DWORD e = has_lock() ? rename_err : GetLastError();
        release_lock();
        MoveFileExW(old_path.c_str(), target_exe_path.c_str(), MOVEFILE_REPLACE_EXISTING);
        out_err = "无法部署新版程序 (err=" + std::to_string(e) + ")，已自动回滚旧版。";
        return false;
    }

    std::wstring cmdline = L"\"" + target_exe_path + L"\" --cleanup-old";
    std::vector<wchar_t> cmd_buf(cmdline.begin(), cmdline.end());
    cmd_buf.push_back(L'\0');

    // 3. 持续持 FILE_SHARE_READ 锁直至 CreateProcessW 加载启动完成，防止替换后至拉起前被篡改
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(target_exe_path.c_str(), cmd_buf.data(), nullptr, nullptr, FALSE,
                        0, nullptr, nullptr, &si, &pi)) {
        DWORD e = GetLastError();
        if (has_lock()) {
            RenameLockedFileByHandle(*in_out_lock_handle, staged_new_path, true);
            release_lock();
        } else {
            MoveFileExW(target_exe_path.c_str(), staged_new_path.c_str(), MOVEFILE_REPLACE_EXISTING);
        }
        MoveFileExW(old_path.c_str(), target_exe_path.c_str(), MOVEFILE_REPLACE_EXISTING);
        out_err = "启动新版本失败 (err=" + std::to_string(e) + ")，已自动回滚旧版。";
        return false;
    }

    release_lock();
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    WriteLog("已完成原地热更新替换并拉起新版本进程。");
    return true;
}

} // namespace bistulink
