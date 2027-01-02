#include "internal.h"

#include <shlobj.h>
#include <wincrypt.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

namespace bistulink {

namespace detail {

std::wstring g_exe_path;
std::wstring g_data_dir;
std::wstring g_local_data_dir;
std::wstring g_config_path;
std::wstring g_log_path;
std::wstring g_log_old_path;
std::wstring g_cache_path;
std::mutex g_auth_mutex;

namespace {
constexpr DWORD kMaxLogBytes = 1024 * 1024; // 1 MB
constexpr char kDpapiEntropy[] = "BistuLink.DPAPI.v1.1.Entropy";
std::mutex g_log_mutex;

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
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool ParseHex4(const std::string& s, size_t& i, unsigned int& out_val) {
    if (i + 4 > s.size()) return false;
    unsigned int cp = 0;
    for (int k = 0; k < 4; ++k) {
        char h = s[i++];
        cp <<= 4;
        if (h >= '0' && h <= '9') cp |= static_cast<unsigned int>(h - '0');
        else if (h >= 'a' && h <= 'f') cp |= static_cast<unsigned int>(h - 'a' + 10);
        else if (h >= 'A' && h <= 'F') cp |= static_cast<unsigned int>(h - 'A' + 10);
        else return false;
    }
    out_val = cp;
    return true;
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
                    unsigned int cp = 0;
                    if (!ParseHex4(s, i, cp)) return false;
                    // 正确解码 UTF-16 代理对 (High Surrogate 0xD800..0xDBFF + Low Surrogate 0xDC00..0xDFFF)
                    if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 <= s.size() && s[i] == '\\' && s[i + 1] == 'u') {
                        size_t save = i;
                        i += 2;
                        unsigned int low = 0;
                        if (ParseHex4(s, i, low) && low >= 0xDC00 && low <= 0xDFFF) {
                            unsigned int full = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            AppendCodePointUtf8(out, full);
                            break;
                        }
                        i = save;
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

bool UnprotectBlob(const std::vector<BYTE>& cipher, DATA_BLOB* entropy, std::string& out_utf8) {
    DATA_BLOB in_blob{};
    in_blob.pbData = const_cast<BYTE*>(cipher.data());
    in_blob.cbData = static_cast<DWORD>(cipher.size());
    DATA_BLOB out_blob{};
    if (!CryptUnprotectData(&in_blob, nullptr, entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return false;
    }
    bool ok = false;
    if (out_blob.pbData && out_blob.cbData >= 2 && (out_blob.cbData % 2) == 0) {
        std::wstring w(reinterpret_cast<const wchar_t*>(out_blob.pbData), out_blob.cbData / 2);
        while (!w.empty() && w.back() == L'\0') w.pop_back();
        out_utf8 = WideToUtf8(w);
        if (!w.empty()) SecureZeroMemory(&w[0], w.size() * sizeof(wchar_t));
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

} // namespace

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

std::string FormatResponsePreview(const std::string& text, size_t max_len) {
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

bool WriteFileUtf8(const std::wstring& path, const std::string& content, bool flush_to_disk) {
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                            nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(hf, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
    if (ok && written == content.size() && flush_to_disk) {
        FlushFileBuffers(hf);
    }
    CloseHandle(hf);
    return ok && written == content.size();
}

bool WriteFileAtomicUtf8(const std::wstring& path, const std::string& content) {
    std::wstring tmp = path + L".tmp";
    if (!WriteFileUtf8(tmp, content, true)) return false;
    if (MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return true;
    }
    DeleteFileW(tmp.c_str());
    return WriteFileUtf8(path, content, true);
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

bool EncryptDpapiPassword(const std::string& plain_utf8, std::string& out_hex) {
    if (plain_utf8.empty()) {
        out_hex.clear();
        return true;
    }
    std::wstring w = Utf8ToWide(plain_utf8);
    DATA_BLOB in_blob{};
    in_blob.pbData = reinterpret_cast<BYTE*>(const_cast<wchar_t*>(w.data()));
    in_blob.cbData = static_cast<DWORD>(w.size() * sizeof(wchar_t));

    DATA_BLOB entropy{};
    entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kDpapiEntropy));
    entropy.cbData = static_cast<DWORD>(std::strlen(kDpapiEntropy));

    DATA_BLOB out_blob{};
    BOOL ok = CryptProtectData(&in_blob, L"BistuLink", &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob);
    if (!w.empty()) SecureZeroMemory(&w[0], w.size() * sizeof(wchar_t));
    if (!ok) return false;

    out_hex = BytesToHexLower(out_blob.pbData, out_blob.cbData);
    LocalFree(out_blob.pbData);
    return true;
}

bool DecryptDpapiPassword(const std::string& hex, std::string& out_utf8, bool* out_legacy_no_entropy) {
    if (out_legacy_no_entropy) *out_legacy_no_entropy = false;
    std::vector<BYTE> cipher;
    if (!HexToBytes(hex, cipher)) return false;

    DATA_BLOB entropy{};
    entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kDpapiEntropy));
    entropy.cbData = static_cast<DWORD>(std::strlen(kDpapiEntropy));

    if (UnprotectBlob(cipher, &entropy, out_utf8)) {
        return true;
    }
    // 兼容旧版 v1.0.x 无 OptionalEntropy 的 DPAPI 密文，解密成功后由 LoadConfig 静默升级重加密
    if (UnprotectBlob(cipher, nullptr, out_utf8)) {
        if (out_legacy_no_entropy) *out_legacy_no_entropy = true;
        return true;
    }
    return false;
}

} // namespace detail

// ---------------------------------------------------------------------
// Public Common Implementations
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
    detail::SkipWs(text, i);
    if (i >= text.size() || text[i] != '{') return false;
    ++i;
    while (i < text.size()) {
        detail::SkipWs(text, i);
        if (i < text.size() && text[i] == '}') return true;
        std::string key;
        if (!detail::ParseJsonString(text, i, key)) return false;
        detail::SkipWs(text, i);
        if (i >= text.size() || text[i] != ':') return false;
        ++i;
        detail::SkipWs(text, i);
        if (i >= text.size()) return false;
        std::string val;
        if (text[i] == '"') {
            if (!detail::ParseJsonString(text, i, val)) return false;
        } else if (text[i] == '{' || text[i] == '[') {
            char open = text[i], close = (open == '{') ? '}' : ']';
            int depth = 0;
            bool in_str = false;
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
        detail::SkipWs(text, i);
        if (i < text.size() && text[i] == ',') { ++i; continue; }
        if (i < text.size() && text[i] == '}') return true;
        return false;
    }
    return false;
}

std::vector<std::string> ParseJsonStringArray(const std::string& json_array) {
    std::vector<std::string> res;
    size_t i = 0;
    detail::SkipWs(json_array, i);
    if (i >= json_array.size() || json_array[i] != '[') return res;
    ++i;
    while (i < json_array.size()) {
        detail::SkipWs(json_array, i);
        if (i < json_array.size() && json_array[i] == ']') break;
        std::string item;
        if (!detail::ParseJsonString(json_array, i, item)) break;
        item = detail::Trim(item);
        if (!item.empty()) res.push_back(std::move(item));
        detail::SkipWs(json_array, i);
        if (i < json_array.size() && json_array[i] == ',') { ++i; continue; }
        if (i < json_array.size() && json_array[i] == ']') break;
        break;
    }
    return res;
}

std::string GetJsonVal(const std::vector<std::pair<std::string, std::string>>& pairs, const std::string& key, const std::string& def) {
    for (const auto& p : pairs) {
        if (p.first == key) return p.second;
    }
    return def;
}

std::string MaskUsername(const std::string& u) {
    if (u.size() <= 4) return "****";
    return u.substr(0, 2) + std::string(u.size() - 4, '*') + u.substr(u.size() - 2);
}

std::string MaskMac(const std::string& mac) {
    std::string hex;
    for (char c : mac) {
        if (std::isxdigit(static_cast<unsigned char>(c))) {
            hex.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
    }
    if (hex.size() < 6) return "**:**:**:**:**:**";
    return hex.substr(0, 2) + ":" + hex.substr(2, 2) + ":" + hex.substr(4, 2) + ":**:**:**";
}

std::string SanitizeLogLineForExport(const std::string& line, const std::string& username) {
    std::string safe = line;
    if (username.size() >= 4) {
        safe = detail::ReplaceAll(safe, username, MaskUsername(username));
    }
    // 仅针对敏感 URL 查询参数做脱敏，绝不对整段日志盲目替换短密码文本
    static const char* kSecretParams[] = {"user_password=", "upass=", "password="};
    for (const char* key : kSecretParams) {
        std::string low = detail::ToLowerAscii(safe);
        size_t pos = 0;
        while ((pos = low.find(key, pos)) != std::string::npos) {
            size_t val_start = pos + std::strlen(key);
            size_t val_end = val_start;
            while (val_end < safe.size() && safe[val_end] != '&' && safe[val_end] != ' ' &&
                   safe[val_end] != '\r' && safe[val_end] != '\n' && safe[val_end] != '"') {
                ++val_end;
            }
            safe.replace(val_start, val_end - val_start, "******");
            low = detail::ToLowerAscii(safe);
            pos = val_start + 6;
        }
    }
    // 脱敏 URL 参数中的连续 12 位 MAC（如 wlan_user_mac=ACF23CF2AF27）
    {
        static const char* kMacParams[] = {"wlan_user_mac=", "mac="};
        for (const char* key : kMacParams) {
            std::string low = detail::ToLowerAscii(safe);
            size_t pos = 0;
            while ((pos = low.find(key, pos)) != std::string::npos) {
                size_t vs = pos + std::strlen(key);
                size_t ve = vs;
                while (ve < safe.size() && (std::isxdigit(static_cast<unsigned char>(safe[ve])) ||
                                            safe[ve] == ':' || safe[ve] == '-')) {
                    ++ve;
                }
                if (ve - vs >= 12) {
                    std::string masked = MaskMac(safe.substr(vs, ve - vs));
                    safe.replace(vs, ve - vs, masked);
                    low = detail::ToLowerAscii(safe);
                    pos = vs + masked.size();
                } else {
                    pos = ve;
                }
            }
        }
    }
    // 脱敏日志正文中独立出现的冒号/短横线分隔 MAC 地址（XX:XX:XX:XX:XX:XX 或 XX-XX-XX-XX-XX-XX）
    auto is_hex = [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; };
    for (size_t i = 0; i + 17 <= safe.size(); ++i) {
        char sep = safe[i + 2];
        if (sep != ':' && sep != '-') continue;
        if (i > 0 && is_hex(safe[i - 1])) continue;
        if (i + 17 < safe.size() && is_hex(safe[i + 17])) continue;
        bool match = true;
        for (size_t k = 0; k < 17; ++k) {
            if ((k + 1) % 3 == 0) {
                if (safe[i + k] != sep) { match = false; break; }
            } else {
                if (!is_hex(safe[i + k])) { match = false; break; }
            }
        }
        if (match) {
            std::string masked = MaskMac(safe.substr(i, 17));
            safe.replace(i, 17, masked);
            i += masked.size() - 1;
        }
    }
    return safe;
}

void InitCorePaths() {
    // 匹配 manifest 中的 longPathAware：动态扩容读取完整可执行文件路径
    std::wstring exe_buf(MAX_PATH, L'\0');
    while (true) {
        DWORD copied = GetModuleFileNameW(nullptr, &exe_buf[0], static_cast<DWORD>(exe_buf.size()));
        if (copied == 0) {
            exe_buf.clear();
            break;
        }
        if (copied < exe_buf.size() - 1) {
            exe_buf.resize(copied);
            break;
        }
        if (exe_buf.size() >= 32768) {
            exe_buf.resize(copied);
            break;
        }
        exe_buf.resize(exe_buf.size() * 2);
    }
    detail::g_exe_path = exe_buf;

    wchar_t appdata[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, appdata)) && appdata[0] != L'\0') {
        detail::g_data_dir = std::wstring(appdata) + L"\\BistuLink";
    } else {
        size_t sl = detail::g_exe_path.find_last_of(L"\\/");
        detail::g_data_dir = (sl != std::wstring::npos) ? detail::g_exe_path.substr(0, sl) : L".";
    }
    CreateDirectoryW(detail::g_data_dir.c_str(), nullptr);

    wchar_t local_appdata[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, local_appdata)) && local_appdata[0] != L'\0') {
        detail::g_local_data_dir = std::wstring(local_appdata) + L"\\BistuLink";
    } else {
        detail::g_local_data_dir = detail::g_data_dir;
    }
    CreateDirectoryW(detail::g_local_data_dir.c_str(), nullptr);

    detail::g_config_path = detail::g_data_dir + L"\\config.json";
    detail::g_log_path = detail::g_data_dir + L"\\bistulink.log";
    detail::g_log_old_path = detail::g_data_dir + L"\\bistulink.log.old";
    detail::g_cache_path = detail::g_data_dir + L"\\portal-ip.cache";
}

namespace detail {
void SetCorePathsForTest(const std::wstring& data_dir) {
    g_data_dir = data_dir;
    g_local_data_dir = data_dir;
    CreateDirectoryW(g_data_dir.c_str(), nullptr);
    g_config_path = g_data_dir + L"\\config.json";
    g_log_path = g_data_dir + L"\\bistulink.log";
    g_log_old_path = g_data_dir + L"\\bistulink.log.old";
    g_cache_path = g_data_dir + L"\\portal-ip.cache";
}
} // namespace detail

std::wstring GetDataDir() { return detail::g_data_dir; }
std::wstring GetLocalDataDir() { return detail::g_local_data_dir.empty() ? detail::g_data_dir : detail::g_local_data_dir; }
std::wstring GetLogPath() { return detail::g_log_path; }
std::wstring GetExePath() { return detail::g_exe_path; }

bool IsSafePortalHostName(const std::string& host) {
    std::string h = detail::Trim(host);
    if (h.empty() || h.size() > 253) return false;
    while (!h.empty() && h.back() == '.') h.pop_back();
    if (h.empty() || h.front() == '.' || h.front() == '-' || h.back() == '-') return false;
    size_t label_len = 0;
    for (unsigned char c : h) {
        if (c == '.') {
            if (label_len == 0 || label_len > 63) return false;
            label_len = 0;
            continue;
        }
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok) return false;
        ++label_len;
        if (label_len > 63) return false;
    }
    return label_len > 0;
}

bool IsSystemDarkMode() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                      0, KEY_READ, &hk) != ERROR_SUCCESS) {
        return false;
    }
    DWORD val = 1, sz = sizeof(val);
    LONG rc = RegQueryValueExW(hk, L"AppsUseLightTheme", nullptr, nullptr, reinterpret_cast<LPBYTE>(&val), &sz);
    RegCloseKey(hk);
    return (rc == ERROR_SUCCESS && val == 0);
}

void WriteLog(const std::string& msg, const char* level) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char ts[32];
    std::snprintf(ts, sizeof(ts), "%04d-%02d-%02d %02d:%02d:%02d",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::string line = std::string("[") + ts + "] [" + level + "] " + msg;

    std::lock_guard<std::mutex> lk(detail::g_log_mutex);
    if (detail::g_log_path.empty()) return;
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(detail::g_log_path.c_str(), GetFileExInfoStandard, &fad)) {
        ULONGLONG sz = (static_cast<ULONGLONG>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
        if (sz > detail::kMaxLogBytes) {
            MoveFileExW(detail::g_log_path.c_str(), detail::g_log_old_path.c_str(), MOVEFILE_REPLACE_EXISTING);
        }
    }
    HANDLE hf = CreateFileW(detail::g_log_path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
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
        std::lock_guard<std::mutex> lk(detail::g_log_mutex);
        if (!detail::ReadFileBytes(detail::g_log_path, raw)) return lines;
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

} // namespace bistulink
