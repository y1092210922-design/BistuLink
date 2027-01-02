#include "internal.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <map>

namespace bistulink {

namespace {

std::atomic<int> g_hijack_after_ok_streak{0};

bool IsProbeNoiseHost(const std::string& lh) {
    return lh.find("msftconnecttest.com") != std::string::npos ||
           lh.find("microsoft.com") != std::string::npos ||
           lh.find("apple.com") != std::string::npos ||
           lh.find("miui.com") != std::string::npos;
}

std::string ExtractDynamicPortalBaseRaw(const std::string& candidate_url, std::string* out_host = nullptr) {
    if (out_host) out_host->clear();
    if (candidate_url.empty()) return "";
    detail::ParsedUrl pu = detail::ParseUrl(candidate_url);
    if (!pu.valid || pu.host.empty()) return "";
    std::string lh = detail::ToLowerAscii(pu.host);
    if (IsProbeNoiseHost(lh)) return "";
    if (out_host) *out_host = lh;
    return detail::BuildEndpointUrl(pu.scheme, pu.host, pu.port, "/");
}

} // namespace

// ---------------------------------------------------------------------
// Pure Testable Portal Trust & Failure Classification Helpers
// ---------------------------------------------------------------------
std::string ExtractRootDomain(const std::string& host) {
    std::string lh = detail::ToLowerAscii(detail::Trim(host));
    while (!lh.empty() && lh.back() == '.') lh.pop_back();
    if (lh.empty()) return "";

    int o[4]{};
    if (detail::ParseIpv4Octets(lh, o)) return ""; // IPv4 无域名层级，必须精确匹配

    std::vector<std::string> parts;
    size_t start = 0;
    while (start < lh.size()) {
        size_t dot = lh.find('.', start);
        if (dot == std::string::npos) {
            parts.push_back(lh.substr(start));
            break;
        }
        parts.push_back(lh.substr(start, dot - start));
        start = dot + 1;
    }
    if (parts.size() < 2) return lh;

    static const char* kMultiTlds[] = {
        "edu.cn", "com.cn", "org.cn", "net.cn", "gov.cn", "ac.cn",
        "co.uk", "ac.uk", "edu.au", "com.hk", "edu.hk", "edu.tw"
    };
    if (parts.size() >= 3) {
        std::string last2 = parts[parts.size() - 2] + "." + parts[parts.size() - 1];
        for (const char* t : kMultiTlds) {
            if (last2 == t) {
                return parts[parts.size() - 3] + "." + last2;
            }
        }
    }
    return parts[parts.size() - 2] + "." + parts[parts.size() - 1];
}

bool IsTrustedDynamicPortalHost(const std::string& candidate_host, const Config& cfg) {
    std::string cand = detail::ToLowerAscii(detail::Trim(candidate_host));
    if (cand.empty() || IsProbeNoiseHost(cand)) return false;

    // 1. 精确匹配当前配置的门户 Host 或 auth_host
    detail::ParsedUrl cfg_pu = detail::ParseUrl(cfg.portal_url);
    std::string cfg_host = cfg_pu.valid ? detail::ToLowerAscii(cfg_pu.host) : "";
    std::string auth_host = detail::ToLowerAscii(detail::Trim(cfg.auth_host));

    if (!cfg_host.empty() && cand == cfg_host) return true;
    if (!auth_host.empty() && cand == auth_host) return true;

    // 2. 精确匹配用户显式授权的 TrustedPortalHosts 白名单
    for (const auto& th : cfg.trusted_portal_hosts) {
        if (detail::ToLowerAscii(detail::Trim(th)) == cand) return true;
    }

    // 3. 域名同根域自动信任（例如配置了 lan.bistu.edu.cn，自动信任 wlan.bistu.edu.cn；
    //    但对于 IPv4 或陌生第三方域名如 coffee-wifi.com 一律拒绝！）
    std::string cand_root = ExtractRootDomain(cand);
    if (!cand_root.empty()) {
        if (!cfg_host.empty() && ExtractRootDomain(cfg_host) == cand_root) return true;
        if (!auth_host.empty() && ExtractRootDomain(auth_host) == cand_root) return true;
    }
    return false;
}

bool HasDrComPortalFingerprint(const std::string& html) {
    if (html.empty()) return false;
    static const char* kMarkers[] = {
        "dr.com", "drcom", "eportal", "authloginport", "ephttpport",
        "wlanuserip", "wlanacname", "dr.comwebloginid", "acsetting", "0mkkey"
    };
    std::string low = detail::ToLowerAscii(html);
    for (const char* m : kMarkers) {
        if (low.find(m) != std::string::npos) return true;
    }
    return false;
}

bool IsDeterministicAuthFailure(const std::string& msg, const std::string& raw_html) {
    std::string combined = msg + "\n" + raw_html;
    if (raw_html.find("Dr.COMWebLoginID_2.htm") != std::string::npos) return true;

    static const char* kKeywords[] = {
        "密码错误", "口令错误", "账号错误", "账号不存在", "用户不存在", "用户名或密码",
        "账号或密码", "认证失败", "invalid password", "wrong password",
        "ldap auth error", "userid error", "password error", "check password",
        "用户被停用", "账户已停机", "账号已禁用", "绑定错误", "终端数已达上限",
        "mac地址不匹配"
    };
    for (const char* kw : kKeywords) {
        if (detail::ContainsI(combined, kw)) return true;
    }
    return false;
}

namespace detail {

void ResetHijackStreak() {
    g_hijack_after_ok_streak.store(0);
}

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

NcsiProbeResult ProbeNcsiAndDiscoverPortal(const Config& cfg, int timeout_ms) {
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
        nr.hijacked = true;
        std::string cand = ExtractUrlWithToken(r.raw, "wlanuserip");
        if (cand.empty()) cand = ExtractUrlWithToken(r.raw, "eportal");
        if (cand.empty()) cand = ExtractUrlWithToken(r.raw, "bistu.edu.cn");
        nr.portal_url = ExtractDynamicPortalBaseRaw(cand, &nr.portal_host);
        nr.trusted_portal = !nr.portal_host.empty() && IsTrustedDynamicPortalHost(nr.portal_host, cfg);
        nr.reason = "NCSI 返回非预期正文（检测到强制门户劫持）";
        return nr;
    }
    if (r.status == 301 || r.status == 302 || r.status == 303 || r.status == 307 || r.status == 308) {
        nr.hijacked = true;
        nr.portal_url = ExtractDynamicPortalBaseRaw(r.location, &nr.portal_host);
        nr.trusted_portal = !nr.portal_host.empty() && IsTrustedDynamicPortalHost(nr.portal_host, cfg);
        nr.reason = nr.portal_url.empty()
            ? ("NCSI 收到 HTTP " + std::to_string(r.status) + " 劫持跳转")
            : ("NCSI 捕获 302 门户跳转 → " + nr.portal_url + (nr.trusted_portal ? "" : " [未信任]"));
        return nr;
    }
    return nr;
}

PortalState GetPortalState(const Config& cfg) {
    PortalState st;
    ParsedUrl pu = ParseUrl(cfg.portal_url);
    if (!pu.valid) return st;

    // 解析阶段绝不提前写盘缓存，必须等待后续 Dr.COM 指纹校验通过后才允许落盘，防止恶意热点 DNS 投毒污染 7 天缓存
    ResolvedHost ep = ResolveHostWithCache(pu.host, false);
    st.used_cache = ep.used_cache;
    st.portal_ip = ep.resolved_ip;
    if (ep.connect_host.empty()) return st;

    std::string target = BuildEndpointUrl(pu.scheme, ep.connect_host, pu.port, pu.path_query);
    std::string host_hdr = BuildHostHeader(ep.host_name, pu.scheme, pu.port);

    HttpResult r = InvokeDirectHttp(target, "GET", "", "", "", host_hdr, 7000, false);
    st.portal_text = r.raw;
    st.reachable = (r.status == 200 && !r.raw.empty());
    if (!st.reachable) return st;

    st.has_drcom_fingerprint = HasDrComPortalFingerprint(r.raw) ||
                               (r.raw.find("注销页") != std::string::npos);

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
    if (cand.empty() && r.effective_url.find('?') != std::string::npos) cand = r.effective_url;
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

AuthServer ResolveAuthServer(const Config& cfg, const std::string& portal_html, bool allow_port80_fallback) {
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

    ResolvedHost ep = ResolveHostWithCache(auth.host, false);
    if (ep.connect_host.empty()) return auth;
    auth.connect_host = ep.connect_host;
    auth.resolved_ip = ep.resolved_ip;
    auth.used_cache = ep.used_cache;

    if (TestTcpPort(auth.connect_host, auth.port)) {
        auth.reachable = true;
        return auth;
    }
    // 仅在门户已通过 Dr.COM 指纹验证（或用户显式配置了 80 端口预设）时才允许回退 80 端口，防止盲打陌生热点网关
    if (allow_port80_fallback && cfg.port_fallback > 0 && cfg.port_fallback != auth.port &&
        TestTcpPort(auth.connect_host, cfg.port_fallback)) {
        auth.port = cfg.port_fallback;
        auth.reachable = true;
        return auth;
    }
    return auth;
}

} // namespace detail

// ---------------------------------------------------------------------
// Public Portal & Auth Engine API
// ---------------------------------------------------------------------
bool TestOnline(const Config& cfg, int t1_ms, int t2_ms, std::string* out_reason, NcsiProbeResult* out_ncsi) {
    // 1. 物理口直通 NCSI 22 字节精确探针（单次执行并可透传复用）
    NcsiProbeResult ncsi = detail::ProbeNcsiAndDiscoverPortal(cfg, std::min(t1_ms, 2800));
    if (out_ncsi) *out_ncsi = ncsi;
    if (ncsi.hijacked) {
        if (out_reason) *out_reason = ncsi.reason;
        return false;
    }

    // 2. 物理口全链路严格 HTTPS 复核（物理口 UDP DNS + IP_UNICAST_IF + Schannel TLS 证书链校验）
    std::string err1, err2;
    const std::string u1 = cfg.check_https_url_1.empty() ? "https://www.aliyun.com/" : cfg.check_https_url_1;
    const std::string u2 = cfg.check_https_url_2.empty() ? "https://www.baidu.com/" : cfg.check_https_url_2;

    if (detail::ProbeStrictHttps(u1, t1_ms, err1)) {
        if (out_reason) out_reason->clear();
        return true;
    }
    if (u2 != u1 && detail::ProbeStrictHttps(u2, t2_ms, err2)) {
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

    detail::ParsedUrl pu = detail::ParseUrl(portal_url);
    if (!pu.valid || pu.host.empty()) {
        pr.message = "门户地址格式不正确，请以 http:// 开头。";
        return pr;
    }

    detail::ResolvedHost ep = detail::ResolveHostWithCache(pu.host);
    if (ep.connect_host.empty()) {
        pr.message = "无法解析门户主机 " + pu.host + "（请确认已连上校园网）。";
        return pr;
    }
    pr.portal_ip = ep.resolved_ip;

    std::string target = detail::BuildEndpointUrl(pu.scheme, ep.connect_host, pu.port, pu.path_query);
    std::string hdr = detail::BuildHostHeader(ep.host_name, pu.scheme, pu.port);
    detail::HttpResult r = detail::InvokeDirectHttp(target, "GET", "", "", "", hdr, 6000, false);
    if (r.status == 200 && !r.raw.empty()) {
        std::string p1 = detail::ExtractJsParam(r.raw, "authloginport");
        if (!p1.empty() && std::atoi(p1.c_str()) > 0) pr.detected_port = std::atoi(p1.c_str());
        else {
            std::string p2 = detail::ExtractJsParam(r.raw, "epHTTPPort");
            if (!p2.empty() && std::atoi(p2.c_str()) > 0) pr.detected_port = std::atoi(p2.c_str());
        }
        pr.mode_hint = HasDrComPortalFingerprint(r.raw) ? "Dr.COM ePortal 4.0" : "通用 Web 门户（无 Dr.COM 指纹）";
    } else {
        pr.mode_hint = "仅端口探测";
    }

    pr.port_open = detail::TestTcpPort(ep.connect_host, pr.detected_port, 2000);
    pr.fallback_open = (fallback_port > 0) ? detail::TestTcpPort(ep.connect_host, fallback_port, 2000) : false;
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

bool ParseDrComLogoutResponse(int status, const std::string& raw_body, std::string* out_reason) {
    if (out_reason) out_reason->clear();
    if (status < 200 || status >= 300) {
        if (out_reason) *out_reason = "HTTP " + std::to_string(status);
        return false;
    }
    std::map<std::string, std::string> jkv;
    if (detail::ParseJsonpObject(raw_body, jkv) && jkv.count("result") && !jkv["result"].empty()) {
        std::string r = detail::ToLowerAscii(detail::Trim(jkv["result"]));
        std::string m = jkv.count("msg") ? detail::Trim(jkv["msg"]) : "";
        if (r == "1" || r == "true") {
            if (out_reason) *out_reason = m.empty() ? "网关确认已注销" : m;
            return true;
        }
        if (out_reason) *out_reason = m.empty() ? ("网关返回失败 result=" + r) : m;
        return false;
    }

    if (raw_body.empty()) {
        if (out_reason) *out_reason = "网关返回空应答";
        return false;
    }

    // 经典 Dr.COM /F.htm 或纯 HTML 注销应答解析：先判明确错误词，防错误页夹带 logout 字样造成假注销
    if (detail::ContainsI(raw_body, "404") || detail::ContainsI(raw_body, "not found") ||
        detail::ContainsI(raw_body, "error") || detail::ContainsI(raw_body, "failed") ||
        detail::ContainsI(raw_body, "失败") || detail::ContainsI(raw_body, "错误") ||
        detail::ContainsI(raw_body, "未登录")) {
        if (out_reason) *out_reason = detail::FormatResponsePreview(raw_body, 80);
        return false;
    }
    if (detail::ContainsI(raw_body, "注销成功") || detail::ContainsI(raw_body, "下线成功") ||
        detail::ContainsI(raw_body, "已注销") || detail::ContainsI(raw_body, "msg=14") ||
        detail::ContainsI(raw_body, "dr.comwebloginid_0") ||
        (detail::ContainsI(raw_body, "logout") && detail::ContainsI(raw_body, "success"))) {
        if (out_reason) *out_reason = "网关已确认注销下线";
        return true;
    }
    if (out_reason) *out_reason = "未识别的注销应答：" + detail::FormatResponsePreview(raw_body, 60);
    return false;
}

ActionResult CheckOrConnectOnce(const Config& cfg, bool force_login, const NcsiProbeResult* reused_ncsi) {
    std::lock_guard<std::mutex> auth_lk(detail::g_auth_mutex);

    ActionResult ar;
    if (!force_login && detail::g_manual_logout_pause_active.load()) {
        ar.ok = false;
        ar.message = "已手动注销校园网，本次自动认证已中止。";
        return ar;
    }

    NetIdentity nic = GetActiveCampusIdentity();
    if (!nic.has_valid_ip) {
        ar.ok = false;
        ar.message = "未检测到已连通的 Wi-Fi 或以太网。";
        WriteLog(ar.message, "WARN");
        return ar;
    }

    std::string probe_err;
    NcsiProbeResult ncsi;
    bool have_ncsi = false;
    if (reused_ncsi) {
        ncsi = *reused_ncsi;
        have_ncsi = true;
    }

    if (!force_login) {
        if (TestOnline(cfg, 3500, 4500, &probe_err, &ncsi)) {
            g_hijack_after_ok_streak.store(0);
            ar.ok = true;
            ar.message = "当前出口物理直连在线（" + nic.adapter_name + " · " + nic.ip + "），无需重复登录。";
            return ar;
        }
        have_ncsi = true;
    } else if (!have_ncsi) {
        ncsi = detail::ProbeNcsiAndDiscoverPortal(cfg, 2500);
        have_ncsi = true;
    }

    if (detail::Trim(cfg.username).empty() || detail::Trim(cfg.password.str()).empty()) {
        ar.ok = false;
        ar.message = "请先填写学号和密码。";
        return ar;
    }

    // 安全信任边界 [AUD-01 P0]：
    // 1) 若 NCSI 检测到 Captive Portal 劫持（200 陌生登录页或相对路径 302），但无法提取出可信校园门户 URL，直接拦截！
    // 2) 若提取到了动态门户 URL 但不在同根域/白名单内，直接拦截！
    Config eff_cfg = cfg;
    if (have_ncsi && ncsi.hijacked) {
        if (ncsi.portal_url.empty()) {
            ar.ok = false;
            ar.untrusted_portal = true;
            ar.untrusted_host = "未知强制门户";
            ar.untrusted_url.clear();
            ar.message = "检测到未知公共热点/强制门户劫持（非本校认证页），为保护账号密码已拦截自动提交。";
            WriteLog(ar.message + "（原因: " + ncsi.reason + "）", "WARN");
            return ar;
        }
        if (!ncsi.trusted_portal) {
            ar.ok = false;
            ar.untrusted_portal = true;
            ar.untrusted_host = ncsi.portal_host;
            ar.untrusted_url = ncsi.portal_url;
            ar.message = "检测到未信任认证门户 " + ncsi.portal_host + "，为保护账号密码已拦截自动提交。";
            WriteLog(ar.message + "（如确认为本校门户，请在主界面点击信任或修改门户地址）", "WARN");
            return ar;
        }
        detail::ParsedUrl cur_pu = detail::ParseUrl(cfg.portal_url);
        detail::ParsedUrl dyn_pu = detail::ParseUrl(ncsi.portal_url);
        if (dyn_pu.valid && detail::ToLowerAscii(dyn_pu.host) != detail::ToLowerAscii(cur_pu.host)) {
            WriteLog("动态捕获可信同域/白名单门户: " + ncsi.portal_url + "（替代默认 " + cfg.portal_url + "）");
            eff_cfg.portal_url = ncsi.portal_url;
            eff_cfg.auth_host = dyn_pu.host;
        }
    }

    detail::PortalState st = detail::GetPortalState(eff_cfg);
    detail::ParsedUrl eff_pu = detail::ParseUrl(eff_cfg.portal_url);
    if (!st.reachable) {
        ar.ok = false;
        ar.message = "校园网认证门户当前不可达（可能未连校园网或网关未响应）。";
        WriteLog(ar.message, "WARN");
        return ar;
    }

    // 全路径强制 Dr.COM 指纹校验（移除 switched_dynamic_portal 限制）：
    // 即使在恶意热点 DNS 投毒 lan.bistu.edu.cn 指向热点网关时，无 Dr.COM 指纹也立即拦截且不污染缓存
    if (!st.has_drcom_fingerprint) {
        ar.ok = false;
        ar.untrusted_portal = true;
        ar.untrusted_host = eff_pu.valid ? eff_pu.host : eff_cfg.auth_host;
        ar.untrusted_url = eff_cfg.portal_url;
        ar.message = "门户 " + ar.untrusted_host + " 未通过 Dr.COM 指纹校验（疑似公共热点 DNS 劫持），已拒绝提交凭据。";
        WriteLog(ar.message, "WARN");
        return ar;
    }

    // 网段二次核验（防热点克隆 Dr.COM 页面 + DNS 投毒）：
    // 默认 BISTU 预设下，若门户主机不在用户显式白名单，且解析出的门户 IP 不在 10.x / 172.16-31.x 校园私网（如 192.168.x.x 或公网），
    // 或客户端出口不在校园网段而门户指向 192.168.x.x，则拦截交由用户二次确认
    if (!detail::IsLoopbackTestMode() && eff_pu.valid && detail::ToLowerAscii(eff_cfg.preset) == "bistu" &&
        !st.portal_ip.empty()) {
        std::string host_low = detail::ToLowerAscii(eff_pu.host);
        bool explicitly_trusted = false;
        for (const auto& th : eff_cfg.trusted_portal_hosts) {
            if (detail::ToLowerAscii(detail::Trim(th)) == host_low) {
                explicitly_trusted = true;
                break;
            }
        }
        int po[4]{};
        bool portal_is_campus_private = detail::ParseIpv4Octets(st.portal_ip, po) &&
                                        (po[0] == 10 || (po[0] == 172 && po[1] >= 16 && po[1] <= 31));
        if (!explicitly_trusted && !portal_is_campus_private) {
            ar.ok = false;
            ar.untrusted_portal = true;
            ar.untrusted_host = eff_pu.host;
            ar.untrusted_url = eff_cfg.portal_url;
            ar.message = "门户 " + eff_pu.host + " 解析至非校园网段 IP (" + st.portal_ip +
                         ")，疑似公共热点克隆/投毒，已拦截提交凭据。";
            WriteLog(ar.message, "WARN");
            return ar;
        }
    }

    // 仅在严格通过 Dr.COM 指纹与网段核验后，才将门户真实 IP 落盘至 7 天缓存
    if (eff_pu.valid && !st.portal_ip.empty() && !st.used_cache) {
        detail::SaveCachedPortalIp(eff_pu.host, st.portal_ip);
    }

    if (st.online && !force_login) {
        WriteLog("外网直连校验未通过（" + (probe_err.empty() ? "外网不可达" : probe_err) +
                 "），但门户页仍显示已登录（疑似网关劫持或会话残留），为 " +
                 nic.adapter_name + " (" + nic.ip + ") 重新提交认证。", "WARN");
    }

    bool allow_p80 = st.has_drcom_fingerprint || (eff_cfg.port == 80);
    detail::AuthServer auth = detail::ResolveAuthServer(eff_cfg, st.portal_text, allow_p80);
    if (auth.connect_host.empty() || !auth.reachable) {
        ar.ok = false;
        ar.message = "校园网认证服务器当前不可达（可能未连校园网）。";
        WriteLog(ar.message, "WARN");
        return ar;
    }

    std::string user = eff_cfg.EffectiveLoginUser();
    std::string cb = "cb" + std::to_string(1000 + (GetTickCount() % 8999));
    std::string hdr = detail::BuildHostHeader(auth.host, "http", auth.port);

    if (g_hijack_after_ok_streak.load() >= 2) {
        WriteLog("连续检测到网关口头成功但外网仍受限，先尝试注销残留会话再重新认证。", "WARN");
        std::string lq = "callback=" + cb +
                         "&login_method=1&user_account=drcom&user_password=123"
                         "&wlan_user_ip=" + detail::UrlEncode(nic.ip) +
                         "&wlan_user_mac=" + nic.mac +
                         "&wlan_vlan_id=0&wlan_ac_ip=&wlan_ac_name=&jsVersion=4.X";
        std::string logout_url = detail::BuildEndpointUrl("http", auth.connect_host, auth.port, "/eportal/portal/logout?" + lq);
        (void)detail::InvokeDirectHttp(logout_url, "GET", "", "", eff_cfg.portal_url, hdr, 5000, true);
        if (!detail::InterruptibleSleepMs(600)) {
            ar.ok = false;
            ar.message = "程序正在退出，已中止认证。";
            return ar;
        }
        g_hijack_after_ok_streak.store(0);
    }

    if (!force_login && detail::g_manual_logout_pause_active.load()) {
        ar.ok = false;
        ar.message = "已手动注销校园网，本次自动认证已中止。";
        return ar;
    }

    std::string enc_pwd = detail::UrlEncode(eff_cfg.password.str());
    std::string q = "user_account=" + detail::UrlEncode(user) +
                    "&user_password=" + enc_pwd +
                    "&wlan_user_ip=" + detail::UrlEncode(nic.ip) +
                    "&wlan_user_mac=" + nic.mac +
                    "&jsVersion=4.X&callback=" + cb;
    if (!enc_pwd.empty()) SecureZeroMemory(&enc_pwd[0], enc_pwd.size());
    if (!st.challenge.empty()) q += "&" + st.challenge;
    std::string login_url = detail::BuildEndpointUrl("http", auth.connect_host, auth.port, "/eportal/portal/login?" + q);

    WriteLog("发起认证: http://" + auth.host + ":" + std::to_string(auth.port) + "/eportal/portal/login 出口=" +
             nic.adapter_name + " (" + nic.ip + ")");

    // 登录请求强制 no_redirect = true，杜绝恶意网关 302 将含明文凭据的 GET 请求转发至外部域名
    detail::HttpResult res = detail::InvokeDirectHttp(login_url, "GET", "", "", eff_cfg.portal_url, hdr, 10000, true);
    if (!q.empty()) SecureZeroMemory(&q[0], q.size());
    if (!login_url.empty()) SecureZeroMemory(&login_url[0], login_url.size());

    std::string html;
    int code = -1;
    std::string msg;
    bool used_modern = false;

    if (res.status > 0) {
        used_modern = true;
        html = res.raw;
        std::map<std::string, std::string> jkv;
        if (detail::ParseJsonpObject(html, jkv)) {
            if (jkv.count("result") && !jkv["result"].empty()) {
                code = std::atoi(jkv["result"].c_str());
                if (jkv.count("msg")) msg = jkv["msg"];
            }
        }
    }

    if (used_modern && (res.status == 404 || (code == -1 && (detail::ContainsI(msg, "404") || detail::ContainsI(msg, "not found"))))) {
        if (!force_login && detail::g_manual_logout_pause_active.load()) {
            ar.ok = false;
            ar.message = "已手动注销校园网，本次自动认证已中止。";
            return ar;
        }
        std::string lp = "/eportal/?c=ACSetting&a=Login";
        if (!st.challenge.empty()) lp += "&" + st.challenge;
        std::string lurl = detail::BuildEndpointUrl("http", auth.connect_host, auth.port, lp);
        std::string enc_pwd2 = detail::UrlEncode(eff_cfg.password.str());
        std::string body = "DDDDD=" + detail::UrlEncode(user) + "&upass=" + enc_pwd2 +
                           "&R1=0&R2=0&R3=0&R6=0&para=00&0MKKey=123456&buttonClicked=&redirect_url=&err_flag=&username=&password=&user=&cmd=&Login=";
        if (!enc_pwd2.empty()) SecureZeroMemory(&enc_pwd2[0], enc_pwd2.size());
        std::string body_gbk = detail::Utf8ToGbk(body);
        if (!body.empty()) SecureZeroMemory(&body[0], body.size());
        detail::HttpResult r2 = detail::InvokeDirectHttp(lurl, "POST", body_gbk,
                                                         "application/x-www-form-urlencoded", eff_cfg.portal_url, hdr, 10000, true);
        if (!body_gbk.empty()) SecureZeroMemory(&body_gbk[0], body_gbk.size());
        if (r2.status > 0) {
            html = r2.raw;
            if (html.find("Dr.COMWebLoginID_3.htm") != std::string::npos) code = 1;
            else if (html.find("Dr.COMWebLoginID_2.htm") != std::string::npos) { code = 0; msg = "账号或密码错误"; }
        }
    }

    std::string next_url = detail::ExtractUrlWithToken(html, "Dr.COMWebLoginID_");
    if (!next_url.empty()) {
        detail::ParsedUrl npu = detail::ParseUrl(next_url);
        if (npu.valid && IsTrustedDynamicPortalHost(npu.host, eff_cfg)) {
            (void)detail::InvokeDirectHttp(next_url, "GET", "", "", "", "", 5000, true);
        }
    }

    // 确定性账号/密码错误直接判定返回，不等 3.5 秒放行窗口
    if (code != 1 && IsDeterministicAuthFailure(msg, html)) {
        g_hijack_after_ok_streak.store(0);
        ar.ok = false;
        ar.deterministic_auth_error = true;
        ar.message = "认证被拒绝（" + (!msg.empty() ? msg : "账号或密码错误") + "），已暂停后台自动重试以防锁号。";
        WriteLog(ar.message, "ERROR");
        return ar;
    }

    // 认证后给网关最多 ~3.5 秒放行同步窗口，必须通过物理口严格 HTTPS 校验才算真在线
    static const DWORD kVerifyDelaysMs[] = {800, 1200, 1500};
    std::string post_err;
    for (DWORD delay_ms : kVerifyDelaysMs) {
        if (!detail::InterruptibleSleepMs(delay_ms)) {
            ar.ok = false;
            ar.message = "程序正在退出，已中止放行校验。";
            return ar;
        }
        if (TestOnline(eff_cfg, 3500, 4500, &post_err)) {
            g_hijack_after_ok_streak.store(0);
            FlushSystemDnsCache();
            ar.ok = true;
            std::string nic_tag = nic.adapter_name + (!nic.ssid.empty() ? (" · " + nic.ssid) : "");
            ar.message = "认证成功 · " + nic_tag + " (" + nic.ip + ") 物理口 HTTPS 直连已放行。";
            WriteLog(ar.message);
            return ar;
        }
    }

    ar.ok = false;
    if (code == 1 || detail::GetPortalState(eff_cfg).online) {
        g_hijack_after_ok_streak.fetch_add(1);
        ar.message = "网关已接受认证，但外网仍受限（可能欠费或计费同步中：" +
                     (post_err.empty() ? "HTTPS 尚未放行" : post_err) + "）。";
    } else if (!msg.empty()) {
        g_hijack_after_ok_streak.store(0);
        ar.deterministic_auth_error = IsDeterministicAuthFailure(msg, html);
        ar.message = "认证未通过：" + msg;
    } else {
        g_hijack_after_ok_streak.store(0);
        ar.message = "认证未通过：" + detail::FormatResponsePreview(html, 80);
    }
    WriteLog(ar.message, "ERROR");
    return ar;
}

ActionResult LogoutOnce(const Config& cfg) {
    std::lock_guard<std::mutex> auth_lk(detail::g_auth_mutex);
    ActionResult ar;
    NetIdentity nic = GetActiveCampusIdentity();
    if (!nic.has_valid_ip) {
        ar.ok = false;
        ar.message = "未检测到已连通的物理网卡，无法注销。";
        return ar;
    }

    detail::PortalState st = detail::GetPortalState(cfg);
    detail::AuthServer auth = detail::ResolveAuthServer(cfg, st.portal_text, st.has_drcom_fingerprint || cfg.port == 80);
    if (auth.connect_host.empty() || !auth.reachable) {
        ar.ok = false;
        ar.message = "校园网认证服务器不可达，无法发送注销请求。";
        return ar;
    }

    std::string cb = "cb" + std::to_string(1000 + (GetTickCount() % 8999));
    std::string hdr = detail::BuildHostHeader(auth.host, "http", auth.port);
    std::string lq = "callback=" + cb +
                     "&login_method=1&user_account=drcom&user_password=123"
                     "&wlan_user_ip=" + detail::UrlEncode(nic.ip) +
                     "&wlan_user_mac=" + nic.mac +
                     "&wlan_vlan_id=0&wlan_ac_ip=&wlan_ac_name=&jsVersion=4.X";
    std::string logout_url = detail::BuildEndpointUrl("http", auth.connect_host, auth.port, "/eportal/portal/logout?" + lq);

    WriteLog("用户主动发起校园网注销: http://" + auth.host + ":" + std::to_string(auth.port) + "/eportal/portal/logout");
    detail::HttpResult res = detail::InvokeDirectHttp(logout_url, "GET", "", "", cfg.portal_url, hdr, 6000, true);

    std::string logout_reason;
    bool logout_ok = (res.status > 0 && ParseDrComLogoutResponse(res.status, res.raw, &logout_reason));

    // 兼容老版 Dr.COM 门户：ePortal 4.0 注销接口 404 时依次回退 /eportal/?c=ACSetting&a=Logout 与 /F.htm
    if (!logout_ok && res.status == 404) {
        std::string ac_url = detail::BuildEndpointUrl("http", auth.connect_host, auth.port, "/eportal/?c=ACSetting&a=Logout");
        detail::HttpResult r_ac = detail::InvokeDirectHttp(ac_url, "GET", "", "", cfg.portal_url, hdr, 6000, true);
        if (r_ac.status > 0) {
            res = std::move(r_ac);
            logout_ok = ParseDrComLogoutResponse(res.status, res.raw, &logout_reason);
        }
        if (!logout_ok && res.status == 404) {
            std::string classic_url = detail::BuildEndpointUrl("http", auth.connect_host, auth.port, "/F.htm");
            detail::HttpResult r2 = detail::InvokeDirectHttp(classic_url, "GET", "", "", cfg.portal_url, hdr, 6000, true);
            if (r2.status > 0) {
                res = std::move(r2);
                logout_ok = ParseDrComLogoutResponse(res.status, res.raw, &logout_reason);
            }
        }
    }

    if (logout_ok) {
        // 仍在持有 g_auth_mutex 锁内同步置位手动注销暂停标志，彻底消除放锁交接间隙导致的复活顶号
        detail::g_manual_logout_pause_active.store(true);
        g_hijack_after_ok_streak.store(0);
        ar.ok = true;
        ar.message = "已注销校园网（" + nic.adapter_name + " · " + nic.ip +
                     (logout_reason.empty() ? "" : (" · " + logout_reason)) + "）。";
        WriteLog(ar.message);
    } else {
        ar.ok = false;
        std::string err_detail = !logout_reason.empty() ? logout_reason : (!res.error.empty() ? res.error : "网关未确认注销");
        ar.message = "注销失败（" + err_detail + "）。";
        WriteLog(ar.message, "WARN");
    }
    return ar;
}

} // namespace bistulink
