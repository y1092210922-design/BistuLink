#include "internal.h"

#include <iphlpapi.h>
#include <netioapi.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <sstream>
#include <thread>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

namespace bistulink {

namespace detail {
std::atomic<bool> g_shutdown_requested{false};
std::atomic<bool> g_manual_logout_pause_active{false};
}

namespace {

constexpr wchar_t kRunRegPath[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t kRunValueName[] = L"BistuLink";

std::mutex g_daemon_mutex;
Config g_daemon_cfg;
RuntimeSnapshot g_snapshot;
StateCallback g_state_cb;
ActionCallback g_pending_save_cb;
std::string g_user_pause_reason;

std::thread g_daemon_thread;
HANDLE g_wake_event = nullptr;
HANDLE g_shutdown_event = nullptr;
std::atomic<bool> g_daemon_running{false};
std::atomic<ULONGLONG> g_last_net_change_tick{0};
std::atomic<int> g_manual_req{0}; // 0=none, 1=check/connect, 2=force
std::atomic<bool> g_resume_req{false};
std::atomic<bool> g_reset_pause_req{false};
std::atomic<bool> g_save_check_req{false};
std::atomic<bool> g_user_pause_req{false};

// 受控串行 UI 后台任务队列（彻底消灭 std::thread::detach 野线程）
std::mutex g_worker_mutex;
std::condition_variable g_worker_cv;
std::deque<std::function<void()>> g_worker_queue;
std::thread g_worker_thread;
bool g_worker_running = false;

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

void UiWorkerLoop() {
    while (true) {
        std::function<void()> task;
        {
            std::unique_lock<std::mutex> lk(g_worker_mutex);
            g_worker_cv.wait(lk, []() { return !g_worker_running || !g_worker_queue.empty(); });
            if (!g_worker_running && g_worker_queue.empty()) break;
            task = std::move(g_worker_queue.front());
            g_worker_queue.pop_front();
        }
        if (task) task();
    }
}

ULONGLONG ComputeOfflinePollBackoffMs(int streak) {
    // 充值恢复前期保持 8s 秒级敏锐；离校/熄灯连续不可达后自动指数退避，省电降噪
    static const ULONGLONG kSteps[] = {8000ULL, 8000ULL, 15000ULL, 30000ULL, 60000ULL, 120000ULL};
    int idx = std::clamp(streak, 0, static_cast<int>(_countof(kSteps)) - 1);
    return kSteps[idx];
}

void ApplyActionResultToSnapshot(RuntimeSnapshot& snap, const ActionResult& ar,
                                 const Config& cfg, int& consecutive_fail,
                                 bool& auth_paused, AuthPauseKind& pause_kind,
                                 std::string& pause_reason) {
    snap.net = GetActiveCampusIdentity();
    snap.portal_ip = detail::ReadCachedPortalIp(detail::ParseUrl(cfg.portal_url).host);
    snap.auto_start_enabled = IsAutoStartEnabled();

    if (ar.ok) {
        consecutive_fail = 0;
        auth_paused = false;
        pause_kind = AuthPauseKind::None;
        pause_reason.clear();
        detail::g_manual_logout_pause_active.store(false);
        snap.state = ConnState::Online;
        snap.state_text = "已在线";
        snap.last_action = ar.message;
        snap.auth_paused = false;
        snap.auth_pause_kind = AuthPauseKind::None;
        snap.auth_pause_reason.clear();
        snap.untrusted_portal_host.clear();
        snap.untrusted_portal_url.clear();
        return;
    }

    if (ar.untrusted_portal) {
        auth_paused = true;
        pause_kind = AuthPauseKind::UntrustedPortal;
        pause_reason = ar.message;
        snap.state = ConnState::Offline;
        snap.state_text = "发现未信任门户";
        snap.last_action = ar.message;
        snap.auth_paused = true;
        snap.auth_pause_kind = pause_kind;
        snap.auth_pause_reason = pause_reason;
        snap.untrusted_portal_host = ar.untrusted_host;
        snap.untrusted_portal_url = ar.untrusted_url;
        return;
    }

    snap.untrusted_portal_host.clear();
    snap.untrusted_portal_url.clear();

    if (ar.deterministic_auth_error) {
        auth_paused = true;
        pause_kind = AuthPauseKind::FatalCredential;
        pause_reason = ar.message;
        consecutive_fail = std::max(1, cfg.retry_max);
    } else {
        ++consecutive_fail;
        int limit = std::max(1, cfg.retry_max);
        if (consecutive_fail >= limit) {
            auth_paused = true;
            pause_kind = AuthPauseKind::RetryExhausted;
            pause_reason = "连续认证失败达到上限(" + std::to_string(limit) + "次)，已暂停自动重试（请检查账号/网费后手动重试）。";
            WriteLog(pause_reason, "WARN");
        }
    }

    snap.state = ConnState::Offline;
    snap.state_text = auth_paused ? "认证已暂停" : "未连接";
    snap.last_action = ar.message;
    snap.auth_paused = auth_paused;
    snap.auth_pause_kind = auth_paused ? pause_kind : AuthPauseKind::None;
    snap.auth_pause_reason = pause_reason;
}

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
    detail::ParsedUrl pu = detail::ParseUrl(cfg.portal_url);
    if (pu.valid) {
        detail::SetActivePortalHostForRouting(pu.host);
    }

    int consecutive_fail = 0;
    int offline_poll_streak = 0;
    bool auth_paused = false;
    AuthPauseKind pause_kind = AuthPauseKind::None;
    std::string pause_reason;

    NetIdentity last_nic = GetActiveCampusIdentity();
    RuntimeSnapshot snap;
    snap.net = last_nic;
    snap.portal_ip = detail::ReadCachedPortalIp(pu.valid ? pu.host : "");
    snap.auto_start_enabled = IsAutoStartEnabled();

    NcsiProbeResult init_ncsi;
    if (!last_nic.has_valid_ip) {
        snap.state = ConnState::Offline;
        snap.state_text = "未连接网络";
        snap.last_action = "未检测到 Wi-Fi 或以太网，静默待命";
        PublishSnapshot(snap);
    } else if (TestOnline(cfg, 3500, 4500, nullptr, &init_ncsi)) {
        snap.state = ConnState::Online;
        snap.portal_online = true;
        snap.portal_reachable = true;
        snap.state_text = "已在线";
        snap.last_action = "物理口直连外网校验正常";
        PublishSnapshot(snap);
    } else if (cfg.auto_reconnect && cfg.has_saved_config) {
        snap.state = ConnState::Reconnecting;
        snap.state_text = "正在连接…";
        snap.last_action = "启动检测到未联网，正在自动认证";
        PublishSnapshot(snap);
        ActionResult ar = CheckOrConnectOnce(cfg, false, &init_ncsi);
        ApplyActionResultToSnapshot(snap, ar, cfg, consecutive_fail, auth_paused, pause_kind, pause_reason);
        PublishSnapshot(snap);
    } else {
        snap.state = ConnState::Offline;
        snap.state_text = "未认证";
        snap.last_action = cfg.has_saved_config ? "当前出口无法上网" : "等待首次配置学号密码";
        PublishSnapshot(snap);
    }

    ULONGLONG poll_ms = static_cast<ULONGLONG>(std::max(10, cfg.interval_sec)) * 1000ULL;
    ULONGLONG next_poll = GetTickCount64() + (snap.state == ConnState::Online ? poll_ms : ComputeOfflinePollBackoffMs(0));
    ULONGLONG next_login_retry = (snap.state == ConnState::Online) ? 0ULL : (GetTickCount64() + 30000ULL);
    ULONGLONG handled_tick = g_last_net_change_tick.load();

    while (g_daemon_running.load()) {
        WaitForSingleObject(g_wake_event, 2000);
        if (!g_daemon_running.load()) break;

        cfg = getCfg();
        poll_ms = static_cast<ULONGLONG>(std::max(10, cfg.interval_sec)) * 1000ULL;

        // 0a. 用户手动注销暂停自动重连 [AUD-02]
        if (g_user_pause_req.exchange(false)) {
            std::string reason;
            {
                std::lock_guard<std::mutex> lk(g_daemon_mutex);
                reason = g_user_pause_reason;
            }
            consecutive_fail = 0;
            offline_poll_streak = 0;
            auth_paused = true;
            pause_kind = AuthPauseKind::ManualLogout;
            detail::g_manual_logout_pause_active.store(true);
            pause_reason = reason.empty() ? "已手动注销校园网（自动重连已暂停）" : reason;
            detail::ResetHijackStreak();
            snap.state = ConnState::Offline;
            snap.state_text = "已手动注销";
            snap.last_action = pause_reason;
            snap.auth_paused = true;
            snap.auth_pause_kind = pause_kind;
            snap.auth_pause_reason = pause_reason;
            snap.untrusted_portal_host.clear();
            snap.untrusted_portal_url.clear();
            PublishSnapshot(snap);
            next_login_retry = 0ULL;
            next_poll = GetTickCount64() + poll_ms;
            continue;
        }

        // 0b. 「保存并连接」守护线程单入口校验与快照更新 [AUD-04]
        if (g_save_check_req.exchange(false)) {
            g_reset_pause_req.store(false);
            ActionCallback save_cb;
            {
                std::lock_guard<std::mutex> lk(g_daemon_mutex);
                save_cb = std::move(g_pending_save_cb);
            }
            consecutive_fail = 0;
            offline_poll_streak = 0;
            auth_paused = false;
            pause_kind = AuthPauseKind::None;
            detail::g_manual_logout_pause_active.store(false);
            pause_reason.clear();
            detail::ResetHijackStreak();
            snap.net = GetActiveCampusIdentity();
            snap.auto_start_enabled = IsAutoStartEnabled();
            snap.state = ConnState::Reconnecting;
            snap.state_text = "正在检测…";
            snap.last_action = "配置已保存，正在执行物理直连检测";
            snap.auth_paused = false;
            snap.auth_pause_kind = AuthPauseKind::None;
            snap.auth_pause_reason.clear();
            snap.untrusted_portal_host.clear();
            snap.untrusted_portal_url.clear();
            PublishSnapshot(snap);

            ActionResult ar = CheckOrConnectOnce(cfg, false);
            ApplyActionResultToSnapshot(snap, ar, cfg, consecutive_fail, auth_paused, pause_kind, pause_reason);
            PublishSnapshot(snap);
            if (save_cb) save_cb(ar);
            next_login_retry = ar.ok ? 0ULL : (GetTickCount64() + 30000ULL);
            next_poll = GetTickCount64() + (ar.ok ? poll_ms : ComputeOfflinePollBackoffMs(offline_poll_streak));
            continue;
        }

        if (g_reset_pause_req.exchange(false)) {
            consecutive_fail = 0;
            offline_poll_streak = 0;
            auth_paused = false;
            pause_kind = AuthPauseKind::None;
            detail::g_manual_logout_pause_active.store(false);
            pause_reason.clear();
            detail::ResetHijackStreak();
            snap.auth_paused = false;
            snap.auth_pause_kind = AuthPauseKind::None;
            snap.auth_pause_reason.clear();
            snap.untrusted_portal_host.clear();
            snap.untrusted_portal_url.clear();
            next_login_retry = 0ULL;
            next_poll = 0ULL;
        }

        // 1. 手动触发立即检测/强制重连
        int mreq = g_manual_req.exchange(0);
        if (mreq > 0) {
            bool force = (mreq == 2);
            if (force || pause_kind == AuthPauseKind::ManualLogout) {
                consecutive_fail = 0;
                auth_paused = false;
                pause_kind = AuthPauseKind::None;
                detail::g_manual_logout_pause_active.store(false);
                pause_reason.clear();
                detail::ResetHijackStreak();
            }
            offline_poll_streak = 0;
            snap.net = GetActiveCampusIdentity();
            snap.auto_start_enabled = IsAutoStartEnabled();
            snap.state = ConnState::Reconnecting;
            snap.state_text = "正在检测…";
            snap.last_action = force ? "手动触发强制重新认证" : "手动触发物理直连检测";
            PublishSnapshot(snap);

            ActionResult ar = CheckOrConnectOnce(cfg, force);
            ApplyActionResultToSnapshot(snap, ar, cfg, consecutive_fail, auth_paused, pause_kind, pause_reason);
            PublishSnapshot(snap);
            next_login_retry = ar.ok ? 0ULL : (GetTickCount64() + 30000ULL);
            next_poll = GetTickCount64() + (ar.ok ? poll_ms : ComputeOfflinePollBackoffMs(offline_poll_streak));
            continue;
        }

        // 2. 系统休眠唤醒（WM_POWERBROADCAST）或内核网络变化 / 出口指纹变化
        ULONGLONG now = GetTickCount64();
        bool resumed = g_resume_req.exchange(false);
        ULONGLONG latest = g_last_net_change_tick.load();
        bool kernel_changed = (latest != handled_tick);
        if (kernel_changed) {
            // 路由防抖 1.5s + 最多等待 4s 上限，防止关代理/多网卡路由持续抖动无限推迟探测
            ULONGLONG debounce_start = GetTickCount64();
            while (g_daemon_running.load() &&
                   (GetTickCount64() - g_last_net_change_tick.load() < 1500ULL) &&
                   (GetTickCount64() - debounce_start < 4000ULL)) {
                if (!detail::InterruptibleSleepMs(200)) break;
            }
            handled_tick = g_last_net_change_tick.load();
            now = GetTickCount64();
        }
        if (!g_daemon_running.load()) break;

        NetIdentity cur = GetActiveCampusIdentity();
        bool fp_changed = (cur.fingerprint != last_nic.fingerprint);

        if (resumed || kernel_changed || fp_changed) {
            bool switched = (cur.if_index != last_nic.if_index || cur.ip != last_nic.ip || cur.ssid != last_nic.ssid);
            last_nic = cur;
            snap.net = cur;
            snap.auto_start_enabled = IsAutoStartEnabled();
            offline_poll_streak = 0;

            if (switched) {
                // 切换物理网卡/热点时解除旧网络上的陌生门户拦截、手动注销暂停与重试上限；
                // 但确定性凭据错（FatalCredential，含中英文密码错误）绝不因切网自动解锁以防锁号！
                if (pause_kind != AuthPauseKind::FatalCredential) {
                    consecutive_fail = 0;
                    auth_paused = false;
                    pause_kind = AuthPauseKind::None;
                    detail::g_manual_logout_pause_active.store(false);
                    pause_reason.clear();
                    snap.auth_paused = false;
                    snap.auth_pause_kind = AuthPauseKind::None;
                    snap.auth_pause_reason.clear();
                    snap.untrusted_portal_host.clear();
                    snap.untrusted_portal_url.clear();
                }
                std::string nic_kind = cur.is_wifi ? (!cur.ssid.empty() ? (" [Wi-Fi · " + cur.ssid + "]") : " [Wi-Fi]") : " [以太网]";
                WriteLog("检测到网卡切换 → " + cur.adapter_name + nic_kind + " " + cur.ip);
            } else if (resumed) {
                WriteLog("检测到系统休眠唤醒，立即执行物理口外网复检。");
            }

            if (!cur.has_valid_ip) {
                snap.state = ConnState::Offline;
                snap.state_text = "未连接网络";
                snap.last_action = "物理网络已断开，安静待命";
                PublishSnapshot(snap);
                next_poll = now + poll_ms;
                continue;
            }

            std::string net_err;
            NcsiProbeResult ncsi;
            if (TestOnline(cfg, 3000, 4000, &net_err, &ncsi)) {
                if (switched || resumed) FlushSystemDnsCache();
                consecutive_fail = 0;
                auth_paused = false;
                pause_kind = AuthPauseKind::None;
                detail::g_manual_logout_pause_active.store(false);
                pause_reason.clear();
                snap.state = ConnState::Online;
                snap.state_text = "已在线";
                snap.auth_paused = false;
                snap.auth_pause_kind = AuthPauseKind::None;
                snap.auth_pause_reason.clear();
                snap.untrusted_portal_host.clear();
                snap.untrusted_portal_url.clear();
                snap.last_action = switched ? ("已切换至 " + cur.adapter_name + "，物理直连正常") : "物理口 HTTPS 直连正常";
                PublishSnapshot(snap);
                next_poll = GetTickCount64() + poll_ms;
            } else if (cfg.auto_reconnect && cfg.has_saved_config && !auth_paused && !g_user_pause_req.load()) {
                WriteLog("当前出口 " + cur.adapter_name + " (" + cur.ip + ") 外网检测未通过（" + net_err + "），触发自动认证。", "WARN");
                snap.state = ConnState::Reconnecting;
                snap.state_text = "重连中…";
                snap.last_action = cur.adapter_name + " 无法上网，正在自动认证";
                PublishSnapshot(snap);

                ActionResult ar = CheckOrConnectOnce(cfg, false, &ncsi);
                if (!g_user_pause_req.load()) {
                    ApplyActionResultToSnapshot(snap, ar, cfg, consecutive_fail, auth_paused, pause_kind, pause_reason);
                    PublishSnapshot(snap);
                }
                next_login_retry = ar.ok ? 0ULL : (GetTickCount64() + 30000ULL);
                next_poll = GetTickCount64() + (ar.ok ? poll_ms : ComputeOfflinePollBackoffMs(offline_poll_streak));
            } else {
                snap.state = ConnState::Offline;
                snap.state_text = auth_paused ? (pause_kind == AuthPauseKind::ManualLogout ? "已手动注销" : "认证已暂停") : "未认证";
                snap.last_action = auth_paused ? pause_reason : (cur.adapter_name + " 无法上网");
                PublishSnapshot(snap);
                next_poll = GetTickCount64() + ComputeOfflinePollBackoffMs(++offline_poll_streak);
            }
            continue;
        }

        // 3. 常规低频巡检 + 离线阶梯退避快探（充值恢复秒翻绿，离校/熄灯自动退避降噪）
        if (now >= next_poll) {
            if (!cur.has_valid_ip) {
                next_poll = now + poll_ms;
                continue;
            }

            std::string poll_err;
            NcsiProbeResult ncsi;
            if (TestOnline(cfg, 4000, 5000, &poll_err, &ncsi)) {
                offline_poll_streak = 0;
                consecutive_fail = 0;
                if (snap.state != ConnState::Online || auth_paused) {
                    auth_paused = false;
                    pause_kind = AuthPauseKind::None;
                    detail::g_manual_logout_pause_active.store(false);
                    pause_reason.clear();
                    snap.state = ConnState::Online;
                    snap.state_text = "已在线";
                    snap.last_action = "网络已恢复在线";
                    snap.auth_paused = false;
                    snap.auth_pause_kind = AuthPauseKind::None;
                    snap.auth_pause_reason.clear();
                    snap.untrusted_portal_host.clear();
                    snap.untrusted_portal_url.clear();
                    PublishSnapshot(snap);
                    WriteLog("检测到物理口 HTTPS 直连已恢复在线。");
                }
                next_login_retry = 0ULL;
                next_poll = GetTickCount64() + poll_ms;
            } else if (snap.state != ConnState::Online) {
                if (cfg.auto_reconnect && cfg.has_saved_config && !auth_paused &&
                    !g_user_pause_req.load() && GetTickCount64() >= next_login_retry) {
                    WriteLog("离线周期重试：物理直连仍受限（" + poll_err + "），重新尝试认证。", "WARN");
                    snap.state = ConnState::Reconnecting;
                    snap.state_text = "重连中…";
                    snap.last_action = "检测到外网直连仍受限，重新尝试认证";
                    PublishSnapshot(snap);
                    ActionResult ar = CheckOrConnectOnce(cfg, false, &ncsi);
                    if (!g_user_pause_req.load()) {
                        ApplyActionResultToSnapshot(snap, ar, cfg, consecutive_fail, auth_paused, pause_kind, pause_reason);
                        PublishSnapshot(snap);
                    }
                    if (!ar.ok) ++offline_poll_streak;
                    else offline_poll_streak = 0;
                    next_login_retry = ar.ok ? 0ULL : (GetTickCount64() + 30000ULL);
                    next_poll = GetTickCount64() + (ar.ok ? poll_ms : ComputeOfflinePollBackoffMs(offline_poll_streak));
                } else {
                    ++offline_poll_streak;
                    next_poll = GetTickCount64() + ComputeOfflinePollBackoffMs(offline_poll_streak);
                }
            } else {
                // 在线态偶发抖动二次复检（可被退出信号立即打断）
                if (!detail::InterruptibleSleepMs(2000) || !g_daemon_running.load()) break;
                if (!TestOnline(cfg, 4000, 5000, &poll_err, &ncsi)) {
                    if (cfg.auto_reconnect && cfg.has_saved_config && !auth_paused && !g_user_pause_req.load()) {
                        WriteLog("巡检连续两次物理口直连失败（" + poll_err + "），触发自动重连。", "WARN");
                        snap.state = ConnState::Reconnecting;
                        snap.state_text = "断线重连中…";
                        snap.last_action = "检测到外网直连受限，自动重连";
                        PublishSnapshot(snap);
                        ActionResult ar = CheckOrConnectOnce(cfg, false, &ncsi);
                        if (!g_user_pause_req.load()) {
                            ApplyActionResultToSnapshot(snap, ar, cfg, consecutive_fail, auth_paused, pause_kind, pause_reason);
                            PublishSnapshot(snap);
                        }
                        offline_poll_streak = ar.ok ? 0 : 1;
                        next_login_retry = ar.ok ? 0ULL : (GetTickCount64() + 30000ULL);
                        next_poll = GetTickCount64() + (ar.ok ? poll_ms : ComputeOfflinePollBackoffMs(offline_poll_streak));
                    } else {
                        snap.state = ConnState::Offline;
                        snap.state_text = auth_paused ? (pause_kind == AuthPauseKind::ManualLogout ? "已手动注销" : "认证已暂停") : "未连接";
                        snap.last_action = auth_paused ? pause_reason : "当前出口无法上网";
                        PublishSnapshot(snap);
                        next_poll = GetTickCount64() + ComputeOfflinePollBackoffMs(++offline_poll_streak);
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

} // namespace

// ---------------------------------------------------------------------
// Config, AutoStart, Masked Diagnosis & Daemon Lifecycle
// ---------------------------------------------------------------------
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
        std::wstring cmd = L"\"" + detail::g_exe_path + L"\" --minimized";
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

std::wstring ExtractAutoStartExePath(const std::wstring& cmd) {
    size_t start = 0;
    while (start < cmd.size() && (cmd[start] == L' ' || cmd[start] == L'\t')) ++start;
    size_t end = cmd.size();
    while (end > start && (cmd[end - 1] == L' ' || cmd[end - 1] == L'\t')) --end;
    if (start >= end) return L"";

    std::wstring trimmed = cmd.substr(start, end - start);
    if (trimmed.front() == L'"') {
        size_t close_q = trimmed.find(L'"', 1);
        if (close_q == std::wstring::npos) return trimmed.substr(1);
        return trimmed.substr(1, close_q - 1);
    }

    // 兼容无引号但路径含空格的旧值（如 C:\Program Files\BistuLink.exe --minimized）
    std::wstring lower = trimmed;
    for (auto& ch : lower) ch = static_cast<wchar_t>(towlower(ch));
    size_t pos = 0;
    while ((pos = lower.find(L".exe", pos)) != std::wstring::npos) {
        size_t after = pos + 4;
        if (after == trimmed.size() || trimmed[after] == L' ' || trimmed[after] == L'\t') {
            return trimmed.substr(0, after);
        }
        pos = after;
    }

    size_t sp = trimmed.find_first_of(L" \t");
    return (sp == std::wstring::npos) ? trimmed : trimmed.substr(0, sp);
}

bool ShouldSyncAutoStartRegistry(const std::wstring& reg_cmd, const std::wstring& current_exe) {
    if (current_exe.empty()) return false;
    std::wstring expected = L"\"" + current_exe + L"\" --minimized";
    if (_wcsicmp(reg_cmd.c_str(), expected.c_str()) == 0) return false;

    std::wstring old_exe = ExtractAutoStartExePath(reg_cmd);
    if (!old_exe.empty()) {
        // 仅当原自启目标文件已失效/被移走时才纠偏；原目标仍存在时绝不劫持覆写
        DWORD attr = GetFileAttributesW(old_exe.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            return false;
        }
    }
    return true;
}

bool SyncAutoStartPathIfMoved(bool* out_updated) {
    if (out_updated) *out_updated = false;
    if (detail::g_exe_path.empty()) return false;

    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRunRegPath, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    DWORD type = 0, sz = 0;
    LONG rc = RegQueryValueExW(hk, kRunValueName, nullptr, &type, nullptr, &sz);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || sz <= sizeof(wchar_t)) {
        RegCloseKey(hk);
        return false;
    }
    std::wstring cur(sz / sizeof(wchar_t) + 1, L'\0');
    rc = RegQueryValueExW(hk, kRunValueName, nullptr, &type, reinterpret_cast<LPBYTE>(&cur[0]), &sz);
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS) return false;
    cur.resize(wcslen(cur.c_str()));

    if (!ShouldSyncAutoStartRegistry(cur, detail::g_exe_path)) return true;

    std::string err;
    if (SetAutoStartEnabled(true, err)) {
        if (out_updated) *out_updated = true;
        WriteLog("检测到原开机自启目标已失效，已自动纠偏为当前程序路径。");
        return true;
    }
    WriteLog("自动纠偏开机自启路径失败：" + err, "WARN");
    return false;
}

bool LoadConfig(Config& cfg) {
    cfg.auto_start = IsAutoStartEnabled();
    std::string raw;
    if (!detail::ReadFileBytes(detail::g_config_path, raw)) {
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
        std::string v = detail::ToLowerAscii(GetJsonVal(kv, k, ""));
        if (v == "true" || v == "1") return true;
        if (v == "false" || v == "0") return false;
        return d;
    };

    bool needs_resave = false;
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
        cfg.check_https_url_1 = "https://www.aliyun.com/";
        needs_resave = true;
    }
    cfg.check_https_url_2 = gs("CheckHttpsUrl2", "https://www.baidu.com/");
    cfg.check_url_204 = gs("CheckUrl204", "http://connect.rom.miui.com/generate_204");
    cfg.check_url = gs("CheckUrl", "http://www.msftconnecttest.com/connecttest.txt");
    cfg.check_text = gs("CheckText", "Microsoft Connect Test");
    cfg.trusted_portal_hosts = ParseJsonStringArray(GetJsonVal(kv, "TrustedPortalHosts", "[]"));
    cfg.interval_sec = gi("IntervalSec", 30);
    cfg.retry_max = gi("RetryMax", 5);
    cfg.auto_reconnect = gb("AutoReconnect", true);
    cfg.hide_tray_icon = gb("HideTrayIcon", false);

    std::string enc = gs("PasswordProtected");
    std::string plain_disk = gs("Password");
    std::string pwd;
    bool legacy_no_entropy = false;

    if (!enc.empty() && detail::DecryptDpapiPassword(enc, pwd, &legacy_no_entropy)) {
        if (legacy_no_entropy || !plain_disk.empty()) needs_resave = true;
    } else if (!plain_disk.empty()) {
        // 发现旧明文密码：加载后立即触发自动加密写盘并擦除磁盘明文
        pwd = plain_disk;
        needs_resave = true;
    }

    cfg.password = pwd;
    if (!pwd.empty()) SecureZeroMemory(&pwd[0], pwd.size());
    if (!plain_disk.empty()) SecureZeroMemory(&plain_disk[0], plain_disk.size());

    cfg.has_saved_config = (!detail::Trim(cfg.username).empty() && !detail::Trim(cfg.password.str()).empty());

    detail::ParsedUrl loaded_pu = detail::ParseUrl(cfg.portal_url);
    if (loaded_pu.valid) detail::SetActivePortalHostForRouting(loaded_pu.host);

    if (needs_resave && cfg.has_saved_config) {
        std::string err;
        if (SaveConfig(cfg, err)) {
            WriteLog("已自动升级配置文件：DPAPI 加密加固并清理历史明文/旧探针。");
        }
    }
    return cfg.has_saved_config;
}

bool SaveConfig(const Config& cfg, std::string& err_msg) {
    std::string enc_pwd;
    if (!detail::EncryptDpapiPassword(cfg.password.str(), enc_pwd)) {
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
        << "  \"TrustedPortalHosts\": [";
    for (size_t i = 0; i < cfg.trusted_portal_hosts.size(); ++i) {
        if (i > 0) oss << ", ";
        oss << "\"" << JsonEscape(cfg.trusted_portal_hosts[i]) << "\"";
    }
    oss << "],\r\n"
        << "  \"IntervalSec\": " << std::max(10, cfg.interval_sec) << ",\r\n"
        << "  \"RetryMax\": " << std::max(1, cfg.retry_max) << ",\r\n"
        << "  \"AutoReconnect\": " << (cfg.auto_reconnect ? "true" : "false") << ",\r\n"
        << "  \"HideTrayIcon\": " << (cfg.hide_tray_icon ? "true" : "false") << ",\r\n"
        << "  \"Password\": \"\",\r\n"
        << "  \"PasswordProtected\": \"" << enc_pwd << "\"\r\n"
        << "}\r\n";

    if (!detail::WriteFileAtomicUtf8(detail::g_config_path, oss.str())) {
        err_msg = "写入配置文件失败。";
        return false;
    }
    return true;
}

ActionResult ExportMaskedDiagnosis(const Config& cfg, const RuntimeSnapshot& snap, std::string& out_report_path) {
    ActionResult ar;
    std::ostringstream oss;
    oss << "=== BistuLink 脱敏诊断报告 (v" BISTULINK_VERSION_STR ") ===\r\n"
        << "Preset: " << cfg.preset << "\r\n"
        << "Account(Masked): " << MaskUsername(cfg.username) << " | Service: " << cfg.service
        << " | Suffix: " << cfg.suffix << " | HasPassword: " << (cfg.password.empty() ? "No" : "Yes") << "\r\n"
        << "PortalUrl: " << cfg.portal_url << " | Port: " << cfg.port << " (Fallback " << cfg.port_fallback << ")\r\n"
        << "TrustedHosts: " << cfg.trusted_portal_hosts.size()
        << " | RetryMax: " << cfg.retry_max << " | AuthPaused: " << (snap.auth_paused ? "Yes" : "No") << "\r\n"
        << "HttpsProbes: " << cfg.check_https_url_1 << " | " << cfg.check_https_url_2 << "\r\n"
        << "AutoStart(HKCU): " << (IsAutoStartEnabled() ? "Enabled" : "Disabled")
        << " | AutoReconnect: " << (cfg.auto_reconnect ? "Enabled" : "Disabled") << "\r\n"
        << "ActiveAdapter: " << snap.net.adapter_name
        << (snap.net.is_wifi ? (!snap.net.ssid.empty() ? (" [Wi-Fi · " + snap.net.ssid + "]") : " [Wi-Fi]") : " [Ethernet]")
        << " | IP: " << snap.net.ip << " | MAC(Masked): " << MaskMac(snap.net.mac) << "\r\n"
        << "PhysicalDNSCount: " << snap.net.dns_servers.size() << "\r\n"
        << "Fingerprint: " << snap.net.fingerprint << "\r\n"
        << "State: " << snap.state_text << " | PortalIP: " << snap.portal_ip << "\r\n"
        << "\r\n--- Recent Logs ---\r\n";
    for (const auto& line : ReadRecentLogs(20)) {
        oss << SanitizeLogLineForExport(line, cfg.username) << "\r\n";
    }

    std::wstring diag_path = detail::g_data_dir + L"\\diagnosis-masked.txt";
    std::string report = oss.str();
    if (!detail::WriteFileAtomicUtf8(diag_path, report)) {
        ar.ok = false;
        ar.message = "写入诊断文件失败。";
        return ar;
    }
    out_report_path = WideToUtf8(diag_path);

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

namespace detail {

void ResetShutdownFlag() {
    g_shutdown_requested.store(false);
    if (g_shutdown_event) ResetEvent(g_shutdown_event);
}

void SignalShutdownFlag() {
    g_shutdown_requested.store(true);
    if (g_shutdown_event) SetEvent(g_shutdown_event);
    AbortActiveWinHttpHandles();
}

bool InterruptibleSleepMs(DWORD ms) {
    if (g_shutdown_requested.load()) return false;
    if (g_shutdown_event) {
        DWORD wr = WaitForSingleObject(g_shutdown_event, ms);
        return (wr == WAIT_TIMEOUT) && !g_shutdown_requested.load();
    }
    ULONGLONG end = GetTickCount64() + ms;
    while (!g_shutdown_requested.load()) {
        ULONGLONG now = GetTickCount64();
        if (now >= end) return true;
        DWORD slice = static_cast<DWORD>(std::min<ULONGLONG>(end - now, 100ULL));
        Sleep(slice);
    }
    return false;
}

} // namespace detail

void StartDaemon(const Config& initial_cfg, StateCallback on_state) {
    if (g_daemon_running.load()) return;
    if (!g_shutdown_event) {
        g_shutdown_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    detail::ResetShutdownFlag();
    detail::ParsedUrl pu = detail::ParseUrl(initial_cfg.portal_url);
    if (pu.valid) detail::SetActivePortalHostForRouting(pu.host);

    {
        std::lock_guard<std::mutex> lk(g_daemon_mutex);
        g_daemon_cfg = initial_cfg;
        g_state_cb = std::move(on_state);
    }
    {
        std::lock_guard<std::mutex> lk(g_worker_mutex);
        g_worker_running = true;
        g_worker_thread = std::thread(UiWorkerLoop);
    }
    g_wake_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_daemon_running.store(true);
    g_daemon_thread = std::thread(DaemonThreadMain);
}

void UpdateDaemonConfig(const Config& cfg, bool reset_auth_pause) {
    detail::ParsedUrl pu = detail::ParseUrl(cfg.portal_url);
    if (pu.valid) detail::SetActivePortalHostForRouting(pu.host);
    {
        std::lock_guard<std::mutex> lk(g_daemon_mutex);
        g_daemon_cfg = cfg;
    }
    if (reset_auth_pause) g_reset_pause_req.store(true);
    if (g_wake_event) SetEvent(g_wake_event);
}

void UpdateDaemonConfigAndCheck(const Config& cfg, ActionCallback on_done) {
    detail::ParsedUrl pu = detail::ParseUrl(cfg.portal_url);
    if (pu.valid) detail::SetActivePortalHostForRouting(pu.host);
    {
        std::lock_guard<std::mutex> lk(g_daemon_mutex);
        g_daemon_cfg = cfg;
        g_pending_save_cb = std::move(on_done);
    }
    g_user_pause_req.store(false);
    g_reset_pause_req.store(true);
    g_save_check_req.store(true);
    if (g_wake_event) SetEvent(g_wake_event);
}

void PauseAuthByUser(const std::string& reason) {
    detail::g_manual_logout_pause_active.store(true);
    RuntimeSnapshot snap;
    {
        std::lock_guard<std::mutex> lk(g_daemon_mutex);
        g_user_pause_reason = reason;
        snap = g_snapshot;
    }
    snap.state = ConnState::Offline;
    snap.state_text = "已手动注销";
    snap.last_action = reason.empty() ? "已手动注销校园网（自动重连已暂停）" : reason;
    snap.auth_paused = true;
    snap.auth_pause_kind = AuthPauseKind::ManualLogout;
    snap.auth_pause_reason = snap.last_action;
    snap.untrusted_portal_host.clear();
    snap.untrusted_portal_url.clear();
    PublishSnapshot(snap);

    g_user_pause_req.store(true);
    if (g_wake_event) SetEvent(g_wake_event);
}

void RequestDaemonCheckNow(bool force_login) {
    g_manual_req.store(force_login ? 2 : 1);
    if (g_wake_event) SetEvent(g_wake_event);
}

void NotifySystemResume() {
    g_resume_req.store(true);
    if (g_wake_event) SetEvent(g_wake_event);
}

void ClearAuthPause() {
    g_reset_pause_req.store(true);
    if (g_wake_event) SetEvent(g_wake_event);
}

void EnqueueUiWorkerTask(std::function<void()> task) {
    std::lock_guard<std::mutex> lk(g_worker_mutex);
    if (!g_worker_running) return;
    g_worker_queue.push_back(std::move(task));
    g_worker_cv.notify_one();
}

bool StopDaemon() {
    // 0. 第一时间置退出标志、唤醒所有等待并强行关闭活动 WinHTTP 句柄，确保退出与关机不阻塞
    detail::SignalShutdownFlag();
    bool was_running = g_daemon_running.exchange(false);
    if (g_wake_event) SetEvent(g_wake_event);

    bool all_clean = true;
    auto join_with_timeout = [&](std::thread& th, DWORD timeout_ms, const char* name) {
        if (!th.joinable()) return;
        HANDLE h = static_cast<HANDLE>(th.native_handle());
        if (h && WaitForSingleObject(h, timeout_ms) == WAIT_TIMEOUT) {
            WriteLog(std::string("退出等待线程超时，保留内核事件交由系统进程退出统一回收: ") + name, "WARN");
            all_clean = false;
            th.detach();
            return;
        }
        th.join();
    };

    // 1. 停止受控 UI 后台队列并限时等待完成
    {
        std::lock_guard<std::mutex> lk(g_worker_mutex);
        g_worker_running = false;
        g_worker_queue.clear();
    }
    g_worker_cv.notify_all();
    join_with_timeout(g_worker_thread, 1500, "UiWorker");

    // 2. 限时等待守护线程退出
    if (was_running) {
        join_with_timeout(g_daemon_thread, 1500, "DaemonThread");
    }

    // 仅在全部线程干净退出时才关闭全局事件句柄；若有超时 detach 线程，绝不提前 CloseHandle 避免句柄悬空/UAF
    if (all_clean) {
        if (g_wake_event) {
            CloseHandle(g_wake_event);
            g_wake_event = nullptr;
        }
        if (g_shutdown_event) {
            CloseHandle(g_shutdown_event);
            g_shutdown_event = nullptr;
        }
    }
    return all_clean;
}

RuntimeSnapshot GetCurrentSnapshot() {
    std::lock_guard<std::mutex> lk(g_daemon_mutex);
    return g_snapshot;
}

std::string BuildUiStateJson(const Config& cfg, const RuntimeSnapshot& snap, bool dark_mode) {
    const char* st_key = "offline";
    if (snap.state == ConnState::Online) st_key = "online";
    else if (snap.state == ConnState::Reconnecting) st_key = "reconnecting";

    std::ostringstream oss;
    oss << "{"
        << "\"type\":\"state\","
        << "\"version\":\"" BISTULINK_VERSION_STR "\","
        << "\"darkMode\":" << (dark_mode ? "true" : "false") << ","
        << "\"status\":\"" << st_key << "\","
        << "\"statusText\":\"" << JsonEscape(snap.state_text.empty() ? "检测中" : snap.state_text) << "\","
        << "\"lastAction\":\"" << JsonEscape(snap.last_action) << "\","
        << "\"authPaused\":" << (snap.auth_paused ? "true" : "false") << ","
        << "\"authPauseReason\":\"" << JsonEscape(snap.auth_pause_reason) << "\","
        << "\"untrustedPortalHost\":\"" << JsonEscape(snap.untrusted_portal_host) << "\","
        << "\"untrustedPortalUrl\":\"" << JsonEscape(snap.untrusted_portal_url) << "\","
        << "\"net\":{"
        << "\"hasValidIp\":" << (snap.net.has_valid_ip ? "true" : "false") << ","
        << "\"isWifi\":" << (snap.net.is_wifi ? "true" : "false") << ","
        << "\"adapterName\":\"" << JsonEscape(snap.net.adapter_name) << "\","
        << "\"adapterDesc\":\"" << JsonEscape(snap.net.adapter_desc) << "\","
        << "\"ssid\":\"" << JsonEscape(snap.net.ssid) << "\","
        << "\"ip\":\"" << JsonEscape(snap.net.ip) << "\","
        << "\"mac\":\"" << JsonEscape(MaskMac(snap.net.mac)) << "\""
        << "},"
        << "\"config\":{"
        << "\"preset\":\"" << JsonEscape(cfg.preset) << "\","
        << "\"username\":\"" << JsonEscape(cfg.username) << "\","
        << "\"hasPassword\":" << (!cfg.password.empty() ? "true" : "false") << ","
        << "\"service\":\"" << JsonEscape(cfg.service) << "\","
        << "\"suffix\":\"" << JsonEscape(cfg.suffix) << "\","
        << "\"portalUrl\":\"" << JsonEscape(cfg.portal_url) << "\","
        << "\"port\":" << cfg.port << ","
        << "\"portFallback\":" << cfg.port_fallback << ","
        << "\"autoReconnect\":" << (cfg.auto_reconnect ? "true" : "false") << ","
        << "\"autoStart\":" << (IsAutoStartEnabled() ? "true" : "false") << ","
        << "\"trustedPortalHosts\":[";
    for (size_t i = 0; i < cfg.trusted_portal_hosts.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << JsonEscape(cfg.trusted_portal_hosts[i]) << "\"";
    }
    oss << "]"
        << "},"
        << "\"logs\":[";
    auto logs = ReadRecentLogs(8);
    for (size_t i = 0; i < logs.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << JsonEscape(logs[i]) << "\"";
    }
    oss << "]}";
    return oss.str();
}

} // namespace bistulink
