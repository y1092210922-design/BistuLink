# BistuLink（信科连）

<p align="center">
  <strong>极简、零打扰的 Windows 校园网自动认证守护工具（v1.1.0）</strong><br/>
  面向 <b>北京信息科技大学（BISTU）</b> 全体同学，并兼容同类 <b>Dr.COM ePortal 4.0 / 经典 POST</b> 高校校园网
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/Version-v1.1.0-171717?style=flat-square" />
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-171717?style=flat-square" />
  <img alt="RAM" src="https://img.shields.io/badge/Idle%20RAM-~3%20MB-0E6F3D?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-555555?style=flat-square" />
</p>

<p align="center">
  <a href="https://github.com/y1092210922-design/BistuLink/releases/latest"><b>立即下载绿色单文件版 BistuLink.exe (v1.1.0)</b></a>
</p>

<p align="center">
  <img src="docs/preview.png" alt="BistuLink 界面与系统托盘预览" width="820" />
</p>

---

## 为什么做 BistuLink？

市面上不少校园网小工具要么是用 Electron/Python 打包出几十上百 MB、后台吃掉几百 MB 内存，要么在系统代理或 TUN 虚拟网卡环境下探测失效，或者在公共 Wi-Fi 下存在 302 跳转凭据泄露与无限错误重试锁号风险。

**BistuLink** 采用纯原生 Win32 C++17 模块化核心 + 按需加载的 Geist Monochrome 黑白几何界面（零渐变，支持 Win11 浅/深色自动跟随）：

- **单文件绿色版（575 KB，零外部运行库依赖）**：只有一个 `BistuLink.exe`，开启 `/guard:cf`（Control Flow Guard）、`/GS`、`/DYNAMICBASE`、`/HIGHENTROPYVA`、`/NXCOMPAT`、`/CETCOMPAT` 编译加固与嵌入式 Application Manifest，内置 `MiniDump` 崩溃转储。
- **极致低内存（后台 ~3 MB）**：平时仅由原生 C++ 托盘守护（私有内存 **~3 MB**、WebView2 子进程 **0 个**）；仅在打开设置窗口时按需拉起系统自带 WebView2，**关窗即销毁释放全部网页内核进程**。
- **全链路物理口直通，穿透系统代理与 TUN / Fake-IP**：
  - 通过 `GetAdaptersAddresses` 读取物理网卡真实 DHCP DNS，基于 `IP_UNICAST_IF(htonl(ifIndex))` + `bind(localIP)` 直发 RFC 1035 UDP DNS A 查询，突破 Clash / Mihomo / FlClash **TUN + Fake-IP (`198.18.x.x`)** 路由黑洞；
  - 纯 HTTP NCSI 22 字节探针（`msftconnecttest.com/connecttest.txt`）与 Dr.COM 认证请求走原生加固 Winsock2 HTTP/1.1（Total Deadline 超时管控 + `Content-Length`/Chunked 精准收尾 + 受控 302 跟随）；
  - 外网复核采用绑定物理口的原生 **Windows Schannel (SSPI) TLS 1.2/1.3 严格证书链与 SNI 校验**（默认 `https://www.aliyun.com/` + 备用 `https://www.baidu.com/`），彻底避开校园无线网腾讯系免流白名单，校园网 HTTPS MITM 劫持会被瞬间识破。
- **商业级安全防线（防钓鱼外泄 + 防爆破锁号）**：
  - **302 动态门户信任边界**：自动识别同根域门户（如配置 `lan.bistu.edu.cn` 自动兼容无线 `wlan.bistu.edu.cn`）并校验 Dr.COM 页面指纹；在咖啡厅、酒店或钓鱼热点捕获到陌生 302 跳转时**强制拦截、绝不后台静默发送学号密码**，仅在用户主动确认信任后加入白名单；
  - **确定性错误即时熔断**：识别“账号/密码错误”等确定性失败后立即暂停自动重试并提醒用户，普通连续失败亦严格受 `RetryMax` 上限熔断，杜绝后台无限重试导致校园网账号被锁定；
  - **本地凭据纵深防护**：密码采用 Windows **DPAPI + 应用 `OptionalEntropy`** 绑定当前本机用户加密存储（自动迁移并清空旧明文），内存使用析构自动 `SecureZeroMemory` 清零的 `SecureString` 容器；脱敏诊断自动掩码学号与 MAC 地址、不暴露密码长度。
- **内核事件驱动 + 低频保活巡检**：
  - 订阅 Windows 内核路由/接口/单播地址变更事件（`NotifyRouteChange2` / `NotifyIpInterfaceChange` / `NotifyUnicastIpAddressChange`）+ 监听 `WM_POWERBROADCAST` 休眠唤醒事件，切网或合盖唤醒秒级响应；
  - 在线每 30 秒低频巡检，离线先按 8 秒快探（充值恢复秒翻绿）再对离校/熄灯场景自动指数退避（8s → 15s → 30s → 60s → 120s），不抢手动关闭的 Wi-Fi 开关。
- **高适配性与贴心细节**：
  - 支持 Win11 浅/深色主题实时自适应、多屏异分 DPI（`GetDpiForMonitor` + `WM_DPICHANGED`）、表单 `Enter` 回车提交、手动「注销下线（Logout）」与隐藏托盘图标二次防失联确认；
  - 开机自启写入当前用户 `HKCU\...\Run`，全程免管理员权限（无 UAC 弹窗）。

---

## 快速上手

1. 前往 [Releases 页面](https://github.com/y1092210922-design/BistuLink/releases/latest) 下载最新的 `BistuLink.exe`（建议放到固定目录，如 `D:\Tools\BistuLink.exe`，避免移动导致开机自启路径失效）。
2. 双击运行，输入 **学号**、**校园网密码**，选择运营商（北信科默认 **「校园用户」**）。
3. 建议开启 **「开机自动启动」** 与 **「断/连 Wi-Fi 或以太网无法上网时自动连接」**。
4. 按 `Enter` 或点击 **保存并连接**；关闭窗口后程序会自动缩入右下角系统托盘静默守护。

### 其他 Dr.COM 高校兼容说明

点开界面里的 **「其他 Dr.COM 高校预设与高级配置」**：
- 支持 **Dr.COM ePortal 4.0（明文 GET 协议）** 与 **经典 Dr.COM Web POST 表单协议**，完整放行高校常见的 `100.64.0.0/10`（CGNAT）与 `10.0.0.0/24` 网段；
- 选择通用预设或填入本校认证门户地址（如 `http://10.0.0.1/`），点击 **「自动探测门户」** 自动识别端口与 Dr.COM 指纹；
- 暂不直接支持加密口令变体 Dr.COM、深澜（Srun）或锐捷私有协议，欢迎提 Issue / PR 扩展。

> **关于 Windows Defender / SmartScreen 提示**：因为个人开源程序尚未购买商业代码签名证书，部分系统首次运行时可能弹出 SmartScreen 警告。可核对 Release 页面公布的 `SHA-256`，或直接从本仓库源码一键自行编译。

---

## 托盘交互速览

- **左键单击 / 双击图标**：唤起设置与实时状态窗口
- **图标状态色**：🟢 绿 = 物理口直连在线 · 🟡 黄 = 检测 / 自动重连中 · 🔴 红 = 未连接 / 熔断暂停 / 拦截到陌生门户
- **右键菜单**：查看当前状态与出口 IP · 立即检测/连接 · 强制重新认证 · 注销校园网下线 · 开机自启开关 · 导出脱敏诊断 · 打开数据目录 · 隐藏托盘图标 · 退出

---

## 源码架构与构建测试

```text
src/
├── core.h             # 公开门面头文件与 SecureString 安全内存容器
├── internal.h         # 内部模块接口与同步原语
├── common.cpp         # UTF-8/GBK 编解码、完整 JSON(含 UTF-16 代理对)、DPAPI、日志
├── net_engine.cpp     # 物理网卡选路、物理口 UDP DNS、加固 HTTP/1.1、Schannel TLS、域名缓存
├── portal_drcom.cpp   # NCSI 302 信任边界、Dr.COM 指纹、认证与手动注销引擎
├── daemon.cpp         # 配置迁移与原子写入、内核事件守护、熔断退避、受控串行任务队列
├── webview_host.cpp   # WebView2 托管（shared_ptr/weak_ptr 防 UAF，关窗彻底销毁）
├── tray_app.cpp       # Win32 托盘宿主、深浅色跟随、多屏 DPI、休眠唤醒、MiniDump
├── bistulink.manifest # asInvoker / Win10-11 supportedOS / PerMonitorV2 / UTF-8
└── bistulink.rc       # 内嵌图标、UI 资源与版本信息
tests/
└── test_core.cpp      # 43 项核心单元测试（解析/防钓鱼/熔断/DNS/脱敏）
```

前置要求：Windows 10/11 x64、Visual Studio Build Tools（勾选 **使用 C++ 的桌面开发**）、Python 3（用于拉取微软官方 WebView2 静态 SDK）。

```powershell
# 1. 拉取微软官方 WebView2 静态 C++ SDK 到 vendor/webview2/
python scripts/fetch_webview2_sdk.py

# 2. 编译并运行 43 项 C++ 单元测试
.\run_tests.bat

# 3. 一键编译加固单文件 dist\BistuLink.exe
.\build.bat
```

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。欢迎北信科及各高校同学提 Issue / PR 共同完善。
