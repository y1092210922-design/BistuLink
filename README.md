# BistuLink（信科连）

<p align="center">
  <strong>极简、零打扰的 Windows 校园网自动认证守护工具</strong><br/>
  面向 <b>北京信息科技大学（BISTU）</b> 全体同学，并原生兼容同类 <b>Dr.COM ePortal 4.0</b> 高校校园网
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-171717?style=flat-square" />
  <img alt="Size" src="https://img.shields.io/badge/Single%20EXE-~474%20KB-171717?style=flat-square" />
  <img alt="RAM" src="https://img.shields.io/badge/Idle%20RAM-~3%20MB-0E6F3D?style=flat-square" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-555555?style=flat-square" />
</p>

<p align="center">
  <a href="https://github.com/y1092210922-design/BistuLink/releases/latest"><b>立即下载绿色单文件版 BistuLink.exe (v1.0.1)</b></a>
</p>

<p align="center">
  <img src="docs/preview.png" alt="BistuLink 界面与系统托盘预览" width="820" />
</p>

---

## 为什么做 BistuLink？

市面上不少校园网小工具要么是用 Electron/Python 打包出几十上百 MB、后台吃掉几百 MB 内存，要么一开系统代理就探测失效、或者只靠纯 HTTP 检测被校园网劫持骗成“假在线”。

**BistuLink** 把后台引擎写成了纯原生 Win32 C++，把设置页做成了按需加载的极简黑白几何界面（Geist Monochrome，零渐变）：

- **单文件绿色版（~474 KB）**：只有一个 `BistuLink.exe`，静态零运行库依赖，双击即用，不写垃圾文件到桌面。
- **极致低内存（后台 ~3 MB）**：平时仅由原生 C++ 托盘守护（私有内存 **~3 MB**、WebView2 子进程 **0 个**、空闲 CPU **0%**）；仅在打开设置窗口时按需拉起系统自带 WebView2，**关窗即销毁释放全部网页内核进程**。
- **严格 HTTPS 校验，根治“假在线”**：外网探针采用直连 HTTPS（默认 `HEAD https://www.qq.com/` + 备用 `HEAD https://www.baidu.com/`）并执行 WinHTTP 默认严格 TLS 证书校验，校园网网关劫持证书（`ERR_CERT_COMMON_NAME_INVALID`）会被瞬间识破并触发重新认证，不再被纯 HTTP 204 白名单或缓存“注销页”欺骗。
- **内核级切网秒连**：直接订阅 Windows 内核网络事件（`NotifyRouteChange2` / `NotifyIpInterfaceChange` / `NotifyUnicastIpAddressChange`）+ `GetBestInterface` 锁定真实物理出口。拔插网线、断开/重连 Wi-Fi、双网卡切换或被网关静默踢下线时自动重新认证；手动断网且无可用物理网卡时安静待命，不抢手动关闭的 Wi-Fi 开关。
- **彻底绕过系统代理**：所有探测与门户请求强制走 `WINHTTP_ACCESS_TYPE_NO_PROXY`，同时开启 FlClash / Clash / v2rayN 等系统代理完全互不干扰。
- **隐私安全 & 零管理员弹窗**：
  - 配置文件与日志统一保存在 `%AppData%\BistuLink\`；
  - 密码调用 Windows 原生 **DPAPI（`CryptProtectData`）** 绑定当前本机用户加密存储，磁盘零明文；
  - 开机自启写入当前用户 `HKCU\...\Run`，全程无需管理员权限（无 UAC 弹窗）；
  - 内置「一键导出脱敏诊断」，自动打码学号、不含密码并复制到剪贴板，方便反馈排障。

---

## 快速上手

1. 前往 [Releases 页面](https://github.com/y1092210922-design/BistuLink/releases/latest) 下载最新的 `BistuLink.exe`（可放到任意常用文件夹，如 `D:\Tools\BistuLink.exe`）。
2. 双击运行，输入 **学号**、**校园网密码**，选择运营商（北信科默认 **「校园用户」**）。
3. 建议开启 **「开机自动启动」** 与 **「断/连 Wi-Fi 或以太网无法上网时自动连接」**。
4. 点击 **保存并连接**；关闭窗口后程序会自动缩入右下角系统托盘静默守护。

### 其他 Dr.COM 高校同学怎么用？

点开界面里的 **「其他 Dr.COM 高校预设与高级配置」**：
- 选择通用预设或填入本校认证门户地址（如 `http://10.x.x.x/`）；
- 点击 **「自动探测门户」** 自动识别端口（如 `801` / `80`）与协议类型，如有特殊运营商后缀填入「自定义账号后缀」后保存即可。

> **关于 Windows Defender / 杀毒软件提示**：因为个人开源程序没有购买商业代码签名证书，部分系统首次运行时可能弹出 SmartScreen「Windows 已保护你的电脑」提示。点击 **「更多信息」→「仍要运行」** 即可；你也可以核对 Release 页面的 `SHA-256`，或直接从本仓库源码一键自行编译。

---

## 托盘交互速览

- **左键单击 / 双击图标**：唤起设置与实时状态窗口
- **图标状态色**：🟢 绿 = HTTPS 直连在线 · 🟡 黄 = 检测 / 自动重连中 · 🔴 红 = 未连接或需关注
- **右键菜单**：查看当前状态与出口 IP · 立即检测/连接 · 强制重新认证 · 开机自启开关 · 一键导出脱敏诊断 · 打开数据目录 · 退出

---

## 从源码编译

前置要求：Windows 10/11 x64、Visual Studio Build Tools（勾选 **使用 C++ 的桌面开发**）、Python 3（用于拉取官方 WebView2 静态 SDK）。

```powershell
# 1. 拉取微软官方 WebView2 静态 C++ SDK 到 vendor/webview2/
python scripts/fetch_webview2_sdk.py

# 2. 一键编译单文件 dist\BistuLink.exe
.\build.bat
```

编译产物位于 `dist\BistuLink.exe`。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。欢迎北信科及各高校同学提 Issue / PR 适配更多校园网门户。
