# WocowPrivacyEnvs

面向 **Windows 11** 的桌面级系统环境隐私与地理防泄露控制台。配合代理/VPN 使用，专门用于阻断**运行在本地的可执行程序（EXE / Electron / CLI / 浏览器）**从操作系统、无线硬件或网络层探测到机器的真实地理位置。

---

## 核心功能

### 1. 多地区预设一键切换
- 内置 **9 个常用地区预设**：美西洛杉矶、美东纽约、新加坡、日本东京、英国伦敦、德国法兰克福、韩国首尔、中国香港、中国台湾。
- 支持自定义新增、编辑、复制、删除及 JSON 导入导出，并支持通过系统托盘快速切换或还原。

### 2. 六大系统级地理防泄露模块
- **定位与无线扫描拦截（分级模式）**
  - **兼容安全档（默认）**：停用定位及传感器服务（`lfsvc`、`SensrSvc`、`SensorService`、`MapsBroker`），通过 Win11 `CapabilityAccessManager` 拒绝 `location` 与 `wifiData` 权限（拦截周边 Wi-Fi BSSID 读取），关闭 Wi-Fi 后台自动扫描（`autoconfig=no`），覆写系统默认定位经纬度，停用蓝牙服务（`bthserv`）。
  - **极严隔离档**：在兼容安全档基础上直接停用物理 Wi-Fi 与蓝牙硬件适配器（启用前请确保具备有线网络及有线键鼠）。
- **时间与区域标识**：切换 Windows 系统时区、关闭自动时区（`tzautoupdate`）、调用 Win32 `SetUserGeoID` 切换国家/地区代码、同步区域格式（日期/数字/货币）与 NTP 时间服务器。
- **语言、输入法与代码页（分层控制）**
  - 默认即时联动修改首选应用语言列表（保留中文输入法与 Windows 显示语言）。
  - 提供独立高级风险开关：**系统非 Unicode 代码页切 UTF-8 / EN-US**（`GetACP()`，需重启生效）与**临时隐藏中文输入法**。
- **物理网卡防泄露（自动保护虚拟网卡）**
  - 自动识别并保护 TUN / TAP / WireGuard / Wintun / Sing-box / Mihomo / Clash / OpenVPN / Tailscale / WSL / Hyper-V 等虚拟网卡，仅对物理网卡执行：禁用 IPv6 绑定、替换运营商/本地路由器 DNS 为公共干净 DNS、关闭 LLMNR / NetBIOS over TCP/IP / mDNS，以及可选的指定物理网卡 MAC 随机化。
- **Windows 遥测与云同步加固**：关闭 `DiagTrack` / `dmwappushservice`、广告 ID、位置历史记录、剪贴板云同步与在线语音识别。
- **双模式泄露风险审计**
  - **本地程序视角自检（100% 离线）**：通过内联 Win32 API 实测当前可见 Wi-Fi BSSID 数量（`WlanGetNetworkBssList`）、`GetACP()` 代码页、时区、GeoID、物理网卡公网 IPv6 与国内 DNS、服务及防火墙状态，输出 0–100 风险评分与逐项一键修复。
  - **出口 IP & DNS 一致性检测（仅手动触发）**：绝不后台静默外联，支持系统代理、直连或自定义 HTTP/SOCKS5 代理（凭据自动脱敏），比对出口归属地/时区与本机配置，支持**按当前出口 IP 一键对齐**。

### 3. 防火墙「双开关」防直连体系
针对「**强制指定应用只能走本地代理、严禁通过物理网卡直连外网**」的场景，防火墙页提供两个独立开关（可单独开启，也可叠加）：

| 开关 | 规则组 | 作用与原理 |
| --- | --- | --- |
| **开关 1 · 全局出站护盾** | `WocowPrivacyEnvs_Shield` | 将 Windows 防火墙默认出站策略设为 `Block`，仅放行本机回环（`127.0.0.1` / `::1` 由 WFP 原生豁免）、**代理内核白名单**（如 `xray.exe`、`sing-box.exe`、`mihomo.exe`）及可选虚拟网卡/局域网。内置 **15 秒防断网确认自动回滚**。 |
| **开关 2 · 强制走代理 / 禁止直连** | `WocowPrivacyEnvs_ForceProxy` | 为选定应用（如 `chrome.exe`、`agy.exe`、`codex.exe`、`claude.exe`）下发高优先级**显式出站阻止（`Action=Block`）**规则，压过系统已有放行规则，彻底禁止它们走物理网卡直连；同时**不影响它们连接 `127.0.0.1` 本地代理端口**。 |

- **按程序名一键扫描导入**：两组名单均支持从运行中进程、`PATH`、注册表 `App Paths` 与常见目录自动定位真实路径并分类提示（不会自动改动默认名单，且两组名单严格互斥防误操作）。
- **最佳实践（纯本地代理端口模式，如 `v2rayN + xray`）**：
  - 上方「代理内核白名单」**只放行代理内核**（如 `xray.exe`；`v2rayN.exe` 仅在直连更新订阅/测速时才可能用到，默认无需放行）。
  - 下方「强制禁直连名单」添加需要锁死走代理的应用（如 `chrome.exe`、`agy.exe`、`codex.exe`、`claude.exe`）。
  - **CLI 环境变量提示**：命令行工具若不读 Windows 系统代理，开启禁直连后需确保已配置 `HTTP_PROXY` / `HTTPS_PROXY`（指向本地代理端口如 `http://127.0.0.1:10808`）；Node.js 24 原生 `fetch` 还需设置 `NODE_USE_ENV_PROXY=1`。本软件不修改你的系统环境变量。

---

## 安装、开发与单文件打包

### 环境要求
- Windows 11（64 位）
- Node.js 24+ 与 npm
- 系统自带 Windows PowerShell 5.1

### 安装依赖
```powershell
npm ci
```

若下载 Electron 二进制文件时需要走本机代理，先配置好代理环境变量并开启 `NODE_USE_ENV_PROXY=1`：

```powershell
$env:HTTP_PROXY = 'http://127.0.0.1:10808'
$env:HTTPS_PROXY = 'http://127.0.0.1:10808'
$env:NODE_USE_ENV_PROXY = '1'
npm ci
node node_modules/electron/install.js
```

### 常用命令

| 命令 | 说明 |
| --- | --- |
| `npm run dev` | 启动 Vite 开发服务器（端口 `5173`）并拉起 Electron 窗口 |
| `npm run typecheck` | 运行 TypeScript 严格类型检查 |
| `npm run build` | 编译主进程、预加载脚本与前端资源至 `dist-electron/` 与 `dist/` |
| `npm run pack` | 生成免安装目录版 `release/win-unpacked/` |
| `npm run dist` | 构建**单个独立便携可执行文件** `release/WocowPrivacyEnvs-<version>-x64.exe`（自动清理中间目录，自带管理员提权清单与 Wocow 盾牌图标） |

> 点击窗口右上角关闭按钮后程序会最小化驻留到系统托盘；如需完全退出，请右键托盘图标选择「退出 WocowPrivacyEnvs」。

---

## 权限、快照与防断网安全机制

- **权限管理**：普通权限下可运行离线自检与查看状态；修改系统配置、快照还原与防火墙操作需管理员权限。开发模式可通过顶部横幅一键「以管理员身份重启」，单文件打包版双击时自动请求管理员权限。
- **首次修改前自动备份原始快照**：在执行任何写入操作前，程序会先完整采集本机原始状态（时区、GeoID、区域格式、语言与输入法、系统代码页、相关服务与注册表键值、物理网卡 DNS/IPv6/NetBIOS/Wi-Fi 配置、蓝牙及防火墙默认策略）并持久化到 `%APPDATA%\WocowPrivacyEnvs\snapshot.json`。随时可在「快照与还原日志」一键完全还原。
- **15 秒防断网自动回滚**：开启「全局出站护盾」后主进程启动 15 秒倒计时，超时未确认或退出应用均会自动撤销护盾规则并恢复默认出站允许。
- **独立紧急恢复脚本**：可在防火墙页将 `emergency-recover.bat` 与 `emergency-recover.ps1` 一键导出到桌面（两者需保持在同一目录）。极端断网情况下右键以管理员身份运行 `emergency-recover.bat`，即可立即清除 `WocowPrivacyEnvs_Shield` 和 `WocowPrivacyEnvs_ForceProxy` 全部规则、恢复默认出站允许，并按提示重新启用被禁用的物理网卡。

---

## 目录结构

```text
├── electron/               # Electron 主进程、预加载脚本、托盘与核心业务服务
│   ├── main.ts
│   ├── preload.ts
│   ├── tray.ts
│   └── services/           # privacyEngine / psRunner / store / audit / exitIpChecker / validation
├── scripts/ps/             # Windows PowerShell 与内联 C# Win32 P/Invoke 桥接脚本
├── resources/              # 应用图标（icon.ico / icon.png）与独立紧急恢复脚本
├── src/                    # React + TypeScript + Tailwind 安全控制台界面
│   ├── shared/             # 共享类型契约、内置预设与 GeoID/时区映射表
│   ├── components/         # 通用组件、预设编辑、进程快选、一键扫描导入与 15 秒确认弹窗
│   └── pages/              # 总览 / 泄露自检审计 / 模块细项 / 防火墙护盾 / 快照与日志
└── tests/                  # 后端单元测试、托盘测试与真实 Electron 三模式冒烟测试
```

---

## 自动化测试

运行测试前请先关闭占用了 `5173` 端口的开发服务器。所有测试均在隔离临时目录运行，仅调用只读系统接口，**不会改动本机真实配置或用户数据**：

```powershell
npm run typecheck
npm run build
$env:WOCOW_TEST_AUDIT = '1'
node tests/backend.test.cjs
node tests/tray.test.cjs
node tests/electron-smoke.test.cjs
```
