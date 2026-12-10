# TestFlight Relay（原生 iOS 版）

把 Scripting 项目 **TestFlight魔法攻击** 移植为原生 SwiftUI App，界面严格使用 **iOS 27 SDK** 的 Liquid Glass。

- 源项目：`https://github.com/ScriptingApp/Community-Scripts` 中的 `TestFlight魔法攻击.scripting`
- 工具链：Xcode 27.2（27B52）/ iOS 27.2 SDK / Swift 6.4
- 产物：**未签名 IPA**，侧载后用 SideStore / AltStore 自签安装

## 为什么需要 Issue/PR 之外的说明

这个 App 的核心不是界面，而是它做的三件事：

1. 通过本机 RSD（Remote Service Discovery）**无码配对**设备；
2. 用 pair-verify 协商出的共享密钥作 **TLS-PSK** 打开 RSD 隧道；
3. 经 `com.apple.coredevice.appservice` 以 `-ServerRoot <中转地址>` **重启 TestFlight**。

这三步在原项目里依赖 Scripting Pro 的 `VPN.localDevVPN.openRSDTunnel` 私有 API。本仓库的移植目标是把它们全部改写成原生实现（Swift 重写 TLV8 / OPACK / SRP / X25519 / ChaCha20 / HTTP/2 / XPC / TLS 1.3 PSK），因此是一个分阶段推进的过程，每个阶段都必须 `xcodebuild` 通过并产出可核验的 IPA。

## 当前阶段

| 模块 | 状态 |
| --- | --- |
| Liquid Glass 设计系统（容器/卡片/胶囊/底栏融合/环境背景） | ✅ 已实现 |
| 工作台外壳（顶栏、浮空底栏、iPad 侧栏、760pt 布局分流） | ✅ 已实现 |
| 中转页（地址校验、回环探测、配对与启动入口、运行日志） | ✅ 已实现 |
| 账号页（列表、卡片展开、搜索、刷新、删除确认、批量选择模型） | ✅ 已实现 |
| 中转控制 API（`/api/v1/control/initialize`、`/control/reset`） | ✅ 已实现 |
| 账号 API（`/api/v1/store-accounts` 及 import/refresh 轮询/delete） | ✅ 已实现 |
| 账号响应校验（DSID 精度、计数一致性） | ✅ 已实现 |
| WASM 登录资源（`sap.wasm` 等）打包进 App | ✅ 已打包 |
| WASM 登录运行时（WKWebView + 自定义 scheme 服务） | 🚧 进行中 |
| RSD 配对 / 隧道 / TLS-PSK / 开发者镜像 / 启动 | 🚧 进行中 |

未接通的部分**不会伪造成功**：UI 会如实抛出「尚未接通」并写入运行日志。

## 构建

本地（只编译，不需要模拟器）：

```bash
brew install xcodegen
./scripts/build-ipa.sh Release
```

产物：`dist/TFRelay.ipa` 与 `dist/TFRelay.ipa.sha256`。

云端（本仓库默认路径）：`.github/workflows/build.yml`，运行在 GitHub 托管的 `xcode-27` runner（macOS 27 + Xcode 27.2），每次推送 `main` 都会构建并把 IPA 作为 artifact 上传。

## 核验

`scripts/build-ipa.sh` 在打包前会断言：

- `CFBundleIdentifier` / 版本 / `MinimumOSVersion` 正确；
- 主二进制存在且为 `arm64` Mach-O；
- `StoreLogin/sap.wasm` 与 `StoreLogin/unicorn_x86.js` 确实进包（防止「构建成功但资源没带上」）。

## 目录

```text
Sources/
├── App/            入口、根组件、工作台、顶栏、底栏与侧栏
├── Design/         Liquid Glass 设计系统（主题、玻璃表面、字体、动效、触感）
├── Domain/         地址与版本模型、账号模型与解码、中转 HTTP 客户端
├── Features/
│   ├── Relay/      中转页与页面状态
│   └── Accounts/   账号页、卡片、添加账号与登录状态
├── RSD/            配对记录、回环探测、协调器（协议实现逐步接入）
└── StoreLogin/     WASM 登录运行时（进行中）
Resources/
├── Info.plist      Bonjour 服务声明与本地网络用途说明
├── StoreLogin/     sap.wasm / unicorn_x86.js / wasm_exec.js / 桥接脚本
└── StartupWeb/     启动动画资源
```