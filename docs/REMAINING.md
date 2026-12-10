# 剩余工作（明确清单，不含猜测）

本文件只记录**尚未完成**的部分，以及为什么不能靠读代码收敛。其余模块的现状见 `README.md`。

## 1. 开发者镜像：已实现，但未在设备上验证

已实现（`Sources/RSD/Image/`）：

- 固定清单 `27A5228h` / revision `e2aaeac8`，board:chip 支持表
- 在线下载、真实字节进度、长度 + SHA-384 双重校验、原子落盘、残留清理
  - 两枚摘要已对真实文件核对：`Image.dmg` 15,733,248 字节 / `Image.dmg.trustcache` 1,895 字节
- TSS 请求体构造与响应判定/票据提取
- `mobile_image_mounter` 的 4 字节大端长度 + XML 帧编解码
- 完整链路：`QueryPersonalizationIdentifiers` → 支持表校验 → 取镜像
  → `QueryNonce` → TSS 签名 → `RSDCheckin`/`StartService`/`ReceiveBytes`/`MountImage`
- 挂载后重新查询服务表（最多 10 次、间隔 500 ms）直到 `appservice` 出现

**风险点（需要真机确认）**：

1. 镜像服务连接按 `upload.ts` 的做法用**普通 TCP**。若设备在握手里返回
   `EnableServiceSSL=true`，本实现会明确报「镜像服务要求 TLS 通道」而不是继续。
2. `QueryPersonalizationIdentifiers` 的响应解析用正则取 `BoardId`/`ChipID`/`UniqueChipID`；
   如果设备把它们放在非 `<integer>` 类型里，会报「未返回有效标识」。
3. TSS 请求的 `Ap,*` 字段透传目前为空列表——若设备要求这些字段，签名会被拒；
   拒绝原因会原样显示在错误里。

## 1b. Cryptex 兼容路径

iOS 27+ 且传统镜像不支持某些设备时需要 cryptexd 路径。源实现有 4 个文件
（`cryptex*.ts`，约 210 行）。本仓库**未移植**，触发条件是「设备不在支持表内」，
此时会明确报「需要兼容镜像资源」。

## 2. 真机校准项

| 项 | 位置 | 判定方式 |
| --- | --- | --- |
| 隧道外部 PSK 的 identity | `RSDPSKIdentity.value`（当前空标签） | `unknown_psk_identity(115)` → identity 不对；`decrypt_error(51)` → PSK/binder；`handshake_failure(40)` → 套件/扩展 |
| 服务发现请求 | `RSDTunnelClient.discoveryRequest`（`GET /` + HPACK 静态索引） | 设备返回 GOAWAY/RST 或超时 |
| TLS 套件协商 | `TLSPSK` 默认只走 `0x1301` | 服务端 alert 40 |

## 3. 账号导入的端到端

登录链结构完整（AMD → SAP 签名 → `/native` → SP 设备验证 → CK/kbSync），
但 `sap.wasm` 在 `WKWebView` 里能否初始化、`bridge.mjs` 的模块导入与 Worker
能否在自定义 scheme 下工作，**只在真机上才能确认**。

若失败，先看自检/日志里登录运行时的错误：`LoginRuntimeError` 会区分
「资源缺失」「加载失败」「脚本失败」三类。