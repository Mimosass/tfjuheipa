# 剩余工作（明确清单，不含猜测）

本文件只记录**尚未完成**的部分，以及为什么不能靠读代码收敛。其余模块的现状见 `README.md`。

## 1. 开发者镜像的签名与挂载

已实现（`Sources/RSD/Image/`）：

- 固定清单 `27A5228h` / revision `e2aaeac8`，board:chip 支持表
- 在线下载、真实字节进度、长度 + SHA-384 双重校验、原子落盘、残留清理
  - 两枚摘要已对真实文件核对：`Image.dmg` 15,733,248 字节 / `Image.dmg.trustcache` 1,895 字节
- TSS 请求体构造（字段集合、顺序、`Ap,*` 透传）与响应判定/票据提取
- `mobile_image_mounter` 的 4 字节大端长度 + XML plist 帧编解码

未实现（需要设备）：

| 步骤 | 依赖 | 为什么不能离线收敛 |
| --- | --- | --- |
| `QueryPersonalizationIdentifiers` | 通过 RSD 会话开 `com.apple.mobile.mobile_image_mounter.shim.remote` 并收发 plist | 需要「RSD 会话内 plist 帧」的确切封装（源项目用 Scripting 的 `session.openService`，其线格式未在源码中体现） |
| `QueryNonce` | 同上 | 同上 |
| 向 `gs.apple.com/TSS` 提交 | 上两步拿到的 BoardId/ChipID/ECID/Nonce | 真实签名结果由 Apple 决定，无法造假 |
| `RSDCheckin` / `StartService` / `ReceiveBytes` / `MountImage` | 服务端口的原始连接（是否需要 TLS、是否开启 `EnableServiceSSL`） | 取决于设备实际返回，只能连上才知道 |

**下一步需要的一次观测**：安装 IPA → 中转页点「开始」→ 把自检卡片贴出来。
如果停在「开发者服务：未发布」，再看日志里镜像那一段的实际错误。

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