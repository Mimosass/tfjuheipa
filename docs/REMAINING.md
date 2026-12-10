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

已实现（`Sources/RSD/Image/CryptexImage.swift`）：独立清单（4 份资源，摘要/长度）、
身份常量（chip/productClass/type/subType/nonceDomain/version）、TSS 请求体构造、
票据判定（优先 `Cryptex1,Ticket`，回退 `ApImg4Ticket`）、nonce blob 的段提取。

已实现（`Sources/RSD/Image/CryptexRemote.swift`）：四个例程的请求形态、连接顺序、
5 条文件传输流（5,7,9,11,13）、`cferr`/`error` 判定与响应读取。

已接线：`DeveloperImage.readVerified` 泛化为按清单读取，Cryptex 用自己的 4 份资源清单与独立缓存目录；
`RSDCoordinator.ensureCryptexImage` 完成 已安装检查 → 标识/随机数 → 签名 → 下载 → 安装 → 复查，
并在「设备不在传统镜像支持表」且设备发布了 Cryptex 服务时自动改走该路径。

| 例程 | 请求 | 说明 |
| --- | --- | --- |
| `copy-installed` | `encodeXpcMessage(0x10101, 1, {routine, argv})`，stream 1 | 返回 `remote-cryptex-array`，检查 `com.apple.MobileAsset.DDI` |
| `read-personalization-id` | 同上 | 取 `img4_chip_chip` / `img4_chip_ecid` / `img4_chip_cpro` |
| `get-nonce` | `argv.nonce-domain-handle = UInt64(4)` | 返回 `nonce` blob |
| `install` | 同上 + 5 条文件传输流（stream 5,7,9,11,13） | 每流先 `0x100001` 头，再发文件字节，`finishStream` |

连接顺序（与源实现一致）：`sendSettings` → `sendWindowUpdate(1048576-65535, 0)` →
`openStream(1)` → `0x1` → `openStream(3)` → `0x201@1` → `0x400001@3` → `waitForSettings`。

安装参数：`auth=0, client-version=3, image-type-index=10, nonce-persistence=1, persistence=2`
加 `cryptex1-properties`（UseProductClass/MountedCryptex=false/SubType/NonceDomain/Version/PreauthVersion）；
文件顺序 `image, trustcache, im4m(ticket), info, volumehash`。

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