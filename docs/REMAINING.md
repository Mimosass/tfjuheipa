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

1. 镜像服务连接用**普通 TCP**。查证 `src/rsd/developerImage/upload.ts`：
   **源项目同样不提供 TLS**，它把 `EnableServiceSSL` 视为「握手不匹配」直接抛错。
   所以设备要求 TLS 时这条通道走不通，是已知且符合源实现的行为，不是移植缺陷。
   本实现同样明确报错而不是继续。握手序列已逐项核对与源实现一致。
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
| 隧道外部 PSK 的 identity | `RSDPSKIdentity.value`（当前空标签） | `unknown_psk_identity(115)` → identity 不对；`decrypt_error(51)` → PSK/binder；`handshake_failure(40)` → 套件/扩展。**依据**：源项目 `device.ts` 只传 `host/port/preSharedKey`，不传 identity，该标签由 Scripting 原生层决定。自检在 `tls` 层失败时会带上当前 identity 取值。 |
| 服务发现请求 | `RSDTunnelClient.discoveryRequest`（`GET /` + HPACK 静态索引） | 设备返回 GOAWAY/RST 或超时 |
| TLS 套件协商 | `TLSPSK` 默认只走 `0x1301` | 服务端 alert 40 |

## 3. 账号导入的端到端

登录链结构完整（AMD → SAP 签名 → `/native` → SP 设备验证 → CK/kbSync）。

**加载方式已与源实现对齐**：`src/accounts/login/runtime.ts` 用的是
`http://127.0.0.1:<port>/`。`import('/bridge.mjs')` 的动态模块加载、Web Worker
与 WebAssembly 都要求安全上下文，而自定义 scheme 是否被 WKWebView 认可在 iOS 27 上
没有文档保证。本实现因此改用 `LoginLoopbackServer`（只监听 127.0.0.1 随机端口）。

已验证（`./scripts/verify-loopback.sh`，macOS 真实 Network 栈，17 项全过）：
资源 MIME、缓存头、404、非 GET 拒绝、目录穿越、3 MB 响应不截断。

**仍需真机确认**：

1. `WKWebView` 是否把 `127.0.0.1` 当作安全上下文（从而允许 WASM 与 Worker）
2. iOS 上 Network 栈的实际收发行为（单元测试里套接字用例在模拟器上不稳定，已移出）

若失败，先看自检/日志里登录运行时的错误：`LoginRuntimeError` 会区分
「资源缺失」「加载失败」「脚本失败」「本地服务启动失败」四类。

## 4. 测试覆盖边界（防误判）

单元测试覆盖的是**确定性逻辑**，不是全部代码。以下模块没有测试，且原因各不相同：

**UI 视图**（13 个）：需要真机截图才能判断对比度、动态字体与布局；
代码层面的断言只能防 API 语义退化（见 `LiquidGlassDesignTests`），不能验证视觉效果。

**需设备或网络的模块**（8 个）：`RSDTunnelClient`、`ImageMounter`、`DeveloperImageStore`、
`Diagnostics`、`RSDCoordinator`、`StoreLoginCoordinator`、`WebLoginRuntime`、`StoreLoginEngine`。
它们的正确性取决于设备响应，不是本地计算。

**为什么这很重要**：384 个用例全过**不等于** App 在设备上可用。
测试防的是回归，不能替代首次真机验证。
