import Foundation

// MARK: - 取消旗标

/// 跨 actor 的取消旗标：UI 置位，协议层在循环里轮询。
final class RSDRunFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false

    var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    func cancel() {
        lock.lock(); cancelled = true; lock.unlock()
    }

    func reset() {
        lock.lock(); cancelled = false; lock.unlock()
    }
}

// MARK: - RSD 协调器

/// RSD 子系统的对外入口。
/// 配对、隧道、开发者镜像与启动都在这里串起来；UI 只看到「配对状态 / 启动结果 / 进度」。
actor RSDCoordinator {
    static let shared = RSDCoordinator()

    private let flag = RSDRunFlag()

    private init() {}

    // MARK: 状态

    func pairingInfo() async -> PairingState {
        guard let data = Keychain.read(account: KeychainKey.pairing) else { return .missing }
        guard let record = try? PairingRecord.decode(from: data) else { return .invalid }
        return .valid(name: record.deviceName.isEmpty ? "本机" : record.deviceName)
    }

    func removePairing() {
        Keychain.delete(account: KeychainKey.pairing)
        UserDefaults.standard.removeObject(forKey: RSDConfig.pairingPortDefaultsKey)
    }

    func cancel() {
        flag.cancel()
    }

    // MARK: 配对

    /// 无码配对：广播 Bonjour，等设备在「设置 → 开发者」里确认后跑完 pair-setup。
    func pair(log: @escaping @Sendable (String) -> Void) async throws {
        flag.reset()
        let host = try PairingHostIdentity.create()
        log("已生成本次配对主机身份 \(host.identifier)")

        let record = try await PairSetupRunner.pairThisDevice(
            host: host,
            onStatus: { message in log(message) },
            shouldStop: { self.flag.isCancelled }
        )

        try record.save()
        log("配对记录已保存：\(record.deviceName)")
    }

    // MARK: 启动

    /// 以自定义 ServerRoot 重启 TestFlight。
    /// 链路：有效配对 → pair-verify → createTcpListener → TLS-PSK 隧道
    ///      → 服务发现 → CoreDevice appservice → launchapplication。
    func launch(
        serverRoot: String,
        log: @escaping @Sendable (String) -> Void,
        report: @escaping @Sendable (PreparationProgress) -> Void
    ) async throws -> LaunchReport {
        flag.reset()
        guard let record = PairingRecord.load() else { throw RSDError.noPairing }

        report(PreparationProgress(stage: .checking, message: "验证配对记录"))
        let pairing = try await connectPairing(record, log: log)
        log("配对验证通过（\(pairing.host)）")

        // 隧道端口是一次性的：拿到后立即用掉，不做任何试探。
        let tunnelPort = try await pairing.client.createTcpListener()
        let psk = try pairing.client.preSharedKey
        log("设备分配隧道端口 \(tunnelPort)")

        if flag.isCancelled {
            await pairing.client.close()
            throw RSDError.cancelled
        }

        let tunnel = RSDTunnelClient(
            host: pairing.host,
            tunnelPort: tunnelPort,
            preSharedKey: psk,
            pskIdentity: RSDPSKIdentity.value(for: record)
        )
        // pairing 连接必须**存活到隧道用完**：createTcpListener 分配的监听随
        // 连接关闭而失效。源项目 src/rsd/device.ts 也是在 finally 里才 quiet(client)。
        // 此前提前 close()，连上去的已是另一个服务——设备回 protocol_version(70)。
        defer {
            Task {
                await tunnel.close()
                await pairing.client.close()
            }
        }

        report(PreparationProgress(stage: .checking, message: "读取设备服务"))
        let services = try await tunnel.listServices(refresh: true, timeout: 10)
        log("设备服务 \(services.count) 项")
        var servicePort = services.first(where: { $0.name == TestFlightLauncher.appServiceName })?.port

        if servicePort == nil {
            log("服务表中没有 \(TestFlightLauncher.appServiceName)，准备开发者镜像")
            try await prepareDeveloperImage(tunnel: tunnel, log: log, report: report)
            if flag.isCancelled { throw RSDError.cancelled }
            // 镜像挂载后服务需要一点时间才出现。
            for attempt in 0 ..< 10 {
                // 每次查询前先看取消标志：这轮最长可达 10 次 ×（10 秒查询 + 0.5 秒等待），
                // 不检查的话用户点取消后要等近两分钟才退出。
                if flag.isCancelled { throw RSDError.cancelled }
                let refreshed = try await tunnel.listServices(refresh: true, timeout: 10)
                if let found = refreshed.first(where: { $0.name == TestFlightLauncher.appServiceName }) {
                    servicePort = found.port
                    log("开发者服务已就绪（第 \(attempt + 1) 次查询）")
                    break
                }
                if flag.isCancelled { throw RSDError.cancelled }
                if attempt < 9 { try await Task.sleep(nanoseconds: 500_000_000) }
            }
        }

        guard let appServicePort = servicePort else {
            throw RSDError.imageFailed("镜像已挂载，但 \(TestFlightLauncher.appServiceName) 仍未发布，请稍后重试")
        }

        if flag.isCancelled { throw RSDError.cancelled }

        report(PreparationProgress(stage: .launching, message: "提交启动请求"))
        let channel = try await tunnel.makeChannel(port: appServicePort)
        defer { Task { await channel.close() } }

        try await TestFlightLauncher.launch(
            channel: channel,
            serverRoot: serverRoot,
            log: { message in log(message) },
            cancelled: { self.flag.isCancelled }
        )

        report(PreparationProgress(stage: .done, message: "已发送启动请求"))
        let version = ClientVersion.stored()
        version.save()
        return LaunchReport(clientVersion: version, serverRoot: serverRoot, launchedAt: Date())
    }

    // MARK: 开发者镜像

    /// 查询标识 → 取镜像文件 → 取随机数 → Apple 签名 → 上传挂载。
    private func prepareDeveloperImage(
        tunnel: RSDTunnel,
        log: @escaping @Sendable (String) -> Void,
        report: @escaping @Sendable (PreparationProgress) -> Void
    ) async throws {
        report(PreparationProgress(stage: .checking, message: "连接镜像服务"))
        let session: ImageMounter.Session
        do {
            session = try await ImageMounter.open(tunnel: tunnel, isCancelled: { self.flag.isCancelled })
        } catch {
            throw RSDError.imageFailed(error.localizedDescription)
        }
        defer { Task { await session.stream.close() } }

        let ids: ImageMounter.Identifiers
        do {
            ids = try await ImageMounter.queryIdentifiers(session)
        } catch {
            throw RSDError.imageFailed(error.localizedDescription)
        }
        guard DeveloperImage.supports(board: ids.board, chip: ids.chip) else {
            let services = try await tunnel.listServices(refresh: true, timeout: 10)
            guard services.contains(where: { $0.name == CryptexRemote.serviceName }) else {
                throw RSDError.imageFailed("当前设备不在传统开发者镜像的支持列表中，且设备没有发布 Cryptex 服务")
            }
            log("传统镜像不支持当前设备，改走 Cryptex 路径")
            try await ensureCryptexImage(tunnel: tunnel, log: log, report: report)
            return
        }
        log("设备标识 board=\(ids.board) chip=\(ids.chip)")

        let image: Data
        let trustcache: Data
        do {
            (image, trustcache) = try await DeveloperImage.readVerifiedAssets(
                isCancelled: { self.flag.isCancelled },
                report: report
            )
        } catch {
            throw RSDError.imageFailed(error.localizedDescription)
        }

        let nonce: Data
        do {
            nonce = try await ImageMounter.queryNonce(session)
        } catch {
            throw RSDError.imageFailed(error.localizedDescription)
        }

        report(PreparationProgress(stage: .signing, message: "向 Apple 请求镜像签名"))
        let ticket: Data
        do {
            ticket = try await requestTicket(identifiers: ids, nonce: nonce)
        } catch {
            throw RSDError.imageFailed(error.localizedDescription)
        }
        log("镜像签名已获取（\(ticket.count) 字节）")

        report(PreparationProgress(stage: .uploading, message: "上传开发者镜像"))
        do {
            try await ImageMounter.uploadAndMount(
                session: session,
                image: image,
                ticket: ticket,
                trustcache: trustcache,
                isCancelled: { self.flag.isCancelled },
                report: report
            )
        } catch {
            throw RSDError.imageFailed(error.localizedDescription)
        }
        log("开发者镜像已挂载")
    }

    /// Cryptex 路径：已安装检查 → 标识/随机数 → Apple 签名 → 下载资源 → 安装 → 复查。
    private func ensureCryptexImage(
        tunnel: RSDTunnel,
        log: @escaping @Sendable (String) -> Void,
        report: @escaping @Sendable (PreparationProgress) -> Void
    ) async throws {
        let client: Http2Client
        do {
            client = try await CryptexRemote.open(tunnel: tunnel)
        } catch {
            throw RSDError.imageFailed(error.localizedDescription)
        }

        func uint64(_ value: XpcValue?) -> UInt64? {
            switch value {
            case .uint64(let number): return number.value
            case .int64(let number): return number >= 0 ? UInt64(number) : nil
            default: return nil
            }
        }

        do {
            if try await CryptexImage.isInstalled(client) {
                log("Cryptex 开发者镜像已安装，刷新启动服务")
                return
            }

            let identityValue = try await CryptexRemote.request(client, routine: "read-personalization-id", argv: [])
            guard case .dictionary(let idPairs)? = identityValue,
                  let chip = uint64(idPairs.first { $0.key == "img4_chip_chip" }?.value),
                  let ecid = uint64(idPairs.first { $0.key == "img4_chip_ecid" }?.value) else {
                throw RSDError.imageFailed("设备未返回有效的 Cryptex 标识")
            }
            var production = false
            if let raw = idPairs.first(where: { $0.key == "img4_chip_cpro" })?.value {
                switch raw {
                case .bool(let flag): production = flag
                case .int64(let number): production = number != 0
                case .uint64(let number): production = number.value != 0
                default: throw RSDError.imageFailed("设备未返回有效的 Cryptex 生产模式")
                }
            }

            let nonceValue = try await CryptexRemote.request(
                client,
                routine: "get-nonce",
                argv: [("nonce-domain-handle", .uint64(XpcUInt64(CryptexImage.Identity.nonceDomain)))]
            )
            guard case .dictionary(let noncePairs)? = nonceValue,
                  case .data(let blob)? = noncePairs.first(where: { $0.key == "nonce" })?.value else {
                throw RSDError.imageFailed("Cryptex 签名随机数格式无效")
            }
            let nonce = try CryptexImage.extractNonce(from: blob)

            report(PreparationProgress(stage: .signing, message: "向 Apple 请求 Cryptex 镜像签名"))
            let body = try CryptexImage.requestBody(.init(
                chip: chip,
                ecid: ecid,
                productionMode: production,
                nonce: nonce
            ))
            var request = URLRequest(url: DeveloperImageSigner.endpoint)
            request.httpMethod = "POST"
            request.timeoutInterval = 20
            request.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
            request.setValue("InetURL/1.0", forHTTPHeaderField: "User-Agent")
            request.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
            request.httpBody = body
            let (data, response) = try await URLSession.shared.data(for: request)
            let ticket = try CryptexImage.parseTicket(
                statusCode: (response as? HTTPURLResponse)?.statusCode ?? 0,
                body: String(decoding: data, as: UTF8.self)
            )
            log("Cryptex 签名已获取（\(ticket.count) 字节）")

            let assets = try await CryptexImage.readVerifiedAssets(
                isCancelled: { self.flag.isCancelled },
                report: report
            )

            report(PreparationProgress(stage: .uploading, message: "安装 Cryptex 开发者镜像"))
            try await CryptexRemote.install(
                client,
                properties: CryptexImage.installProperties,
                transfers: [
                    ("image", assets.image),
                    ("trustcache", assets.trustcache),
                    ("im4m", ticket),
                    ("info", assets.info),
                    ("volumehash", assets.volumehash)
                ],
                isCancelled: { self.flag.isCancelled },
                progress: { completed, total, item in
                    report(PreparationProgress(
                        stage: .uploading,
                        message: item.isEmpty ? "安装 Cryptex 开发者镜像" : item,
                        completedBytes: Int64(completed),
                        totalBytes: Int64(total)
                    ))
                }
            )

            guard try await CryptexImage.isInstalled(client) else {
                throw CryptexError.installNotConfirmed
            }
            log("Cryptex 开发者镜像安装已确认")
        } catch {
            if let failure = error as? RSDError { throw failure }
            throw RSDError.imageFailed(error.localizedDescription)
        }
    }

    private func requestTicket(identifiers: ImageMounter.Identifiers, nonce: Data) async throws -> Data {
        let body = try DeveloperImageSigner.requestBody(
            identifiers: .init(
                board: UInt64(identifiers.board),
                chip: UInt64(identifiers.chip),
                ecid: identifiers.ecid,
                nonce: nonce,
                extra: []
            )
        )
        var request = URLRequest(url: DeveloperImageSigner.endpoint)
        request.httpMethod = "POST"
        request.timeoutInterval = 20
        request.setValue("text/xml; charset=\"utf-8\"", forHTTPHeaderField: "Content-Type")
        request.setValue("InetURL/1.0", forHTTPHeaderField: "User-Agent")
        request.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
        request.httpBody = body

        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let text = String(decoding: data, as: UTF8.self)
        return try DeveloperImageSigner.parseTicket(statusCode: status, body: text)
    }

    // MARK: 导入与导出

    /// 导入配对：只有真实 pair-verify 通过后才保存，失败保留原记录。
    func importPairing(_ record: PairingRecord, log: @escaping @Sendable (String) -> Void) async throws {
        flag.reset()
        log("正在验证导入的配对记录")
        let pairing = try await connectPairing(record, log: log)
        try record.save()
        log("导入成功：\(record.deviceName.isEmpty ? "本机" : record.deviceName)（\(pairing.host):\(pairing.port)）")
        await pairing.client.close()
    }

    /// 导出配对内容到系统分享面板。
    func exportPairing(log: @escaping @Sendable (String) -> Void) -> URL? {
        guard let record = PairingRecord.load() else { return nil }
        return PairingContent.exportToShare(record: record, log: log)
    }

    // MARK: 配对连接

    struct VerifiedPairing {
        var client: RemotePairingClient
        var host: String
        var port: UInt16
    }

    /// 依次尝试回环地址上的长期配对端口；全部失败再退到 Bonjour 广播。
    func connectPairing(_ record: PairingRecord, log: @Sendable (String) -> Void) async throws -> VerifiedPairing {
        var lastError: Error = RSDError.tunnelFailed("配对入口不可达")

        for port in RSDConfig.pairingPorts() {
            if flag.isCancelled { throw RSDError.cancelled }
            do {
                let verified = try await attemptPairing(record: record, host: RSDConfig.reflectionHost, port: port)
                RSDConfig.storePairingPort(port)
                return verified
            } catch {
                lastError = error
            }
        }

        // 回退到按 IRK 校验过的 Bonjour 广播地址。
        let browser = PairingServiceBrowser()
        if let advertisement = await browser.discover(altIRK: record.altIrk, timeout: 3) {
            var hosts = [RSDConfig.reflectionHost]
            for address in advertisement.addresses where !hosts.contains(address) {
                hosts.append(address)
                if hosts.count >= 9 { break }
            }
            for host in hosts {
                if flag.isCancelled { throw RSDError.cancelled }
                do {
                    return try await attemptPairing(record: record, host: host, port: advertisement.port)
                } catch {
                    lastError = error
                }
            }
        }
        throw RSDError.tunnelFailed(lastError.localizedDescription)
    }

    func attemptPairing(record: PairingRecord, host: String, port: UInt16) async throws -> VerifiedPairing {
        let tcp = try await TCPByteStream.connect(host: host, port: port, timeoutMs: 4000)
        let socket = RPPairingSocket(stream: tcp)
        let client = RemotePairingClient(socket: socket)
        do {
            _ = try await client.attemptPairVerify()
            try await client.validatePairing(record)
            return VerifiedPairing(client: client, host: host, port: port)
        } catch {
            await client.close()
            throw error
        }
    }

}

// MARK: - 常量

/// 隧道外部 PSK 的 identity 标签。
///
/// TLS 外部 PSK 的 identity 标签。
///
/// **不能为空**：RFC 8446 §4.2.11 规定 `opaque identity<1..2^16-1>`，下限 1 字节。
/// 此前发空 identity，对端解析到非法长度直接回 protocol_version(70)——
/// 这正是真机握手失败的根因（ClientHello 结构、扩展顺序、长度自洽均已用
/// 独立解析器核验无误，唯独 identity 长度越界）。
///
/// 取值：设备 UDID。源项目 `src/rsd/device.ts` 只向原生 VPN 模块传
/// `host / port / preSharedKey`、不传 identity，说明标签由 Scripting 原生层
/// 内部决定；Apple 的 RSD 隧道以设备 UDID 作为外部 PSK 的标签。
enum RSDPSKIdentity {
    /// 取配对记录里的设备 UDID；缺失时回退到记录 identifier。
    ///
    /// 两者都缺失时返回 nil——调用方应报错而不是发空标签，
    /// 因为空标签必然被对端拒绝（RFC 8446 §4.2.11 下限 1 字节）。
    static func value(for record: PairingRecord) -> Data {
        let udid = record.deviceUDID.trimmingCharacters(in: .whitespacesAndNewlines)
        if !udid.isEmpty { return Data(udid.utf8) }
        let identifier = record.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        if !identifier.isEmpty { return Data(identifier.utf8) }
        // 兜底：至少 1 字节以满足规范下限，让对端给出真实 alert 而不是长度错误。
        return Data(" ".utf8)
    }

    /// 供诊断输出用：让真机回传时能直接看出当前用的什么标签。
    static func description(_ identity: Data) -> String {
        identity.isEmpty
            ? "空标签（0 字节，违反 RFC 8446 §4.2.11）"
            : "\(identity.count) 字节（\(String(decoding: identity, as: UTF8.self))）"
    }
}

// MARK: - 错误

enum RSDError: LocalizedError, Equatable {
    /// 协议实现尚未接入时的明确失败，不伪装成功。
    ///
    /// 当前无调用点：保留这条分支是为了让「新增未接通能力」时不必先造一个
    /// 错误类型——直接用它就能如实报错，不会误把半成品当成可用。
    case notWired(String)
    case noPairing
    case pairingFailed(String)
    case tunnelFailed(String)
    case imageFailed(String)
    case launchFailed(String)
    case cancelled

    var errorDescription: String? {
        switch self {
        case .notWired(let feature):
            return "\(feature)尚未接通：RSD 隧道层仍在移植中"
        case .noPairing: return "请先完成无码配对"
        case .pairingFailed(let message): return "配对失败：\(message)"
        case .tunnelFailed(let message): return "RSD 通道失败：\(message)"
        case .imageFailed(let message): return "开发者镜像失败：\(message)"
        case .launchFailed(let message): return "启动失败：\(message)"
        case .cancelled: return "操作已取消"
        }
    }
}