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
        await pairing.client.close()

        if flag.isCancelled { throw RSDError.cancelled }

        let tunnel = RSDTunnelClient(
            host: pairing.host,
            tunnelPort: tunnelPort,
            preSharedKey: psk,
            pskIdentity: RSDPSKIdentity.value
        )
        defer { Task { await tunnel.close() } }

        report(PreparationProgress(stage: .checking, message: "读取设备服务"))
        let services = try await tunnel.listServices(refresh: true, timeout: 10)
        log("设备服务 \(services.count) 项")
        guard let appService = services.first(where: { $0.name == TestFlightLauncher.appServiceName }) else {
            // 服务不存在通常意味着开发者镜像未挂载：先把镜像文件准备好（真实下载 + 校验），
            // 签名与上传挂载尚未接入，因此这里如实报错而不是假装成功。
            log("服务表中没有 \(TestFlightLauncher.appServiceName)，尝试准备开发者镜像")
            do {
                let prepared = try await DeveloperImage.readVerifiedAssets(
                    isCancelled: { self.flag.isCancelled },
                    report: report
                )
                log("开发者镜像已校验：Image.dmg \(prepared.image.count) 字节，trustcache \(prepared.trustcache.count) 字节")
            } catch {
                throw RSDError.imageFailed(error.localizedDescription)
            }
            throw RSDError.imageFailed("镜像文件已就绪，但个性化签名与上传挂载尚未接入")
        }

        if flag.isCancelled { throw RSDError.cancelled }

        report(PreparationProgress(stage: .launching, message: "提交启动请求"))
        let channel = try await tunnel.makeChannel(port: appService.port)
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

    // MARK: 配对连接

    private struct VerifiedPairing {
        var client: RemotePairingClient
        var host: String
        var port: UInt16
    }

    /// 依次尝试回环地址上的长期配对端口；全部失败再退到 Bonjour 广播。
    private func connectPairing(_ record: PairingRecord, log: @Sendable (String) -> Void) async throws -> VerifiedPairing {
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

    private func attemptPairing(record: PairingRecord, host: String, port: UInt16) async throws -> VerifiedPairing {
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

    // MARK: 版本

    func queryClientVersion() async throws -> ClientVersion {
        throw RSDError.notWired("TestFlight 版本查询")
    }
}

// MARK: - 常量

/// 隧道 TLS 的外部 PSK identity。
///
/// 这是双方约定的标签（不是密钥本身），必须与设备侧实现一致。
/// 当前取空标签：CoreDevice 的隧道实现只用 pair-verify 共享密钥做外部 PSK，
/// identity 不参与认证。真机握手若返回 `unknown_psk_identity(115)`，说明取值不对，
/// 这里是最先要调整的位置。
enum RSDPSKIdentity {
    static let value = Data()
}

// MARK: - 错误

enum RSDError: LocalizedError, Equatable {
    /// 协议实现尚未接入时的明确失败，不伪装成功。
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