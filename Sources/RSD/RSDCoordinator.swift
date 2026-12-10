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
    /// 需要：有效配对 → pair-verify → TLS-PSK 隧道 → CoreDevice appservice。
    func launch(
        serverRoot: String,
        log: @escaping @Sendable (String) -> Void,
        report: @escaping @Sendable (PreparationProgress) -> Void
    ) async throws -> LaunchReport {
        flag.reset()
        guard PairingRecord.load() != nil else { throw RSDError.noPairing }
        throw RSDError.notWired("RSD 隧道与 CoreDevice 启动链")
    }

    // MARK: 版本

    func queryClientVersion() async throws -> ClientVersion {
        throw RSDError.notWired("TestFlight 版本查询")
    }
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