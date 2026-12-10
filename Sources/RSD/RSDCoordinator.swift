import Foundation

// MARK: - RSD 协调器

/// RSD 子系统的对外入口。
/// 配对、隧道、开发者镜像与启动都在这里串起来；UI 只看到「配对状态 / 启动结果 / 进度」。
/// 本文件先接通状态查询与错误分类，协议实现在 RSD/Core、RSD/Pairing、RSD/Image 内逐步接入。
actor RSDCoordinator {
    static let shared = RSDCoordinator()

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

    // MARK: 配对

    func pair(log: @escaping @Sendable (String) -> Void) async throws {
        throw RSDError.notWired("无码配对通道")
    }

    // MARK: 启动

    func launch(
        serverRoot: String,
        log: @escaping @Sendable (String) -> Void,
        report: @escaping @Sendable (PreparationProgress) -> Void
    ) async throws -> LaunchReport {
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
            return "\(feature)尚未接通：当前构建只包含原生 UI 与中转/账号业务，RSD 协议层仍在移植中"
        case .noPairing: return "请先完成无码配对"
        case .pairingFailed(let message): return "配对失败：\(message)"
        case .tunnelFailed(let message): return "RSD 通道失败：\(message)"
        case .imageFailed(let message): return "开发者镜像失败：\(message)"
        case .launchFailed(let message): return "启动失败：\(message)"
        case .cancelled: return "操作已取消"
        }
    }
}