import Foundation
import Network

// MARK: - 常量

enum RSDConfig {
    /// 设备自身 remoted 的回环反射地址。需要外部 VPN 提供 10.7.0.1 → 本机 的映射。
    static let reflectionHost = "10.7.0.1"
    /// 长期配对入口的默认端口。
    static let defaultPairingPort: UInt16 = 49152
    static let pairingPortDefaultsKey = "relay_pairing_port"

    /// 只使用长期配对入口；一次性 RSD 监听端口不能用于预检。
    static func pairingPorts() -> [UInt16] {
        let cached = UserDefaults.standard.object(forKey: pairingPortDefaultsKey) as? Int
        guard let cached, cached > 0, cached <= 65535, cached != Int(defaultPairingPort) else {
            return [defaultPairingPort]
        }
        return [UInt16(cached), defaultPairingPort]
    }

    static func storePairingPort(_ port: UInt16) {
        UserDefaults.standard.set(Int(port), forKey: pairingPortDefaultsKey)
    }
}

// MARK: - 回环探测

/// 建立连接或收到拒绝连接响应，只表示回环地址有响应。
/// 不创建本地监听、不发送协议数据、不消费一次性 RSD 端口。
enum RSDBLoopback {
    static func probe(timeout: TimeInterval = 3.5) async -> LoopbackState {
        let ports = RSDConfig.pairingPorts()
        let began = Date()

        let results = await withTaskGroup(of: (UInt16, Result<Void, NWError>).self, returning: [(UInt16, Result<Void, NWError>)].self) { group in
            for port in ports {
                group.addTask { (port, await connect(host: RSDConfig.reflectionHost, port: port, timeout: timeout)) }
            }
            var collected: [(UInt16, Result<Void, NWError>)] = []
            for await result in group {
                collected.append(result)
            }
            return collected
        }

        let latency = Int(Date().timeIntervalSince(began) * 1000)
        for (_, result) in results {
            switch result {
            case .success:
                return .ready(latencyMS: latency)
            case .failure(let error):
                if case .posix(let code) = error, code == .ECONNREFUSED {
                    return .refused
                }
            }
        }
        return .unavailable
    }

    private static func connect(host: String, port: UInt16, timeout: TimeInterval) async -> Result<Void, NWError> {
        await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "tf-relay.loopback.\(port)")
            let connection = NWConnection(host: .init(host), port: .init(rawValue: port)!, using: .tcp)
            let box = ContinuationBox(continuation)

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    box.finish(.success(()))
                    connection.cancel()
                case .failed(let error):
                    box.finish(.failure(error))
                case .waiting(let error):
                    // 等待只说明路径不可用，按不可达处理，不无限挂起。
                    box.finish(.failure(error))
                    connection.cancel()
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                box.finish(.failure(NWError.posix(.ETIMEDOUT)))
                connection.cancel()
            }
        }
    }

    /// 保证 continuation 只完成一次。
    private final class ContinuationBox: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Result<Void, NWError>, Never>?

        init(_ continuation: CheckedContinuation<Result<Void, NWError>, Never>) {
            self.continuation = continuation
        }

        func finish(_ value: Result<Void, NWError>) {
            lock.lock()
            let pending = continuation
            continuation = nil
            lock.unlock()
            pending?.resume(returning: value)
        }
    }
}

// MARK: - 进度与结果

/// 准备阶段进度：下载显示真实字节进度，签名/挂载只显示阶段，不伪造百分比。
struct PreparationProgress: Sendable {
    enum Stage: String, Sendable {
        case checking
        case downloading
        case signing
        case uploading
        case mounting
        case launching
        case done
    }

    var stage: Stage
    var message: String?
    var completedBytes: Int64?
    var totalBytes: Int64?

    var isLaunching: Bool { stage == .launching || stage == .done }

    var fraction: Double? {
        guard let completedBytes, let totalBytes, totalBytes > 0 else { return nil }
        return min(1, max(0, Double(completedBytes) / Double(totalBytes)))
    }
}

/// 启动结果。
struct LaunchReport: Sendable {
    var clientVersion: ClientVersion
    var serverRoot: String
    var launchedAt: Date
}