import Foundation

// MARK: - 全链路自检

// 目的：真机上出问题时，能一眼看出卡在哪一层，而不是只有一句「失败」。
// 每一层只报告它自己观察到的事实；失败立即停止后续依赖该层的步骤，但不伪造后面的结果。

enum DiagnosticState: Equatable {
    case pending
    case running
    case passed
    case failed
    case skipped

    var symbol: String {
        switch self {
        case .pending: return "circle.dotted"
        case .running: return "circle.dashed"
        case .passed: return "checkmark.circle.fill"
        case .failed: return "xmark.octagon.fill"
        case .skipped: return "minus.circle"
        }
    }
}

struct DiagnosticStep: Identifiable, Equatable {
    let id: String
    var title: String
    var state: DiagnosticState
    var detail: String

    init(_ id: String, _ title: String, state: DiagnosticState = .pending, detail: String = "") {
        self.id = id
        self.title = title
        self.state = state
        self.detail = detail
    }
}

extension RSDCoordinator {
    /// 逐层自检。返回的步骤顺序固定，便于对比两次运行。
    func diagnose(log: @escaping @Sendable (String) -> Void) async -> [DiagnosticStep] {
        var steps: [DiagnosticStep] = []

        // 0. 构建指纹：让用户一眼确认装的是哪一版包。
        // 之前多轮修复后用户回传的截图仍是旧包，浪费了排查时间。
        steps.append(DiagnosticStep(
            "build",
            "构建版本",
            state: .passed,
            detail: BuildFingerprint.summary
        ))

        // 1. 配对记录
        let record: PairingRecord?
        switch await pairingInfo() {
        case .missing:
            steps.append(DiagnosticStep("pairing", "配对记录", state: .failed, detail: "没有配对记录"))
            record = nil
        case .invalid:
            steps.append(DiagnosticStep("pairing", "配对记录", state: .failed, detail: "记录损坏，需要重新配对"))
            record = nil
        case .valid(let name):
            steps.append(DiagnosticStep("pairing", "配对记录", state: .passed, detail: name))
            record = PairingRecord.load()
        }

        // 2. 回环地址
        let loopback = await RSDBLoopback.probe(timeout: 3.5)
        switch loopback {
        case .ready(let ms):
            steps.append(DiagnosticStep("loopback", "回环地址", state: .passed, detail: "\(RSDConfig.reflectionHost) 有响应（\(ms) ms）"))
        case .refused:
            steps.append(DiagnosticStep("loopback", "回环地址", state: .passed, detail: "有响应，配对入口拒绝连接"))
        case .checking, .unknown:
            steps.append(DiagnosticStep("loopback", "回环地址", state: .failed, detail: "未检测"))
        case .unavailable:
            steps.append(DiagnosticStep("loopback", "回环地址", state: .failed, detail: "未响应：请确认 VPN 已提供 10.7.0.1 反射"))
        case .failed(let message):
            steps.append(DiagnosticStep("loopback", "回环地址", state: .failed, detail: message))
        }

        guard let record else {
            steps.append(DiagnosticStep("verify", "pair-verify", state: .skipped, detail: "缺少配对记录"))
            return steps
        }

        // 3. pair-verify
        let pairing: VerifiedPairing
        do {
            pairing = try await verifyOnly(record: record, log: log)
            steps.append(DiagnosticStep("verify", "pair-verify", state: .passed, detail: "\(pairing.host):\(pairing.port)"))
        } catch {
            steps.append(DiagnosticStep("verify", "pair-verify", state: .failed, detail: error.localizedDescription))
            return steps
        }

        // 4. 隧道端口
        let tunnelPort: UInt16
        let psk: Data
        do {
            tunnelPort = try await pairing.client.createTcpListener()
            psk = try pairing.client.preSharedKey
            steps.append(DiagnosticStep("listener", "隧道端口", state: .passed, detail: "设备分配 \(tunnelPort)"))
        } catch {
            steps.append(DiagnosticStep("listener", "隧道端口", state: .failed, detail: error.localizedDescription))
            await pairing.client.close()
            return steps
        }
        // pairing 连接必须存活到隧道用完：监听随连接关闭而失效。

        // 5/6. TLS-PSK + 服务表
        let pskIdentity = RSDPSKIdentity.value(for: record)
        let tunnel = RSDTunnelClient(
            host: pairing.host,
            tunnelPort: tunnelPort,
            preSharedKey: psk,
            pskIdentity: pskIdentity
        )
        var services: [RSDService] = []
        do {
            services = try await tunnel.listServices(refresh: true, timeout: 10)
            steps.append(DiagnosticStep(
                "tls", "TLS-PSK 隧道", state: .passed,
                detail: "握手成功（\(tunnel.negotiatedTLS)）"
            ))
            steps.append(DiagnosticStep("services", "设备服务表", state: .passed, detail: "\(services.count) 项"))
        } catch {
            let message = error.localizedDescription
            let layer = message.contains("TLS") ? "tls" : "services"
            // TLS 失败时把当前 identity 取值一并写进 detail：这是排查
            // unknown_psk_identity(115) 时的关键信息，用户回传自检结果即可定位。
            let detail = layer == "tls"
                ? "\(message)（identity：\(RSDPSKIdentity.description(pskIdentity))）"
                : "未执行"
            steps.append(DiagnosticStep("tls", "TLS-PSK 隧道", state: layer == "tls" ? .failed : .skipped, detail: detail))
            steps.append(DiagnosticStep("services", "设备服务表", state: .failed, detail: message))
            await tunnel.close()
            await pairing.client.close()
            return steps
        }

        // 7. appservice
        if services.contains(where: { $0.name == TestFlightLauncher.appServiceName }) {
            steps.append(DiagnosticStep("appservice", "开发者服务", state: .passed, detail: TestFlightLauncher.appServiceName))
        } else {
            steps.append(DiagnosticStep("appservice", "开发者服务", state: .failed, detail: "未发布：需要挂载开发者镜像"))
        }

        // 8. 镜像缓存
        if let directory = try? DeveloperImage.cacheDirectory() {
            let image = directory.appendingPathComponent("Image.dmg")
            let exists = FileManager.default.fileExists(atPath: image.path)
            let size = (try? FileManager.default.attributesOfItem(atPath: image.path)[.size] as? Int) ?? nil
            steps.append(DiagnosticStep(
                "image-cache",
                "镜像缓存",
                state: exists ? .passed : .failed,
                detail: exists ? "Image.dmg \(size ?? 0) 字节（未校验）" : "未缓存，首次启动会下载约 15 MB"
            ))
        }

        await tunnel.close()
        await pairing.client.close()
        return steps
    }

    /// 只做 pair-verify，不继续后续流程。
    private func verifyOnly(record: PairingRecord, log: @Sendable (String) -> Void) async throws -> VerifiedPairing {
        try await connectPairing(record, log: log)
    }
}