import Foundation
import SwiftUI

// MARK: - 运行状态

enum LoopbackState: Equatable {
    case unknown
    case checking
    case ready(latencyMS: Int)
    case refused
    case unavailable
    case failed(String)

    var label: String {
        switch self {
        case .unknown: return "未检测"
        case .checking: return "检测中"
        case .ready: return "有响应"
        case .refused: return "配对入口拒绝连接"
        case .unavailable: return "未响应"
        case .failed(let message): return message
        }
    }

    var color: Color {
        switch self {
        case .ready: return Palette.success
        case .refused: return Palette.warning
        case .checking: return Palette.accent
        case .failed: return Palette.danger
        case .unknown, .unavailable: return .secondary
        }
    }
}

enum PairingState: Equatable {
    case missing
    case invalid
    case valid(name: String)

    var label: String {
        switch self {
        case .missing: return "未配对"
        case .invalid: return "配对记录无效"
        case .valid(let name): return "已配对 · \(name)"
        }
    }

    var isReady: Bool {
        if case .valid = self { return true }
        return false
    }
}

enum RelayTaskPhase: Equatable {
    case idle
    case preparing
    case pairing
    case launching
    case done
    case failed(String)

    var isBusy: Bool {
        switch self {
        case .preparing, .pairing, .launching: return true
        case .idle, .done, .failed: return false
        }
    }
}

struct RelayLogEntry: Identifiable, Equatable {
    enum Level: Equatable {
        case info
        case result
        case error
    }

    let id = UUID()
    var date: Date = .now
    var level: Level = .info
    var text: String

    var timeText: String {
        Self.formatter.string(from: date)
    }

    private static let formatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        return formatter
    }()
}

// MARK: - 中转模型

/// 中转页状态：地址、连通性、配对、任务与日志。
/// 只持有页面需要的东西；协议细节在 RSD / RelayClient 内，不回流到 UI。
@Observable
@MainActor
final class RelayModel {
    // 配置
    var addressText: String
    private(set) var savedAddress: RelayAddress

    // 状态
    private(set) var loopback: LoopbackState = .unknown
    private(set) var pairing: PairingState = .missing
    private(set) var phase: RelayTaskPhase = .idle
    private(set) var logs: [RelayLogEntry] = []
    private(set) var clientVersion: ClientVersion = .stored()
    private(set) var lastLaunch: Date?
    private(set) var diagnostics: [DiagnosticStep] = []
    private(set) var isDiagnosing = false

    /// 正在进行的任务，用于取消。
    private var task: Task<Void, Never>?
    private var probeTask: Task<Void, Never>?

    init() {
        let stored = RelayAddress.stored()
        savedAddress = stored
        addressText = stored.raw
    }

    // MARK: 派生

    var isBusy: Bool { phase.isBusy }

    var headerStatusText: String {
        if let message = failureMessage { return message }
        switch phase {
        case .idle, .done:
            return pairing.isReady ? "已配对" : "未配对"
        case .preparing: return "准备中"
        case .pairing: return "配对中"
        case .launching: return "启动中"
        case .failed: return "失败"
        }
    }

    var headerStatusColor: Color {
        switch phase {
        case .failed: return Palette.danger
        case .preparing, .pairing, .launching: return Palette.accent
        case .idle, .done: return pairing.isReady ? Palette.success : .secondary
        }
    }

    var failureMessage: String? {
        if case .failed(let message) = phase { return message }
        return nil
    }

    var addressValidationMessage: String? {
        do {
            _ = try RelayAddress(addressText).validated()
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    var canLaunch: Bool { !isBusy && addressValidationMessage == nil }

    /// 主按钮文案：与源项目一致，未配对走配对，已配对走启动。
    var primaryActionTitle: String {
        if isBusy { return phaseLabel }
        return pairing.isReady ? "启动 TestFlight" : "开始配对"
    }

    var primaryActionSymbol: String {
        pairing.isReady ? "paperplane.fill" : "person.badge.key"
    }

    private var phaseLabel: String {
        switch phase {
        case .preparing: return "准备中…"
        case .pairing: return "配对中…"
        case .launching: return "启动中…"
        case .failed: return "重试"
        case .idle, .done: return pairing.isReady ? "启动 TestFlight" : "开始配对"
        }
    }

    // MARK: 生命周期

    func bootstrap() async {
        pairing = await RSDCoordinator.shared.pairingInfo()
        clientVersion = ClientVersion.stored()
        append(.info, "回环地址 \(RSDConfig.reflectionHost)，配对端口 \(RSDConfig.defaultPairingPort)")
        if !logs.contains(where: { $0.text.contains("配对") }) {
            append(.info, pairing.label)
        }
        await probeLoopback()
    }

    // MARK: 地址

    func commitAddress() {
        let trimmed = addressText.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = RelayAddress(trimmed.isEmpty ? RelayAddress.defaultRoot : trimmed)
        guard (try? candidate.validated()) != nil else { return }
        candidate.save()
        savedAddress = candidate
        addressText = candidate.raw
    }

    // MARK: 探测

    func probeLoopback() async {
        probeTask?.cancel()
        loopback = .checking
        let task = Task { [weak self] in
            let result = await RSDBLoopback.probe(timeout: 3.5)
            guard !Task.isCancelled else { return }
            await MainActor.run {
                guard let self else { return }
                self.loopback = result
                if case .ready(let latency) = result {
                    self.append(.info, "回环有响应（\(latency) ms）")
                }
            }
        }
        probeTask = task
        await task.value
    }

    // MARK: 导入 / 导出配对

    /// 请求导入配对（由根视图负责呈现文件选择器或粘贴面板）。
    func startImportPairing() {
        guard !isBusy else { return }
        NotificationCenter.default.post(
            name: TFRelayNotification.importPairingRequested,
            object: nil
        )
    }

    /// 从文件导入：解析失败只在面板外记录日志，不改变配对状态。
    func importPairing(file url: URL) {
        do {
            let record = try PairingContent.readSelectedFile(url: url)
            importPairing(record: record, source: "文件")
        } catch {
            append(.error, error.localizedDescription)
            Feedback.failure()
        }
    }

    /// 解析粘贴内容并导入。格式错误只在面板内提示，不改变配对状态。
    func importPairing(text: String) {
        do {
            let record = try PairingContent.parse(text)
            importPairing(record: record, source: "粘贴")
        } catch {
            append(.error, error.localizedDescription)
            Feedback.failure()
        }
    }

    /// 导入配对：先解析，再真 pair-verify，通过才落盘。
    func importPairing(record: PairingRecord, source: String) {
        guard !isBusy else { return }
        phase = .preparing
        append(.info, "正在验证导入的配对（\(source)）")
        task?.cancel()
        task = Task { [weak self] in
            guard let self else { return }
            do {
                try await RSDCoordinator.shared.importPairing(record, log: { message in
                    Task { @MainActor in self.append(.info, message) }
                })
                let info = await RSDCoordinator.shared.pairingInfo()
                await MainActor.run {
                    self.pairing = info
                    self.phase = .done
                    self.append(.result, "配对已导入并验证通过：\(info.label)")
                    Feedback.success()
                }
            } catch {
                await MainActor.run {
                    self.phase = .failed(error.localizedDescription)
                    self.append(.error, error.localizedDescription)
                    Feedback.failure()
                }
            }
        }
    }

    /// 导出配对内容（由根视图响应分享请求）。
    func exportPairing() async {
        guard let url = await RSDCoordinator.shared.exportPairing(log: { [weak self] message in
            Task { @MainActor in self?.append(.info, message) }
        }) else {
            append(.error, "尚未保存配对记录，无法导出")
            Feedback.failure()
            return
        }
        append(.info, "已生成配对内容临时文件，请在分享面板选择保存位置")
        NotificationCenter.default.post(
            name: TFRelayNotification.exportPairingRequested,
            object: nil,
            userInfo: ["url": url.path]
        )
    }

    // MARK: 配对 / 启动

    func performPrimaryAction() {
        if pairing.isReady {
            startLaunch()
        } else {
            startPairing()
        }
    }

    func startPairing() {
        guard !isBusy else { return }
        phase = .pairing
        append(.info, "开始无码配对：请在系统设置的开发者配对页面选择 TestFlight Relay 并确认")
        RelayActivityController.shared.begin(
            goal: "无码配对",
            stage: .pairing,
            message: "请在系统设置中选择「与 TestFlight Relay 配对」并确认"
        )
        if let failure = RelayActivityController.shared.lastFailure {
            append(.error, failure)
        }
        // 配对期间用户要切到系统设置，App 进后台会被挂起、Bonjour 监听停摆。
        // 申请后台时间覆盖这个窗口；任务结束（成功/失败/取消）时释放。
        BackgroundKeeper.shared.keepAlive { [weak self] in
            Task { @MainActor in
                self?.append(.error, "后台时间耗尽，配对监听已停止，请重新开始")
            }
        }
        task?.cancel()
        task = Task { [weak self] in
            guard let self else { return }
            do {
                try await RSDCoordinator.shared.pair(log: { [weak self] message in
                    Task { @MainActor in self?.append(.info, message) }
                })
                let info = await RSDCoordinator.shared.pairingInfo()
                await MainActor.run {
                    BackgroundKeeper.shared.end()
                    RelayActivityController.shared.finish(stage: .done, message: "配对完成")
                    self.pairing = info
                    self.phase = .done
                    self.append(.result, "配对完成：\(info.label)")
                    Feedback.success()
                }
            } catch {
                await MainActor.run {
                    BackgroundKeeper.shared.end()
                    RelayActivityController.shared.finish(stage: .failed, message: error.localizedDescription)
                    self.phase = .failed(error.localizedDescription)
                    self.append(.error, error.localizedDescription)
                    Feedback.failure()
                }
            }
        }
    }

    /// 把准备进度映射到实时活动的阶段。
    private static func activityStage(
        for stage: PreparationProgress.Stage
    ) -> RelayActivityAttributes.Stage {
        switch stage {
        case .checking: return .connecting
        case .downloading: return .downloading
        case .signing: return .signing
        case .uploading: return .uploading
        case .mounting: return .mounting
        case .launching: return .launching
        case .done: return .done
        }
    }

    func startLaunch() {
        guard !isBusy else { return }
        commitAddress()
        guard let root = try? savedAddress.url() else {
            phase = .failed("中转地址无效")
            return
        }
        phase = .preparing
        append(.info, "启动 TestFlight，ServerRoot = \(root.absoluteString)")
        RelayActivityController.shared.begin(
            goal: "启动 TestFlight",
            stage: .connecting,
            message: "正在建立隧道"
        )
        if let failure = RelayActivityController.shared.lastFailure {
            append(.error, failure)
        }
        BackgroundKeeper.shared.keepAlive()
        task?.cancel()
        task = Task { [weak self] in
            guard let self else { return }
            do {
                let report = try await RSDCoordinator.shared.launch(
                    serverRoot: root.absoluteString,
                    log: { [weak self] message in
                        Task { @MainActor in self?.append(.info, message) }
                    },
                    report: { [weak self] progress in
                        Task { @MainActor in
                            guard let self else { return }
                            self.phase = progress.isLaunching ? .launching : .preparing
                            if let message = progress.message {
                                self.append(.info, message)
                            }
                            // 岛上实时显示当前阶段与进度。
                            RelayActivityController.shared.update(
                                stage: Self.activityStage(for: progress.stage),
                                message: progress.message ?? progress.stage.rawValue,
                                completedBytes: progress.completedBytes,
                                totalBytes: progress.totalBytes
                            )
                        }
                    }
                )
                await MainActor.run {
                    BackgroundKeeper.shared.end()
                    RelayActivityController.shared.finish(stage: .done, message: "TestFlight 已启动")
                    self.phase = .done
                    self.lastLaunch = .now
                    self.clientVersion = report.clientVersion
                    self.append(.result, "TestFlight 已按经中转启动（版本 \(report.clientVersion.display)）")
                    Feedback.success()
                }
            } catch {
                await MainActor.run {
                    BackgroundKeeper.shared.end()
                    RelayActivityController.shared.finish(stage: .failed, message: error.localizedDescription)
                    self.phase = .failed(error.localizedDescription)
                    self.append(.error, error.localizedDescription)
                    Feedback.failure()
                }
            }
        }
    }

    /// 全链路自检：只报告各层观察到的事实，失败不伪造后续结果。
    func runDiagnostics() {
        guard !isDiagnosing else { return }
        isDiagnosing = true
        diagnostics = []
        append(.info, "开始全链路自检")
        Task { [weak self] in
            guard let self else { return }
            let steps = await RSDCoordinator.shared.diagnose(log: { message in
                Task { @MainActor in self.append(.info, message) }
            })
            await MainActor.run {
                self.diagnostics = steps
                self.isDiagnosing = false
                let failed = steps.filter { $0.state == .failed }
                if let first = failed.first {
                    self.append(.error, "自检发现问题：\(first.title) — \(first.detail)")
                    Feedback.warning()
                } else {
                    self.append(.result, "自检全部通过")
                    Feedback.success()
                }
            }
        }
    }

    func cancel() {
        task?.cancel()
        task = nil
        if isBusy {
            phase = .idle
            append(.info, "操作已取消")
        }
    }

    func removePairing() {
        Task { [weak self] in
            await RSDCoordinator.shared.removePairing()
            await MainActor.run {
                self?.pairing = .missing
                self?.append(.info, "已删除本机配对记录")
            }
        }
    }

    // MARK: 日志

    func append(_ level: RelayLogEntry.Level, _ text: String) {
        logs.append(RelayLogEntry(level: level, text: text))
        if logs.count > 300 {
            logs.removeFirst(logs.count - 300)
        }
    }

    func clearLogs() {
        logs.removeAll()
    }
}