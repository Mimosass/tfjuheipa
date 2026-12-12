import SwiftUI

/// 中转页：地址配置、连通状态、配对与启动。
struct RelayPage: View {
    @Environment(RelayModel.self) private var relay
    @State private var showLogs = false
    @FocusState private var addressFocused: Bool

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                hero
                connectionCard
                relayCard
                diagnosticsCard
                logCard
            }
            .padding(.horizontal, 20)
            // 与顶栏的 TestFlight Relay 字标拉开间距：真机截图里两者粘在一起。
            .padding(.top, 18)
            .padding(.bottom, 28)
        }
        .scrollDismissesKeyboard(.interactively)
        .scrollEdgeEffectStyle(.soft, for: .top)
    }

    // MARK: 品牌

    private var hero: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("让 TestFlight 走你自己的中转")
                .padding(.top, 2)
                .font(.system(.title3, design: .rounded).weight(.bold))
            Text("通过本机 RSD 配对，以自定义 ServerRoot 重启 TestFlight；账号与中转都在本机完成。")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.top, 4)
    }

    // MARK: 连接状态

    private var connectionCard: some View {
        Card(level: .content) {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    SectionLabel(text: "连接状态", systemImage: "antenna.radiowaves.left.and.right")
                    Spacer()
                    Button {
                        Task { await relay.probeLoopback() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.callout.weight(.semibold))
                            .frame(width: 44, height: 44)
                            .contentShape(Circle())
                    }
                    .buttonStyle(.plain)
                    .glassSurface(.plain, in: Circle(), interactive: true)
                    .accessibilityLabel("重新检测回环地址")
                }

                HStack(spacing: 10) {
                    StatusPill(
                        text: "回环 \(relay.loopback.label)",
                        color: relay.loopback.color,
                        pulsing: relay.loopback == .checking
                    )
                    StatusPill(
                        text: relay.pairing.label,
                        color: relay.pairing.isReady ? Palette.success : .secondary
                    )
                }

                VStack(spacing: 6) {
                    ReadingRow(label: "回环地址", value: RSDConfig.reflectionHost)
                    ReadingRow(label: "配对端口", value: "\(RSDConfig.defaultPairingPort)")
                    ReadingRow(label: "TestFlight", value: relay.clientVersion.display)
                }
            }
        }
    }

    // MARK: 中转卡

    private var relayCard: some View {
        Card(level: .emphasized) {
            VStack(alignment: .leading, spacing: 14) {
                SectionLabel(text: "中转服务", systemImage: "paperplane")

                VStack(alignment: .leading, spacing: 6) {
                    TextField(RelayAddress.defaultRoot, text: Binding(
                        get: { relay.addressText },
                        set: { relay.addressText = $0 }
                    ))
                    .font(TypeScale.mono(.body))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .focused($addressFocused)
                    .submitLabel(.done)
                    .onSubmit { relay.commitAddress() }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .glassSurface(.plain, in: RoundedRectangle(cornerRadius: 13, style: .continuous))

                    if let message = relay.addressValidationMessage {
                        Label(message, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(Palette.danger)
                            .transition(.opacity)
                    }
                }

                VStack(spacing: 8) {
                    PrimaryActionButton(
                        title: relay.primaryActionTitle,
                        systemImage: relay.primaryActionSymbol,
                        isEnabled: relay.canLaunch || !relay.pairing.isReady
                    ) {
                        addressFocused = false
                        relay.commitAddress()
                        relay.performPrimaryAction()
                    }

                    // 四个次要操作分两行：单行放不下会把文字截成「删…」「导…」。
                    // 真机截图里四个按钮挤在一行，标题只剩首字加省略号。
                    HStack(spacing: 8) {
                        SecondaryActionButton(
                            title: "重新探测",
                            systemImage: "dot.radiowaves.left.and.right"
                        ) {
                            Task { await relay.probeLoopback() }
                        }

                        if relay.pairing.isReady {
                            SecondaryActionButton(
                                title: "删除配对",
                                systemImage: "trash",
                                isEnabled: !relay.isBusy
                            ) {
                                relay.removePairing()
                            }
                        }
                    }

                    HStack(spacing: 8) {
                        SecondaryActionButton(
                            title: "导入配对",
                            systemImage: "square.and.arrow.down"
                        ) {
                            relay.startImportPairing()
                        }
                        SecondaryActionButton(
                            title: "导出配对",
                            systemImage: "square.and.arrow.up"
                        ) {
                            Task { await relay.exportPairing() }
                        }
                    }
                }
                .animation(Motion.state, value: relay.pairing)

                if let failure = relay.failureMessage {
                    Label(failure, systemImage: "exclamationmark.octagon.fill")
                        .font(.caption)
                        .foregroundStyle(Palette.danger)
                        .fixedSize(horizontal: false, vertical: true)
                        .transition(.opacity.combined(with: .move(edge: .top)))
                }
            }
        }
    }

    // MARK: 全链路自检

    private var diagnosticsCard: some View {
        Card(level: .content) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    SectionLabel(text: "全链路自检", systemImage: "stethoscope")
                    Spacer()
                    Button {
                        relay.runDiagnostics()
                    } label: {
                        HStack(spacing: 5) {
                            if relay.isDiagnosing {
                                ProgressView().controlSize(.mini)
                            } else {
                                Image(systemName: "play.fill").font(.caption2)
                            }
                            Text(relay.isDiagnosing ? "检测中" : "开始")
                                .font(.caption.weight(.semibold))
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .contentShape(Capsule())
                    }
                    .buttonStyle(.plain)
                    .glassSurface(.plain, in: Capsule(), interactive: true)
                    .disabled(relay.isDiagnosing)
                }

                if relay.diagnostics.isEmpty {
                    Text("逐层检查：配对记录 → 回环 → pair-verify → 隧道端口 → TLS-PSK → 服务表 → 开发者服务 → 镜像缓存。")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    VStack(alignment: .leading, spacing: 7) {
                        ForEach(relay.diagnostics) { step in
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: step.state.symbol)
                                    .font(.caption)
                                    .foregroundStyle(color(for: step.state))
                                    .frame(width: 14)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(step.title)
                                        .font(.caption.weight(.medium))
                                    if !step.detail.isEmpty {
                                        Text(step.detail)
                                            .font(TypeScale.log)
                                            .foregroundStyle(.secondary)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                                Spacer(minLength: 0)
                            }
                        }
                    }
                    .transition(.opacity)
                }
            }
        }
        .animation(Motion.content, value: relay.diagnostics)
    }

    private func color(for state: DiagnosticState) -> Color {
        switch state {
        case .passed: return Palette.success
        case .failed: return Palette.danger
        case .running: return Palette.accent
        case .pending, .skipped: return .secondary
        }
    }

    // MARK: 运行日志

    private var logCard: some View {
        Card(level: .content) {
            VStack(alignment: .leading, spacing: 10) {
                Button {
                    withAnimation(Motion.content) { showLogs.toggle() }
                } label: {
                    HStack {
                        SectionLabel(text: "运行日志", systemImage: "text.alignleft")
                        Spacer()
                        Text("\(relay.logs.count)")
                            .font(.caption2)
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                        Image(systemName: "chevron.down")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .rotationEffect(.degrees(showLogs ? 180 : 0))
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if showLogs {
                    VStack(alignment: .leading, spacing: 6) {
                        if relay.logs.isEmpty {
                            Text("暂无日志")
                                .font(.caption)
                                .foregroundStyle(.tertiary)
                        } else {
                            ForEach(relay.logs.suffix(60)) { entry in
                                LogRow(entry: entry)
                            }
                        }
                        if !relay.logs.isEmpty {
                            Button("清空") { relay.clearLogs() }
                                .font(.caption)
                                .buttonStyle(.plain)
                                .foregroundStyle(Palette.accent)
                        }
                    }
                    .transition(.opacity.combined(with: .move(edge: .top)))
                }
            }
        }
    }
}

/// 单条日志：时间 + 内容，错误行用语义色，不整行染色。
private struct LogRow: View {
    var entry: RelayLogEntry

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Text(entry.timeText)
                .font(TypeScale.log)
                .foregroundStyle(.tertiary)
            Text(entry.text)
                .font(TypeScale.log)
                .foregroundStyle(color)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }

    private var color: Color {
        switch entry.level {
        case .info: return .secondary
        case .result: return .primary
        case .error: return Palette.danger
        }
    }
}