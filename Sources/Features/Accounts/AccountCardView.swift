import SwiftUI

/// 账号卡：整卡展开，文字不缩放。展开状态由页面持有，卡片自身无隐藏状态。
struct AccountCardView: View {
    var account: StoreAccount
    var operation: AccountOperation?
    var isExpanded: Bool
    var onToggle: () -> Void
    var onRefresh: () -> Void
    var onDelete: () -> Void

    @State private var confirmingDelete = false

    var body: some View {
        Card(level: isExpanded ? .emphasized : .content, padding: 0, radius: 19) {
            VStack(alignment: .leading, spacing: 0) {
                summary
                if isExpanded {
                    Divider().opacity(0.3).padding(.horizontal, 16)
                    detail
                        .transition(.opacity.combined(with: .move(edge: .top)))
                }
            }
        }
        .animation(Motion.card, value: isExpanded)
        .animation(Motion.card, value: confirmingDelete)
    }

    // MARK: 摘要

    private var summary: some View {
        Button {
            guard operation == nil else { return }
            Feedback.tap()
            onToggle()
        } label: {
            HStack(spacing: 12) {
                monogram

                VStack(alignment: .leading, spacing: 3) {
                    Text(account.displayIdentifier)
                        .font(TypeScale.cardTitle)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    HStack(spacing: 6) {
                        Text(account.regionText)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text("·")
                            .foregroundStyle(.tertiary)
                        Text("\(account.appCount) 个 App")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .contentTransition(.numericText(value: Double(account.appCount)))
                    }
                }

                Spacer(minLength: 6)

                VStack(alignment: .trailing, spacing: 5) {
                    StatusPill(
                        text: account.state.label,
                        color: stateColor,
                        pulsing: account.state == .pending
                    )
                    if let operation {
                        Text(operation == .refreshing ? "刷新中" : "删除中")
                            .font(.caption2)
                            .foregroundStyle(Palette.accent)
                            .transition(.opacity)
                    }
                }

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .rotationEffect(.degrees(isExpanded ? 90 : 0))
            }
            .padding(16)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(account.displayIdentifier)，\(account.state.label)，\(account.appCount) 个 App")
        .accessibilityHint(isExpanded ? "收起详情" : "展开详情")
    }

    private var monogram: some View {
        Text(account.monogram.prefix(2))
            .font(.system(.subheadline, design: .rounded).weight(.bold))
            .foregroundStyle(.white)
            .frame(width: 40, height: 40)
            .background(
                LinearGradient(
                    colors: [Palette.accent, Palette.accent.opacity(0.65)],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                in: Circle()
            )
            .overlay(Circle().strokeBorder(.white.opacity(0.18), lineWidth: 1))
    }

    private var stateColor: Color {
        switch account.state {
        case .ready: return Palette.success
        case .pending: return Palette.accent
        case .expired: return Palette.danger
        }
    }

    // MARK: 详情

    private var detail: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(spacing: 6) {
                if let dsId = account.dsId {
                    ReadingRow(label: "DSID", value: dsId)
                }
                if let accountId = account.accountId {
                    ReadingRow(label: "账号编号", value: accountId)
                }
                if let date = account.updatedDate {
                    ReadingRow(label: "更新时间", value: Self.relativeFormatter.localizedString(for: date, relativeTo: .now), monospaced: false)
                }
            }

            if !account.apps.isEmpty {
                appsSection
            }

            actions
        }
        .padding(16)
    }

    private var appsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            ForEach(account.groupedApps(), id: \.0) { state, apps in
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(color(for: state))
                            .frame(width: 6, height: 6)
                        Text(state.label)
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text("\(apps.count)")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    ForEach(apps) { app in
                        HStack(spacing: 8) {
                            Text(app.displayName)
                                .font(.caption)
                                .lineLimit(1)
                            Spacer(minLength: 6)
                            if let version = app.version {
                                Text(version)
                                    .font(TypeScale.mono(.caption2))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        .padding(.leading, 12)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .glassSurface(.plain, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
    }

    private var actions: some View {
        VStack(spacing: 8) {
            if confirmingDelete {
                VStack(alignment: .leading, spacing: 8) {
                    Text("删除会移除整个中转账号及其 App 列表，不会注销 Apple 官方账号。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        Button("取消") {
                            withAnimation(Motion.card) { confirmingDelete = false }
                        }
                        .buttonStyle(.glass)
                        .frame(maxWidth: .infinity)

                        Button("确认删除", role: .destructive) {
                            withAnimation(Motion.card) { confirmingDelete = false }
                            onDelete()
                        }
                        .buttonStyle(.glassProminent)
                        .tint(Palette.danger)
                        .frame(maxWidth: .infinity)
                    }
                }
                .transition(.opacity.combined(with: .move(edge: .top)))
            } else {
                HStack(spacing: 8) {
                    SecondaryActionButton(
                        title: operation == .refreshing ? "刷新中…" : "刷新",
                        systemImage: "arrow.clockwise",
                        isEnabled: operation == nil
                    ) {
                        onRefresh()
                    }
                    SecondaryActionButton(
                        title: "删除",
                        systemImage: "trash",
                        isEnabled: operation == nil
                    ) {
                        withAnimation(Motion.card) { confirmingDelete = true }
                    }
                }
            }
        }
    }

    private func color(for state: AppExpirationState) -> Color {
        switch state {
        case .unexpired: return Palette.success
        case .expired: return Palette.danger
        case .unknown: return .secondary
        }
    }

    private static let relativeFormatter: RelativeDateTimeFormatter = {
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.unitsStyle = .short
        return formatter
    }()
}