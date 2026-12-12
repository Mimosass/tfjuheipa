import SwiftUI

// MARK: - 液态玻璃表面

/// 表面层级。液态玻璃的层级不是靠阴影深度区分，而是靠「是否参与玻璃融合」与强调色区分。
enum SurfaceLevel {
    /// 内容卡：常规玻璃，参与同一容器内的融合。
    case content
    /// 强调卡：带品牌色 tint，用于当前操作主卡片。
    case emphasized
    /// 静止参考面：identity 玻璃，不产生额外折射，用于避免玻璃套玻璃。
    case plain

    var glass: Glass {
        switch self {
        case .content: return .regular
        case .emphasized: return .regular.tint(Palette.accent.opacity(0.18))
        case .plain: return .identity
        }
    }
}

extension View {
    /// 给任意内容套一层可融合的玻璃表面。
    func glassSurface<S: Shape>(
        _ level: SurfaceLevel = .content,
        in shape: S,
        interactive: Bool = false
    ) -> some View {
        let glass = interactive ? level.glass.interactive() : level.glass
        return self.glassEffect(glass, in: shape)
    }

    /// 圆角卡片的常用形态：19pt 连续圆角，与源项目的卡片圆角保持一致。
    func glassCard(_ level: SurfaceLevel = .content, radius: CGFloat = 19, interactive: Bool = false) -> some View {
        glassSurface(level, in: RoundedRectangle(cornerRadius: radius, style: .continuous), interactive: interactive)
    }
}

// MARK: - 卡片容器

/// 项目唯一的卡片壳：负责内边距、玻璃表面与命中反馈，业务内容只放进 content。
struct Card<Content: View>: View {
    var level: SurfaceLevel = .content
    var padding: CGFloat = 18
    var radius: CGFloat = 19
    var interactive: Bool = false
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .glassCard(level, radius: radius, interactive: interactive)
    }
}

// MARK: - 主按钮

/// 主操作按钮：使用系统 glassProminent，颜色统一走 tint，避免自绘渐变。
struct PrimaryActionButton: View {
    var title: String
    var systemImage: String?
    var role: ButtonRole?
    var isEnabled: Bool = true
    var action: () -> Void

    var body: some View {
        Button(role: role, action: action) {
            HStack(spacing: 8) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.body.weight(.semibold))
                }
                Text(title)
                    .font(.body.weight(.semibold))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 4)
        }
        .buttonStyle(.glassProminent)
        .tint(role == .destructive ? Palette.danger : Palette.accent)
        .disabled(!isEnabled)
    }
}

/// 次级按钮：常规玻璃按钮，不参与强调色。
struct SecondaryActionButton: View {
    var title: String
    var systemImage: String?
    var isEnabled: Bool = true
    /// 是否撑满可用宽度。横排多个按钮时设 false，否则会被拉成很高的胶囊
    /// （真机截图里「重新探测」按钮过高）。
    var expands: Bool = true
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if let systemImage {
                    Image(systemName: systemImage)
                        // 图标固定宽度，避免不同 SF Symbol 宽度差异导致文字跳动。
                        .frame(width: 18)
                }
                Text(title)
                    .font(.subheadline)
                    .lineLimit(1)
                    // 宁可缩小字号也不截断：真机截图里「删除配对」被截成「删…」。
                    .minimumScaleFactor(0.7)
            }
            .frame(maxWidth: expands ? .infinity : nil)
            .padding(.horizontal, expands ? 8 : 14)
            .padding(.vertical, 9)
        }
        .buttonStyle(.glass)
        .disabled(!isEnabled)
    }
}

// MARK: - 状态胶囊

/// 轻量状态标识。用玻璃胶囊 + 有色圆点，不在玻璃上再叠一层不透明底色。
struct StatusPill: View {
    var text: String
    var color: Color
    var pulsing: Bool = false
    @State private var phase: Bool = false
    /// 开启「减弱动态效果」时只保留静态圆点，不做缩放脉冲。
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(color)
                .frame(width: 7, height: 7)
                .scaleEffect(pulsing ? (phase ? 1.45 : 0.85) : 1)
                .opacity(pulsing ? (phase ? 0.65 : 1) : 1)
            Text(text)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .glassSurface(.plain, in: Capsule())
        .onAppear {
            guard pulsing, !reduceMotion else { return }
            withAnimation(.easeInOut(duration: 1.1).repeatForever(autoreverses: true)) {
                phase = true
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(text)
    }
}

// MARK: - 分区标题

struct SectionLabel: View {
    var text: String
    var systemImage: String?

    var body: some View {
        HStack(spacing: 6) {
            if let systemImage {
                Image(systemName: systemImage)
                    .imageScale(.small)
            }
            Text(text)
                .font(.footnote.weight(.semibold))
        }
        .foregroundStyle(.secondary)
        .textCase(.uppercase)
        .tracking(0.6)
        .accessibilityAddTraits(.isHeader)
    }
}