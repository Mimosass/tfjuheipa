import SwiftUI

// MARK: - 外观偏好

/// 外观偏好与系统主题的关系：只有「主动切换」时才锁定配色，跟随系统时不干预原生外观。
enum AppearancePreference: String, CaseIterable, Identifiable, Sendable {
    case system
    case light
    case dark

    var id: String { rawValue }

    var label: String {
        switch self {
        case .system: return "跟随系统"
        case .light: return "白天"
        case .dark: return "夜间"
        }
    }

    var symbol: String {
        switch self {
        case .system: return "circle.lefthalf.filled"
        case .light: return "sun.max"
        case .dark: return "moon"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

/// 主题存储。只保存偏好本身，不保存派生出的具体配色。
@Observable
final class ThemeStore {
    private static let storageKey = "tf-relay.appearance"

    var preference: AppearancePreference {
        didSet {
            guard preference != oldValue else { return }
            UserDefaults.standard.set(preference.rawValue, forKey: Self.storageKey)
        }
    }

    init() {
        let raw = UserDefaults.standard.string(forKey: Self.storageKey)
        preference = raw.flatMap(AppearancePreference.init(rawValue:)) ?? .system
    }
}

// MARK: - 语义配色

/// 液态玻璃本身大量依赖系统材质，这里只保留「需要跨明暗保持识别度」的少量语义色。
enum Palette {
    /// 品牌色：与 TestFlight 中转的状态指示共用。
    static let accent = Color(red: 0.0, green: 0.478, blue: 1.0)
    static let success = Color(red: 0.20, green: 0.72, blue: 0.42)
    static let warning = Color(red: 0.95, green: 0.62, blue: 0.16)
    static let danger = Color(red: 0.94, green: 0.27, blue: 0.28)

    /// 环境底色（MeshGradient 的三个支点色）。
    static func ambient(_ scheme: ColorScheme) -> [Color] {
        switch scheme {
        case .light:
            return [
                Color(red: 0.94, green: 0.96, blue: 0.99),
                Color(red: 0.90, green: 0.94, blue: 0.99),
                Color(red: 0.96, green: 0.95, blue: 0.98),
                Color(red: 0.88, green: 0.92, blue: 0.98),
            ]
        case .dark:
            return [
                Color(red: 0.05, green: 0.06, blue: 0.09),
                Color(red: 0.07, green: 0.09, blue: 0.14),
                Color(red: 0.09, green: 0.07, blue: 0.12),
                Color(red: 0.04, green: 0.05, blue: 0.08),
            ]
        @unknown default:
            return [.black, .black, .black, .black]
        }
    }
}

// MARK: - 环境背景

/// 首页与工作台共用的环境背景。
/// 只铺一层 MeshGradient：液态玻璃需要「有内容的背景」才有折射感，纯色背景会让玻璃看起来像实心块。
struct AmbientBackground: View {
    @Environment(\.colorScheme) private var scheme
    /// 开启「减弱动态效果」时不播放漂移：高光位移对前庭敏感用户不友好。
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var drift: Double = 0

    var body: some View {
        let colors = Palette.ambient(scheme)
        MeshGradient(
            width: 2,
            height: 2,
            points: [
                [0.0, 0.0],
                [1.0, 0.0],
                [0.0, 1.0],
                [1.0, 1.0]
            ],
            colors: colors
        )
        .overlay {
            // 缓慢漂移的高光，让静止页面上的玻璃仍有轻微流动感。
            RadialGradient(
                colors: [Palette.accent.opacity(scheme == .dark ? 0.22 : 0.14), .clear],
                center: UnitPoint(x: 0.25 + 0.10 * sin(drift), y: 0.18 + 0.08 * cos(drift * 0.9)),
                startRadius: 0,
                endRadius: 420
            )
            .blendMode(.plusLighter)
        }
        .overlay {
            RadialGradient(
                colors: [Color.white.opacity(scheme == .dark ? 0.05 : 0.35), .clear],
                center: UnitPoint(x: 0.85 + 0.06 * cos(drift * 0.7), y: 0.9),
                startRadius: 0,
                endRadius: 360
            )
        }
        .ignoresSafeArea()
        .onAppear {
            guard !reduceMotion else { return }
            withAnimation(.easeInOut(duration: 18).repeatForever(autoreverses: true)) {
                drift = .pi
            }
        }
        .onChange(of: reduceMotion) { _, enabled in
            // 关闭时停止漂移：直接回到静止位置，不做过渡动画。
            if enabled { withAnimation(nil) { drift = 0 } }
        }
        .accessibilityHidden(true)
    }
}