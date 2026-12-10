import SwiftUI

// MARK: - 字体

/// 项目字体约定。原生 App 统一使用系统字体族，
/// 只有品牌字标与数字读数使用明确的字重/等宽变体，避免散落 magic number。
enum TypeScale {
    /// 品牌字标。
    static func wordmark(_ size: CGFloat = 34) -> Font {
        .system(size: size, weight: .heavy, design: .rounded)
    }

    /// 卡片主标题。
    static let cardTitle = Font.system(.headline, design: .rounded).weight(.semibold)

    /// 页面大标题。
    static let pageTitle = Font.system(.largeTitle, design: .rounded).weight(.bold)

    /// 次级说明。
    static let caption = Font.system(.caption, design: .rounded)

    /// 等宽读数：版本号、构建号、storefront、DSID、端口。
    static func mono(_ style: Font.TextStyle = .body) -> Font {
        .system(style, design: .monospaced)
    }

    /// 日志正文。
    static var log: Font {
        .system(.caption2, design: .monospaced)
    }
}

// MARK: - 读数

/// 键值读数行：左侧标签、右侧等宽值，用于运行详情。
struct ReadingRow: View {
    var label: String
    var value: String
    var valueColor: Color = .primary
    var monospaced: Bool = true

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer(minLength: 8)
            Text(value)
                .font(monospaced ? TypeScale.mono(.caption) : .caption)
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(label)：\(value)")
    }
}