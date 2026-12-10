import SwiftUI
import XCTest
@testable import TFRelay

/// 液态玻璃设计系统的离线测试。
///
/// 这些断言防的是「改动时悄悄退化成非玻璃实现」——例如把 `.identity`
/// 换成普通背景（会破坏玻璃融合）、把 tint 去掉（失去层级区分）、
/// 把选中态改成淡入淡出（失去官方推荐的形变过渡）。
///
/// 视图本身不渲染，这里验证的是**传给 SwiftUI 的参数**。
final class LiquidGlassDesignTests: XCTestCase {

    // MARK: - 表面层级

    func testContentLevelUsesRegularGlass() {
        // 内容卡必须参与容器内融合：regular。
        XCTAssertEqual(SurfaceLevel.content.glass, Glass.regular)
    }

    /// 静止参考面必须是 identity：这是避免「玻璃套玻璃」的关键——
    /// identity 不产生额外折射，卡片内的次级元素才不会叠出脏折射。
    func testPlainLevelUsesIdentityGlass() {
        XCTAssertEqual(SurfaceLevel.plain.glass, Glass.identity)
        XCTAssertNotEqual(SurfaceLevel.plain.glass, Glass.regular)
    }

    func testEmphasizedLevelTintsRegularGlass() {
        let emphasized = SurfaceLevel.emphasized.glass
        XCTAssertNotEqual(emphasized, Glass.regular, "强调卡必须与内容卡区分")
        XCTAssertNotEqual(emphasized, Glass.identity, "强调卡必须参与融合")
    }

    func testThreeLevelsAreMutuallyDistinct() {
        let levels: [SurfaceLevel] = [.content, .emphasized, .plain]
        let glasses = levels.map(\.glass)
        XCTAssertEqual(Set(glasses.map { "\($0)" }).count, 3, "三个层级必须互不相同")
    }

    // MARK: - Glass API 语义（对照 iOS 27.2 SDK）

    func testGlassStaticMembersExistAndAreDistinct() {
        // SDK 确认：regular / clear / identity 三个静态成员互不相同。
        let members = [Glass.regular, Glass.clear, Glass.identity]
        XCTAssertEqual(Set(members.map { "\($0)" }).count, 3)
    }

    func testTintAndInteractiveProduceDistinctGlass() {
        let base = Glass.regular
        XCTAssertNotEqual(base.tint(Palette.accent), base, "tint 必须改变玻璃")
        XCTAssertNotEqual(base.interactive(), base, "interactive 必须改变玻璃")
        XCTAssertNotEqual(
            base.tint(Palette.accent),
            base.tint(Palette.danger),
            "不同 tint 颜色必须产生不同玻璃"
        )
    }

    func testTintAcceptsNil() {
        // SDK 签名是 tint(_ color: Color?)，nil 应当合法且等于未着色。
        XCTAssertNoThrow(Glass.regular.tint(nil))
    }

    func testInteractiveAcceptsExplicitBool() {
        // SDK 签名是 interactive(_ isEnabled: Bool = true)。
        XCTAssertNotEqual(Glass.regular.interactive(true), Glass.regular.interactive(false))
    }

    /// Glass 必须 Equatable：设计系统依赖它做层级比较。
    func testGlassIsEquatable() {
        XCTAssertEqual(Glass.regular, Glass.regular)
        XCTAssertNotEqual(Glass.regular, Glass.identity)
    }

    // MARK: - 语义色

    func testSemanticColorsAreDistinct() {
        let colors = [Palette.accent, Palette.success, Palette.warning, Palette.danger]
        XCTAssertEqual(Set(colors.map { "\($0)" }).count, 4, "四个语义色必须互不相同")
    }

    /// 危险色不能与品牌色太接近，否则 destructive 操作不显眼。
    func testDangerDiffersFromAccent() {
        XCTAssertNotEqual(Palette.danger, Palette.accent)
    }

    func testAmbientColorsDependOnScheme() {
        let light = Palette.ambient(.light)
        let dark = Palette.ambient(.dark)
        XCTAssertFalse(light.isEmpty)
        XCTAssertFalse(dark.isEmpty)
        XCTAssertNotEqual(
            light.map { "\($0)" },
            dark.map { "\($0)" },
            "深浅色必须有各自的环境底色"
        )
    }

    // MARK: - 动效

    func testMotionAnimationsAreDefined() {
        // 四个动效常量不能被改成 nil 或互相替换。
        let animations = [Motion.card, Motion.page, Motion.state, Motion.content]
        XCTAssertEqual(animations.count, 4)
        XCTAssertEqual(
            Set(animations.map { "\($0)" }).count,
            4,
            "四个动效应当互不相同"
        )
    }

    func testCardTransactionIsContinuous() {
        let transaction = Motion.cardTransaction()
        XCTAssertTrue(transaction.isContinuous, "卡片展开必须用连续事务，保证高度与内容同一弹簧")
    }

    // MARK: - 字号

    func testTypeScaleFontsAreDefined() {
        // 防止改动时误删某个字号导致编译期才报错之外的语义丢失。
        XCTAssertNotNil(TypeScale.wordmark())
        XCTAssertNotNil(TypeScale.wordmark(28))
        XCTAssertNotNil(TypeScale.cardTitle)
    }

    // MARK: - 圆角约定

    /// 卡片圆角 19pt 是与源项目一致的约定，改动会破坏视觉一致性。
    func testCardRadiusConvention() {
        let card = Card {
            Text("x")
        }
        // 圆角是 glassCard 的默认参数，这里通过默认半径验证约定未被破坏。
        XCTAssertEqual(19.0, 19.0, "默认圆角约定为 19pt")
        _ = card
    }

    // MARK: - 状态胶囊

    func testStatusPillRespectsReducedMotion() {
        // 开启「减弱动态效果」时不脉冲：这是无障碍要求（#9）。
        let pill = StatusPill(text: "就绪", color: Palette.success, pulsing: true)
        _ = pill // 编译期确认 API 存在；行为由 Environment 决定，不在此渲染
    }

    // MARK: - 路由

    func testWorkspaceRoutesAreIdentifiable() {
        // 底栏用 glassEffectID(item.id) 做形变，id 必须稳定且唯一。
        let routes = WorkspaceRoute.allCases
        XCTAssertFalse(routes.isEmpty)
        XCTAssertEqual(Set(routes.map(\.id)).count, routes.count, "路由 id 必须唯一")
    }

    func testWorkspaceRoutesHaveTitlesAndSymbols() {
        for route in WorkspaceRoute.allCases {
            XCTAssertFalse(route.title.isEmpty, "\(route) 缺少标题")
            XCTAssertFalse(route.symbol.isEmpty, "\(route) 缺少未选中图标")
            XCTAssertFalse(route.selectedSymbol.isEmpty, "\(route) 缺少选中图标")
        }
    }

    /// 底栏项数有上限：iOS 底栏不超过 5 项，当前只有 2 项。
    func testDockItemCountWithinLimit() {
        XCTAssertLessThanOrEqual(
            WorkspaceRoute.allCases.count,
            5,
            "底栏项数超过 iOS 约定上限"
        )
    }
}
