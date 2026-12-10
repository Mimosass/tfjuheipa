import Foundation

// MARK: - 登录协调器

/// 商店登录：原生 HTTP 走 Apple 的 `/auth/v1/native`，AMD/SAP 在 WKWebView 里的 WASM 运行时生成。
/// 本文件是唯一对外入口；UI 只看到「材料」或「错误」。
actor StoreLoginCoordinator {
    static let shared = StoreLoginCoordinator()

    private init() {}

    var isRuntimeWired: Bool { StoreLoginRuntime.isAvailable }

    /// 执行一次登录并返回可导入中转的材料。
    /// 密码与验证码只在本次调用内使用。
    func login(
        credentials: AccountCredentials,
        progress: @escaping @Sendable (String) -> Void
    ) async throws -> LoginMaterials {
        guard StoreLoginRuntime.isAvailable else {
            throw StoreLoginError.transport("登录运行时尚未接入：当前构建缺少 WASM 登录桥")
        }
        return try await StoreLoginRuntime.shared.performLogin(credentials: credentials, progress: progress)
    }
}

/// WASM 登录运行时是否可用。运行时资源随包加载，因此这里只判断资源是否存在。
enum StoreLoginRuntime {
    static var isAvailable: Bool {
        guard let url = Bundle.main.url(forResource: "StoreLogin", withExtension: nil) else { return false }
        let wasm = url.appendingPathComponent("sap.wasm")
        return FileManager.default.fileExists(atPath: wasm.path)
    }

    static var shared: StoreLoginRuntimeBridge { StoreLoginRuntimeBridge.shared }
}

/// 桥接层占位：真正的 WKWebView + 本地 scheme 服务在登录阶段接入。
/// 故意不返回假数据：不可用时抛出明确错误，界面如实显示。
final class StoreLoginRuntimeBridge: @unchecked Sendable {
    static let shared = StoreLoginRuntimeBridge()

    private init() {}

    func performLogin(
        credentials: AccountCredentials,
        progress: @escaping @Sendable (String) -> Void
    ) async throws -> LoginMaterials {
        throw StoreLoginError.transport("登录运行时尚未接入")
    }
}