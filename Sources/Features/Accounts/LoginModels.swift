import Foundation

// MARK: - 登录输入

/// 登录表单提交的内容。密码与验证码只在当前操作内使用，不落盘、不进日志。
struct AccountCredentials: Sendable {
    var appleId: String
    var password: String
    var verificationCode: String?
    /// 用户已收到验证码：直接进入补码，不再发一次无验证码的登录请求。
    var continueVerification: Bool = false
}

// MARK: - 登录状态

enum LoginSubmitState: Equatable {
    case idle
    case submitting
    case success
    case failed(StoreLoginError)

    var isSubmitting: Bool { self == .submitting }

    var message: String? {
        switch self {
        case .idle, .submitting: return nil
        case .success: return "账号已导入中转"
        case .failed(let error): return error.message
        }
    }

    var needsVerificationCode: Bool {
        if case .failed(.verificationRequired) = self { return true }
        if case .failed(.rejected(_, true, _)) = self { return true }
        return false
    }

    var retryAfter: Int? {
        if case .failed(.rateLimited(let seconds, _)) = self { return seconds }
        return nil
    }
}

// MARK: - 登录错误

enum StoreLoginError: Equatable, LocalizedError {
    /// 需要六位验证码。
    case verificationRequired
    /// 凭据被拒绝；`canContinue` 表示可以补验证码再试。
    case rejected(String, Bool, String?)
    /// 设备被限速。
    case rateLimited(Int, String)
    /// 传输或运行时故障。
    case transport(String)
    /// 用户取消。
    case cancelled

    var message: String {
        switch self {
        case .verificationRequired:
            return "请输入 Apple 发来的六位验证码"
        case .rejected(let message, _, _):
            return message
        case .rateLimited(_, let message):
            return message
        case .transport(let message):
            return message
        case .cancelled:
            return "已取消登录"
        }
    }

    var errorDescription: String? { message }
}