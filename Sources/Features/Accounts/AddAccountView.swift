import SwiftUI

/// 添加账号：先填 Apple ID 与密码；需要验证码时在同一张卡内补六位码。
struct AddAccountView: View {
    @Environment(AccountsModel.self) private var accounts
    @Environment(\.dismiss) private var dismiss

    @State private var appleId = ""
    @State private var password = ""
    @State private var verificationCode = ""
    @FocusState private var focus: Field?

    private enum Field { case appleId, password, code }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    fields
                    feedback
                    submitButton
                    privacyNote
                }
                .padding(20)
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle("添加账号")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") {
                        accounts.clearLoginState()
                        dismiss()
                    }
                }
                ToolbarItem(placement: .keyboard) {
                    HStack {
                        Spacer()
                        Button("收起键盘") { focus = nil }
                    }
                }
            }
            .onChange(of: accounts.loginState) { _, newValue in
                if newValue == .success {
                    Task {
                        try? await Task.sleep(nanoseconds: 600_000_000)
                        dismiss()
                    }
                }
                if case .failed = newValue {
                    // 需要补码时直接把焦点送到验证码输入框。
                    if case .failed(.verificationRequired) = newValue {
                        focus = .code
                    }
                }
            }
        }
    }

    // MARK: 输入

    private var fields: some View {
        VStack(alignment: .leading, spacing: 12) {
            field(label: "Apple ID", systemImage: "at") {
                TextField("name@example.com", text: $appleId)
                    .textContentType(.username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.emailAddress)
                    .focused($focus, equals: .appleId)
                    .submitLabel(.next)
                    .onSubmit { focus = .password }
            }

            field(label: "密码", systemImage: "key") {
                SecureField("Apple ID 密码", text: $password)
                    .textContentType(.password)
                    .focused($focus, equals: .password)
                    .submitLabel(.go)
                    .onSubmit { submit() }
            }

            if accounts.loginState.needsVerificationCode {
                field(label: "验证码", systemImage: "number") {
                    TextField("六位数字", text: $verificationCode)
                        .keyboardType(.numberPad)
                        .textContentType(.oneTimeCode)
                        .focused($focus, equals: .code)
                        .onChange(of: verificationCode) { _, value in
                            verificationCode = String(value.filter(\.isNumber).prefix(6))
                        }
                }
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .animation(Motion.content, value: accounts.loginState.needsVerificationCode)
    }

    private func field<Content: View>(label: String, systemImage: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(label, systemImage: systemImage)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            content()
                .font(.body)
                .padding(.horizontal, 12)
                .padding(.vertical, 11)
                .glassSurface(.plain, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
        }
    }

    // MARK: 反馈

    @ViewBuilder
    private var feedback: some View {
        if let message = accounts.loginState.message {
            let isError = accounts.loginState != .success
            Label(message, systemImage: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .font(.caption)
                .foregroundStyle(isError ? Palette.danger : Palette.success)
                .fixedSize(horizontal: false, vertical: true)
                .transition(.opacity)
        }
        if let seconds = accounts.loginState.retryAfter {
            Label("商店限制登录，请 \(seconds) 秒后重试", systemImage: "clock.badge.exclamationmark")
                .font(.caption)
                .foregroundStyle(Palette.warning)
        }
    }

    // MARK: 提交

    private var submitButton: some View {
        let submitting = accounts.loginState.isSubmitting
        return PrimaryActionButton(
            title: submitting ? "登录中…" : (accounts.loginState.needsVerificationCode ? "提交验证码" : "登录并导入"),
            systemImage: submitting ? nil : "person.badge.key",
            isEnabled: canSubmit && !submitting
        ) {
            focus = nil
            submit()
        }
    }

    private var canSubmit: Bool {
        let idOK = !appleId.trimmingCharacters(in: .whitespaces).isEmpty
        let passwordOK = !password.isEmpty
        if accounts.loginState.needsVerificationCode {
            return idOK && passwordOK && verificationCode.count == 6
        }
        return idOK && passwordOK
    }

    private func submit() {
        guard canSubmit else { return }
        let credentials = AccountCredentials(
            appleId: appleId.trimmingCharacters(in: .whitespaces),
            password: password,
            verificationCode: verificationCode.isEmpty ? nil : verificationCode,
            continueVerification: accounts.loginState.needsVerificationCode
        )
        Task { await accounts.submitLogin(credentials) }
    }

    private var privacyNote: some View {
        Label("密码与验证码只在本次操作中发送给 Apple，不会保存，也不会发给中转。", systemImage: "lock.shield")
            .font(.caption2)
            .foregroundStyle(.tertiary)
            .fixedSize(horizontal: false, vertical: true)
    }
}