import Foundation
import SwiftUI

// MARK: - 页面状态

enum AccountsLoadState: Equatable {
    case idle
    case loading
    case loaded
    case failed(String)

    var isBusy: Bool { self == .loading }
}

enum AccountOperation: Equatable {
    case refreshing
    case deleting
}

// MARK: - 账号模型

/// 账号页状态源。列表、选择、逐账号操作与登录表单的提交状态都在这里；
/// 卡片自身的展开与确认状态留在卡片内部。
@Observable
@MainActor
final class AccountsModel {
    private static let cacheKey = "tf-relay.accounts.cache"

    private(set) var accounts: [StoreAccount] = []
    private(set) var loadState: AccountsLoadState = .idle
    private(set) var operations: [String: AccountOperation] = [:]
    private(set) var loginState: LoginSubmitState = .idle
    private(set) var scanMessage: String?

    var selected: Set<String> = []
    var searchText: String = ""

    private let client = RelayClient()
    private var refreshTasks: [String: Task<Void, Never>] = [:]
    private var loadTask: Task<Void, Never>?

    // MARK: 派生

    var isBusy: Bool { loadState.isBusy || !operations.isEmpty }

    var filteredAccounts: [StoreAccount] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return accounts }
        return accounts.filter { account in
            account.displayIdentifier.localizedCaseInsensitiveContains(query)
                || account.region?.name.localizedCaseInsensitiveContains(query) == true
                || account.apps.contains { $0.displayName.localizedCaseInsensitiveContains(query) }
        }
    }

    var totalAppCount: Int {
        accounts.reduce(0) { $0 + $1.appCount }
    }

    var selectionLabel: String? {
        selected.isEmpty ? nil : "已选 \(selected.count) 个账号"
    }

    // MARK: 缓存

    func restore() {
        guard let data = UserDefaults.standard.data(forKey: Self.cacheKey),
              let cached = try? JSONDecoder().decode([StoreAccount].self, from: data) else {
            return
        }
        accounts = cached
        loadState = .idle
    }

    private func persist() {
        guard let data = try? JSONEncoder().encode(accounts) else { return }
        UserDefaults.standard.set(data, forKey: Self.cacheKey)
    }

    // MARK: 列表

    func load(silently: Bool = false) async {
        loadTask?.cancel()
        if !silently { loadState = .loading }
        scanMessage = nil
        let task = Task { [weak self] in
            guard let self else { return }
            do {
                let root = try RelayAddress.stored().url()
                let device = DevicePublicInfo.current()
                let version = ClientVersion.stored()
                let value = try await self.client.listAccounts(root: root, client: version, device: device)
                await MainActor.run {
                    withAnimation(Motion.content) {
                        self.accounts = value.sorted { $0.displayIdentifier < $1.displayIdentifier }
                        self.loadState = .loaded
                    }
                    self.persist()
                }
            } catch {
                await MainActor.run {
                    if case RelayServiceError.cancelled = error {
                        self.loadState = .idle
                        return
                    }
                    self.loadState = .failed(error.localizedDescription)
                    self.scanMessage = error.localizedDescription
                }
            }
        }
        loadTask = task
        await task.value
    }

    // MARK: 逐账号操作

    func refresh(_ id: String) {
        guard operations[id] == nil else { return }
        operations[id] = .refreshing
        let task = Task { [weak self] in
            guard let self else { return }
            do {
                let root = try RelayAddress.stored().url()
                let device = DevicePublicInfo.current()
                let version = ClientVersion.stored()
                let account = try await self.client.refreshAccount(
                    id: id,
                    root: root,
                    client: version,
                    device: device,
                    onProgress: { progress in
                        Task { @MainActor in
                            self.scanMessage = progress.message.isEmpty ? nil : progress.message
                        }
                    }
                )
                await MainActor.run {
                    withAnimation(Motion.content) {
                        if let index = self.accounts.firstIndex(where: { $0.id == id }) {
                            self.accounts[index] = account
                        } else {
                            self.accounts.append(account)
                        }
                        self.operations[id] = nil
                    }
                    self.persist()
                }
            } catch {
                await MainActor.run {
                    self.operations[id] = nil
                    self.scanMessage = error.localizedDescription
                    Feedback.failure()
                }
            }
        }
        refreshTasks[id] = task
    }

    func remove(_ id: String) {
        guard operations[id] == nil else { return }
        operations[id] = .deleting
        Task { [weak self] in
            guard let self else { return }
            do {
                let root = try RelayAddress.stored().url()
                let device = DevicePublicInfo.current()
                let version = ClientVersion.stored()
                try await self.client.removeAccount(id: id, root: root, client: version, device: device)
                await MainActor.run {
                    withAnimation(Motion.content) {
                        self.accounts.removeAll { $0.id == id }
                        self.selected.remove(id)
                        self.operations[id] = nil
                    }
                    self.persist()
                    Feedback.success()
                }
            } catch {
                await MainActor.run {
                    self.operations[id] = nil
                    self.scanMessage = error.localizedDescription
                    Feedback.failure()
                }
            }
        }
    }

    // MARK: 登录

    func submitLogin(_ credentials: AccountCredentials) async {
        guard loginState.isSubmitting == false else { return }
        loginState = .submitting
        do {
            let suffix = try await StoreLoginCoordinator.shared.login(credentials: credentials) { message in
                Task { @MainActor in self.scanMessage = message }
            }
            let root = try RelayAddress.stored().url()
            let device = DevicePublicInfo.current()
            let version = ClientVersion.stored()
            _ = try await client.importAccount(
                root: root,
                materials: suffix,
                client: version,
                device: device
            )
            await MainActor.run {
                self.loginState = .success
                Feedback.success()
            }
            await load(silently: true)
        } catch let error as StoreLoginError {
            await MainActor.run {
                self.loginState = .failed(error)
                Feedback.failure()
            }
        } catch {
            await MainActor.run {
                self.loginState = .failed(.transport(error.localizedDescription))
                Feedback.failure()
            }
        }
    }

    func clearLoginState() {
        loginState = .idle
    }

    // MARK: 重置

    func resetLogin() {
        Task { [weak self] in
            guard let self else { return }
            do {
                let root = try RelayAddress.stored().url()
                try await self.client.reset(root: root)
                Keychain.delete(account: KeychainKey.loginIdentity)
                Keychain.delete(account: KeychainKey.amdState)
                await MainActor.run {
                    withAnimation(Motion.content) {
                        self.accounts.removeAll()
                        self.selected.removeAll()
                    }
                    self.persist()
                    self.scanMessage = "已重置中转登录与本地登录身份"
                }
            } catch {
                await MainActor.run {
                    self.scanMessage = "远端重置失败，本地保留：\(error.localizedDescription)"
                }
            }
        }
    }

    // MARK: 选择

    func toggleSelection(_ id: String) {
        if selected.contains(id) { selected.remove(id) } else { selected.insert(id) }
    }

    func clearSelection() {
        selected.removeAll()
    }
}