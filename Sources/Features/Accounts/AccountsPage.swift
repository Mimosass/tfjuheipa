import SwiftUI

/// 账号页：账号列表、添加、详情、刷新与删除。
struct AccountsPage: View {
    @Environment(AccountsModel.self) private var accounts
    @Environment(RelayModel.self) private var relay
    @State private var showAddAccount = false
    @State private var confirmReset = false
    @State private var expandedID: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                header
                if let message = accounts.scanMessage {
                    Label(message, systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                searchField
                content
            }
            .padding(.horizontal, 20)
            .padding(.top, 4)
            .padding(.bottom, 28)
        }
        .scrollDismissesKeyboard(.interactively)
        .scrollEdgeEffectStyle(.soft, for: .top)
        .sheet(isPresented: $showAddAccount) {
            AddAccountView()
                .presentationDetents([.medium, .large])
                .presentationBackground(.regularMaterial)
        }
        .confirmationDialog("重置登录会清空中转侧账号与本机登录身份，配对与地址保留。", isPresented: $confirmReset, titleVisibility: .visible) {
            Button("重置登录", role: .destructive) { accounts.resetLogin() }
            Button("取消", role: .cancel) {}
        }
        .task {
            // 测试宿主里不发真实请求（见 AppRootView 的同一守卫）。
            guard !ProcessInfo.processInfo.isRunningUnitTests else { return }
            if accounts.accounts.isEmpty, accounts.loadState == .idle {
                await accounts.load()
            }
        }
    }

    // MARK: 头部

    private var header: some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Accounts")
                    .font(TypeScale.wordmark(30))
                    .foregroundStyle(.primary)
                Text(accounts.accounts.isEmpty ? "尚无账号" : "\(accounts.accounts.count) 个账号 · \(accounts.totalAppCount) 个 App")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .contentTransition(.opacity)
            }
            Spacer(minLength: 8)
            HStack(spacing: 8) {
                Button {
                    showAddAccount = true
                } label: {
                    Image(systemName: "plus")
                        .font(.body.weight(.semibold))
                        .frame(width: 44, height: 44)
                }
                .buttonStyle(.plain)
                .glassSurface(.emphasized, in: Circle(), interactive: true)
                .accessibilityLabel("添加账号")

                Menu {
                    Button("刷新全部", systemImage: "arrow.clockwise") {
                        Task { await accounts.load() }
                    }
                    if !accounts.selected.isEmpty {
                        Button("清除选择", systemImage: "xmark.circle") {
                            withAnimation(Motion.state) { accounts.clearSelection() }
                        }
                    }
                    Divider()
                    Button("重置登录", systemImage: "arrow.counterclockwise", role: .destructive) {
                        confirmReset = true
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.body.weight(.semibold))
                        .frame(width: 44, height: 44)
                        .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .glassSurface(.plain, in: Circle(), interactive: true)
                .accessibilityLabel("更多操作")
            }
        }
    }

    // MARK: 搜索

    private var searchField: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.secondary)
            TextField("搜索账号、地区或 App", text: Binding(
                get: { accounts.searchText },
                set: { accounts.searchText = $0 }
            ))
            .font(.subheadline)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            if !accounts.searchText.isEmpty {
                Button {
                    accounts.searchText = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.tertiary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("清除搜索")
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .glassCard(.plain, radius: 13)
    }

    // MARK: 内容

    @ViewBuilder
    private var content: some View {
        if accounts.loadState == .loading, accounts.accounts.isEmpty {
            loadingState
        } else if case .failed(let message) = accounts.loadState, accounts.accounts.isEmpty {
            errorState(message)
        } else if accounts.accounts.isEmpty {
            emptyState
        } else {
            LazyVStack(spacing: 10) {
                ForEach(accounts.filteredAccounts) { account in
                    AccountCardView(
                        account: account,
                        operation: accounts.operations[account.id],
                        isExpanded: expandedID == account.id,
                        onToggle: {
                            withAnimation(Motion.card) {
                                expandedID = expandedID == account.id ? nil : account.id
                            }
                        },
                        onRefresh: { accounts.refresh(account.id) },
                        onDelete: { accounts.remove(account.id) }
                    )
                    .transition(.opacity.combined(with: .scale(scale: 0.98)))
                }
            }
        }
    }

    private var loadingState: some View {
        Card {
            HStack(spacing: 12) {
                ProgressView()
                Text("正在从中转读取账号…")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func errorState(_ message: String) -> some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                Label("读取失败", systemImage: "exclamationmark.triangle.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Palette.danger)
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                SecondaryActionButton(title: "重试", systemImage: "arrow.clockwise") {
                    Task { await accounts.load() }
                }
            }
        }
    }

    private var emptyState: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Image(systemName: "person.crop.circle.badge.plus")
                    .font(.system(size: 34, weight: .light))
                    .foregroundStyle(Palette.accent)
                Text("还没有连接到中转的账号")
                    .font(.subheadline.weight(.semibold))
                Text("先在中转页确认地址可用，再在这里添加 Apple ID。密码只在登录时发送给 Apple，不会保存。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                SecondaryActionButton(title: "添加账号", systemImage: "plus") {
                    showAddAccount = true
                }
            }
        }
    }
}