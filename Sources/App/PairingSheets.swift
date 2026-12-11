import SwiftUI
import UIKit
import UniformTypeIdentifiers

// MARK: - 配对导入与分享

/// 配对导入入口：从文件选择，或改用粘贴。
struct PairingImportSheet: View {
    @Environment(\.dismiss) private var dismiss
    var onFile: (URL) -> Void
    var onPaste: () -> Void
    var onCancel: () -> Void

    @State private var activePicker: PairingFilePicker?

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                Image(systemName: "person.badge.key")
                    .font(.system(size: 36, weight: .light))
                    .foregroundStyle(Palette.accent)

                Text("导入配对内容")
                    .font(TypeScale.cardTitle)

                Text("选择本项目导出的 XML pairing.plist，或粘贴内容。文件不能超过 64 KiB，且必须是 UTF-8 文本（不支持 binary plist）。导入后会先做真实 pair-verify，验证通过才保存。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                PrimaryActionButton(title: "从文件导入", systemImage: "square.and.arrow.down") {
                    presentFilePicker()
                }
                SecondaryActionButton(title: "粘贴导入", systemImage: "square.and.arrow.up.on.square") {
                    onPaste()
                    onCancel()
                    dismiss()
                }
            }
            .padding(20)
            .navigationTitle("导入配对")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", role: .cancel, action: {
                        onCancel()
                        dismiss()
                    })
                }
            }
        }
        .sheet(isPresented: $showPicker) {
            DocumentPickerHost(
                onPick: { url in
                    showPicker = false
                    onFile(url)
                },
                onCancel: { showPicker = false }
            )
        }
    }

    /// 侧载环境下 SwiftUI .fileImporter 静默失效（真机实测「选择导入文件无反应」），
    /// 改用 UIDocumentPickerViewController 直接呈现。
    ///
    /// 注意：不能在 sheet 里用 UIApplication 找根控制器再 present —— 本视图自己
    /// 就是 sheet 模态呈现的，从它身上再 present 会被静默吞掉（真机实测仍无反应）。
    /// 正确做法是用 UIViewControllerRepresentable 让它在自身层级 present。
    @State private var showPicker = false

    private func presentFilePicker() {
        showPicker = true
    }
}

/// 承载 UIDocumentPickerViewController 的桥接视图。
private struct DocumentPickerHost: UIViewControllerRepresentable {
    var onPick: (URL) -> Void
    var onCancel: () -> Void

    func makeUIViewController(context: Context) -> UIViewController {
        let host = UIViewController()
        host.view.backgroundColor = .clear
        // 延后到下一个 runloop：此时 host 已完成布局，可以安全 present。
        DispatchQueue.main.async {
            let picker = UIDocumentPickerViewController(documentTypes: ["public.data"], in: .open)
            picker.delegate = context.coordinator
            picker.modalPresentationStyle = .formSheet
            picker.allowsMultipleSelection = false
            host.present(picker, animated: true)
        }
        return host
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(onPick: onPick, onCancel: onCancel)
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let onPick: (URL) -> Void
        private let onCancel: () -> Void

        init(onPick: @escaping (URL) -> Void, onCancel: @escaping () -> Void) {
            self.onPick = onPick
            self.onCancel = onCancel
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            if let url = urls.first { onPick(url) } else { onCancel() }
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onCancel()
        }
    }
}

/// 粘贴 XML pairing.plist 内容的输入面板。
struct PastePairingView: View {
    @Environment(\.dismiss) private var dismiss
    var onConfirmRecord: (PairingRecord) -> Void
    var onCancel: () -> Void

    @State private var text = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                Text("导入配对内容")
                    .font(TypeScale.cardTitle)
                Text("粘贴本项目导出的 XML pairing.plist。内容含配对私钥，仅保存在可信位置；导入后会先做真实 pair-verify 验证，通过才保存。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                TextEditor(text: $text)
                    .font(.caption)
                    .onChange(of: text) { _, newValue in
                        // 超过上限就截断：parse 的正则扫描在超大文本上既慢又没意义。
                        let limit = PairingContent.maxBytes
                        if newValue.utf8.count > limit {
                            text = String(newValue.prefix(limit))
                            error = "内容超过 \(limit / 1024) KiB，已截断"
                        }
                    }
                    .textSelection(.enabled)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .glassSurface(.plain, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                    .frame(minHeight: 160)

                if let error {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(Palette.danger)
                        .fixedSize(horizontal: false, vertical: true)
                }

                PrimaryActionButton(title: "验证并导入", systemImage: "checkmark.circle.fill") {
                    // 只解析一次并直接传记录：此前按钮内解析一次、onConfirm 内又解析一次，
                    // 两次解析之间文本不变但状态可能已变，且浪费一次大文本正则扫描。
                    do {
                        let record = try PairingContent.parse(text)
                        onConfirmRecord(record)
                    } catch let parseError {
                        // 注意：catch 的隐式绑定不能叫 error —— 会与 @State var error 撞名，
                        // 触发 Swift 编译器的断言崩溃（TypeCheckDecl.cpp:2766）。
                        error = errorDescription(of: parseError)
                    }
                }
                .disabled(text.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            .padding(20)
            .navigationTitle("导入配对")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消", role: .cancel, action: {
                        onCancel()
                        dismiss()
                    })
                }
            }
        }
    }

    private func errorDescription(of error: Error) -> String {
        if let localized = error as? LocalizedError { return localized.errorDescription ?? "导入失败" }
        return "导入失败：\(error.localizedDescription)"
    }
}

/// 系统分享面板。
struct ShareSheet: UIViewControllerRepresentable {
    let file: String

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: [file], applicationActivities: nil)
        controller.popoverPresentationController?.sourceView = context.coordinator.sourceView
        return controller
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}

    final class Coordinator: NSObject {
        let sourceView: UIView
        init(sourceView: UIView) { self.sourceView = sourceView }
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(sourceView: UIView())
    }
}
