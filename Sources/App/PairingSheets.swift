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

    @State private var showFile = false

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
                    showFile = true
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
        .fileImporter(
            isPresented: $showFile,
            allowedContentTypes: [UTType.xml, UTType(filenameExtension: "plist")!],
            allowsMultipleSelection: false,
            onCompletion: { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first { onFile(url) }
                case .failure(let error):
                    // 取消与失败都原样交回；面板不做额外处理。
                    onCancel()
                    _ = error
                }
            }
        )
    }
}

/// 粘贴 XML pairing.plist 内容的输入面板。
struct PastePairingView: View {
    @Environment(\.dismiss) private var dismiss
    var onConfirm: (String) -> Void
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
                    guard let parsed = try? PairingContent.parse(text) else {
                        error = "配对内容格式无效，请检查后重试"
                        return
                    }
                    _ = parsed
                    onConfirm(text)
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
