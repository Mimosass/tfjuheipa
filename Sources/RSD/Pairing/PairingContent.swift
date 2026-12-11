import Foundation
import UIKit

// MARK: - 配对内容的导入与导出

// 对应源项目 src/rsd/import.ts 与 src/rsd/export.ts：
// 只接受导出格式的平面 XML plist（不支持 binary plist、嵌套值、注释或外部实体），
// 上限 64 KiB；导入后必须经真实 pair-verify 通过才落盘。

enum PairingContent {
    /// 导出文件的字段上限。
    static let maxBytes = 64 * 1024

    /// 只支持本项目导出格式的 XML plist。
    enum ParseError: LocalizedError {
        case notXmlPlist
        case fieldStructureInvalid
        case duplicateField
        case keyMustBeData(String)
        case invalidBase64(String)
        case canonicalBase64Mismatch(String, Int)
        case identifierNotString
        case identifierEmpty
        case tooLarge(Int)

        var errorDescription: String? {
            switch self {
            case .notXmlPlist: return "仅支持导出格式的 XML plist（不支持 binary plist）"
            case .fieldStructureInvalid: return "plist 字段结构或类型无效"
            case .duplicateField: return "plist 包含重复字段"
            case .keyMustBeData(let name): return "plist 的 \(name) 必须为 data"
            case .invalidBase64(let name): return "plist 的 \(name) 不是合法 base64"
            case .canonicalBase64Mismatch(let name, let length):
                return "plist 的 \(name) 必须为规范 base64，解码长度为 \(length) 字节"
            case .identifierNotString: return "plist 的 identifier 必须为 string"
            case .identifierEmpty: return "plist 的 identifier 不能为空"
            case .tooLarge(let size): return "配对内容不能超过 64 KiB（实际 \(size) 字节）"
            }
        }
    }

    private struct Field {
        var type: String
        var text: String
    }

    // MARK: 解析

    /// 按 utf16 偏移取子串；越界返回空串而不是崩溃。
    private static func substring(_ text: String, _ range: NSRange) -> String {
        let total = text.utf16.count
        guard range.location >= 0,
              range.length >= 0,
              range.location + range.length <= total else { return "" }
        let start = text.utf16.index(text.utf16.startIndex, offsetBy: range.location)
        let end = text.utf16.index(start, offsetBy: range.length)
        return String(text.utf16[start ..< end]) ?? ""
    }

    static func parse(_ xml: String) throws -> PairingRecord {
        if xml.utf8.count > maxBytes { throw ParseError.tooLarge(xml.utf8.count) }

        var root = xml
        if root.hasPrefix("\u{FEFF}") { root.removeFirst() }
        let headerPattern = #"^\s*(?:<\?xml\s+version="1\.0"(?:\s+encoding="UTF-8")?\s*\?>\s*)?(?:<!DOCTYPE plist PUBLIC "-\/\/Apple\/\/DTD PLIST 1\.0\/\/EN" "http:\/\/www\.apple\.com\/DTDs\/PropertyList-1\.0\.dtd">\s*)?<plist\s+version="1\.0"\s*>\s*<dict>([\s\S]*?)<\/dict>\s*<\/plist>\s*$"#
        // 全程用 utf16 偏移构造 NSRange：避免 String.Index 与 NSRange 互转时的
        // 相对位置歧义（此前因此在多字段输入上越界崩溃）。
        guard let headerRegex = try? NSRegularExpression(pattern: headerPattern, options: [.dotMatchesLineSeparators]),
              let headerMatch = headerRegex.firstMatch(
                  in: root,
                  range: NSRange(location: 0, length: root.utf16.count)
              ),
              headerMatch.numberOfRanges > 1 else {
            throw ParseError.notXmlPlist
        }
        let body = Self.substring(root, headerMatch.range(at: 1))

        var fields: [String: Field] = [:]
        let entry = #"\s*<key>([^<]*)<\/key>\s*<(string|data)>([^<]*)<\/(string|data)>"#
        guard let entryRegex = try? NSRegularExpression(pattern: entry, options: [.dotMatchesLineSeparators]) else {
            throw ParseError.fieldStructureInvalid
        }
        // 一次性取出全部匹配（绝对偏移），再逐段校验匹配之间的内容只能是空白：
        // 这样既不依赖增量 offset，也保证了「平铺、无嵌套」的结构约束。
        let bodyRange = NSRange(location: 0, length: body.utf16.count)
        var cursor = 0
        for match in entryRegex.matches(in: body, range: bodyRange) {
            let whole = match.range(at: 0)
            let gap = NSRange(location: cursor, length: max(0, whole.location - cursor))
            if !Self.substring(body, gap).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw ParseError.fieldStructureInvalid
            }
            cursor = whole.location + whole.length

            let key = try decodeXMLString(Self.substring(body, match.range(at: 1)))
            if fields[key] != nil { throw ParseError.duplicateField }
            let type = Self.substring(body, match.range(at: 2))
            let text = Self.substring(body, match.range(at: 3))
            guard type == Self.substring(body, match.range(at: 4)) else {
                throw ParseError.fieldStructureInvalid
            }
            fields[key] = Field(type: type, text: text)
        }
        let tail = NSRange(location: cursor, length: max(0, body.utf16.count - cursor))
        if !Self.substring(body, tail).trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw ParseError.fieldStructureInvalid
        }
        if fields.isEmpty { throw ParseError.fieldStructureInvalid }

        guard let identifierField = fields["identifier"], identifierField.type == "string" else {
            throw ParseError.identifierNotString
        }
        let identifier = try decodeXMLString(identifierField.text)
        if identifier.trimmingCharacters(in: .whitespaces).isEmpty { throw ParseError.identifierEmpty }

        // 私钥最后解析：避免前序字段失败时私钥已经分配。
        let publicKey = try readDataField(fields, "public_key", length: 32)
        let altIrk = try readDataField(fields, "alt_irk", length: 16)
        let privateKey = try readDataField(fields, "private_key", length: 32)

        // 设备名与 UDID 是可选字段：真机导出的 pairing 文件带这两个键
        // （如 device_name = "HUAWEI Mate 90 Pro Max"），缺失时才回退。
        // 此前硬编码成「导入的设备」并在界面上显示错误的名字。
        let deviceName = try? decodeXMLString(fields["device_name"]?.text ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let deviceUDID = try? decodeXMLString(fields["device_udid"]?.text ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        return PairingRecord(
            deviceName: (deviceName?.isEmpty == false) ? deviceName! : "导入的设备",
            identifier: identifier,
            privateKey: privateKey,
            publicKey: publicKey,
            altIrk: altIrk,
            hostAltIRK: nil,
            deviceUDID: deviceUDID ?? "",
            pairedAt: Date()
        )
    }

    private static func readDataField(_ fields: [String: Field], _ name: String, length: Int) throws -> Data {
        guard let field = fields[name], field.type == "data" else { throw ParseError.keyMustBeData(name) }
        let text = field.text.replacingOccurrences(of: "\t\n\r ", with: "")
        guard let decoded = Data(base64Encoded: text) else { throw ParseError.invalidBase64(name) }
        guard decoded.count == length, decoded.base64EncodedString() == text else {
            throw ParseError.canonicalBase64Mismatch(name, length)
        }
        return decoded
    }

    private static func decodeXMLString(_ text: String) throws -> String {
        // 与源实现一致：拒绝 < 与控制字符，但允许 \t \n \r。
        for scalar in text.unicodeScalars {
            let value = scalar.value
            if value == 0x3c || (value < 0x20 && !(0x09 ... 0x0d).contains(value)) {
                throw ParseError.fieldStructureInvalid
            }
        }
        if let range = text.range(of: "&(?!(?:amp|lt|gt|quot|apos);)", options: .regularExpression) {
            throw ParseError.fieldStructureInvalid
        }
        return text.replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&apos;", with: "'")
    }

    // MARK: 导出

    /// 导出为项目自有的平面 XML plist（含私钥，可直接分享给可信位置）。
    static func exportXML(_ record: PairingRecord) throws -> String {
        func escape(_ value: String) -> String {
            value.replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
        }
        return """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
        <key>identifier</key><string>\(escape(record.identifier))</string>
        <key>public_key</key><data>\(record.publicKey.base64EncodedString())</data>
        <key>private_key</key><data>\(record.privateKey.base64EncodedString())</data>
        <key>alt_irk</key><data>\(record.altIrk.base64EncodedString())</data>
        <key>device_name</key><string>\(escape(record.deviceName))</string>
        <key>device_udid</key><string>\(escape(record.deviceUDID))</string>
        </dict></plist>
        """
    }

    // MARK: 文件

    /// 读取用户选定的 plist 文件（UIDocumentPickerViewController）。
    static func readSelectedFile(url: URL) throws -> PairingRecord {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw PairingIOError.readFailed(error.localizedDescription)
        }
        guard !data.isEmpty, data.count <= maxBytes else { throw PairingIOError.sizeInvalid }
        guard let xml = String(data: data, encoding: .utf8) else {
            throw PairingIOError.notUTF8
        }
        return try parse(xml)
    }

    /// 导出到临时文件并交给系统分享面板。
    static func exportToShare(record: PairingRecord, log: @escaping (String) -> Void) -> URL {
        let fileName = "testflight-pairing-\(UUID().uuidString).plist"
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(fileName)
        do {
            let xml = try exportXML(record)
            try xml.write(to: directory, atomically: true, encoding: .utf8)
            log("已生成配对内容临时文件，分享结束后删除")
        } catch {
            log("配对内容导出失败：\(error.localizedDescription)")
        }
        return directory
    }
}

enum PairingIOError: LocalizedError {
    case readFailed(String)
    case sizeInvalid
    case notUTF8

    var errorDescription: String? {
        switch self {
        case .readFailed(let message): return "读取配对文件失败：\(message)"
        case .sizeInvalid: return "请选择不超过 64 KiB 的非空 plist 文件"
        case .notUTF8: return "配对文件不是有效的 UTF-8 文本"
        }
    }
}

// MARK: - 文件选择

/// 用 UIDocumentPickerViewController 选 plist（侧载环境下 .fileImporter 不可用，见 README）。
final class PairingFilePicker: NSObject, UIDocumentPickerDelegate {
    private let lock = NSLock()
    private var pending: CheckedContinuation<URL?, Error>?

    func pick(in viewController: UIViewController) async throws -> URL? {
        try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            pending = continuation
            lock.unlock()
            // .mobiledevicepairing 是动态 UTI（dyn.ah62d4…），既不 conforms to
            // public.xml 也不 conforms to com.apple.property-list——按这两个类型
            // 过滤会让它直接置灰不可选（真机实测「选择配对文件没反应」）。
            // 改用 public.data 放行所有文件，内容是否合法由 parse 判定。
            let controller = UIDocumentPickerViewController(documentTypes: ["public.data"], in: .open)
            controller.delegate = self
            controller.modalPresentationStyle = .formSheet
            DispatchQueue.main.async {
                viewController.present(controller, animated: true)
            }
        }
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt documentURLs: [URL]) {
        finish(documentURLs.first)
        controller.dismiss(animated: true)
    }

    /// 用户取消时必须 resume continuation，否则调用方会永久挂起。
    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        finish(nil)
        controller.dismiss(animated: true)
    }

    private func finish(_ value: URL?) {
        lock.lock()
        let pending = self.pending
        self.pending = nil
        lock.unlock()
        pending?.resume(returning: value)
    }
}
