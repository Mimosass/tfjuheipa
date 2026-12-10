import Foundation

// MARK: - 开发者镜像：签名请求与镜像服务帧

// 对应源项目 src/rsd/developerImage/{personalize,plist,upload}.ts 中
// **不依赖设备连接**的部分：
//   1. 向 gs.apple.com 的 TSS 请求体构造（字段集合与顺序）
//   2. TSS 响应的判定与 ApImg4Ticket 提取
//   3. mobile_image_mounter 服务的长度前缀 plist 帧（4 字节大端长度 + XML）
//
// 尚未实现：拿到设备侧 BoardId/ChipID/ECID/Nonce（需要 RSD 会话查询），
// 以及上传/挂载的完整交互。这两段没有设备无法收敛，见 docs/REMAINING.md。

enum DeveloperImageSigner {
    /// TSS 端点。与源实现一致：不带任何 TSS 客户端参数。
    static let endpoint = URL(string: "https://gs.apple.com/TSS/controller?action=2")!

    static let hostPlatformInfo = "mac"
    static let versionInfo = "libauthinstall-1104.0.9"

    struct Identifiers: Sendable {
        var board: UInt64
        var chip: UInt64
        var ecid: UInt64
        var nonce: Data
        /// 设备返回里以 `Ap,` 开头的额外字段，原样透传给 TSS。
        var extra: [(String, Any)]
    }

    /// 构造 TSS 请求体（plist 文本）。
    /// `SepNonce` 是 20 字节随机数；`@UUID` 每次请求不同。
    static func requestBody(identifiers: Identifiers, sepNonce: Data = RSDCrypto.randomBytes(20)) throws -> Data {
        var pairs: [(String, ImagePlist.Value)] = [
            ("@HostPlatformInfo", .string(hostPlatformInfo)),
            ("@VersionInfo", .string(versionInfo)),
            ("@UUID", .string(UUID().uuidString.uppercased())),
            ("@ApImg4Ticket", .bool(true)),
            ("@BBTicket", .bool(true)),
            ("ApBoardID", .int(Int(identifiers.board))),
            ("ApChipID", .int(Int(identifiers.chip))),
            ("ApECID", .int(Int(identifiers.ecid))),
            ("ApNonce", .data(identifiers.nonce)),
            ("ApProductionMode", .bool(true)),
            ("ApSecurityDomain", .int(1)),
            ("ApSecurityMode", .bool(true)),
            ("SepNonce", .data(sepNonce)),
            ("UID_MODE", .bool(false)),
            ("LoadableTrustCache", .dictionary([
                ("Digest", .data(Bytes.fromHex(DeveloperImage.assets[0].digest))),
                ("Trusted", .bool(true)),
                ("EPRO", .bool(true)),
                ("ESEC", .bool(true))
            ])),
            ("PersonalizedDMG", .dictionary([
                ("Digest", .data(Bytes.fromHex(DeveloperImage.assets[1].digest))),
                ("Name", .string("DeveloperDiskImage")),
                ("Trusted", .bool(true)),
                ("EPRO", .bool(true)),
                ("ESEC", .bool(true))
            ]))
        ]
        // 设备返回的 Ap,* 字段原样附加，保持顺序。
        for (key, value) in identifiers.extra where key.hasPrefix("Ap,") {
            if let text = value as? String {
                pairs.append((key, .string(text)))
            } else if let number = value as? NSNumber {
                pairs.append((key, .int(number.intValue)))
            } else if let data = value as? Data {
                pairs.append((key, .data(data)))
            }
        }
        return try ImagePlist.encode(.dictionary(pairs))
    }

    /// 判定 TSS 响应并取出签名票据。
    /// 源实现要求 HTTP 200、`MESSAGE=SUCCESS`、且正文里含 ApImg4Ticket 的 data 块。
    static func parseTicket(statusCode: Int, body: String) throws -> Data {
        let message = firstMatch(body, pattern: #"MESSAGE=([^&]*)"#) ?? "未知签名响应"
        guard statusCode == 200, message == "SUCCESS" else {
            throw DeveloperImageSignError.tssRejected(http: statusCode, message: String(message.prefix(160)))
        }
        guard let encoded = firstMatch(body, pattern: #"<key>ApImg4Ticket</key>\s*<data>([\s\S]*?)</data>"#) else {
            throw DeveloperImageSignError.missingTicket
        }
        let compact = encoded.filter { !$0.isWhitespace }
        guard let ticket = Data(base64Encoded: compact), !ticket.isEmpty else {
            throw DeveloperImageSignError.invalidTicket
        }
        guard ticket.count <= 65_536 else { throw DeveloperImageSignError.invalidTicket }
        return ticket
    }

    /// 按 utf16 偏移取子串；越界返回 nil 而不是崩溃。
    private static func safeSubstring(_ text: String, _ range: NSRange) -> String? {
        let total = text.utf16.count
        guard range.location != NSNotFound,
              range.location >= 0, range.length >= 0,
              range.location + range.length <= total else { return nil }
        let start = text.utf16.index(text.utf16.startIndex, offsetBy: range.location)
        let end = text.utf16.index(start, offsetBy: range.length)
        return String(text.utf16[start ..< end])
    }

    private static func firstMatch(_ text: String, pattern: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.dotMatchesLineSeparators]),
              let match = regex.firstMatch(in: text, range: NSRange(location: 0, length: text.utf16.count)),
              match.numberOfRanges > 1 else { return nil }
        return safeSubstring(text, match.range(at: 1))
    }
}

enum DeveloperImageSignError: LocalizedError {
    case tssRejected(http: Int, message: String)
    case missingTicket
    case invalidTicket
    case unsupportedDevice

    var errorDescription: String? {
        switch self {
        case .tssRejected(let http, let message):
            return "开发者镜像签名失败（HTTP \(http)）：\(message)"
        case .missingTicket: return "Apple 未返回镜像签名"
        case .invalidTicket: return "Apple 返回的镜像签名长度无效"
        case .unsupportedDevice: return "当前设备不在传统开发者镜像的支持列表中，需要兼容镜像资源"
        }
    }
}

// MARK: - 镜像 plist

/// 镜像协议用的 plist：`<data>` 走 base64，整数用十进制，数组/字典保持插入顺序。
enum ImagePlist {
    enum Value {
        case string(String)
        case bool(Bool)
        case int(Int)
        case data(Data)
        case array([Value])
        case dictionary([(String, Value)])
    }

    static func encode(_ value: Value) throws -> Data {
        var xml = #"<?xml version="1.0" encoding="UTF-8"?>"#
        xml += #"<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">"#
        xml += #"<plist version="1.0">"# + node(value) + "</plist>"
        return Data(xml.utf8)
    }

    private static func node(_ value: Value) -> String {
        switch value {
        case .string(let text):
            return "<string>\(escape(text))</string>"
        case .bool(let flag):
            return flag ? "<true/>" : "<false/>"
        case .int(let number):
            return "<integer>\(number)</integer>"
        case .data(let data):
            return "<data>\(data.base64EncodedString())</data>"
        case .array(let items):
            return "<array>" + items.map(node).joined() + "</array>"
        case .dictionary(let pairs):
            return "<dict>" + pairs.map { "<key>\(escape($0.0))</key>\(node($0.1))" }.joined() + "</dict>"
        }
    }

    private static func escape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&apos;")
    }

    /// 按 utf16 偏移取子串；越界返回 nil 而不是崩溃。
    private static func safeSubstring(_ text: String, _ range: NSRange) -> String? {
        let total = text.utf16.count
        guard range.location != NSNotFound,
              range.location >= 0, range.length >= 0,
              range.location + range.length <= total else { return nil }
        let start = text.utf16.index(text.utf16.startIndex, offsetBy: range.location)
        let end = text.utf16.index(start, offsetBy: range.length)
        return String(text.utf16[start ..< end])
    }

    /// 只取内部固定协议键；不接收用户输入。
    static func string(_ xml: String, key: String) -> String? {
        let pattern = "<key>\(key)</key>\\s*<string>([^<]*)</string>"
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: xml, range: NSRange(location: 0, length: xml.utf16.count)),
              match.numberOfRanges > 1 else { return nil }
        return safeSubstring(xml, match.range(at: 1))
    }

    static func hasTrue(_ xml: String, key: String) -> Bool {
        xml.range(of: "<key>\(key)</key>\\s*<true\\s*/>", options: .regularExpression) != nil
    }
}

// MARK: - 镜像服务帧

/// mobile_image_mounter 的线路格式：4 字节大端长度 + XML plist 正文。
enum ImageServiceFrame {
    static let maxBody = 1_048_576

    static func encode(_ plist: Data) throws -> Data {
        guard plist.count <= maxBody else { throw ImageFrameError.tooLarge }
        var frame = Bytes.u32be(UInt32(plist.count))
        frame.append(plist)
        return frame
    }

    static func decode(reader: BufferedReader) async throws -> String {
        let header = try await reader.readExact(4)
        let length = Int(try Bytes.readU32BE(header, 0))
        guard length >= 1, length <= maxBody else { throw ImageFrameError.invalidLength(length) }
        let body = try await reader.readExact(length)
        guard let xml = String(data: body, encoding: .utf8), xml.hasPrefix("<?xml") else {
            throw ImageFrameError.notPlist
        }
        if ImagePlist.string(xml, key: "Error") != nil { throw ImageFrameError.deviceError }
        return xml
    }
}

enum ImageFrameError: LocalizedError {
    case tooLarge
    case invalidLength(Int)
    case notPlist
    case deviceError

    var errorDescription: String? {
        switch self {
        case .tooLarge: return "镜像请求超过 1 MiB"
        case .invalidLength(let length): return "镜像服务帧长度无效：\(length)"
        case .notPlist: return "镜像服务响应不是 plist"
        case .deviceError: return "设备拒绝了镜像服务请求"
        }
    }
}