import Foundation

// MARK: - 镜像服务（mobile_image_mounter）

// 依据源项目 src/rsd/developerImage/{query,upload}.ts：
// 这个服务不走 HTTP/2，而是「原始连接到服务端口 + 4 字节大端长度前缀的 XML plist」。
// upload.ts 里就是直接在 `tunnel.connect({port})` 的字节流上收发，且显式拒绝
// 开启了 EnableServiceSSL 的握手 —— 所以这里用普通 TCP，不加 TLS。
//
// 步骤：
//   RSDCheckin → StartService → ReceiveBytes → 镜像字节流 → Complete → MountImage

enum ImageMounter {
    static let serviceName = "com.apple.mobile.mobile_image_mounter.shim.remote"

    struct Session {
        var stream: TCPByteStream
        var reader: BufferedReader
    }

    // MARK: 连接

    /// 连接镜像服务端口。
    /// 设备若在握手里声明 `EnableServiceSSL`，说明这条通道需要 TLS，本实现不支持并明确报错。
    static func open(tunnel: RSDTunnel, isCancelled: () -> Bool) async throws -> Session {
        let services = try await tunnel.listServices(refresh: true, timeout: 10)
        guard let service = services.first(where: { $0.name == serviceName }) else {
            throw ImageMounterError.serviceMissing
        }
        guard let client = tunnel as? RSDTunnelClient else {
            throw ImageMounterError.unsupportedTransport
        }
        let stream = try await client.rawConnect(port: service.port, timeoutMs: 8000)
        return Session(stream: stream, reader: BufferedReader(stream))
    }

    // MARK: 查询

    /// 发一条命令 plist 并读回一条响应 plist。
    static func query(_ session: Session, _ command: ImagePlist.Value) async throws -> String {
        try await write(session, command)
        return try await ImageServiceFrame.decode(reader: session.reader)
    }

    private static func write(_ session: Session, _ value: ImagePlist.Value) async throws {
        let xml = try ImagePlist.encode(value)
        try await writeAll(session.stream, try ImageServiceFrame.encode(xml))
    }

    // MARK: 个性化标识

    struct Identifiers {
        var board: Int
        var chip: Int
        var ecid: UInt64
    }

    static func queryIdentifiers(_ session: Session) async throws -> Identifiers {
        let xml = try await query(session, .dictionary([("Command", .string("QueryPersonalizationIdentifiers"))]))
        // 响应形如 <key>PersonalizationIdentifiers</key><dict>…
        func integer(_ key: String) -> Int? {
            guard let regex = try? NSRegularExpression(pattern: "<key>\(key)</key>\\s*<integer>([0-9]+)</integer>"),
                  let match = regex.firstMatch(in: xml, range: NSRange(location: 0, length: xml.utf16.count)),
                  match.numberOfRanges > 1 else { return nil }
            let r = match.range(at: 1)
            guard r.location != NSNotFound, r.location >= 0, r.length >= 0,
                  r.location + r.length <= xml.utf16.count else { return nil }
            let start = xml.utf16.index(xml.utf16.startIndex, offsetBy: r.location)
            let end = xml.utf16.index(start, offsetBy: r.length)
            return String(xml.utf16[start ..< end]).flatMap(Int.init)
        }
        guard let board = integer("BoardId"), let chip = integer("ChipID") else {
            throw ImageMounterError.missingIdentifiers
        }
        let ecidText = integer("UniqueChipID").map(String.init)
        guard let ecidText, let ecid = UInt64(ecidText) else {
            throw ImageMounterError.missingIdentifiers
        }
        return Identifiers(board: board, chip: chip, ecid: ecid)
    }

    static func queryNonce(_ session: Session) async throws -> Data {
        let xml = try await query(session, .dictionary([
            ("Command", .string("QueryNonce")),
            ("PersonalizedImageType", .string("DeveloperDiskImage"))
        ]))
        guard let regex = try? NSRegularExpression(pattern: "<key>PersonalizationNonce</key>\\s*<data>([\\s\\S]*?)</data>"),
              let match = regex.firstMatch(in: xml, range: NSRange(location: 0, length: xml.utf16.count)),
              match.numberOfRanges > 1 else {
            throw ImageMounterError.missingNonce
        }
        let r = match.range(at: 1)
        guard r.location != NSNotFound, r.location >= 0, r.length >= 0,
              r.location + r.length <= xml.utf16.count else {
            throw ImageMounterError.missingNonce
        }
        let s = xml.utf16.index(xml.utf16.startIndex, offsetBy: r.location)
        let e = xml.utf16.index(s, offsetBy: r.length)
        let captured = String(xml.utf16[s ..< e]) ?? ""
        let base64 = captured.filter { !$0.isWhitespace }
        guard let data = Data(base64Encoded: base64), !data.isEmpty, data.count <= 128 else {
            throw ImageMounterError.missingNonce
        }
        return data
    }

    // MARK: 上传与挂载

    /// RSDCheckin → StartService → ReceiveBytes → 镜像流 → Complete → MountImage。
    static func uploadAndMount(
        session: Session,
        image: Data,
        ticket: Data,
        trustcache: Data,
        isCancelled: () -> Bool,
        report: (PreparationProgress) -> Void
    ) async throws {
        // 1. checkin / start service
        try await write(session, .dictionary([
            ("Label", .string("TestFlight Relay")),
            ("ProtocolVersion", .string("2")),
            ("Request", .string("RSDCheckin"))
        ]))
        let checkin = try await ImageServiceFrame.decode(reader: session.reader)
        let started = try await ImageServiceFrame.decode(reader: session.reader)

        guard ImagePlist.string(checkin, key: "Request") == "RSDCheckin",
              ImagePlist.string(started, key: "Request") == "StartService" else {
            throw ImageMounterError.handshakeMismatch
        }
        // 源实现遇到 SSL 握手会直接拒绝：本实现不提供 TLS，必须明确失败而不是继续。
        //
        // 依据（src/rsd/developerImage/upload.ts）：源项目同样不提供 TLS，它把
        // EnableServiceSSL 视为「握手不匹配」直接抛错——即设备要求 TLS 时，
        // 这条通道走不通是**已知且符合源实现的行为**，不是移植缺陷。
        // 判定方式与源项目等价：源用正则匹配 <key>EnableServiceSSL</key>\s*<true\s*/>，
        // 这里用 ImagePlist.hasTrue，语义相同。
        if ImagePlist.hasTrue(checkin, key: "EnableServiceSSL") || ImagePlist.hasTrue(started, key: "EnableServiceSSL") {
            throw ImageMounterError.serviceRequiresTLS
        }

        // 2. 声明接收镜像
        try await write(session, .dictionary([
            ("Command", .string("ReceiveBytes")),
            ("ImageType", .string("Personalized")),
            ("ImageSize", .int(image.count)),
            ("ImageSignature", .data(ticket))
        ]))
        let ack = try await ImageServiceFrame.decode(reader: session.reader)
        guard ImagePlist.string(ack, key: "Status") == "ReceiveBytesAck" else {
            throw ImageMounterError.receiveRejected
        }

        // 3. 流式上传，按 16 KiB 切块并上报真实字节进度
        report(PreparationProgress(stage: .uploading, message: "上传开发者镜像", completedBytes: 0, totalBytes: Int64(image.count)))
        var offset = 0
        var lastReport = Date.distantPast
        while offset < image.count {
            if isCancelled() { throw ImageMounterError.cancelled }
            let end = min(offset + streamMaxChunk, image.count)
            let base = image.startIndex
            try await session.stream.write(image.subdata(in: base + offset ..< base + end))
            offset = end
            if Date().timeIntervalSince(lastReport) >= 0.1 || offset >= image.count {
                lastReport = Date()
                report(PreparationProgress(
                    stage: .uploading,
                    message: "上传开发者镜像",
                    completedBytes: Int64(offset),
                    totalBytes: Int64(image.count)
                ))
            }
        }
        if isCancelled() { throw ImageMounterError.cancelled }
        if session.reader.buffered > 0 { throw ImageMounterError.unexpectedResponse }

        let uploaded = try await ImageServiceFrame.decode(reader: session.reader)
        guard ImagePlist.string(uploaded, key: "Status") == "Complete" else {
            throw ImageMounterError.uploadIncomplete
        }

        // 4. 挂载
        report(PreparationProgress(stage: .mounting, message: "挂载开发者镜像"))
        try await write(session, .dictionary([
            ("Command", .string("MountImage")),
            ("ImageType", .string("Personalized")),
            ("ImageSignature", .data(ticket)),
            ("ImageTrustCache", .data(trustcache))
        ]))
        let mounted = try await ImageServiceFrame.decode(reader: session.reader)
        guard ImagePlist.string(mounted, key: "Status") == "Complete" else {
            let detail = ImagePlist.string(mounted, key: "DetailedError") ?? "设备未确认完成"
            throw ImageMounterError.mountFailed(detail)
        }
    }
}

// MARK: - 错误

enum ImageMounterError: LocalizedError {
    case serviceMissing
    case unsupportedTransport
    case missingIdentifiers
    case missingNonce
    case handshakeMismatch
    case serviceRequiresTLS
    case receiveRejected
    case unexpectedResponse
    case uploadIncomplete
    case mountFailed(String)
    case cancelled

    var errorDescription: String? {
        switch self {
        case .serviceMissing: return "设备没有发布镜像服务，需要先完成配对并开启开发者模式"
        case .unsupportedTransport: return "当前隧道实现不支持原始服务连接"
        case .missingIdentifiers: return "设备未返回有效的镜像个性化标识"
        case .missingNonce: return "设备未返回有效的镜像签名随机数"
        case .handshakeMismatch: return "开发者镜像服务握手不匹配"
        case .serviceRequiresTLS: return "镜像服务要求 TLS 通道，本实现尚未支持"
        case .receiveRejected: return "设备拒绝接收开发者镜像"
        case .unexpectedResponse: return "镜像服务含未消费的响应"
        case .uploadIncomplete: return "开发者镜像上传未完成"
        case .mountFailed(let detail): return "开发者镜像挂载失败：\(detail)"
        case .cancelled: return "操作已取消"
        }
    }
}

// MARK: - 原始连接

extension RSDTunnelClient {
    /// 服务端口的原始连接（不回放 TLS/HTTP-2）。
    /// 镜像服务自己就是长度前缀 plist 协议，多包一层反而对不上。
    func rawConnect(port: UInt16, timeoutMs: Int = 8000) async throws -> TCPByteStream {
        try await TCPByteStream.connect(host: host, port: port, timeoutMs: timeoutMs)
    }
}