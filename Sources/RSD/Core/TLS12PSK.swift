import CryptoKit
import Foundation

/// TLS 1.2 + 传统 PSK 密码套件的客户端。
///
/// ## 为什么需要它
///
/// RSD 隧道用的**不是** TLS 1.3 外部 PSK，而是 TLS 1.2 + `TLS_PSK_WITH_AES_128_GCM_SHA256`。
/// 真机抓包证据：设备回 `15 03 01 00 02 02 46`——7 字节 alert、记录版本 0x0301、
/// 没有 ServerHello。RFC 8446 §5.1 要求 TLS 1.3 实现的记录头必须是 0x0303，
/// 所以设备不是 TLS 1.3 栈；`protocol_version(70)` 的语义正是
/// 「对端尝试协商的版本被识别但不支持」。
///
/// 参考实现 `pymobiledevice3/remote/tunnel_service.py`：
/// ```
/// ctx.minimum_version = ssl.TLSVersion.TLSv1_2
/// ctx.maximum_version = ssl.TLSVersion.TLSv1_2
/// ctx.set_ciphers("PSK")
/// ctx.set_psk_client_callback(lambda hint: (None, self.encryption_key))
/// ```
///
/// ## 与 TLS 1.3 路径的关系
///
/// 两者并行存在、共享同一个 PSK（pair-verify 的 ECDH 共享密钥）。
/// 本类型不改动 `TLSPSKClient`（TLS 1.3），由调用方按对端响应选择路径。
///
/// ## 规范依据
///
/// - RFC 4279 §2：预主密钥 = `uint16(N) || 0×N || uint16(N) || PSK`；
///   `opaque psk_identity<0..2^16-1>` —— **下限 0，可为空**。
/// - RFC 5246 §5：PRF = `P_hash(secret, label + seed)`，套件 0x00A8 用 SHA-256。
/// - RFC 5246 §6.3：key_block 分区（无 MAC key，AEAD 套件）。
/// - RFC 5246 §6.2.3.3：AEAD 记录 = `nonce_explicit(8) || 密文`，
///   nonce = `client_write_iv(4) || nonce_explicit(8)`，
///   additional_data = `seq_num(8) || type(1) || version(2) || length(2)`。
/// - RFC 5487：`TLS_PSK_WITH_AES_128_GCM_SHA256 = {0x00, 0xA8}`。
final class TLS12PSKClient {

    // MARK: - 错误

    enum Failure: LocalizedError {
        case streamClosed(String)
        case alert(level: UInt8, description: UInt8, inbound: String)
        case unexpectedRecord(type: UInt8, phase: String)
        case unexpectedHandshake(expected: String, got: UInt8)
        case malformed(String)
        case noServerHello
        case unsupportedCipherSuite(UInt16)
        case unsupportedVersion(UInt16)
        case handshakeFailed(String)

        var errorDescription: String? {
            switch self {
            case .streamClosed(let phase):
                return "TLS 1.2 连接在\(phase)期间被对端关闭"
            case .alert(let level, let description, let inbound):
                let name = TLS12PSKClient.alertName(description)
                return "TLS 1.2 对端发来 alert：level=\(level) description=\(name)（收到 \(inbound)）"
            case .unexpectedRecord(let type, let phase):
                return "TLS 1.2 在\(phase)收到意外记录类型 \(type)"
            case .unexpectedHandshake(let expected, let got):
                return "TLS 1.2 期望 \(expected)，实际握手类型 \(got)"
            case .malformed(let detail):
                return "TLS 1.2 报文不合法：\(detail)"
            case .noServerHello:
                return "TLS 1.2 对端没有返回 ServerHello"
            case .unsupportedCipherSuite(let suite):
                return "TLS 1.2 对端选择套件 0x\(String(format: "%04x", suite))，本实现只支持 0x00A8"
            case .unsupportedVersion(let version):
                return "TLS 1.2 对端选择版本 0x\(String(format: "%04x", version))，期望 0x0303"
            case .handshakeFailed(let detail):
                return "TLS 1.2 握手失败：\(detail)"
            }
        }
    }

    // MARK: - 配置

    struct Configuration {
        /// 预共享密钥：pair-verify 的原始 ECDH 共享密钥。
        var preSharedKey: Data
        /// PSK identity。RFC 4279 允许为空（`<0..2^16-1>`），参考实现传 None。
        var identity: Data = Data()
        /// 仅用于 SNI，可为 nil。
        var serverName: String?
        /// 握手总期限（秒）。
        var handshakeTimeout: TimeInterval = 15
    }

    // MARK: - 常量

    /// TLS_PSK_WITH_AES_128_GCM_SHA256（RFC 5487）。
    static let cipherSuite: UInt16 = 0x00A8

    private enum ContentType {
        static let changeCipherSpec: UInt8 = 20
        static let alert: UInt8 = 21
        static let handshake: UInt8 = 22
        static let applicationData: UInt8 = 23
    }

    private enum HandshakeType {
        static let clientHello: UInt8 = 1
        static let serverHello: UInt8 = 2
        static let certificate: UInt8 = 11
        static let serverHelloDone: UInt8 = 14
        static let clientKeyExchange: UInt8 = 16
        static let finished: UInt8 = 20
    }

    /// AEAD 参数（AES-128-GCM）。
    private static let keyLength = 16
    private static let fixedIVLength = 4
    private static let explicitNonceLength = 8
    private static let tagLength = 16
    private static let maxPlaintext = 1 << 14
    private static let maxCiphertext = (1 << 14) + 2048

    // MARK: - 状态

    private let stream: ByteStream
    private let reader: BufferedReader
    private let configuration: Configuration
    private let lock = NSLock()

    private var clientRandom = Data()
    private var serverRandom = Data()
    private var masterSecret = Data()
    private var clientWriteKey = Data()
    private var serverWriteKey = Data()
    private var clientWriteIV = Data()
    private var serverWriteIV = Data()
    private var clientSequence: UInt64 = 0
    private var serverSequence: UInt64 = 0
    private var clientEncrypted = false
    private var serverEncrypted = false
    private var handshakeDone = false

    /// 握手期收到的原始字节摘要（诊断用）。
    private var inboundTrace = Data()

    var inboundTraceSummary: String {
        guard !inboundTrace.isEmpty else { return "无" }
        let head = inboundTrace.prefix(64).map { String(format: "%02x", $0) }.joined()
        return "\(inboundTrace.count) 字节：\(head)\(inboundTrace.count > 64 ? "…" : "")"
    }

    // MARK: - 初始化

    init(stream: ByteStream, configuration: Configuration) {
        self.stream = stream
        self.reader = BufferedReader(stream)
        self.configuration = configuration
    }

    /// 握手是否已完成。
    var isHandshakeComplete: Bool {
        lock.lock(); defer { lock.unlock() }
        return handshakeDone
    }

    // MARK: - 握手

    /// 完成 TLS 1.2 PSK 握手：ClientHello → ServerHello → ClientKeyExchange
    /// → ChangeCipherSpec → Finished → 读对端 ChangeCipherSpec → Finished。
    func handshake() async throws {
        lock.lock()
        clientRandom = Self.secureRandom(32)
        lock.unlock()

        // 1. ClientHello
        let clientHello = try buildClientHello()
        try await sendPlaintext(clientHello, type: ContentType.handshake)

        // 2. ServerHello（可能前面有 Certificate 等，TLS 1.2 握手消息明文）
        try await readServerHello()

        // 3. 读完 ServerHelloDone
        try await readUntilServerHelloDone()

        // 4. ClientKeyExchange（psk_identity）
        let keyExchange = try buildClientKeyExchange()
        try await sendPlaintext(keyExchange, type: ContentType.handshake)

        // 5. 派生密钥（此时 client_random / server_random 都已知）
        try deriveKeys()

        // 6. ChangeCipherSpec + Finished
        try await sendPlaintext(Data([0x01]), type: ContentType.changeCipherSpec)
        lock.lock(); clientEncrypted = true; lock.unlock()
        let clientFinished = try buildFinished(label: "client finished")
        try await sendEncrypted(clientFinished, type: ContentType.handshake)

        // 7. 对端 ChangeCipherSpec
        try await readChangeCipherSpec()
        lock.lock(); serverEncrypted = true; lock.unlock()

        // 8. 对端 Finished（验证）
        try await readServerFinished()

        lock.lock(); handshakeDone = true; lock.unlock()
    }

    // MARK: - 应用数据

    /// 发送应用数据（握手完成后）。
    func write(_ data: Data) async throws {
        guard isHandshakeComplete else { throw Failure.handshakeFailed("握手未完成") }
        // TLS 1.2 记录上限 2^14，需要分片。
        var offset = 0
        while offset < data.count {
            let end = min(offset + Self.maxPlaintext, data.count)
            let chunk = data.subdata(in: data.startIndex + offset ..< data.startIndex + end)
            try await sendEncrypted(chunk, type: ContentType.applicationData)
            offset = end
        }
    }

    /// 读取应用数据。返回 nil 表示对端干净关闭。
    func read() async throws -> Data? {
        while true {
            guard let record = try await readRecord() else { return nil }
            switch record.type {
            case ContentType.applicationData:
                return record.content
            case ContentType.alert:
                let bytes = [UInt8](record.content)
                if bytes.count >= 2, bytes[1] == 0 { return nil }  // close_notify
                throw Failure.alert(level: bytes.first ?? 0, description: bytes.count > 1 ? bytes[1] : 0, inbound: inboundTraceSummary)
            case ContentType.handshake:
                // post-handshake 消息（重协商等），忽略。
                continue
            default:
                continue
            }
        }
    }

    /// 关闭连接：发 close_notify。
    func close() async {
        guard isHandshakeComplete else { return }
        try? await sendEncrypted(Data([1, 0]), type: ContentType.alert)
    }

    // MARK: - ClientHello

    private func buildClientHello() throws -> Data {
        var body = Data()
        body.append(Self.u16(0x0303))          // client_version = TLS 1.2
        body.append(clientRandom)                // random(32)
        body.append(Self.vec8(Data()))          // session_id<0..32>，空

        // cipher_suites：只报 PSK 套件
        body.append(Self.vec16(Self.u16(Self.cipherSuite)))
        // compression_methods：null
        body.append(Self.vec8(Data([0])))

        // extensions
        var extensions = Data()
        if let serverName = configuration.serverName, !serverName.isEmpty {
            let host = Data(serverName.utf8)
            let list = Self.u8(0) + Self.vec16(host)
            extensions.append(Self.ext(0x0000, Self.vec16(list)))
        }
        // supported_groups / ec_point_formats 对纯 PSK 无用，不发。
        if !extensions.isEmpty {
            body.append(Self.vec16(extensions))
        }

        return Self.handshakeMessage(type: HandshakeType.clientHello, body: body)
    }

    // MARK: - ServerHello

    private func readServerHello() async throws {
        while true {
            guard let record = try await readRecord() else {
                throw Failure.streamClosed("等待 ServerHello")
            }
            switch record.type {
            case ContentType.handshake:
                guard let (type, body) = Self.firstHandshakeMessage(in: record.content) else {
                    throw Failure.malformed("ServerHello 记录里没有完整握手消息")
                }
                if type == HandshakeType.serverHello {
                    try parseServerHello(body)
                    // RFC 5246 §7.4.9：Finished 的 Hash 覆盖**所有**握手消息，
                    // 包括收到的 ServerHello。漏记会让 verify_data 不匹配，
                    // 设备回 decrypt_error(51)。
                    handshakeTranscript.append(record.content)
                    return
                }
                // 其它消息（HelloRequest 等）也必须进转录。
                handshakeTranscript.append(record.content)
            case ContentType.alert:
                throw alertFailure(from: record.content)
            default:
                throw Failure.unexpectedRecord(type: record.type, phase: "等待 ServerHello")
            }
        }
    }

    private func parseServerHello(_ body: Data) throws {
        var p = 0
        func need(_ n: Int) throws {
            guard p + n <= body.count else { throw Failure.malformed("ServerHello 越界：需要 \(n) 字节，剩余 \(body.count - p)") }
        }
        func take(_ n: Int) throws -> Data {
            try need(n)
            defer { p += n }
            return body.subdata(in: body.startIndex + p ..< body.startIndex + p + n)
        }
        func u8() throws -> UInt8 { try take(1)[0] }
        func u16() throws -> UInt16 {
            let d = try take(2)
            return UInt16(d[d.startIndex]) << 8 | UInt16(d[d.startIndex + 1])
        }

        let version = try u16()
        guard version == 0x0303 else { throw Failure.unsupportedVersion(version) }
        serverRandom = try take(32)
        let sessionIDLength = Int(try u8())
        _ = try take(sessionIDLength)
        let suite = try u16()
        guard suite == Self.cipherSuite else { throw Failure.unsupportedCipherSuite(suite) }
        let compression = try u8()
        guard compression == 0 else { throw Failure.malformed("压缩方法 \(compression) 不支持") }
        // extensions 可选，忽略内容。
    }

    /// 读到 ServerHelloDone 为止（PSK 套件没有 Certificate）。
    private func readUntilServerHelloDone() async throws {
        var buffer = Data()
        while true {
            if let (type, _) = Self.firstHandshakeMessage(in: buffer), type == HandshakeType.serverHelloDone {
                return
            }
            guard let record = try await readRecord() else {
                throw Failure.streamClosed("等待 ServerHelloDone")
            }
            switch record.type {
            case ContentType.handshake:
                buffer.append(record.content)
                handshakeTranscript.append(record.content)
            case ContentType.alert:
                throw alertFailure(from: record.content)
            default:
                throw Failure.unexpectedRecord(type: record.type, phase: "等待 ServerHelloDone")
            }
        }
    }

    // MARK: - ClientKeyExchange

    /// RFC 4279 §2：`opaque psk_identity<0..2^16-1>` —— 下限 0，空是合法的。
    private func buildClientKeyExchange() throws -> Data {
        var body = Data()
        body.append(Self.vec16(configuration.identity))
        return Self.handshakeMessage(type: HandshakeType.clientKeyExchange, body: body)
    }

    // MARK: - 密钥派生

    /// RFC 4279 §2：预主密钥 = `uint16(N) || 0×N || uint16(N) || PSK`。
    private func premasterSecret() -> Data {
        let psk = configuration.preSharedKey
        let n = UInt16(psk.count)
        var out = Data()
        out.append(Self.u16(n))
        out.append(Data(repeating: 0, count: Int(n)))
        out.append(Self.u16(n))
        out.append(psk)
        return out
    }

    /// RFC 5246 §8.1：master_secret = PRF(pre_master, "master secret", client_random + server_random)。
    private func deriveKeys() throws {
        let preMaster = premasterSecret()
        masterSecret = Self.prf(
            secret: preMaster,
            label: "master secret",
            seed: clientRandom + serverRandom
        )

        // RFC 5246 §6.3：key_block = PRF(master, "key expansion", server_random + client_random)
        // AEAD 套件无 MAC key：只取 write_key ×2 + write_IV ×2。
        let keyBlock = Self.prf(
            secret: masterSecret,
            label: "key expansion",
            seed: serverRandom + clientRandom
        )
        var p = 0
        func take(_ n: Int) throws -> Data {
            guard p + n <= keyBlock.count else {
                throw Failure.malformed("key_block 不够：需要 \(n)，剩余 \(keyBlock.count - p)")
            }
            defer { p += n }
            return keyBlock.subdata(in: keyBlock.startIndex + p ..< keyBlock.startIndex + p + n)
        }
        clientWriteKey = try take(Self.keyLength)
        serverWriteKey = try take(Self.keyLength)
        clientWriteIV = try take(Self.fixedIVLength)
        serverWriteIV = try take(Self.fixedIVLength)
    }

    /// RFC 5246 §5：PRF(secret, label, seed) = P_SHA256(secret, label + seed)。
    static func prf(secret: Data, label: String, seed: Data) -> Data {
        let fullSeed = Data(label.utf8) + seed
        return pHash(secret: secret, seed: fullSeed, length: 48)
    }

    /// P_hash(secret, seed) = HMAC(secret, A(1)+seed) + HMAC(secret, A(2)+seed) + ...
    /// A(0) = seed, A(i) = HMAC(secret, A(i-1))。
    static func pHash(secret: Data, seed: Data, length: Int) -> Data {
        let key = SymmetricKey(data: secret)
        var out = Data()
        var a = seed
        while out.count < length {
            a = Data(HMAC<SHA256>.authenticationCode(for: a, using: key))
            let block = Data(HMAC<SHA256>.authenticationCode(for: a + seed, using: key))
            out.append(block)
        }
        return out.prefix(length)
    }

    // MARK: - Finished

    /// RFC 5246 §7.4.9：verify_data = PRF(master, finished_label, Hash(handshake_messages))[0..11]。
    private func buildFinished(label: String) throws -> Data {
        let transcript = handshakeTranscript
        let digest = Data(SHA256.hash(data: transcript))
        let verifyData = Self.prf(secret: masterSecret, label: label, seed: digest).prefix(12)
        return Self.handshakeMessage(type: HandshakeType.finished, body: Data(verifyData))
    }

    /// 握手消息转录（按发送/接收顺序累积）。
    private var handshakeTranscript = Data()

    private func readServerFinished() async throws {
        var buffer = Data()
        while true {
            if let (type, body) = Self.firstHandshakeMessage(in: buffer), type == HandshakeType.finished {
                let digest = Data(SHA256.hash(data: handshakeTranscript))
                let expected = Self.prf(secret: masterSecret, label: "server finished", seed: digest).prefix(12)
                guard Data(expected) == body else {
                    throw Failure.handshakeFailed("对端 Finished 的 verify_data 不匹配")
                }
                return
            }
            guard let record = try await readRecord() else {
                throw Failure.streamClosed("等待对端 Finished")
            }
            switch record.type {
            case ContentType.handshake:
                buffer.append(record.content)
            case ContentType.alert:
                throw alertFailure(from: record.content)
            default:
                throw Failure.unexpectedRecord(type: record.type, phase: "等待对端 Finished")
            }
        }
    }

    private func readChangeCipherSpec() async throws {
        while true {
            guard let record = try await readRecord() else {
                throw Failure.streamClosed("等待 ChangeCipherSpec")
            }
            if record.type == ContentType.changeCipherSpec { return }
            if record.type == ContentType.alert { throw alertFailure(from: record.content) }
            // 其它握手记录也要进转录（RFC 5246 §7.4.9）。
            if record.type == ContentType.handshake { handshakeTranscript.append(record.content) }
        }
    }

    // MARK: - 记录层写出

    private func sendPlaintext(_ content: Data, type: UInt8) async throws {
        if type == ContentType.handshake { handshakeTranscript.append(content) }
        let header = Self.recordHeader(type: type, version: 0x0303, length: content.count)
        try await writeAll(stream, header + content)
    }

    /// RFC 5246 §6.2.3.3：AEAD 记录 = nonce_explicit(8) || 密文。
    /// nonce = write_iv(4) || nonce_explicit(8)；AAD = seq(8)||type(1)||version(2)||length(2)。
    private func sendEncrypted(_ content: Data, type: UInt8) async throws {
        guard content.count <= Self.maxPlaintext else {
            throw Failure.malformed("明文 \(content.count) 字节超过 2^14，调用方应先行分片")
        }
        if type == ContentType.handshake { handshakeTranscript.append(content) }

        lock.lock()
        let sequence = clientSequence
        clientSequence += 1
        lock.unlock()

        // 显式 nonce：序列号右对齐到 8 字节。
        var explicitNonce = Data(repeating: 0, count: Self.explicitNonceLength)
        var seq = sequence
        for index in stride(from: Self.explicitNonceLength - 1, through: 0, by: -1) {
            explicitNonce[explicitNonce.startIndex + index] = UInt8(truncatingIfNeeded: seq)
            seq >>= 8
        }

        let nonceData = clientWriteIV + explicitNonce
        let length = UInt16(content.count)
        var aad = Data()
        var s = sequence
        for _ in 0 ..< 8 {
            aad.append(UInt8(truncatingIfNeeded: s >> 56))
            s <<= 8
        }
        aad.append(type)
        aad.append(contentsOf: [0x03, 0x03])
        aad.append(contentsOf: [UInt8(truncatingIfNeeded: length >> 8), UInt8(truncatingIfNeeded: length)])

        let sealed = try AES.GCM.seal(
            content,
            using: SymmetricKey(data: clientWriteKey),
            nonce: try AES.GCM.Nonce(data: nonceData),
            authenticating: aad
        )
        let fragment = explicitNonce + sealed.ciphertext + sealed.tag
        let header = Self.recordHeader(type: type, version: 0x0303, length: fragment.count)
        try await writeAll(stream, header + fragment)
    }

    // MARK: - 记录层读取

    private struct InboundRecord {
        let type: UInt8
        let content: Data
    }

    private func readRecord() async throws -> InboundRecord? {
        let header: Data
        do {
            header = try await reader.readExact(5)
            inboundTrace.append(header)
        } catch let error as StreamError {
            var isClosed = false
            if case .closed = error { isClosed = true }
            if isClosed, reader.buffered == 0 { return nil }
            // 残留字节原样打出来：这是设备实际回的内容，
            // 一次就能定性是 alert、握手消息还是截断的记录。
            let residual = reader.peekBuffered(64)
            let hex = residual.map { String(format: "%02x", $0) }.joined()
            throw Failure.streamClosed(
                "读取记录头（残留 \(reader.buffered) 字节：\(hex.isEmpty ? "无" : hex)）"
            )
        }

        let bytes = [UInt8](header)
        let type = bytes[0]
        // RFC 8446 §5.1 要求忽略该字段；TLS 1.2 实现可能发 0x0301/0x0302。
        let length = Int(bytes[3]) << 8 | Int(bytes[4])
        guard length <= Self.maxCiphertext else {
            throw Failure.malformed("记录长度 \(length) 超过上限")
        }

        let payload: Data
        if length == 0 {
            payload = Data()
        } else {
            payload = try await reader.readExact(length)
            inboundTrace.append(payload)
        }

        lock.lock()
        let encrypted = serverEncrypted
        lock.unlock()

        guard encrypted else {
            return InboundRecord(type: type, content: payload)
        }

        // RFC 5246 §6.2.3：「type: The type field is identical to TLSCompressed.type」。
        //
        // TLS 1.2 的加密记录**保留真实类型**（handshake 22 / alert 21 /
        // application_data 23），与 TLS 1.3 恒为 23 完全不同。
        // 此前照搬 TLS 1.3 的规则，拒绝了设备合法的加密 Finished 记录（类型 22），
        // 真机报「加密阶段收到意外记录类型 22」。
        guard type == ContentType.applicationData
            || type == ContentType.handshake
            || type == ContentType.alert else {
            throw Failure.unexpectedRecord(type: type, phase: "加密阶段")
        }
        guard payload.count >= Self.explicitNonceLength + Self.tagLength else {
            throw Failure.malformed("AEAD 记录太短：\(payload.count) 字节")
        }

        let explicitNonce = payload.subdata(in: payload.startIndex ..< payload.startIndex + Self.explicitNonceLength)
        let sealed = payload.subdata(in: payload.startIndex + Self.explicitNonceLength ..< payload.endIndex)
        let ciphertext = sealed.subdata(in: sealed.startIndex ..< sealed.startIndex + sealed.count - Self.tagLength)
        let tag = sealed.subdata(in: sealed.endIndex - Self.tagLength ..< sealed.endIndex)

        lock.lock()
        let sequence = serverSequence
        serverSequence += 1
        lock.unlock()

        var aad = Data()
        var s = sequence
        for _ in 0 ..< 8 {
            aad.append(UInt8(truncatingIfNeeded: s >> 56))
            s <<= 8
        }
        // AAD 用外层头的**真实 type**（RFC 5246 §6.2.3.3：
        // additional_data = seq_num + type + version + length）。
        // 此前固定写 23，导致解密失败。
        aad.append(type)
        aad.append(contentsOf: [0x03, 0x03])
        let plainLength = UInt16(ciphertext.count)
        aad.append(contentsOf: [UInt8(truncatingIfNeeded: plainLength >> 8), UInt8(truncatingIfNeeded: plainLength)])

        let opened: Data
        do {
            let box = try AES.GCM.SealedBox(
                nonce: try AES.GCM.Nonce(data: serverWriteIV + explicitNonce),
                ciphertext: ciphertext,
                tag: tag
            )
            opened = try AES.GCM.open(box, using: SymmetricKey(data: serverWriteKey), authenticating: aad)
        } catch {
            throw Failure.handshakeFailed("记录解密失败（seq=\(sequence)）：\(error.localizedDescription)")
        }

        // 外层头就是真实类型（§6.2.3），无需从内容猜测。
        return InboundRecord(type: type, content: opened)
    }

    // MARK: - 工具

    private func alertFailure(from content: Data) -> Failure {
        let bytes = [UInt8](content)
        guard bytes.count >= 2 else {
            return .malformed("alert 记录只有 \(bytes.count) 字节")
        }
        return .alert(level: bytes[0], description: bytes[1], inbound: inboundTraceSummary)
    }

    /// 从缓冲里取第一条完整握手消息（4 字节头 + body）。
    static func firstHandshakeMessage(in buffer: Data) -> (type: UInt8, body: Data)? {
        guard buffer.count >= 4 else { return nil }
        let type = buffer[buffer.startIndex]
        let length = Int(buffer[buffer.startIndex + 1]) << 16
            | Int(buffer[buffer.startIndex + 2]) << 8
            | Int(buffer[buffer.startIndex + 3])
        guard buffer.count >= 4 + length else { return nil }
        let body = buffer.subdata(in: buffer.startIndex + 4 ..< buffer.startIndex + 4 + length)
        return (type, body)
    }

    static func recordHeader(type: UInt8, version: UInt16, length: Int) -> Data {
        u8(type) + u16(version) + u16(UInt16(truncatingIfNeeded: length))
    }

    static func handshakeMessage(type: UInt8, body: Data) -> Data {
        u8(type) + u24(body.count) + body
    }

    static func u8(_ value: UInt8) -> Data { Data([value]) }

    static func u16(_ value: UInt16) -> Data {
        Data([UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)])
    }

    static func u24(_ value: Int) -> Data {
        Data([
            UInt8(truncatingIfNeeded: value >> 16),
            UInt8(truncatingIfNeeded: value >> 8),
            UInt8(truncatingIfNeeded: value)
        ])
    }

    static func vec8(_ value: Data) -> Data {
        precondition(value.count <= 0xFF)
        return u8(UInt8(value.count)) + value
    }

    static func vec16(_ value: Data) -> Data {
        precondition(value.count <= 0xFFFF)
        return u16(UInt16(value.count)) + value
    }

    static func ext(_ type: UInt16, _ body: Data) -> Data {
        u16(type) + vec16(body)
    }

    static func secureRandom(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return Data(bytes)
    }

    static func alertName(_ description: UInt8) -> String {
        switch description {
        case 0: return "close_notify(0)"
        case 10: return "unexpected_message(10)"
        case 20: return "bad_record_mac(20)"
        case 21: return "decryption_failed(21)"
        case 22: return "record_overflow(22)"
        case 30: return "handshake_failure(30)"
        case 40: return "bad_certificate(40)"
        case 42: return "bad_certificate(42)"
        case 46: return "certificate_unknown(46)"
        case 47: return "illegal_parameter(47)"
        case 48: return "unknown_ca(48)"
        case 49: return "access_denied(49)"
        case 50: return "decode_error(50)"
        case 51: return "decrypt_error(51)"
        case 70: return "protocol_version(70)"
        case 71: return "insufficient_security(71)"
        case 80: return "internal_error(80)"
        case 86: return "inappropriate_fallback(86)"
        case 90: return "user_canceled(90)"
        case 100: return "no_renegotiation(100)"
        case 109: return "missing_extension(109)"
        case 110: return "unsupported_extension(110)"
        case 112: return "unrecognized_name(112)"
        case 115: return "unknown_psk_identity(115)"
        case 120: return "no_application_protocol(120)"
        default: return "\(description)"
        }
    }
}
