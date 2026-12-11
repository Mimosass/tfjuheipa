import Foundation

// MARK: - RemotePairing 协议

// 线路格式：b"RPPairing" + 2 字节大端长度 + JSON 信封。
// 信封分明文与流加密两种：
//   {"message":{"plain":{"_0":…}},"originatedBy":"host","sequenceNumber":n}
//   {"message":{"streamEncrypted":{"_0":"<base64>"}},"originatedBy":"host","sequenceNumber":n}
//
// 握手顺序：attemptPairVerify → pair-verify(M1..M4) → createListener 取隧道端口。
// pair-verify 协商出的原始共享密钥同时是隧道的 TLS-PSK。

private let frameMagic = Data("RPPairing".utf8)
private let wireProtocolVersion = 19
private let pairVerifySalt = Data("Pair-Verify-Encrypt-Salt".utf8)
private let pairVerifyInfo = Data("Pair-Verify-Encrypt-Info".utf8)
private let clientEncryptInfo = Data("ClientEncrypt-main".utf8)
private let serverEncryptInfo = Data("ServerEncrypt-main".utf8)

private func pairVerifyNonce(_ step: Int) -> Data {
    RPPairingNonce.pairVerifyNonce(step)
}

/// 加密请求的序列号 nonce：12 字节，前 8 字节是 u64le 序列号，后 4 字节补零。
///
/// 必须是 12 字节：ChaCha20-Poly1305 的 nonce 长度固定为 12。
/// 源实现 rppairing.ts 是 `new Uint8Array(12)` 再 `set(u64le(sequence), 0)`，
/// 本实现此前只返回 8 字节的 u64le，导致启动时抛「随机数长度无效」。
private func streamNonce(_ sequence: UInt64) -> Data {
    RPPairingNonce.streamNonce(sequence)
}

/// 设备在 pair-verify 里拒绝了主机凭据。
final class PairVerifyRejected: LocalizedError {
    let code: Int?
    private let message: String

    init(code: Int?, message: String) {
        self.code = code
        self.message = message
    }

    var errorDescription: String? { message }
}

/// 握手响应里设备自报的能力。
/// iOS 27 的响应只有协议版本与开关，没有设备名/型号——设备名要用配对记录里的名字。
struct PeerHandshakeInfo: Sendable {
    var wireProtocolVersion: Int?
    var minimumWireProtocolVersion: Int?
    /// 为 false 时设备不接受隧道连接，再往下走也没用。
    var allowsIncomingTunnelConnections: Bool?
    /// 为 false 时设备多半不接受在本机直接发起 pair-setup。
    var allowsPairSetup: Bool?
}

// MARK: - 帧收发

/// RemotePairing 的 JSON 信封层。
final class RPPairingSocket: @unchecked Sendable {
    private let stream: ByteStream
    private let reader: BufferedReader
    private let originatedBy: String
    private var sequence: Int = 0

    init(stream: ByteStream, originatedBy: String = "host") {
        self.stream = stream
        self.reader = BufferedReader(stream)
        self.originatedBy = originatedBy
    }

    private func sendFrame(_ value: [String: Any]) async throws {
        let body = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
        guard body.count <= 0xffff else { throw RPPairingError.frameTooLarge }
        try await writeAll(stream, Bytes.concat(frameMagic, Bytes.u16be(UInt16(body.count)), body))
    }

    func sendPlain(_ value: [String: Any]) async throws {
        try await sendFrame([
            "message": ["plain": ["_0": value]],
            "originatedBy": originatedBy,
            "sequenceNumber": sequence
        ])
        sequence += 1
    }

    func sendEncrypted(_ ciphertext: Data) async throws {
        try await sendFrame([
            "message": ["streamEncrypted": ["_0": ciphertext.base64EncodedString()]],
            "originatedBy": originatedBy,
            "sequenceNumber": sequence
        ])
        sequence += 1
    }

    /// 明文信封返回其 `_0`，加密信封返回整个 message 字典。
    func receive() async throws -> [String: Any] {
        let magic = try await reader.readExact(frameMagic.count)
        guard magic == frameMagic else {
            let printable = String(decoding: magic.map { byte in
                (0x20 ... 0x7e).contains(byte) ? byte : UInt8(ascii: ".")
            }, as: UTF8.self)
            throw RPPairingError.unexpectedMagic(printable)
        }
        let lengthBytes = try await reader.readExact(2)
        let length = Int(try Bytes.readU16BE(lengthBytes, 0))
        let body = try await reader.readExact(length)
        guard let json = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
            throw RPPairingError.invalidEnvelope
        }
        if let message = json["message"] as? [String: Any] {
            if let plain = message["plain"] as? [String: Any], let inner = plain["_0"] as? [String: Any] {
                return inner
            }
            return message
        }
        throw RPPairingError.invalidEnvelope
    }

    func close() async {
        await stream.close()
    }
}

// MARK: - 会话

/// pair-verify 与加密 RPC。
final class RemotePairingClient: @unchecked Sendable {
    enum State {
        case new
        case verifying
        case verified
        case failed
        case closed
    }

    private let socket: RPPairingSocket
    private var state: State = .new
    private var encryptedSequence: UInt64 = 0
    private var encryptedInFlight = false
    private var handshakeInFlight = false

    private var clientKey = Data()
    private var serverKey = Data()
    private var sharedSecret = Data()

    init(socket: RPPairingSocket) {
        self.socket = socket
    }

    /// pair-verify 协商出的原始共享密钥，同时也是隧道的 TLS-PSK。
    var preSharedKey: Data {
        get throws {
            try requireState(.verified)
            return sharedSecret
        }
    }

    func close() async {
        state = .closed
        clearKeys()
        await socket.close()
    }

    private func clearKeys() {
        clientKey = Data()
        serverKey = Data()
        sharedSecret = Data()
    }

    private func requireState(_ expected: State) throws {
        guard state == expected else { throw RPPairingError.invalidState(expected) }
    }

    private func invalidate() async {
        if state != .closed { state = .failed }
        clearKeys()
        await socket.close()
    }

    // MARK: 握手

    /// 第一步握手，顺带拿到设备自报的能力。
    func attemptPairVerify() async throws -> PeerHandshakeInfo {
        try requireState(.new)
        guard !handshakeInFlight else { throw RPPairingError.handshakeInFlight }
        handshakeInFlight = true
        defer { handshakeInFlight = false }

        do {
            try await socket.sendPlain([
                "request": [
                    "_0": [
                        "handshake": [
                            "_0": [
                                "hostOptions": ["attemptPairVerify": true],
                                "wireProtocolVersion": wireProtocolVersion
                            ]
                        ]
                    ]
                ]
            ])
            try requireState(.new)
            let response = try await socket.receive()
            try requireState(.new)

            guard let responseBody = response["response"] as? [String: Any],
                  let handshake = Self.unwrapOne(responseBody["_1"], "handshake") else {
                throw RPPairingError.missingHandshake
            }
            let options = handshake["deviceOptions"] as? [String: Any] ?? [:]
            let info = PeerHandshakeInfo(
                wireProtocolVersion: handshake["wireProtocolVersion"] as? Int,
                minimumWireProtocolVersion: handshake["minimumSupportedWireProtocolVersion"] as? Int,
                allowsIncomingTunnelConnections: options["allowsIncomingTunnelConnections"] as? Bool,
                allowsPairSetup: options["allowsPairSetup"] as? Bool
            )
            if info.allowsIncomingTunnelConnections == false {
                throw RPPairingError.tunnelsDisabled
            }
            return info
        } catch {
            await invalidate()
            throw error
        }
    }

    /// 取 `body["_1"]["handshake"]["_0"]` 这类嵌套结构。
    private static func unwrapOne(_ value: Any?, _ key: String) -> [String: Any]? {
        guard let dict = value as? [String: Any],
              let nested = dict[key] as? [String: Any],
              let inner = nested["_0"] as? [String: Any] else { return nil }
        return inner
    }

    // MARK: pair-verify

    /// pair-verify M1–M4。
    ///
    /// 与 idevice 的 validate_pairing 一致：不校验 M2 里设备的 Ed25519 签名
    /// （配对文件本来就不含设备公钥）。M3 被接受只证明设备接受主机凭据，
    /// 不能据此宣称客户端已强认证设备身份。
    func validatePairing(_ record: PairingRecord) async throws {
        try requireState(.new)
        guard !handshakeInFlight else { throw RPPairingError.handshakeInFlight }
        state = .verifying

        do {
            let ephemeral = RSDCrypto.generateX25519()
            try requireState(.verifying)

            // M1：带上本机临时公钥
            let m1 = TLV8.encode([
                TLV8Entry(type: TLV8Type.state, data: Data([0x01])),
                TLV8Entry(type: TLV8Type.publicKey, data: ephemeral.publicKey)
            ])
            try await sendPairingData([
                "data": m1.base64EncodedString(),
                "kind": "verifyManualPairing",
                "startNewSession": true
            ])

            // M2：设备回临时公钥
            let m2 = try TLV8.decode(try await receivePairingData())
            if TLV8.hasError(m2) {
                throw PairVerifyRejected(code: TLV8.errorCode(m2), message: "设备拒绝了这次 pair-verify")
            }
            guard let m2State = m2[TLV8Type.state], m2State.count == 1, m2State.first == 2 else {
                throw RPPairingError.invalidStateByte("pair-verify M2 状态无效")
            }
            guard let devicePublicKey = m2[TLV8Type.publicKey], devicePublicKey.count == 32 else {
                throw RPPairingError.invalidDevicePublicKey
            }

            sharedSecret = try RSDCrypto.x25519SharedSecret(privateKey: ephemeral.privateKey, peerPublicKey: devicePublicKey)
            try requireState(.verifying)
            let sessionKey = RSDCrypto.hkdfSha512(ikm: sharedSecret, salt: pairVerifySalt, info: pairVerifyInfo)
            try requireState(.verifying)

            // M3：用配对记录里的私钥签 clientPub ‖ identifier ‖ devicePub
            let identifier = Data(record.identifier.utf8)
            let signature = try RSDCrypto.ed25519Sign(
                seed: record.privateKey,
                message: Bytes.concat(ephemeral.publicKey, identifier, devicePublicKey)
            )
            try requireState(.verifying)
            let inner = TLV8.encode([
                TLV8Entry(type: TLV8Type.identifier, data: identifier),
                TLV8Entry(type: TLV8Type.signature, data: signature)
            ])
            let encrypted = try RSDCrypto.chachaSeal(
                key: sessionKey,
                nonce: pairVerifyNonce(3),
                plaintext: inner
            )
            try await sendPairingData([
                "data": TLV8.encode([
                    TLV8Entry(type: TLV8Type.state, data: Data([0x03])),
                    TLV8Entry(type: TLV8Type.encryptedData, data: encrypted)
                ]).base64EncodedString(),
                "kind": "verifyManualPairing",
                "startNewSession": false
            ])

            // M4：设备确认
            let m4 = try TLV8.decode(try await receivePairingData())
            if TLV8.hasError(m4) {
                await sendPairVerifyFailed()
                throw PairVerifyRejected(
                    code: TLV8.errorCode(m4),
                    message: "设备不认这份配对记录。请用「配对这台设备」重新配对。"
                )
            }
            guard let m4State = m4[TLV8Type.state], m4State.count == 1, m4State.first == 4 else {
                throw RPPairingError.invalidStateByte("pair-verify M4 状态无效")
            }

            clientKey = RSDCrypto.hkdfSha512(ikm: sharedSecret, salt: Data(), info: clientEncryptInfo)
            try requireState(.verifying)
            serverKey = RSDCrypto.hkdfSha512(ikm: sharedSecret, salt: Data(), info: serverEncryptInfo)
            try requireState(.verifying)

            state = .verified
        } catch {
            sharedSecret = Data()
            clientKey = Data()
            serverKey = Data()
            await invalidate()
            throw error
        }
    }

    // MARK: 隧道

    /// 请设备开一条 TCP 隧道监听，返回端口。此请求必须加密发送。
    ///
    /// 监听是一次性的：谁先连上就归谁，所以拿到端口后不要做任何「探一下通不通」的动作。
    func createTcpListener(peerConnectionsInfo: Bool = false) async throws -> UInt16 {
        let key = try preSharedKey
        var listener: [String: Any] = [
            "key": key.base64EncodedString(),
            "transportProtocolType": "tcp"
        ]
        if peerConnectionsInfo {
            listener["peerConnectionsInfo"] = [
                ["owningPID": 1, "owningProcessName": "CoreDeviceService"]
            ]
        }

        let response = try await sendEncryptedRequest([
            "request": ["_0": ["createListener": listener]]
        ])
        try requireState(.verified)

        guard let createListener = response["createListener"] as? [String: Any],
              let port = createListener["port"] as? Int,
              port > 0, port <= 65535 else {
            await invalidate()
            throw RPPairingError.invalidTunnelPort
        }
        return UInt16(port)
    }

    // MARK: 内部收发

    private func sendPairingData(_ payload: [String: Any]) async throws {
        try requireState(.verifying)
        try await socket.sendPlain(["event": ["_0": ["pairingData": ["_0": payload]]]])
        try requireState(.verifying)
    }

    private func receivePairingData() async throws -> Data {
        try requireState(.verifying)
        let response = try await socket.receive()
        try requireState(.verifying)

        let event = (response["event"] as? [String: Any])?["_0"] as? [String: Any] ?? response
        let pairingData = event["pairingData"] as? [String: Any]
        let inner = pairingData?["_0"] as? [String: Any]
        guard let encoded = inner?["data"] as? String ?? pairingData?["data"] as? String,
              let data = Data(base64Encoded: encoded) else {
            throw RPPairingError.unexpectedPairingResponse
        }
        return data
    }

    private func sendPairVerifyFailed() async {
        guard state == .verifying else { return }
        try? await socket.sendPlain(["event": ["_0": ["pairVerifyFailed": [String: Any]()]]])
    }

    /// 双向使用不同 key，共用本次 nonce；失败即废弃会话，禁止原会话重试。
    private func sendEncryptedRequest(_ request: [String: Any]) async throws -> [String: Any] {
        try requireState(.verified)
        guard !encryptedInFlight else { throw RPPairingError.encryptedRequestInFlight }
        encryptedInFlight = true
        defer { encryptedInFlight = false }

        do {
            guard encryptedSequence < UInt64.max else { throw RPPairingError.sequenceExhausted }
            let nonce = streamNonce(encryptedSequence)
            encryptedSequence += 1

            let plaintext = try JSONSerialization.data(withJSONObject: request, options: [.sortedKeys])
            let ciphertext = try RSDCrypto.chachaSeal(key: clientKey, nonce: nonce, plaintext: plaintext)
            try requireState(.verified)
            try await socket.sendEncrypted(ciphertext)
            try requireState(.verified)

            let message = try await socket.receive()
            try requireState(.verified)

            guard let streamEncrypted = message["streamEncrypted"] as? [String: Any],
                  let encoded = streamEncrypted["_0"] as? String,
                  let sealed = Data(base64Encoded: encoded) else {
                throw RPPairingError.missingEncryptedResponse
            }
            let decrypted = try RSDCrypto.chachaOpen(key: serverKey, nonce: nonce, ciphertext: sealed)
            try requireState(.verified)

            guard let value = try JSONSerialization.jsonObject(with: decrypted) as? [String: Any],
                  let response = value["response"] as? [String: Any],
                  let result = response["_1"] as? [String: Any] else {
                throw RPPairingError.missingEncryptedResponse
            }
            return result
        } catch {
            await invalidate()
            throw error
        }
    }
}

// MARK: - 错误

enum RPPairingError: LocalizedError {
    case frameTooLarge
    case unexpectedMagic(String)
    case invalidEnvelope
    case missingHandshake
    case tunnelsDisabled
    case invalidState((RemotePairingClient.State))
    case invalidStateByte(String)
    case invalidDevicePublicKey
    case unexpectedPairingResponse
    case encryptedRequestInFlight
    case handshakeInFlight
    case sequenceExhausted
    case invalidTunnelPort
    case missingEncryptedResponse

    var errorDescription: String? {
        switch self {
        case .frameTooLarge: return "RPPairing 帧超过 65535 字节"
        case .unexpectedMagic(let text): return "不是 RemotePairing 服务（帧头为 \(text)）"
        case .invalidEnvelope: return "RPPairing 信封结构无效"
        case .missingHandshake: return "设备未返回握手响应"
        case .tunnelsDisabled: return "设备声明不接受隧道连接，无法建立会话"
        case .invalidState(let state): return "RemotePairing 会话状态无效：\(state)"
        case .invalidStateByte(let message): return message
        case .invalidDevicePublicKey: return "设备未返回有效的临时公钥"
        case .unexpectedPairingResponse: return "设备返回了意外的配对响应"
        case .encryptedRequestInFlight: return "RemotePairing 加密请求正在进行"
        case .handshakeInFlight: return "RemotePairing 握手正在进行"
        case .sequenceExhausted: return "RemotePairing 加密序号耗尽"
        case .invalidTunnelPort: return "设备返回了无效的隧道端口"
        case .missingEncryptedResponse: return "设备未返回加密响应"
        }
    }
}
// MARK: - 测试入口
//
// nonce 构造函数是 private 的，但长度必须回归测试（真机曾因 8 字节 nonce
// 抛「随机数长度无效」）。这里只暴露构造结果，不暴露内部状态。
enum RPPairingTestHooks {
    // 必须用完整限定名调用文件作用域的 private 函数。
    // 此前写成 `streamNonce(sequence)` 会在 enum 内部解析到自己，
    // 造成无限递归——测试一启动就栈溢出，CI 上表现为整个 job 挂死
    // （连续 9 次被 cancelled，此前一直误判为 runner 中断）。
    static func streamNonce(_ sequence: UInt64) -> Data {
        RPPairingNonce.streamNonce(sequence)
    }

    static func pairVerifyNonce(_ step: Int) -> Data {
        RPPairingNonce.pairVerifyNonce(step)
    }
}

/// nonce 构造的具名命名空间，供测试钩子显式引用，避免与自身方法名冲突。
private enum RPPairingNonce {
    static func streamNonce(_ sequence: UInt64) -> Data {
        var nonce = Data(repeating: 0, count: 12)
        nonce.replaceSubrange(0 ..< 8, with: Bytes.u64le(sequence))
        return nonce
    }

    static func pairVerifyNonce(_ step: Int) -> Data {
        var nonce = Data(repeating: 0, count: 4)
        nonce.append(Data("PV-Msg0\(step)".utf8))
        return nonce
    }
}
