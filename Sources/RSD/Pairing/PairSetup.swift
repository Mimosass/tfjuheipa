import Foundation

// MARK: - 配对服务端

/// 无码配对（设备发起 pair-setup）。
///
/// 流程：本机在随机端口开监听，用 Bonjour 广播
/// `_remotepairing-pairable-host._tcp`（实例名是主机 identifier，
/// TXT 带 SipHash 身份标签），设备的「设置 → 开发者」页面看到后由设备发起连接，
/// 随后跑 pair-setup M1–M6，本机扮演 accessory（设备）。
///
/// 免输码模式：PIN 固定 "000000" 且 SRP 用 pinless 标记，设备侧不需要输入六位码。

let pairingHostName = "TestFlight Relay"
let pairingServiceType = "_remotepairing-pairable-host._tcp"
let pairingPinlessPIN = "000000"

/// 本机作为配对主机（accessory）的长期身份。
struct PairingHostIdentity: Sendable {
    var identifier: String
    /// Ed25519 私钥种子（32 字节）。
    var privateKey: Data
    /// Ed25519 公钥（32 字节）。
    var publicKey: Data
    /// 本机 alt IRK（16 字节）。
    var hostAltIRK: Data

    static func create() throws -> PairingHostIdentity {
        let seed = RSDCrypto.randomBytes(32)
        let publicKey = try RSDCrypto.ed25519PublicKey(seed: seed)
        return PairingHostIdentity(
            identifier: UUID().uuidString.uppercased(),
            privateKey: seed,
            publicKey: publicKey,
            hostAltIRK: RSDCrypto.randomBytes(16)
        )
    }
}

// MARK: - 消息结构

enum PairSetup {
    private static func dictionary(_ value: Any?, _ label: String) throws -> [String: Any] {
        guard let dict = value as? [String: Any] else { throw PairSetupError.invalidMessage(label) }
        return dict
    }

    /// 握手响应：本机声明的能力。
    static func handshakeResponse(_ value: Any?, pinless: Bool) throws -> [String: Any] {
        let root = try dictionary(value, "握手请求")
        let request = try dictionary(root["request"], "request")
        let inner = try dictionary(request["_0"], "request._0")
        let handshake = try dictionary(inner["handshake"], "handshake")
        let body = try dictionary(handshake["_0"], "handshake._0")

        guard let version = body["wireProtocolVersion"] as? Int, version >= 8 else {
            throw PairSetupError.invalidProtocolVersion
        }
        if let minimum = body["minimumSupportedWireProtocolVersion"] as? Int {
            guard minimum >= 0, minimum <= 26, minimum <= version else {
                throw PairSetupError.incompatibleProtocolVersion
            }
        }
        if let hostOptions = body["hostOptions"] as? [String: Any],
           let attempt = hostOptions["attemptPairVerify"] as? Bool, attempt {
            throw PairSetupError.verifyNotSupported
        }

        var responseIdentifier = 0
        for key in ["identifier", "requestIdentifier"] {
            guard let raw = body[key] else { continue }
            guard let id = raw as? Int, id >= 0 else { throw PairSetupError.invalidRequestIdentifier }
            if responseIdentifier != 0, responseIdentifier != id {
                throw PairSetupError.conflictingRequestIdentifier
            }
            responseIdentifier = id
        }

        return [
            "response": [
                "forRequestIdentifier": responseIdentifier,
                "_1": [
                    "handshake": [
                        "_0": [
                            "wireProtocolVersion": 26,
                            "minimumSupportedWireProtocolVersion": 8,
                            "deviceOptions": [
                                "allowsPairSetup": true,
                                "allowsPinlessPairing": pinless,
                                "allowsIncomingTunnelConnections": false,
                                "allowsUpgradeOfLockdownPairings": false,
                                "allowsSharingSensitiveInfo": false
                            ],
                            "peerDeviceInfo": [
                                "udid": "",
                                "deviceKVSIncludesSensitiveInfo": false,
                                "identifier": "",
                                "name": pairingHostName,
                                "model": "Mac17,7"
                            ]
                        ]
                    ]
                ]
            ]
        ]
    }

    /// 解析配对消息并校验状态机位置。
    static func pairingMessage(_ value: Any?, state: UInt8) throws -> [UInt8: Data] {
        let root = try dictionary(value, "配对消息")
        let event = try dictionary(root["event"], "event")
        let inner = try dictionary(event["_0"], "event._0")
        let pairingData = try dictionary(inner["pairingData"], "pairingData")
        let payload = try dictionary(pairingData["_0"], "pairingData._0")

        if let kind = payload["kind"] as? String, kind != "setupManualPairing" {
            throw PairSetupError.invalidKind
        }
        if let startNew = payload["startNewSession"] as? Bool {
            if state != 1, startNew { throw PairSetupError.unexpectedSessionRestart }
        }
        guard let text = payload["data"] as? String, !text.isEmpty, text.count <= 65535,
              text.count % 4 == 0, text.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "+" || $0 == "/" || $0 == "=" }),
              let bytes = Data(base64Encoded: text),
              bytes.base64EncodedString() == text else {
            throw PairSetupError.invalidEncoding
        }

        let entries = try TLV8.strictDecode(bytes)
        var tlv: [UInt8: Data] = [:]
        for entry in entries { tlv[entry.type] = entry.data }

        if tlv[TLV8Type.errorResponse] != nil {
            throw PairSetupError.stateMismatch
        }
        guard let states = tlv[TLV8Type.state], states.count == 1, states.first == state else {
            throw PairSetupError.stateMismatch
        }
        if state == 1, let method = tlv[TLV8Type.method] {
            guard method.count == 1, method.first == 0 else { throw PairSetupError.unsupportedMethod }
        }
        return tlv
    }

    /// 验证设备长期身份签名。仅含 Info 的 M5 视为未验证身份，不当作失败。
    static func verifyController(identity: [UInt8: Data], key: Data) throws -> Bool {
        let id = identity[TLV8Type.identifier]
        let publicKey = identity[TLV8Type.publicKey]
        let signature = identity[TLV8Type.signature]

        if id == nil, publicKey == nil, signature == nil { return false }
        guard let id, !id.isEmpty, id.count <= 1024,
              let publicKey, publicKey.count == 32,
              let signature, signature.count == 64,
              !id.contains(0),
              String(data: id, encoding: .utf8) != nil else {
            throw PairSetupError.invalidControllerIdentity
        }

        let controllerX = RSDCrypto.hkdfSha512(
            ikm: key,
            salt: Data("Pair-Setup-Controller-Sign-Salt".utf8),
            info: Data("Pair-Setup-Controller-Sign-Info".utf8)
        )
        let message = Bytes.concat(controllerX, id, publicKey)
        guard RSDCrypto.ed25519Verify(publicKey: publicKey, message: message, signature: signature) else {
            throw PairSetupError.controllerSignatureInvalid
        }
        return true
    }
}

// MARK: - 错误

enum PairSetupError: LocalizedError {
    case invalidMessage(String)
    case invalidProtocolVersion
    case incompatibleProtocolVersion
    case verifyNotSupported
    case invalidRequestIdentifier
    case conflictingRequestIdentifier
    case invalidKind
    case unexpectedSessionRestart
    case invalidEncoding
    case stateMismatch
    case unsupportedMethod
    case invalidControllerIdentity
    case controllerSignatureInvalid
    case srpProofMismatch
    case missingDeviceIdentity
    case invalidIRK
    case invalidDeviceField(String)
    case listenerFailed(String)
    case timeout(String)
    case cancelled

    var errorDescription: String? {
        switch self {
        case .invalidMessage(let label): return "配对消息结构无效：\(label)"
        case .invalidProtocolVersion: return "设备配对协议版本无效"
        case .incompatibleProtocolVersion: return "设备配对协议版本不兼容"
        case .verifyNotSupported: return "仅支持设备发起的首次 PIN 配对"
        case .invalidRequestIdentifier: return "配对请求 identifier 无效"
        case .conflictingRequestIdentifier: return "配对请求 identifier 冲突"
        case .invalidKind: return "配对消息 kind 无效"
        case .unexpectedSessionRestart: return "配对会话被意外重启"
        case .invalidEncoding: return "配对消息编码无效"
        case .stateMismatch: return "配对状态不匹配"
        case .unsupportedMethod: return "仅支持 PIN Pair-Setup"
        case .invalidControllerIdentity: return "设备长期身份字段无效"
        case .controllerSignatureInvalid: return "设备长期身份签名验证失败"
        case .srpProofMismatch: return "配对 PIN 不匹配，请重试"
        case .missingDeviceIdentity: return "缺少设备身份"
        case .invalidIRK: return "设备身份 IRK 无效"
        case .invalidDeviceField(let field): return "设备身份字段无效：\(field)"
        case .listenerFailed(let message): return "配对监听失败：\(message)"
        case .timeout(let stage): return "\(stage)超时"
        case .cancelled: return "配对已取消"
        }
    }
}