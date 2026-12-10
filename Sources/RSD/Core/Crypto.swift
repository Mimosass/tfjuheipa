import CryptoKit
import Foundation

// MARK: - 密码学原语

/// 配对握手用到的原语，全部走 CryptoKit：
/// HKDF-SHA512 / X25519 / Ed25519 / ChaCha20-Poly1305（IETF 变体，密文后跟 16 字节标签）。
enum RSDCrypto {

    // MARK: HKDF

    /// HKDF-SHA512。
    /// salt 传空等价于 RFC 5869 的「不提供 salt」：HMAC 会把密钥补零到块长，
    /// 空密钥与全零密钥结果相同，与 idevice 的 `Hkdf::new(None, ikm)` 一致。
    static func hkdfSha512(
        ikm: Data,
        salt: Data,
        info: Data,
        length: Int = 32
    ) -> Data {
        let key = HKDF<SHA512>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt,
            info: info,
            outputByteCount: length
        )
        return key.withUnsafeBytes { Data($0) }
    }

    // MARK: X25519

    struct X25519KeyPair {
        var privateKey: Curve25519.KeyAgreement.PrivateKey
        var publicKey: Data
    }

    static func generateX25519() -> X25519KeyPair {
        let key = Curve25519.KeyAgreement.PrivateKey()
        return X25519KeyPair(privateKey: key, publicKey: key.publicKey.rawRepresentation)
    }

    static func x25519SharedSecret(privateKey: Curve25519.KeyAgreement.PrivateKey, peerPublicKey: Data) throws -> Data {
        guard peerPublicKey.count == 32 else { throw CryptoError.invalidKeyLength }
        let peer: Curve25519.KeyAgreement.PublicKey
        do {
            peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey)
        } catch {
            throw CryptoError.invalidPublicKey
        }
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        let secret = shared.withUnsafeBytes { Data($0) }
        // 全零共享密钥说明对端公钥是低阶点，必须拒绝。
        guard secret.contains(where: { $0 != 0 }) else { throw CryptoError.degenerateSharedSecret }
        return secret
    }

    /// 由 32 字节私钥重建 X25519 密钥对（配对记录里保存的是原始标量）。
    static func x25519PrivateKey(from seed: Data) throws -> Curve25519.KeyAgreement.PrivateKey {
        guard seed.count == 32 else { throw CryptoError.invalidKeyLength }
        return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seed)
    }

    // MARK: Ed25519

    /// Ed25519 私钥是 32 字节种子；CryptoKit 的 rawRepresentation 正是种子本身。
    static func ed25519PrivateKey(seed: Data) throws -> Curve25519.Signing.PrivateKey {
        guard seed.count == 32 else { throw CryptoError.invalidKeyLength }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
    }

    static func ed25519Sign(seed: Data, message: Data) throws -> Data {
        let key = try ed25519PrivateKey(seed: seed)
        return try key.signature(for: message)
    }

    static func ed25519PublicKey(seed: Data) throws -> Data {
        try ed25519PrivateKey(seed: seed).publicKey.rawRepresentation
    }

    static func ed25519Verify(publicKey: Data, message: Data, signature: Data) -> Bool {
        guard publicKey.count == 32, let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else {
            return false
        }
        return key.isValidSignature(signature, for: message)
    }

    // MARK: ChaCha20-Poly1305

    static func chachaSeal(key: Data, nonce: Data, plaintext: Data) throws -> Data {
        guard key.count == 32 else { throw CryptoError.invalidKeyLength }
        guard nonce.count == 12 else { throw CryptoError.invalidNonce }
        let box = try ChaChaPoly.seal(
            plaintext,
            using: SymmetricKey(data: key),
            nonce: try ChaChaPoly.Nonce(data: nonce)
        )
        return box.ciphertext + box.tag
    }

    static func chachaOpen(key: Data, nonce: Data, ciphertext: Data) throws -> Data {
        guard key.count == 32 else { throw CryptoError.invalidKeyLength }
        guard nonce.count == 12 else { throw CryptoError.invalidNonce }
        // 与原生侧一致：密文尾部 16 字节是标签。
        guard ciphertext.count >= 16 else { throw CryptoError.invalidCiphertext }
        let sealed = ciphertext.prefix(ciphertext.count - 16)
        let tag = ciphertext.suffix(16)
        let box = try ChaChaPoly.SealedBox(
            nonce: try ChaChaPoly.Nonce(data: nonce),
            ciphertext: Data(sealed),
            tag: Data(tag)
        )
        return try ChaChaPoly.open(box, using: SymmetricKey(data: key))
    }

    // MARK: 随机

    static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return Data(bytes)
    }
}

enum CryptoError: LocalizedError {
    case invalidKeyLength
    case invalidNonce
    case invalidPublicKey
    case degenerateSharedSecret
    case invalidCiphertext

    var errorDescription: String? {
        switch self {
        case .invalidKeyLength: return "密钥长度无效"
        case .invalidNonce: return "随机数长度无效"
        case .invalidPublicKey: return "公钥格式无效"
        case .degenerateSharedSecret: return "X25519 协商得到全零密钥"
        case .invalidCiphertext: return "密文长度无效"
        }
    }
}