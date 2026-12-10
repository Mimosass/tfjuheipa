import CryptoKit
import Foundation

// MARK: - SRP-6a（Pair-Setup 响应端）

// 本文件对应源文件 `src/rsd/core/srp.ts`：Pair-Setup 的 SRP-6a 响应端实现
// （与 idevice-srp 0.6.0 一致：SHA-512、RFC 5054 的 3072 位组、g = 5）。
//
// 分组参数来源
//   N 是 RFC 5054 第 3.2 节的 3072 位组（与 RFC 3526 第 15 组是同一组），共 384 字节。
//   源文件把它写成十六进制字面量再 `fromHex`，这里逐字节保留同一串十六进制，
//   因此 N 的字节表示与源文件完全一致；g = 5 同样是协议常量。
//
// 推导顺序（与源文件逐条对齐）
//   x  = H(salt ‖ H("Pair-Setup" ‖ ":" ‖ PIN))
//   v  = g^x mod N
//   k  = H(N ‖ pad(0x05))                 // pad = 右对齐补零到 384 字节
//   B  = minimal((k·v + g^b) mod N)       // b 为 32 字节随机数，B 必须正好 384 字节
//   u  = H(minimal(A) ‖ B)
//   S  = minimal((A·v^u mod N)^b mod N)
//
// K 的推导方式
//   源文件在本模块内不做 HKDF：会话密钥就是 K = H(minimal(S))，即对 S 的「最小大端
//   编码」做一次 SHA-512。拿到 K 之后，pair_setup.ts 再用
//   HKDF-SHA512(K, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info") 派生 AEAD 密钥；
//   本模块内 K 同时直接用于校验值：
//   M1 = H((H(N) ⊕ H(g)) ‖ H("Pair-Setup") ‖ salt ‖ pad(minimal(A)) ‖ pad(B) ‖ K)
//   M2 = H(minimal(A) ‖ M1 ‖ K)
//
// 同步化
//   源文件里的 `await crypto.subtle.digest` 在这里直接是 CryptoKit 的同步调用，
//   所以对外导出的是同步 throwing API，算法与校验顺序不变。

// MARK: - 错误

/// 与源文件里每一处 `throw new Error(...)` 一一对应，`errorDescription` 保留原文案，
/// 便于上层按同一套话术提示用户（源文件里中英文混排，这里不翻译）。
enum SRPError: LocalizedError {
    case invalidPin
    case invalidMaterialLength
    case publicKeyGenerationFailed
    case challengeAlreadyUsed
    case invalidClientPublicKeyLength
    case invalidClientPublicKey
    case invalidScramblingParameter

    var errorDescription: String? {
        switch self {
        case .invalidPin: return "配对 PIN 必须是六位数字"
        case .invalidMaterialLength: return "Invalid SRP material length"
        case .publicKeyGenerationFailed: return "SRP 公钥生成失败"
        case .challengeAlreadyUsed: return "SRP challenge already used"
        case .invalidClientPublicKeyLength: return "Invalid SRP client public key length"
        case .invalidClientPublicKey: return "Invalid SRP client public key"
        case .invalidScramblingParameter: return "Invalid SRP scrambling parameter"
        }
    }
}

// MARK: - 最小无符号大整数

/// SRP 用得到的无符号大整数：小端 `[UInt32]` limb 存储，不保留高位零 limb。
///
/// 只实现协议真正需要的部分：比较、加、减、乘、移位/截断、模幂。
/// 模运算用 Barrett 归约（只需要乘法与截断，不需要做长除法），
/// 因此没有实现模逆——SRP-6a 的服务端路径里没有任何求逆运算。
struct SRPBigUInt: CustomStringConvertible {
    /// 小端 limb；零用空数组表示。
    private(set) var limbs: [UInt32]

    init(limbs: [UInt32] = []) {
        var normalized = limbs
        while let last = normalized.last, last == 0 { normalized.removeLast() }
        self.limbs = normalized
    }

    static let zero = SRPBigUInt(limbs: [])
    static let one = SRPBigUInt(limbs: [1])

    var isZero: Bool { limbs.isEmpty }

    /// 有效位数（最高非零位的位置 + 1），零为 0。
    var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    func bit(at index: Int) -> Bool {
        guard index >= 0 else { return false }
        let limbIndex = index / 32
        guard limbIndex < limbs.count else { return false }
        return (limbs[limbIndex] >> UInt32(index % 32)) & 1 == 1
    }

    var description: String { Bytes.hex(toData()) }

    // MARK: 比较

    /// -1 / 0 / 1，与源文件 `bigint` 的比较语义一致。
    func compare(_ other: SRPBigUInt) -> Int {
        if limbs.count != other.limbs.count {
            return limbs.count < other.limbs.count ? -1 : 1
        }
        var index = limbs.count - 1
        while index >= 0 {
            if limbs[index] != other.limbs[index] {
                return limbs[index] < other.limbs[index] ? -1 : 1
            }
            index -= 1
        }
        return 0
    }

    static func == (lhs: SRPBigUInt, rhs: SRPBigUInt) -> Bool { lhs.compare(rhs) == 0 }

    // MARK: 加 / 减 / 乘

    func add(_ other: SRPBigUInt) -> SRPBigUInt {
        let count = max(limbs.count, other.limbs.count)
        var out = [UInt32](repeating: 0, count: count + 1)
        var carry: UInt64 = 0
        for index in 0 ..< count {
            let a = index < limbs.count ? UInt64(limbs[index]) : 0
            let b = index < other.limbs.count ? UInt64(other.limbs[index]) : 0
            let sum = a + b + carry
            out[index] = UInt32(truncatingIfNeeded: sum)
            carry = sum >> 32
        }
        out[count] = UInt32(truncatingIfNeeded: carry)
        return SRPBigUInt(limbs: out)
    }

    /// 要求 `self >= other`，调用方负责保证（Barrett 归约里用的是 `subtractWrapped`）。
    func subtract(_ other: SRPBigUInt) -> SRPBigUInt {
        precondition(compare(other) >= 0, "SRPBigUInt.subtract 下溢")
        var out = [UInt32](repeating: 0, count: limbs.count)
        var borrow: UInt64 = 0
        for index in 0 ..< limbs.count {
            let a = UInt64(limbs[index])
            let b = (index < other.limbs.count ? UInt64(other.limbs[index]) : 0) &+ borrow
            if a >= b {
                out[index] = UInt32(a - b)
                borrow = 0
            } else {
                out[index] = UInt32(truncatingIfNeeded: (a &+ (UInt64(1) << 32)) &- b)
                borrow = 1
            }
        }
        return SRPBigUInt(limbs: out)
    }

    /// 只保留低 `count` 个 limb 的减法结果（借位丢弃），等价于 mod 2^(32·count)。
    static func subtractWrapped(_ a: [UInt32], _ b: [UInt32], limbs count: Int) -> SRPBigUInt {
        var out = [UInt32](repeating: 0, count: max(count, 0))
        guard count > 0 else { return SRPBigUInt(limbs: out) }
        var borrow: UInt64 = 0
        for index in 0 ..< count {
            let aValue = index < a.count ? UInt64(a[index]) : 0
            let bValue = (index < b.count ? UInt64(b[index]) : 0) &+ borrow
            if aValue >= bValue {
                out[index] = UInt32(aValue - bValue)
                borrow = 0
            } else {
                out[index] = UInt32(truncatingIfNeeded: (aValue &+ (UInt64(1) << 32)) &- bValue)
                borrow = 1
            }
        }
        return SRPBigUInt(limbs: out)
    }

    /// 教科书式 32×32→64 乘法，逐行累加进位。
    func multiply(_ other: SRPBigUInt) -> SRPBigUInt {
        if isZero || other.isZero { return .zero }
        var out = [UInt32](repeating: 0, count: limbs.count + other.limbs.count)
        for i in 0 ..< limbs.count {
            let a = UInt64(limbs[i])
            var carry: UInt64 = 0
            for j in 0 ..< other.limbs.count {
                let index = i + j
                let current = UInt64(out[index]) + a * UInt64(other.limbs[j]) + carry
                out[index] = UInt32(truncatingIfNeeded: current)
                carry = current >> 32
            }
            var index = i + other.limbs.count
            var remaining = carry
            while remaining != 0, index < out.count {
                let current = UInt64(out[index]) + remaining
                out[index] = UInt32(truncatingIfNeeded: current)
                remaining = current >> 32
                index += 1
            }
        }
        return SRPBigUInt(limbs: out)
    }

    // MARK: 移位 / 截断

    func lowLimbs(_ count: Int) -> [UInt32] {
        count <= 0 ? [] : Array(limbs.prefix(count))
    }

    /// 丢掉低 `count` 个 limb，等价于除以 2^(32·count) 取整。
    func droppingLowLimbs(_ count: Int) -> SRPBigUInt {
        guard count > 0 else { return self }
        guard count < limbs.count else { return .zero }
        return SRPBigUInt(limbs: Array(limbs[count...]))
    }

    /// 左移整数个 limb，等价于乘以 2^(32·count)。
    func shifted(byLimbs count: Int) -> SRPBigUInt {
        guard count > 0, !isZero else { return self }
        return SRPBigUInt(limbs: [UInt32](repeating: 0, count: count) + limbs)
    }

    /// 左移一位（二进制长除法里用）。
    func doubled() -> SRPBigUInt {
        guard !isZero else { return .zero }
        var out = [UInt32](repeating: 0, count: limbs.count)
        var carry: UInt32 = 0
        for index in 0 ..< limbs.count {
            let value = limbs[index]
            out[index] = (value << 1) | carry
            carry = value >> 31
        }
        if carry != 0 { out.append(carry) }
        return SRPBigUInt(limbs: out)
    }

    /// 把最低位置 1（二进制长除法里把当前被除数的比特塞进余数）。
    func withLowBitSet() -> SRPBigUInt {
        var out = limbs
        if out.isEmpty { out = [1] } else { out[0] |= 1 }
        return SRPBigUInt(limbs: out)
    }

    // MARK: 与字节 / 十六进制的转换

    /// 大端字节 → 大整数（源文件 `integer(bytes)`，空字节等价于 0）。
    static func fromData(_ data: Data) -> SRPBigUInt {
        guard !data.isEmpty else { return .zero }
        let bytes = [UInt8](data)
        var limbs: [UInt32] = []
        limbs.reserveCapacity((bytes.count + 3) / 4)
        var index = bytes.count
        while index > 0 {
            let start = max(0, index - 4)
            var limb: UInt32 = 0
            for offset in start ..< index { limb = (limb << 8) | UInt32(bytes[offset]) }
            limbs.append(limb)
            index = start
        }
        return SRPBigUInt(limbs: limbs)
    }

    /// 大整数 → 最小大端字节（源文件 `minimal(n)`：零编码成单个 0x00 字节）。
    func toData() -> Data {
        guard !isZero else { return Data([0]) }
        var out = Data()
        out.reserveCapacity(limbs.count * 4)
        var started = false
        for limb in limbs.reversed() {
            let bytes: [UInt8] = [
                UInt8(truncatingIfNeeded: limb >> 24),
                UInt8(truncatingIfNeeded: limb >> 16),
                UInt8(truncatingIfNeeded: limb >> 8),
                UInt8(truncatingIfNeeded: limb),
            ]
            for byte in bytes where started || byte != 0 {
                started = true
                out.append(byte)
            }
        }
        return out
    }

    static func fromHex(_ text: String) -> SRPBigUInt? {
        let cleaned = text.filter(\.isHexDigit)
        guard !cleaned.isEmpty else { return nil }
        let hex = cleaned.count % 2 == 1 ? "0" + cleaned : cleaned
        return fromData(Bytes.fromHex(hex))
    }

    // MARK: 除法与模幂

    /// 二进制长除法，只用于初始化 Barrett 上下文里的 `mu`（每个模数一次）。
    static func divide(_ dividend: SRPBigUInt, by divisor: SRPBigUInt) -> (quotient: SRPBigUInt, remainder: SRPBigUInt) {
        precondition(!divisor.isZero, "SRPBigUInt.divide 除数为零")
        guard dividend.compare(divisor) >= 0 else { return (.zero, dividend) }
        var quotient = [UInt32](repeating: 0, count: dividend.limbs.count)
        var remainder = SRPBigUInt.zero
        var index = dividend.bitWidth - 1
        while index >= 0 {
            remainder = remainder.doubled()
            if dividend.bit(at: index) { remainder = remainder.withLowBitSet() }
            if remainder.compare(divisor) >= 0 {
                remainder = remainder.subtract(divisor)
                quotient[index / 32] |= UInt32(1) << UInt32(index % 32)
            }
            index -= 1
        }
        return (SRPBigUInt(limbs: quotient), remainder)
    }

    /// 计算 `self^exponent mod modulus`（Barrett 版，模数上下文可复用）。
    func modPow(_ exponent: SRPBigUInt, modulus: SRPModulus) -> SRPBigUInt {
        let width = exponent.bitWidth
        guard width > 0 else { return modulus.reduce(.one) }
        let base = modulus.reduce(self)
        var result = SRPBigUInt.one
        var index = width - 1
        while index >= 0 {
            result = modulus.reduce(result.multiply(result))
            if exponent.bit(at: index) { result = modulus.reduce(result.multiply(base)) }
            index -= 1
        }
        return result
    }

    /// 一次性模幂：内部现场构造 Barrett 上下文（模数固定时请复用 `SRPModulus`）。
    func modPow(_ exponent: SRPBigUInt, modulus: SRPBigUInt) -> SRPBigUInt {
        modPow(exponent, modulus: SRPModulus(modulus))
    }

    func mod(_ modulus: SRPModulus) -> SRPBigUInt {
        modulus.reduce(self)
    }
}

// MARK: - Barrett 归约

/// Barrett 归约上下文：`mu = ⌊b^(2k) / N⌋`，`b = 2^32`，`k` 是 N 的 limb 数。
///
/// 成立条件：被归约的 `x < b^(2k)`。SRP 里所有归约输入都不超过 `N² + N < b^(2k)`，
/// 满足该前提；归约结果再最多减两三次 N 即为精确余数。
struct SRPModulus {
    let value: SRPBigUInt
    let mu: SRPBigUInt
    let limbCount: Int

    init(_ modulus: SRPBigUInt) {
        precondition(!modulus.isZero, "SRP 模数不能为零")
        let count = modulus.limbs.count
        value = modulus
        limbCount = count
        // mu = b^(2k) / N，每个模数只算一次。
        let power = SRPBigUInt.one.shifted(byLimbs: 2 * count)
        mu = SRPBigUInt.divide(power, by: modulus).quotient
    }

    func reduce(_ x: SRPBigUInt) -> SRPBigUInt {
        if x.compare(value) < 0 { return x }
        let k = limbCount
        let q1 = x.droppingLowLimbs(k - 1)
        let q3 = q1.multiply(mu).droppingLowLimbs(k + 1)
        let r1 = x.lowLimbs(k + 1)
        let r2 = q3.multiply(value).lowLimbs(k + 1)
        var remainder = SRPBigUInt.subtractWrapped(r1, r2, limbs: k + 1)
        // 最多只需要两次修正；写成 while 是因为减法严格递减，一定终止。
        while remainder.compare(value) >= 0 {
            remainder = remainder.subtract(value)
        }
        return remainder
    }
}

// MARK: - 协议常量与入口

/// 对应源文件 `src/rsd/core/srp.ts` 的模块级函数与 `createSRP` 导出。
enum SRP {
    /// RFC 5054 / RFC 3526 第 15 组（3072 位）的 N，逐字节照抄源文件。
    static let nHex =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
        + "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
        + "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        + "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
        + "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
        + "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        + "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
        + "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
        + "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
        + "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
        + "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
        + "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"

    /// N 的 384 字节大端表示（源文件 `N_BYTES`）。
    static let nBytes: Data = Bytes.fromHex(nHex)

    /// g = 5（源文件里是字面量 `5n` 与 `new Uint8Array([5])`）。
    static let generator: UInt8 = 5

    /// 用户名固定为 "Pair-Setup"（源文件 `USER`）。
    static let user: Data = Bytes.utf8("Pair-Setup")

    static let modulus = SRPModulus(SRPBigUInt.fromData(nBytes))

    static let groupGenerator = SRPBigUInt(limbs: [UInt32(generator)])

    static let digestLength = 64

    // MARK: 工具

    /// 源文件 `hash(...)`：拼接后做一次 SHA-512。
    static func hash(_ values: Data...) -> Data {
        Data(SHA512.hash(data: Bytes.concat(values)))
    }

    /// 源文件 `padded(bytes)`：右对齐补零到 384 字节。
    static func padded(_ bytes: Data) -> Data {
        Bytes.leftPad(bytes, to: nBytes.count)
    }

    /// 对应源文件导出的 `equalBytes`。走既有的常量时间实现。
    static func equalBytes(_ a: Data, _ b: Data) -> Bool {
        Bytes.equalConstantTime(a, b)
    }

    /// 源文件 `if (!/^\d{6}$/.test(pin))`：恰好 6 个 ASCII 数字（JS 的 \d 只认 ASCII）。
    static func isValidPin(_ pin: String) -> Bool {
        let scalars = pin.unicodeScalars
        guard scalars.count == 6 else { return false }
        return scalars.allSatisfy { $0.value >= 0x30 && $0.value <= 0x39 }
    }

    // MARK: 创建 challenge（对应 createSRP）

    /// 对应源文件 `createSRP(pin, fixedSalt?, fixedSecret?)`。
    ///
    /// `fixedSalt` / `fixedSecret` 只用于互操作测试向量；长度非法时与源文件一样抛错。
    static func create(
        pin: String,
        fixedSalt: Data? = nil,
        fixedSecret: Data? = nil
    ) throws -> SRPChallenge {
        guard isValidPin(pin) else { throw SRPError.invalidPin }

        let salt = fixedSalt ?? RSDCrypto.randomBytes(16)
        if salt.count != 16 { throw SRPError.invalidMaterialLength }
        if let fixedSecret = fixedSecret, fixedSecret.count != 32 {
            throw SRPError.invalidMaterialLength
        }

        // x = H(salt ‖ H(USER ‖ ":" ‖ PIN))
        let password = Bytes.utf8(pin)
        let innerHash = hash(user, Bytes.utf8(":"), password)
        let x = SRPBigUInt.fromData(hash(salt, innerHash))

        // v = g^x mod N
        let verifier = groupGenerator.modPow(x, modulus: modulus)

        // k = H(N ‖ pad(0x05))
        let k = SRPBigUInt.fromData(hash(nBytes, padded(Data([generator]))))

        // B = minimal((k·v + g^b) mod N)，b 为 32 字节随机数。
        var secret = SRPBigUInt.zero
        var publicKey = Data()
        for _ in 0 ..< 16 {
            let candidate = fixedSecret ?? RSDCrypto.randomBytes(32)
            secret = SRPBigUInt.fromData(candidate)
            if secret.isZero, fixedSecret != nil { break }
            if secret.isZero { continue }
            let generatorPower = groupGenerator.modPow(secret, modulus: modulus)
            let sum = k.multiply(verifier).add(generatorPower)
            publicKey = sum.mod(modulus).toData()
            if publicKey.count == nBytes.count || fixedSecret != nil { break }
        }
        guard publicKey.count == nBytes.count, !secret.isZero else {
            throw SRPError.publicKeyGenerationFailed
        }

        return SRPChallenge(
            salt: salt,
            publicKey: publicKey,
            verifier: verifier,
            secret: secret
        )
    }
}

// MARK: - challenge

/// `prove()` 的三个输出，对应源文件返回的 `{ key, clientProof, serverProof }`。
struct SRPProveResult {
    /// 会话密钥 K = H(minimal(S))，后续用它做 HKDF 派生 AEAD 密钥。
    let key: Data
    /// M1，客户端证明（与设备发来的证明比对）。
    let clientProof: Data
    /// M2，服务端证明（回给设备）。
    let serverProof: Data
}

/// 对应源文件的 `interface SRPChallenge` 与 `createSRP` 的返回对象。
///
/// `prove` 只能调用一次：源文件用闭包里的 `used` 标记保证，这里用实例变量保证，
/// 第二次调用同样抛 `SRPError.challengeAlreadyUsed`。
final class SRPChallenge {
    /// 16 字节盐，会原样放进 M2 消息的 Salt 字段。
    let salt: Data
    /// 服务端公钥 B，构造时已保证正好 384 字节。
    let publicKey: Data

    /// v = g^x mod N，prove 时用来算 A·v^u。
    private let verifier: SRPBigUInt
    /// 一次性私钥 b，prove 之后清零。
    private var secret: SRPBigUInt
    private var used = false

    init(salt: Data, publicKey: Data, verifier: SRPBigUInt, secret: SRPBigUInt) {
        self.salt = salt
        self.publicKey = publicKey
        self.verifier = verifier
        self.secret = secret
    }

    /// 对应 `challenge.prove(clientPublic)`：校验 A，算出 K、M1、M2。
    func prove(clientPublic: Data) throws -> SRPProveResult {
        if used { throw SRPError.challengeAlreadyUsed }
        used = true

        guard !clientPublic.isEmpty, clientPublic.count <= SRP.nBytes.count else {
            throw SRPError.invalidClientPublicKeyLength
        }
        let a = SRPBigUInt.fromData(clientPublic)
        guard !a.isZero, a.compare(SRP.modulus.value) < 0 else {
            throw SRPError.invalidClientPublicKey
        }

        // aBytes = minimal(A)，既参与 u 也参与证明值。
        let aBytes = a.toData()

        // u = H(minimal(A) ‖ B)
        let u = SRPBigUInt.fromData(SRP.hash(aBytes, publicKey))
        guard !u.isZero else { throw SRPError.invalidScramblingParameter }

        // S = minimal((A·v^u mod N)^b mod N)
        let verifierPower = verifier.modPow(u, modulus: SRP.modulus)
        let base = a.multiply(verifierPower).mod(SRP.modulus)
        let premaster = base.modPow(secret, modulus: SRP.modulus).toData()
        secret = .zero

        // K = H(minimal(S))
        let key = SRP.hash(premaster)

        // M1 = H(H(N) ⊕ H(g) ‖ H(USER) ‖ salt ‖ pad(minimal(A)) ‖ pad(B) ‖ K)
        let hN = SRP.hash(SRP.nBytes)
        let hG = SRP.hash(Data([SRP.generator]))
        var xor = Data(count: SRP.digestLength)
        let width = min(hN.count, hG.count, SRP.digestLength)
        if width > 0 {
            for index in 0 ..< width {
                xor[xor.startIndex + index] = hN[hN.startIndex + index] ^ hG[hG.startIndex + index]
            }
        }
        let clientProof = SRP.hash(
            xor,
            SRP.hash(SRP.user),
            salt,
            SRP.padded(aBytes),
            SRP.padded(publicKey),
            key
        )

        // M2 = H(minimal(A) ‖ M1 ‖ K)
        let serverProof = SRP.hash(aBytes, clientProof, key)

        return SRPProveResult(key: key, clientProof: clientProof, serverProof: serverProof)
    }
}
