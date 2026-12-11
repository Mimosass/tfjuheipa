import Foundation

// MARK: - Cryptex 兼容路径（清单与签名请求）

// 对应源项目 src/rsd/developerImage/{cryptexAssets,cryptex}.ts 中不依赖设备连接的部分。
//
// 触发条件：设备不在传统开发者镜像的 board:chip 支持表内，且设备发布了
// `com.apple.security.cryptexd.remote` 服务。
//
// 已实现：独立的 Cryptex 清单（摘要/长度/身份参数）、TSS 请求体构造与票据判定。
// 未实现：`copy-installed` / `read-personalization-id` / `get-nonce` / `install`
// 四个 cryptexd 例程，它们走 HTTP/2 + XPC + 文件传输流，见 docs/REMAINING.md。

enum CryptexImage {
    /// 同一固定提交的 Cryptex BuildManifest；不能复用传统镜像的摘要或缓存。
    static let remotePath = "PersonalizedImages/Xcode_iOS_DDI_Cryptex"

    struct Asset: Sendable {
        var name: String
        var size: Int
        /// TSS 请求里的键名；`personalize == false` 的资源不提交摘要。
        var key: String
        var personalize: Bool
        var digest: String
    }

    static let assets: [Asset] = [
        Asset(
            name: "Image.dmg.trustcache", size: 1_895,
            key: "Cryptex1,GenericTrustCache", personalize: true,
            digest: "193fafc80dabda7672e2636776e7bc1dec047166c8d7c98978296d8cfc436b62d8a487f45b0e2f27e70f676bb6d0d8a8"
        ),
        Asset(
            name: "Image.dmg.cryptex_info", size: 430,
            key: "Cryptex1,CryptexInfoPlist", personalize: true,
            digest: "5cbe6442f2c854bb66fc58bbdc32a9a0f9ef94698479e94cc3f9367b9a86f3a66a8087c03e7e45613ba58db12c967001"
        ),
        Asset(
            name: "Image.dmg.root_hash", size: 229,
            key: "Cryptex1,GenericVolume", personalize: true,
            digest: "d0200c40a020fac3eb856eb827e7f7f1be13de1826705ec1d9fccb17064c1a9edb81f85b6ad21a445bf497d6cc6eda8f"
        ),
        Asset(
            name: "Image.dmg", size: 15_895_040,
            key: "Cryptex1,GenericDmg", personalize: false,
            digest: "8dd40c4af4d6a2a266242ed71f8bd8b776ac450dd337710d87841433b9c4f2a76ccdb7a7d3329cc640eb6da068529f52"
        )
    ]

    /// Cryptex 身份参数。全部是协议常量，不随设备变化。
    enum Identity {
        static let chip: UInt64 = 0xff10
        static let productClass: UInt64 = 0xf2
        static let type: UInt64 = 3
        static let subType: UInt64 = 2
        static let nonceDomain: UInt64 = 4
        static let useProductClass = true
        static let version = "39.999.999.0.0,0"
        static let preauthorizationVersion = "39.999.999.0.0,0"
    }

    static func cacheDirectory() throws -> URL {
        let base = try FileManager.default.url(
            for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        let directory = base
            .appendingPathComponent("tf-relay", isDirectory: true)
            .appendingPathComponent("developer-cryptex", isDirectory: true)
            .appendingPathComponent(DeveloperImage.build, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    // MARK: 签名请求

    struct SigningInput: Sendable {
        /// 设备返回的 img4_chip_chip。
        var chip: UInt64
        /// 设备返回的 img4_chip_ecid。
        var ecid: UInt64
        /// 设备返回的 img4_chip_cpro（true / 1 视为生产模式）。
        var productionMode: Bool
        /// 从设备 nonce 里解出的 2..2+length 段。
        var nonce: Data
    }

    /// 构造 Cryptex 的 TSS 请求体。
    static func requestBody(_ input: SigningInput) throws -> Data {
        // UDID 是 chip 与 ecid 的大端拼接。
        var udid = Data()
        var chipBE = input.chip.bigEndian
        var ecidBE = input.ecid.bigEndian
        withUnsafeBytes(of: &chipBE) { udid.append(contentsOf: $0) }
        withUnsafeBytes(of: &ecidBE) { udid.append(contentsOf: $0) }

        var pairs: [(String, ImagePlist.Value)] = [
            ("@HostPlatformInfo", .string(DeveloperImageSigner.hostPlatformInfo)),
            ("@VersionInfo", .string(DeveloperImageSigner.versionInfo)),
            ("@UUID", .string(UUID().uuidString.uppercased())),
            ("@Cryptex1,Ticket", .bool(true)),
            ("Cryptex1,ChipID", .int(Int(Identity.chip))),
            ("Cryptex1,Type", .int(Int(Identity.type))),
            ("Cryptex1,SubType", .int(Int(Identity.subType))),
            ("Cryptex1,ProductClass", .int(Int(Identity.productClass))),
            ("Cryptex1,UseProductClass", .bool(Identity.useProductClass)),
            ("Cryptex1,NonceDomain", .int(Int(Identity.nonceDomain))),
            ("Cryptex1,Version", .string(Identity.version)),
            ("Cryptex1,PreauthorizationVersion", .string(Identity.preauthorizationVersion)),
            ("Cryptex1,Nonce", .data(input.nonce)),
            ("Cryptex1,UDID", .data(udid)),
            ("Cryptex1,ProductionMode", .bool(input.productionMode)),
            ("Cryptex1,UniqueTagList", .data(Data()))
        ]
        // GenericDmg 不要求个性化，签名只提交其余三份资源摘要。
        for asset in assets where asset.personalize {
            pairs.append((asset.key, .dictionary([("Digest", .data(Bytes.fromHex(asset.digest)))])))
        }
        return try ImagePlist.encode(.dictionary(pairs))
    }

    /// Cryptex 票据优先取 `Cryptex1,Ticket`，回退到 `ApImg4Ticket`。
    static func parseTicket(statusCode: Int, body: String) throws -> Data {
        let message = firstMatch(body, pattern: #"MESSAGE=([^&]*)"#) ?? "未知签名响应"
        guard statusCode == 200, message == "SUCCESS" else {
            throw DeveloperImageSignError.tssRejected(http: statusCode, message: String(message.prefix(160)))
        }
        let encoded = firstMatch(body, pattern: #"<key>Cryptex1,Ticket</key>\s*<data>([\s\S]*?)</data>"#)
            ?? firstMatch(body, pattern: #"<key>ApImg4Ticket</key>\s*<data>([\s\S]*?)</data>"#)
        guard let encoded else { throw DeveloperImageSignError.missingTicket }
        let compact = encoded.filter { !$0.isWhitespace }
        guard let ticket = Data(base64Encoded: compact), !ticket.isEmpty, ticket.count <= 65_536 else {
            throw DeveloperImageSignError.invalidTicket
        }
        return ticket
    }

    /// 设备返回的 nonce blob：取第 2..2+length 段，length 是末尾 4 字节小端。
    static func extractNonce(from blob: Data) throws -> Data {
        guard blob.count >= 7, blob.count <= 256 else { throw CryptexError.invalidNonce }
        let lengthOffset = blob.count - 4
        guard let length = try? Bytes.readU32LE(blob, lengthOffset), length >= 1, Int(length) <= blob.count - 6 else {
            throw CryptexError.invalidNonce
        }
        let start = 2
        let base = blob.startIndex
        return blob.subdata(in: base + start ..< base + start + Int(length))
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

enum CryptexError: LocalizedError {
    case invalidNonce
    case alreadyInstalled
    case legacyImageMounted
    case installNotConfirmed

    var errorDescription: String? {
        switch self {
        case .invalidNonce: return "Cryptex 签名随机数格式无效"
        case .alreadyInstalled: return "Cryptex 开发者镜像已安装"
        case .legacyImageMounted: return "传统开发者镜像已挂载但启动服务缺失，请先检查设备镜像状态"
        case .installNotConfirmed: return "Cryptex 安装已响应，但设备未确认开发者镜像已安装"
        }
    }
}
// MARK: - 资源读取与安装编排

extension CryptexImage {
    struct Assets {
        var image: Data
        var trustcache: Data
        var info: Data
        var volumehash: Data
    }

    /// 读回 4 份 Cryptex 资源（独立目录，不与传统镜像共用缓存）。
    static func readVerifiedAssets(
        isCancelled: () -> Bool = { false },
        report: @escaping @Sendable (PreparationProgress) -> Void = { _ in }
    ) async throws -> Assets {
        let directory = try cacheDirectory()
        let converted = assets.map {
            DeveloperImage.Asset(name: $0.name, digest: $0.digest, size: $0.size)
        }
        let results = try await DeveloperImage.readVerified(
            assets: converted,
            remotePath: remotePath,
            directory: directory,
            isCancelled: isCancelled,
            report: report
        )
        guard let image = results["Image.dmg"],
              let trustcache = results["Image.dmg.trustcache"],
              let info = results["Image.dmg.cryptex_info"],
              let volumehash = results["Image.dmg.root_hash"] else {
            throw DeveloperImageError.missingAsset
        }
        return Assets(image: image, trustcache: trustcache, info: info, volumehash: volumehash)
    }

    /// Cryptex 安装参数（协议常量，不随设备变化）。
    static var installProperties: [(String, XpcValue)] {
        [
            ("auth", .uint64(XpcUInt64(0))),
            ("client-version", .uint64(XpcUInt64(3))),
            ("image-type-index", .uint64(XpcUInt64(10))),
            ("nonce-persistence", .uint64(XpcUInt64(1))),
            ("persistence", .uint64(XpcUInt64(2))),
            ("cryptex1-properties", .dictionary([
                ("Cryptex1,UseProductClass", .bool(Identity.useProductClass)),
                ("MountedCryptex", .bool(false)),
                ("Cryptex1,SubType", .uint64(XpcUInt64(Identity.subType))),
                ("Cryptex1,NonceDomain", .uint64(XpcUInt64(Identity.nonceDomain))),
                ("Cryptex1,Version", .string(Identity.version)),
                ("Cryptex1,PreauthVersion", .string(Identity.preauthorizationVersion))
            ]))
        ]
    }

    static let ddiIdentifier = "com.apple.MobileAsset.DDI"

    /// 已安装检查：`copy-installed` 返回的列表里是否有 DDI。
    static func isInstalled(_ client: Http2Client) async throws -> Bool {
        let result = try await CryptexRemote.request(client, routine: "copy-installed", argv: [])
        guard let result else { return false }
        guard case .dictionary(let pairs) = result else { throw CryptexRemoteError.invalidResponse("copy-installed") }
        guard let array = pairs.first(where: { $0.key == "remote-cryptex-array" })?.value else { return false }
        guard case .array(let entries) = array else { throw CryptexRemoteError.invalidResponse("copy-installed") }
        return entries.contains { entry in
            guard case .dictionary(let fields) = entry else { return false }
            return fields.first { $0.key == "remote-cryptex-identifier" }?.value.stringValue == ddiIdentifier
        }
    }
}
