/// A one-time password secret from an `otpauth://` URI (the Key URI Format
/// authenticator apps read from QR codes), and its codes: HOTP (RFC 4226) and
/// TOTP (RFC 6238). The URI is the whole configuration; missing parameters
/// take the defaults: SHA1, 6 digits, a 30-second period, counter 0.
public struct OneTimePassword: Equatable, Sendable {
    public enum Kind: String, Equatable, Sendable {
        case totp, hotp
    }

    public private(set) var kind: Kind
    public private(set) var secret: [UInt8]
    public private(set) var algorithm: OTPAlgorithm = .sha1
    public private(set) var digits = 6
    /// TOTP time step, in seconds.
    public private(set) var period = 30
    /// HOTP: the counter for the next code.
    public var counter: UInt64 = 0
    /// The account name from the URI's path, without the issuer prefix.
    public private(set) var account: String
    public private(set) var issuer: String?

    /// The label and query as they came, so `uri` changes nothing but the counter.
    private var rawLabel: String
    private var rawQuery: [RawItem]

    private struct RawItem: Equatable, Sendable {
        var name: String
        var value: String
    }

    public init(uri input: String) throws(OTPError) {
        let s = input.trimmingWhitespace
        let lower = s.lowercased()
        if lower.hasPrefix("otpauth-migration:") { throw .migrationExport }
        guard lower.hasPrefix("otpauth://") else {
            throw OTPError.looksLikeBase32(s) ? .bareSecret : .notOTPAuth
        }
        var rest = Substring(s.dropFirst("otpauth://".count))
        if let hash = rest.firstIndex(of: "#") { rest = rest[..<hash] }
        let typeEnd = rest.firstIndex(of: "/") ?? rest.firstIndex(of: "?") ?? rest.endIndex
        let type = rest[..<typeEnd].lowercased()
        guard let kind = Kind(rawValue: type) else { throw .unsupportedType(String(type)) }
        self.kind = kind
        rest = rest[typeEnd...]
        if rest.first == "/" { rest = rest.dropFirst() }
        let queryStart = rest.firstIndex(of: "?")
        rawLabel = String(rest[..<(queryStart ?? rest.endIndex)])
        rawQuery = []
        if let queryStart {
            for pair in rest[rest.index(after: queryStart)...].split(separator: "&") where !pair.isEmpty {
                let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                rawQuery.append(RawItem(name: String(kv[0]), value: kv.count == 2 ? String(kv[1]) : ""))
            }
        }

        let label = Self.percentDecoded(rawLabel, plusIsSpace: false)
        if let colon = label.firstIndex(of: ":") {
            account = String(label[label.index(after: colon)...]).trimmingWhitespace
            issuer = String(label[..<colon])
        } else {
            account = label
            issuer = nil
        }

        var secret: [UInt8]?
        for item in rawQuery {
            let value = Self.percentDecoded(item.value, plusIsSpace: true)
            switch item.name.lowercased() {
            case "secret":
                guard let s = Base32.decode(value), !s.isEmpty else { throw .badSecret }
                secret = s
            case "algorithm":
                guard let a = OTPAlgorithm(rawValue: value.uppercased().replacingDash) else {
                    throw .badParameter("algorithm", value)
                }
                algorithm = a
            case "digits":
                guard let d = Int(value), (6...10).contains(d) else { throw .badParameter("digits", value) }
                digits = d
            case "period":
                guard let p = Int(value), p > 0 else { throw .badParameter("period", value) }
                period = p
            case "counter":
                guard let c = UInt64(value) else { throw .badParameter("counter", value) }
                counter = c
            case "issuer":
                if !value.isEmpty { issuer = value }
            default:
                break
            }
        }
        guard let secret else { throw .missingSecret }
        self.secret = secret
    }

    /// The URI to store: as it came, with `counter` set to the current one for HOTP.
    public var uri: String {
        var items = rawQuery
        if kind == .hotp {
            let c = String(counter)
            if let i = items.firstIndex(where: { $0.name.lowercased() == "counter" }) {
                items[i].value = c
            } else {
                items.append(RawItem(name: "counter", value: c))
            }
        }
        let query = items.map { "\($0.name)=\($0.value)" }.joined(separator: "&")
        return "otpauth://\(kind.rawValue)/\(rawLabel)" + (query.isEmpty ? "" : "?" + query)
    }

    /// The code for one counter value (HOTP) or time step (TOTP).
    public func code(counter c: UInt64) -> String {
        let message = (0..<8).reversed().map { UInt8(truncatingIfNeeded: c >> (8 * UInt64($0))) }
        let h = algorithm.hmac(key: secret, message: message)
        let o = Int(h[h.count - 1] & 0x0f)
        let bin =
            UInt64(h[o] & 0x7f) << 24 | UInt64(h[o + 1]) << 16 | UInt64(h[o + 2]) << 8 | UInt64(h[o + 3])
        var mod: UInt64 = 1
        for _ in 0..<digits { mod *= 10 }
        let n = String(bin % mod)
        return String(repeating: "0", count: max(0, digits - n.count)) + n
    }

    /// The TOTP time step at `unixTime` seconds.
    public func step(at unixTime: Double) -> UInt64 {
        unixTime <= 0 ? 0 : UInt64(unixTime) / UInt64(period)
    }

    /// The TOTP code at `unixTime` seconds.
    public func code(at unixTime: Double) -> String { code(counter: step(at: unixTime)) }

    /// "TOTP, 6 digits, every 30 s", for Settings.
    public var summary: String {
        var parts = [kind.rawValue.uppercased(), "\(digits) digits"]
        if kind == .totp { parts.append("every \(period) s") }
        if algorithm != .sha1 { parts.append(algorithm.rawValue) }
        return parts.joined(separator: ", ")
    }

    /// "Issuer (account)", or whichever there is.
    public var displayName: String {
        switch (issuer, account.isEmpty) {
        case (let i?, false): "\(i) (\(account))"
        case (let i?, true): i
        case (nil, _): account
        }
    }

    static func percentDecoded(_ s: String, plusIsSpace: Bool) -> String {
        var out: [UInt8] = []
        var bytes = Array(s.utf8)[...]
        while let b = bytes.popFirst() {
            if b == UInt8(ascii: "%"), bytes.count >= 2, let hi = hexValue(bytes[bytes.startIndex]),
                let lo = hexValue(bytes[bytes.startIndex + 1])
            {
                out.append(hi << 4 | lo)
                bytes = bytes.dropFirst(2)
            } else if b == UInt8(ascii: "+"), plusIsSpace {
                out.append(UInt8(ascii: " "))
            } else {
                out.append(b)
            }
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func hexValue(_ b: UInt8) -> UInt8? {
        switch b {
        case 0x30...0x39: b - 0x30
        case 0x41...0x46: b - 0x41 + 10
        case 0x61...0x66: b - 0x61 + 10
        default: nil
        }
    }
}

public enum OTPError: Error, Equatable, Sendable, CustomStringConvertible {
    /// Something that looks like a base32 secret on its own.
    case bareSecret
    case notOTPAuth
    /// A Google Authenticator export (`otpauth-migration://`), several
    /// accounts in one protobuf.
    case migrationExport
    case unsupportedType(String)
    case missingSecret
    case badSecret
    case badParameter(String, String)

    public var description: String {
        switch self {
        case .bareSecret:
            "That looks like a bare secret. Albi needs the whole otpauth:// URI (or its QR code), which also says whether it's TOTP or HOTP and how many digits to make."
        case .notOTPAuth: "That isn't an otpauth:// URI."
        case .migrationExport:
            "That's an authenticator app's export of several accounts. Export or show just this account's QR code instead."
        case .unsupportedType(let t): "Albi supports TOTP and HOTP, not \"\(t)\"."
        case .missingSecret: "The URI has no secret."
        case .badSecret: "The URI's secret isn't valid base32."
        case .badParameter(let name, let value): "The URI's \(name) \"\(value)\" isn't valid."
        }
    }

    /// Whether `s` could be a bare base32 secret: base32 characters, spaces
    /// and padding only, and long enough to be a key.
    static func looksLikeBase32(_ s: String) -> Bool {
        let compact = s.filter { $0 != " " && $0 != "-" && $0 != "=" }
        return compact.count >= 16 && Base32.decode(compact) != nil
    }
}

/// RFC 4648 base32, as otpauth secrets use it: any case, padding optional,
/// spaces and dashes ignored.
enum Base32 {
    static func decode(_ s: String) -> [UInt8]? {
        var out: [UInt8] = []
        var buffer: UInt32 = 0
        var bits = 0
        for c in s.utf8 {
            let v: UInt8
            switch c {
            case 0x41...0x5a: v = c - 0x41  // A-Z
            case 0x61...0x7a: v = c - 0x61  // a-z
            case 0x32...0x37: v = c - 0x32 + 26  // 2-7
            case 0x3d, 0x20, 0x2d: continue  // = space -
            default: return nil
            }
            buffer = buffer << 5 | UInt32(v)
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits)))
            }
        }
        return out
    }
}

/// Picks the TOTP time step for the next code: never one already sent (the
/// portal and the gateway can both ask, and a server takes each code once),
/// and not one about to end, since the code might arrive after it has.
public struct TOTPPacer: Equatable, Sendable {
    public private(set) var lastStep: UInt64?
    /// Seconds before the end of a step when the next step is used instead.
    public var margin: Double = 3

    public init() {}

    /// The step to send and how many seconds to wait before it starts.
    public mutating func next(at now: Double, period: Int) -> (step: UInt64, wait: Double) {
        let p = Double(period)
        var step = now <= 0 ? 0 : UInt64(now / p)
        if Double(step + 1) * p - now < min(margin, p / 3) { step += 1 }
        if let lastStep, step <= lastStep { step = lastStep + 1 }
        lastStep = step
        return (step, max(0, Double(step) * p - now))
    }
}

/// TOTP codes for one secret, paced by `TOTPPacer`. Used by albi-cli, which
/// keeps the URI in memory for the run.
public actor TOTPGenerator {
    public let otp: OneTimePassword
    private var pacer = TOTPPacer()
    private let now: @Sendable () -> Double

    /// `now` is the Unix time in seconds.
    public init(_ otp: OneTimePassword, now: @escaping @Sendable () -> Double) {
        precondition(otp.kind == .totp, "TOTPGenerator needs a TOTP secret")
        self.otp = otp
        self.now = now
    }

    /// The next code, waiting first if the step it needs hasn't started.
    public func next() async throws -> String {
        let (step, wait) = pacer.next(at: now(), period: otp.period)
        if wait > 0 { try await Task.sleep(for: .milliseconds(Int(wait * 1000) + 50)) }
        return otp.code(counter: step)
    }
}

extension String {
    fileprivate var trimmingWhitespace: String {
        let isSpace: (Character) -> Bool = { $0.isWhitespace }
        guard let first = firstIndex(where: { !isSpace($0) }), let last = lastIndex(where: { !isSpace($0) }) else {
            return ""
        }
        return String(self[first...last])
    }

    /// "SHA-256" → "SHA256".
    fileprivate var replacingDash: String { filter { $0 != "-" } }
}
