#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// The HMAC hashes one-time passwords use (RFC 4226, RFC 6238), from
/// CryptoKit on macOS, swift-crypto on Linux.
public enum OTPAlgorithm: String, CaseIterable, Equatable, Sendable {
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha512 = "SHA512"

    func hmac(key: [UInt8], message: [UInt8]) -> [UInt8] {
        let k = SymmetricKey(data: key)
        switch self {
        case .sha1: return Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: k))
        case .sha256: return Array(HMAC<SHA256>.authenticationCode(for: message, using: k))
        case .sha512: return Array(HMAC<SHA512>.authenticationCode(for: message, using: k))
        }
    }
}
