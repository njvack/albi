#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// MD5, for the HIP "md5" token only (an identifier, not a security measure),
/// from CryptoKit (swift-crypto on Linux).
enum MD5 {
    static func hex(_ s: String) -> String {
        Insecure.MD5.hash(data: Array(s.utf8)).map { b in
            let h = String(b, radix: 16)
            return h.count == 1 ? "0" + h : h
        }.joined()
    }
}
