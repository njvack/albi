import Crypto

/// MD5, for the HIP "md5" token only (an identifier, not a security measure),
/// from swift-crypto.
enum MD5 {
    static func hex(_ s: String) -> String {
        Insecure.MD5.hash(data: Array(s.utf8)).map { b in
            let h = String(b, radix: 16)
            return h.count == 1 ? "0" + h : h
        }.joined()
    }
}
