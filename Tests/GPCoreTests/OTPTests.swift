import Testing

@testable import GPCore

@Suite struct OTPTests {
    static func hex(_ b: [UInt8]) -> String {
        b.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
    }

    @Test func shaDigests() {
        let abc = Array("abc".utf8)
        #expect(Self.hex(SHA.sha1(abc)) == "a9993e364706816aba3e25717850c26c9cd0d89d")
        #expect(Self.hex(SHA.sha256(abc)) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        #expect(
            Self.hex(SHA.sha512(abc))
                == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
        // Two blocks of padding.
        let long = Array("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8)
        #expect(Self.hex(SHA.sha1(long)) == "84983e441c3bd26ebaae4aa1f95129e5e54670f1")
        #expect(Self.hex(SHA.sha256(long)) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        #expect(Self.hex(SHA.sha1([])) == "da39a3ee5e6b4b0d3255bfef95601890afd80709")
    }

    @Test func hmac() {
        // RFC 4231 test case 2, and RFC 2202's for SHA-1.
        let key = Array("Jefe".utf8)
        let msg = Array("what do ya want for nothing?".utf8)
        #expect(Self.hex(OTPAlgorithm.sha1.hmac(key: key, message: msg)) == "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
        #expect(
            Self.hex(OTPAlgorithm.sha256.hmac(key: key, message: msg))
                == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        #expect(
            Self.hex(OTPAlgorithm.sha512.hmac(key: key, message: msg))
                == "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        )
        // A key longer than the block is hashed first (RFC 4231 test case 6).
        let bigKey = [UInt8](repeating: 0xaa, count: 131)
        let m6 = Array("Test Using Larger Than Block-Size Key - Hash Key First".utf8)
        #expect(
            Self.hex(OTPAlgorithm.sha256.hmac(key: bigKey, message: m6))
                == "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    }

    @Test func hotpRFC4226() throws {
        // "12345678901234567890" in base32.
        let otp = try OneTimePassword(uri: "otpauth://hotp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489",
        ]
        #expect((0..<10).map { otp.code(counter: UInt64($0)) } == expected)
    }

    @Test func totpRFC6238() throws {
        let sha1 = try OneTimePassword(
            uri: "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")
        let sha256 = try OneTimePassword(
            uri:
                "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&digits=8&algorithm=SHA256"
        )
        let sha512 = try OneTimePassword(
            uri:
                "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&digits=8&algorithm=SHA512"
        )
        let vectors: [(Double, String, String, String)] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ]
        for (t, a, b, c) in vectors {
            #expect(sha1.code(at: t) == a, "SHA1 at \(t)")
            #expect(sha256.code(at: t) == b, "SHA256 at \(t)")
            #expect(sha512.code(at: t) == c, "SHA512 at \(t)")
        }
    }

    @Test func defaults() throws {
        let otp = try OneTimePassword(uri: "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP")
        #expect(otp.kind == .totp)
        #expect(otp.algorithm == .sha1)
        #expect(otp.digits == 6)
        #expect(otp.period == 30)
        #expect(otp.counter == 0)
        #expect(otp.issuer == "Example")
        #expect(otp.account == "alice@example.com")
        #expect(otp.summary == "TOTP, 6 digits, every 30 s")
        let h = try OneTimePassword(uri: "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP")
        #expect(h.counter == 0)
    }

    @Test func parameters() throws {
        let otp = try OneTimePassword(
            uri:
                "OTPAUTH://TOTP/ACME%20Co:john.doe%40email.com?secret=jbswy3dpehpk3pxp&issuer=ACME+Co&algorithm=sha-256&digits=8&period=60"
        )
        #expect(otp.algorithm == .sha256)
        #expect(otp.digits == 8)
        #expect(otp.period == 60)
        #expect(otp.issuer == "ACME Co")
        #expect(otp.account == "john.doe@email.com")
        #expect(otp.displayName == "ACME Co (john.doe@email.com)")
        #expect(otp.secret == Array("Hello!".utf8) + [0xde, 0xad, 0xbe, 0xef])
    }

    @Test func hotpCounterRoundTrips() throws {
        var otp = try OneTimePassword(uri: "otpauth://hotp/Duo:me?secret=JBSWY3DPEHPK3PXP&issuer=Duo&counter=7")
        #expect(otp.counter == 7)
        otp.counter += 1
        #expect(otp.uri == "otpauth://hotp/Duo:me?secret=JBSWY3DPEHPK3PXP&issuer=Duo&counter=8")
        #expect(try OneTimePassword(uri: otp.uri).counter == 8)
        var bare = try OneTimePassword(uri: "otpauth://hotp/me?secret=JBSWY3DPEHPK3PXP")
        bare.counter = 3
        #expect(bare.uri == "otpauth://hotp/me?secret=JBSWY3DPEHPK3PXP&counter=3")
        // A TOTP URI comes back as it went in.
        let t = "otpauth://totp/me?secret=JBSWY3DPEHPK3PXP&period=30"
        #expect(try OneTimePassword(uri: t).uri == t)
    }

    @Test func rejects() {
        #expect(throws: OTPError.bareSecret) { try OneTimePassword(uri: "JBSWY3DPEHPK3PXP") }
        #expect(throws: OTPError.bareSecret) { try OneTimePassword(uri: "jbsw y3dp ehpk 3pxp") }
        #expect(throws: OTPError.notOTPAuth) { try OneTimePassword(uri: "https://example.com") }
        #expect(throws: OTPError.migrationExport) { try OneTimePassword(uri: "otpauth-migration://offline?data=x") }
        #expect(throws: OTPError.unsupportedType("steam")) {
            try OneTimePassword(uri: "otpauth://steam/x?secret=JBSWY3DPEHPK3PXP")
        }
        #expect(throws: OTPError.missingSecret) { try OneTimePassword(uri: "otpauth://totp/x?issuer=y") }
        #expect(throws: OTPError.badSecret) { try OneTimePassword(uri: "otpauth://totp/x?secret=not!base32") }
        #expect(throws: OTPError.badParameter("digits", "4")) {
            try OneTimePassword(uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=4")
        }
        #expect(throws: OTPError.badParameter("algorithm", "MD5")) {
            try OneTimePassword(uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")
        }
        #expect(throws: OTPError.badParameter("period", "0")) {
            try OneTimePassword(uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0")
        }
    }

    @Test func pacerNeverRepeatsAStep() {
        var p = TOTPPacer()
        let first = p.next(at: 100, period: 30)
        #expect(first.step == 3)
        #expect(first.wait == 0)
        // A second challenge in the same step waits for the next one.
        let second = p.next(at: 101, period: 30)
        #expect(second.step == 4)
        #expect(second.wait == 19)
    }

    @Test func pacerSkipsAStepAboutToEnd() {
        var p = TOTPPacer()
        let r = p.next(at: 118.5, period: 30)
        #expect(r.step == 4)
        #expect(r.wait == 1.5)
    }

    @Test func generatorWaitsForTheNextStep() async throws {
        let otp = try OneTimePassword(uri: "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=1")
        let g = TOTPGenerator(otp, now: { 59.5 })
        #expect(try await g.next() == otp.code(counter: 59))
        // Same "now": the step after it, after a short wait.
        #expect(try await g.next() == otp.code(counter: 60))
    }
}
