#if os(macOS)
    import Foundation
    import Testing
    import GPCore
    @testable import GPMac

    @Suite struct OneTimeCodesTests {
        // "12345678901234567890", RFC 4226's test secret.
        static let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

        @Test func hotpSavesTheNextCounterFirst() async throws {
            let m = MemoryStore()
            try OneTimeCodes.save("otpauth://hotp/me?secret=\(Self.secret)", account: "otp:a", in: m)
            let codes = OneTimeCodes()
            #expect(try await codes.code(account: "otp:a", in: m) == "755224")
            #expect(OneTimeCodes.stored(account: "otp:a", in: m)?.counter == 1)
            #expect(try await codes.code(account: "otp:a", in: m) == "287082")
            #expect(OneTimeCodes.stored(account: "otp:a", in: m)?.counter == 2)
        }

        @Test func hotpWithAFailedSaveMakesNoCode() async throws {
            let m = ReadOnlyStore(
                items: ["otp:a": Data("otpauth://hotp/me?secret=\(Self.secret)".utf8)])
            await #expect(throws: ControllerError.self) { try await OneTimeCodes().code(account: "otp:a", in: m) }
        }

        @Test func totpNeverRepeatsAStep() async throws {
            let m = MemoryStore()
            try OneTimeCodes.save("otpauth://totp/me?secret=\(Self.secret)&period=1", account: "otp:t", in: m)
            let codes = OneTimeCodes(now: { 59.2 })
            let otp = try #require(OneTimeCodes.stored(account: "otp:t", in: m))
            #expect(try await codes.code(account: "otp:t", in: m) == otp.code(counter: 59))
            #expect(try await codes.code(account: "otp:t", in: m) == otp.code(counter: 60))
        }

        @Test func savingChecksTheURI() {
            let m = MemoryStore()
            #expect(throws: OTPError.bareSecret) { try OneTimeCodes.save(Self.secret, account: "otp:a", in: m) }
            #expect(m.keys.isEmpty)
        }

        @Test func noSecretNeedsTheUser() async {
            await #expect(throws: ControllerError.self) {
                try await OneTimeCodes().code(account: "otp:none", in: MemoryStore())
            }
        }

        @Test func moveFollowsTheProfile() throws {
            let m = MemoryStore()
            try OneTimeCodes.save("otpauth://totp/me?secret=\(Self.secret)", account: "otp:a@x", in: m)
            OneTimeCodes.move(from: "otp:a@x", to: "otp:b@x", in: m)
            #expect(m.keys == ["otp:b@x"])
        }

        @Test func credentialsAnswerWithACodeEvenUnattended() async throws {
            let log = EventLog()
            let c = ControllerCredentials(
                username: "nate", password: "pw", secondFactor: nil, attended: false,
                oneTimeCode: { "123456" }, ask: nil, onEvent: log.add)
            #expect(try await c.answer(.challenge(message: "Code?")) == "123456")
            #expect(log.all == ["auth"])
        }
    }

    /// Takes no writes, like a keychain that refuses them.
    final class ReadOnlyStore: SecretStore, @unchecked Sendable {
        let items: [String: Data]
        init(items: [String: Data]) { self.items = items }
        func get(_ account: String) -> Data? { items[account] }
        func put(_ account: String, _ data: Data?) {}
    }
#endif
