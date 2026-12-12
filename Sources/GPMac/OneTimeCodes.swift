#if os(macOS)
    import Foundation
    import GPCore

    /// Second-factor codes from an `otpauth://` URI kept in the keychain, next
    /// to the profile's password and with the same access rules. One actor per
    /// process, so two challenges never use the same HOTP counter or TOTP step.
    ///
    /// HOTP: the counter lives in the stored URI. It is saved as counter + 1
    /// before the code is returned, so a crash can skip a code but never reuse
    /// one. Servers accept a few codes ahead but reject one they've seen.
    public actor OneTimeCodes {
        public static let shared = OneTimeCodes()

        private var pacers: [String: TOTPPacer] = [:]
        private let now: @Sendable () -> Double

        public init(now: @escaping @Sendable () -> Double = { Date().timeIntervalSince1970 }) {
            self.now = now
        }

        /// The keychain account a profile's OTP URI lives under.
        public static func account(_ p: Profile) -> String { "otp:\(p.username)@\(p.server)" }

        /// Checks `uri` and saves it for `account`, or removes it when nil.
        public static func save(_ uri: String?, account: String, in keychain: any SecretStore) throws {
            guard let uri else {
                keychain.put(account, nil)
                return
            }
            let otp = try OneTimePassword(uri: uri)
            guard write(otp, account: account, in: keychain) else {
                throw ControllerError("Couldn't save the authenticator secret in the keychain.")
            }
        }

        /// Saves `otp` and reads it back, so a failed write is noticed.
        static func write(_ otp: OneTimePassword, account: String, in keychain: any SecretStore) -> Bool {
            let data = Data(otp.uri.utf8)
            keychain.put(account, data)
            return keychain.get(account) == data
        }

        /// Moves a saved secret to another account (the profile's username or
        /// server changed). Nothing happens if there is none.
        public static func move(from old: String, to new: String, in keychain: any SecretStore) {
            guard old != new, let data = keychain.get(old) else { return }
            keychain.put(new, data)
            if keychain.get(new) == data { keychain.put(old, nil) }
        }

        /// The stored secret, if there is one and it parses.
        public static func stored(account: String, in keychain: any SecretStore) -> OneTimePassword? {
            keychain.get(account).flatMap { try? OneTimePassword(uri: String(decoding: $0, as: UTF8.self)) }
        }

        /// The next code for `account`. For TOTP this may wait for the next
        /// time step (see `TOTPPacer`).
        public func code(account: String, in keychain: any SecretStore) async throws -> String {
            guard let data = keychain.get(account) else {
                throw ControllerError(
                    "No authenticator secret is saved for this profile. Add one in Settings › Profiles.")
            }
            var otp: OneTimePassword
            do {
                otp = try OneTimePassword(uri: String(decoding: data, as: UTF8.self))
            } catch {
                throw ControllerError("The saved authenticator secret is unreadable: \(error)")
            }
            switch otp.kind {
            case .hotp:
                let counter = otp.counter
                otp.counter = counter &+ 1
                guard Self.write(otp, account: account, in: keychain) else {
                    throw ControllerError("Couldn't save the HOTP counter in the keychain, so no code was made.")
                }
                return otp.code(counter: counter)
            case .totp:
                var pacer = pacers[account] ?? TOTPPacer()
                let (step, wait) = pacer.next(at: now(), period: otp.period)
                pacers[account] = pacer
                if wait > 0 { try await Task.sleep(for: .milliseconds(Int(wait * 1000) + 50)) }
                return otp.code(counter: step)
            }
        }
    }
#endif
