#if os(macOS)
    import Diagnostics
    import Foundation
    import Security
    import Testing
    @testable import GPCore
    @testable import GPMac

    @Suite struct CodeIdentityTests {
        @Test func teamRequirementPinsTeamAndIdentifiers() {
            let r = CodeIdentity.requirement(
                team: "ABCDE12345", identifiers: ["com.x.helper", "com.x.helper.daemon"], adHoc: [])
            #expect(
                r
                    == "anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\" and (identifier \"com.x.helper\" or identifier \"com.x.helper.daemon\")"
            )
        }

        @Test func adHocRequirementPinsHashes() {
            let a = CodeIdentity(identifier: "a", teamID: nil, cdhash: "00ff")
            let b = CodeIdentity(identifier: "b", teamID: nil, cdhash: "abcd")
            #expect(
                CodeIdentity.requirement(team: nil, identifiers: [], adHoc: [a, b])
                    == "cdhash H\"00ff\" or cdhash H\"abcd\"")
            #expect(CodeIdentity.requirement(team: nil, identifiers: [], adHoc: []) == nil)
        }

        @Test func refusesUnsafeStrings() {
            #expect(CodeIdentity.requirement(team: "T\" or true", identifiers: ["x"], adHoc: []) == nil)
            #expect(CodeIdentity.requirement(team: "T", identifiers: ["x\") or (true"], adHoc: []) == nil)
        }

        @Test func requirementsCompile() throws {
            for r in [
                CodeIdentity.requirement(team: "ABCDE12345", identifiers: ["com.x.helper"], adHoc: []),
                CodeIdentity.requirement(
                    team: nil, identifiers: [],
                    adHoc: [CodeIdentity(identifier: "a", teamID: nil, cdhash: String(repeating: "ab", count: 20))]),
            ] {
                var req: SecRequirement?
                #expect(SecRequirementCreateWithString(try #require(r) as CFString, [], &req) == errSecSuccess)
            }
        }
    }

    @Suite struct HIPRequestTests {
        @Test func cookieLeavesOutTheSessionToken() {
            let cookie = AuthCookie(
                authcookie: "s3cret", portal: "p", user: "jdoe", domain: "AD Dom", preferredIP: "10.0.0.2",
                computer: "mbp")
            let ctx = HIPContext(
                cookie: cookie, clientIPv4: "10.0.0.2", clientIPv6: nil, md5: cookie.hipToken, clientOS: "Mac",
                appVersion: "6.3.0")
            let r = ProviderMessage.HIPRequest(ctx)
            #expect(r.cookie == "user=jdoe&domain=\(Form.escape("AD Dom"))&computer=mbp")
            #expect(!r.wrapperArguments.joined(separator: " ").contains("s3cret"))
        }
    }

    @Suite struct ServerNameTests {
        @Test func acceptsHostsAndPorts() {
            for ok in [
                "vpn.example.edu", "vpn.example.edu:8443", "10.0.0.1", "10.0.0.1:443", "[fd00::1]", "[::1]:8443", "gw",
            ] {
                #expect(Profile.isValidServer(ok), "\(ok)")
            }
        }

        @Test func rejectsURLsAndJunk() {
            for bad in [
                "", "https://vpn.example.edu", "vpn.example.edu/path", "vpn example", "a:b:c", "vpn.example.edu:0",
                "vpn.example.edu:99999", "user@vpn", "[fd00::1", "[fd00::1]x", "vpn..edu", "-", "vpn.example.edu:",
            ] {
                #expect(!Profile.isValidServer(bad), "\(bad)")
            }
        }
    }

    @Suite struct HelperProtocolTests {
        /// albi-helper and the extension both follow TunnelController's events
        /// through `HelperStatus.apply`.
        @Test func statusFollowsControllerEvents() {
            // #expect can't call a mutating method, so record each result first.
            var s = HelperStatus()
            var changed = s.apply(.authenticating)
            #expect(changed && s.state == .authenticating)
            changed = s.apply(.needsSecondFactor(prompt: "Code?"))
            #expect(changed && s.state == .needsSecondFactor(prompt: "Code?"))
            changed = s.apply(.state(.connecting(.hip)))
            #expect(changed && s.state == .connecting(phase: "hip"))
            changed = s.apply(.state(.reauthenticating))
            #expect(changed && s.state == .authenticating)
            changed = s.apply(.state(.stopped(reason: "x")))
            #expect(!changed)
            changed = s.apply(.log("hello"))
            #expect(!changed && s.state == .authenticating)
        }

        @Test func providerStatusCarriesTheTunnelStatus() throws {
            var status = ProviderMessage.Status(state: "connected")
            status.tunnel = HelperStatus(state: .connected, routes: ["10.0.0.0/8"])
            let back = try JSONDecoder().decode(ProviderMessage.Status.self, from: JSONEncoder().encode(status))
            #expect(back.tunnel == status.tunnel)
            let req = try JSONDecoder().decode(
                ProviderMessage.Request.self,
                from: JSONEncoder().encode(ProviderMessage.Request(secondFactorCode: "123456")))
            #expect(req.secondFactorCode == "123456")
        }

        @Test func requestsRoundTrip() throws {
            let c = try GatewayConfig(
                Reply.document(
                    status: 200,
                    body:
                        "<response><ip-address>10.0.0.2</ip-address><access-routes><member>10.1.0.0/16</member></access-routes><dns><member>10.0.0.53</member></dns></response>"
                ))
            let s = TunnelSettings(config: c, remoteAddress: "gw.example.edu")
            let reqs: [HelperRequest] = [
                .hello, .status, .configureInterface(s),
                .installNetwork(s, router: "192.168.1.1", gateways: ["203.0.113.9"], dnsMode: .split),
                .updateRouter(nil), .removeNetwork, .closeTunnel,
            ]
            for r in reqs {
                let back = try HelperCoding.decode(HelperRequest.self, HelperCoding.encode(r))
                #expect(HelperCoding.encode(back) == HelperCoding.encode(r))
            }
            guard
                case .configureInterface(let back) = try HelperCoding.decode(
                    HelperRequest.self, HelperCoding.encode(HelperRequest.configureInterface(s)))
            else {
                Issue.record("wrong request")
                return
            }
            #expect(back == s)
            #expect(try back.checked() == s)
        }

        @Test func gatewayAddressesAreUnicastLiterals() {
            for ok in ["203.0.113.9", "10.0.0.1", "8.8.8.8"] { #expect(AlbiHelper.isGatewayAddress(ok), "\(ok)") }
            for bad in [
                "127.0.0.1", "0.1.2.3", "169.254.1.1", "224.0.0.1", "255.255.255.255", "010.0.0.1", "vpn.example.edu",
                "::1", "", "1.2.3",
            ] {
                #expect(!AlbiHelper.isGatewayAddress(bad), "\(bad)")
            }
        }

        @Test func statusRoundTrips() throws {
            let s = HelperStatus(
                profileID: UUID(), state: .reconnecting(attempt: 2, reason: "dpd"), gateway: "gw",
                connectedSince: Date(timeIntervalSince1970: 1_700_000_000), routes: ["10.0.0.0/8"])
            #expect(try HelperCoding.decode(HelperStatus.self, HelperCoding.encode(s)) == s)
        }

        @Test func buildIDChangesWithTheFile() throws {
            let url = FileManager.default.temporaryDirectory.appendingPathComponent("albi-build-\(UUID())")
            try Data("a".utf8).write(to: url)
            defer { try? FileManager.default.removeItem(at: url) }
            let a = try #require(HelperBuild.id(ofExecutableAt: url.path))
            try Data("ab".utf8).write(to: url)
            #expect(HelperBuild.id(ofExecutableAt: url.path) != a)
            #expect(HelperBuild.id(ofExecutableAt: "/nonexistent/albi") == nil)
        }
    }

    final class EventLog: @unchecked Sendable {
        private let lock = NSLock()
        private var events: [String] = []
        func add(_ e: TunnelController.Event) {
            let s: String =
                switch e {
                case .authenticating: "auth"
                case .waitingForPush: "push"
                case .needsSecondFactor(let p): "code:\(p)"
                case .state(let s): "state:\(s)"
                case .log: "log"
                }
            lock.withLock { events.append(s) }
        }
        var all: [String] { lock.withLock { events } }
    }

    @Suite struct ControllerCredentialsTests {
        @Test func fixedAnswerReportsAPush() async throws {
            let log = EventLog()
            let c = ControllerCredentials(
                username: "nate", password: "pw", secondFactor: "1", ask: nil, onEvent: log.add)
            #expect(try await c.answer(.username(label: "", message: nil)) == "nate")
            #expect(try await c.answer(.password(label: "", message: nil, server: "s", retry: false)) == "pw")
            #expect(try await c.answer(.challenge(message: "push?")) == "1")
            #expect(log.all == ["push"])
            await #expect(throws: GPError.self) {
                try await c.answer(.password(label: "", message: nil, server: "s", retry: true))
            }
        }

        @Test func asksTheUserForACode() async throws {
            let log = EventLog()
            let c = ControllerCredentials(
                username: "nate", password: "pw", secondFactor: nil,
                ask: { prompt in prompt == "Code?" ? "424242" : "" }, onEvent: log.add)
            #expect(try await c.answer(.challenge(message: "Code?")) == "424242")
            #expect(log.all == ["code:Code?", "auth"])
        }

        @Test func unattendedAsksBeforeAPush() async throws {
            let log = EventLog()
            let c = ControllerCredentials(
                username: "nate", password: "pw", secondFactor: "1", attended: false,
                ask: { _ in "1" }, onEvent: log.add)
            #expect(try await c.answer(.challenge(message: "push?")) == "1")
            #expect(log.all == ["code:push?", "push"])
        }

        @Test func unattendedWithNoWayToAskSendsNoPush() async {
            let log = EventLog()
            let c = ControllerCredentials(
                username: "nate", password: "pw", secondFactor: "1", attended: false, ask: nil, onEvent: log.add)
            await #expect(throws: StoredCredentials.NeedsUser.self) {
                try await c.answer(.challenge(message: "push?"))
            }
            #expect(log.all.isEmpty)
        }

        @Test func noWayToAskNeedsTheUser() async {
            let c = ControllerCredentials(
                username: "nate", password: "pw", secondFactor: nil, ask: nil, onEvent: { _ in })
            await #expect(throws: StoredCredentials.NeedsUser.self) {
                try await c.answer(.challenge(message: "Code?"))
            }
        }
    }
#endif
