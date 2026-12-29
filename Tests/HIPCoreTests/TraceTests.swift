import Foundation
import Testing
@testable import HIPCore

#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

/// Answers as a sandbox would, from tables.
final class FakeDiagnoser: Diagnoser {
    var open: [String: Int32] = [:]
    var stat: [String: Int32] = [:]
    var rerun: [String: (launchErrno: Int32?, exit: Int32?, stderr: String)] = [:]
    var processes: Int?

    func openErrno(_ path: String) -> Int32? { open[path] }
    func statErrno(_ path: String, follow: Bool) -> Int32? { stat[path] }
    func rerun(_ argv: [String], timeout: TimeInterval) -> (launchErrno: Int32?, exit: Int32?, stderr: String) {
        rerun[argv.joined(separator: " ")] ?? (nil, 1, "")
    }
    func processCount() -> Int? { processes }
}

@Suite struct TraceTests {
    @Test func tracesEveryCallOnce() throws {
        let f = try FakeSystem.load(fixture: macBasic)
        let r = runProbe(system: f, diagnose: nil, sources: [.builtin], environment: ["USER": "nate"])
        #expect(!r.sandboxed)
        #expect(r.checkErrors.isEmpty)
        let keys = r.trace.map(\.key)
        #expect(Set(keys).count == keys.count)
        #expect(r.trace.first { $0.kind == .osVersion }?.outcome == .ok)
        #expect(r.trace.contains { $0.kind == .run && $0.target.contains("socketfilterfw") })
        #expect(r.facts.osVersion == f.osVersion())
    }

    @Test func sandboxContainerMarksTheRun() throws {
        let f = try FakeSystem.load(fixture: macBasic)
        let r = runProbe(
            system: f, diagnose: nil, sources: [.builtin],
            environment: ["USER": "nate", "APP_SANDBOX_CONTAINER_ID": "com.example.probe"])
        #expect(r.sandboxed)
        #expect(r.container == "com.example.probe")
    }

    @Test func classifiesFailures() {
        let f = FakeSystem(commands: [
            .init(argv: ["/bin/ok"], stdout: "hi"),
            .init(argv: ["/bin/quiet"]),
            .init(argv: ["/bin/nope"], exit: 1),
            .init(argv: ["/bin/plain"], exit: 2),
        ])
        let d = FakeDiagnoser()
        d.open = ["/denied": EPERM, "/gone": ENOENT, "/perms": EACCES]
        d.stat = ["/denied": EPERM]
        d.rerun = [
            "/bin/nope": (nil, 1, "nope: Operation not permitted\n"),
            "/bin/absent": (ENOENT, nil, ""),
            "/bin/blocked": (EPERM, nil, ""),
            "/bin/plain": (nil, 2, "usage: plain\n"),
        ]
        d.processes = 100
        let t = TracingSystem(f, diagnose: d)
        _ = t.run(["/bin/ok"], timeout: 1)
        _ = t.run(["/bin/ok"], timeout: 1)
        _ = t.run(["/bin/quiet"], timeout: 1)
        _ = t.run(["/bin/nope"], timeout: 1)
        _ = t.run(["/bin/absent"], timeout: 1)
        _ = t.run(["/bin/blocked"], timeout: 1)
        _ = t.run(["/bin/plain"], timeout: 1)
        _ = t.readFile("/denied")
        _ = t.readFile("/gone")
        _ = t.readFile("/perms")
        _ = t.stat("/denied")
        _ = t.processPaths()

        let by = Dictionary(t.entries.map { ($0.key, $0) }, uniquingKeysWith: { a, _ in a })
        #expect(by["run /bin/ok"]?.outcome == .ok)
        #expect(by["run /bin/ok"]?.calls == 2)
        #expect(by["run /bin/quiet"]?.outcome == .empty)
        #expect(by["run /bin/nope"]?.outcome == .denied)
        #expect(by["run /bin/nope"]?.detail == "exit 1: nope: Operation not permitted")
        #expect(by["run /bin/absent"]?.outcome == .missing)
        #expect(by["run /bin/blocked"]?.outcome == .denied)
        #expect(by["run /bin/plain"]?.outcome == .failed)
        #expect(by["read /denied"]?.outcome == .denied)
        #expect(by["read /gone"]?.outcome == .missing)
        #expect(by["read /perms"]?.outcome == .failed)
        #expect(by["stat /denied"]?.outcome == .denied)
        // FakeSystem has no processes, so none of the 100 had a path.
        #expect(by["processes"]?.outcome == .empty)
        #expect(by["processes"]?.detail == "paths for 0 of 100 processes")
    }

    @Test func fewProcessPathsIsPartial() {
        let f = FakeSystem()
        f.processes = ["/usr/libexec/a", "/usr/libexec/b"]
        let d = FakeDiagnoser()
        d.processes = 50
        let t = TracingSystem(f, diagnose: d)
        _ = t.processPaths()
        #expect(t.entries.first?.outcome == .partial)
    }

    @Test func comparesValuesAndCalls() throws {
        let outside = runProbe(
            system: try FakeSystem.load(fixture: macBasic), diagnose: nil, sources: [.builtin],
            environment: ["USER": "nate"])
        // The same Mac, with the firewall command blocked.
        let blocked = try FakeSystem.load(fixture: macBasic)
        blocked.commands.removeAll { $0.argv.first?.hasSuffix("socketfilterfw") == true }
        let inside = runProbe(
            system: blocked, diagnose: nil, sources: [.builtin],
            environment: ["USER": "nate", "APP_SANDBOX_CONTAINER_ID": "x"])
        let diffs = compare(outside: outside, inside: inside)
        let changed = diffs.filter { !$0.same }
        #expect(
            changed.contains { $0.section == .value && $0.key.hasPrefix("firewall:") && $0.key.hasSuffix("is-enabled") }
        )
        #expect(changed.contains { $0.section == .call && $0.key.contains("socketfilterfw") })
        #expect(diffs.first { $0.key == "os version" }?.same == true)
        // Values come before calls.
        let firstCall = diffs.firstIndex { $0.section == .call } ?? diffs.count
        #expect(!diffs[firstCall...].contains { $0.section == .value })
    }

    @Test func reportRoundTripsAsJSON() throws {
        let r = runProbe(
            system: try FakeSystem.load(fixture: macBasic), diagnose: nil, sources: [.builtin],
            environment: ["USER": "nate"])
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        let back = try dec.decode(ProbeReport.self, from: enc.encode(r))
        #expect(back.trace == r.trace)
        #expect(compare(outside: r, inside: back).allSatisfy { $0.same })
    }

    @Test func realDiagnoser() {
        let d = RealDiagnoser()
        let dir = tempDir()
        #expect(d.openErrno(dir.appendingPathComponent("nothing").path) == ENOENT)
        #expect(d.statErrno(dir.path, follow: true) == nil)
        #expect(d.rerun(["/nonexistent/tool"], timeout: 2).launchErrno == ENOENT)
        let r = d.rerun(["/bin/sh", "-c", "echo oops >&2; exit 3"], timeout: 5)
        #expect(r.launchErrno == nil)
        #expect(r.exit == 3)
        #expect(r.stderr == "oops\n")
    }
}
