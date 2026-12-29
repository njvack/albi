import Foundation
#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

// The sandbox probe: every call hipreport's checks make, with what came of
// it, so a sandboxed build can show which facts the App Sandbox hides.
// Apps/SandboxProbe is the app; this part is plain HIPCore so it tests on
// Linux.

/// What came of one System call.
public enum Outcome: String, Sendable, Codable, CaseIterable {
    /// Worked and gave something.
    case ok
    /// Worked and gave nothing: no output, no interfaces.
    case empty
    /// Gave some of what was there, such as paths for some processes.
    case partial
    /// The file or command isn't there.
    case missing
    /// EPERM, or a command that said "Operation not permitted": what the
    /// sandbox answers with. Plain file permissions give EACCES, which is
    /// `failed`.
    case denied
    /// Anything else: a nonzero exit, a timeout, an unreadable file.
    case failed
}

/// One distinct call, in the order first made.
public struct TraceEntry: Sendable, Codable, Equatable, Identifiable {
    public enum Kind: String, Sendable, Codable {
        case run, read, stat, lstat, readlink, fetch, write
        case osVersion = "os_version", processes, volumes, interfaces
    }

    public var kind: Kind
    /// The argv, path or URL; empty for native queries.
    public var target: String
    public var outcome: Outcome
    /// What it gave, or why it failed.
    public var detail: String
    /// How many times the checks asked.
    public var calls: Int
    public var seconds: Double

    public var id: String { key }
    /// What identifies the call across runs.
    public var key: String { target.isEmpty ? kind.rawValue : "\(kind.rawValue) \(target)" }
}

/// Finds out why a call failed, by trying it again by hand. RealSystem
/// gives only nil or an exit status; this asks for errno and stderr.
public protocol Diagnoser: AnyObject {
    /// errno from open(2) for reading, or nil if it opens.
    func openErrno(_ path: String) -> Int32?
    /// errno from stat(2) or lstat(2), or nil if it works.
    func statErrno(_ path: String, follow: Bool) -> Int32?
    /// Runs argv again: errno if it can't start, else its exit and stderr.
    func rerun(_ argv: [String], timeout: TimeInterval) -> (launchErrno: Int32?, exit: Int32?, stderr: String)
    /// How many processes there are, or nil if unknown.
    func processCount() -> Int?
}

/// A System that passes every call to another and notes what came of it.
public final class TracingSystem: System {
    private let inner: System
    private let diagnose: Diagnoser?
    public private(set) var entries: [TraceEntry] = []

    public init(_ inner: System, diagnose: Diagnoser? = nil) {
        self.inner = inner
        self.diagnose = diagnose
    }

    private func note<T>(
        _ kind: TraceEntry.Kind, _ target: String, _ body: () -> T, _ judge: (T) -> (Outcome, String)
    ) -> T {
        let start = Date()
        let v = body()
        let secs = Date().timeIntervalSince(start)
        let key = target.isEmpty ? kind.rawValue : "\(kind.rawValue) \(target)"
        if let i = entries.firstIndex(where: { $0.key == key }) {
            entries[i].calls += 1
            entries[i].seconds += secs
            return v
        }
        let (o, d) = judge(v)
        entries.append(TraceEntry(kind: kind, target: target, outcome: o, detail: d, calls: 1, seconds: secs))
        return v
    }

    private func pathFailure(_ err: Int32?) -> (Outcome, String) {
        guard let err else { return (.failed, "no errno") }
        return (outcome(errno: err), describe(errno: err))
    }

    public func run(_ argv: [String], timeout: TimeInterval) -> RunResult {
        note(.run, argv.joined(separator: " "), { inner.run(argv, timeout: timeout) }) { r in
            if r.exitCode == 0 {
                let n = r.stdout.utf8.count
                return n == 0 ? (.empty, "exit 0, no output") : (.ok, "exit 0, \(n) bytes")
            }
            guard let d = diagnose else {
                return (.failed, r.exitCode.map { "exit \($0)" } ?? "did not start or timed out")
            }
            let again = d.rerun(argv, timeout: timeout)
            if let e = again.launchErrno {
                return (e == ENOENT ? .missing : outcome(errno: e), "can't start: \(describe(errno: e))")
            }
            let err = firstLines(again.stderr)
            let said = err.isEmpty ? "" : ": \(err)"
            guard let code = r.exitCode else { return (.failed, "timed out after \(Int(timeout)) s\(said)") }
            return (looksDenied(again.stderr) ? .denied : .failed, "exit \(code)\(said)")
        }
    }

    public func readFile(_ path: String) -> Data? {
        note(.read, path, { inner.readFile(path) }) { d in
            if let d { return (.ok, "\(d.count) bytes") }
            guard let diag = diagnose else { return (.failed, "unreadable") }
            guard let e = diag.openErrno(path) else { return (.failed, "opens, but reads nothing (a directory?)") }
            return pathFailure(e)
        }
    }

    public func stat(_ path: String) -> FileStat? {
        note(.stat, path, { inner.stat(path) }) { s in
            if let s { return (.ok, statSummary(s)) }
            return diagnose.map { pathFailure($0.statErrno(path, follow: true)) } ?? (.failed, "no answer")
        }
    }

    public func lstat(_ path: String) -> FileStat? {
        note(.lstat, path, { inner.lstat(path) }) { s in
            if let s { return (.ok, statSummary(s)) }
            return diagnose.map { pathFailure($0.statErrno(path, follow: false)) } ?? (.failed, "no answer")
        }
    }

    public func readlink(_ path: String) -> String? {
        note(.readlink, path, { inner.readlink(path) }) { l in
            l.map { (.ok, "-> \($0)") } ?? (.failed, "not a link, or unreadable")
        }
    }

    public func fetch(_ url: String, timeout: TimeInterval) -> Data? {
        note(.fetch, url, { inner.fetch(url, timeout: timeout) }) { d in
            d.map { (.ok, "\($0.count) bytes") } ?? (.failed, "no 200 response (network blocked, offline, or refused)")
        }
    }

    public func writeFile(_ path: String, _ data: Data) -> Bool {
        note(.write, path, { inner.writeFile(path, data) }) { ok in
            ok ? (.ok, "\(data.count) bytes") : (.failed, "could not write")
        }
    }

    public func cacheDirectory() -> String { inner.cacheDirectory() }
    public func hostname() -> String { inner.hostname() }
    public func uid() -> UInt32 { inner.uid() }
    public func now() -> Date { inner.now() }
    public func timeZone() -> TimeZone { inner.timeZone() }

    public func osVersion() -> String {
        note(.osVersion, "", { inner.osVersion() }) { v in v.isEmpty ? (.empty, "nothing") : (.ok, v) }
    }

    public func processPaths() -> [String] {
        note(.processes, "", { inner.processPaths() }) { paths in
            let total = diagnose?.processCount()
            let of = total.map { " of \($0) processes" } ?? ""
            let detail = "paths for \(paths.count)\(of)"
            if paths.isEmpty { return (.empty, detail) }
            // A few processes can exit between the count and the walk.
            if let total, paths.count < total * 9 / 10 { return (.partial, detail) }
            return (.ok, detail)
        }
    }

    public func mountedVolumes() -> [Volume]? {
        note(.volumes, "", { inner.mountedVolumes() }) { vols in
            guard let vols else { return (.failed, "getfsstat gave nothing") }
            let shown = vols.filter { $0.local && ($0.browsable || $0.mountPoint == "/System/Volumes/Data") }
            let desc = shown.map { v in
                "\(v.mountPoint) encrypted=\(v.encrypted.map { $0 ? "yes" : "no" } ?? "unknown")"
            }
            return (vols.isEmpty ? .empty : .ok, "\(vols.count) mounts; " + desc.joined(separator: ", "))
        }
    }

    public func networkInterfaces() -> [Interface] {
        note(.interfaces, "", { inner.networkInterfaces() }) { ifs in
            let withMAC = ifs.filter { !$0.mac.isEmpty }.count
            return (ifs.isEmpty ? .empty : .ok, "\(ifs.count) ports, \(withMAC) with a MAC")
        }
    }
}

func outcome(errno e: Int32) -> Outcome {
    switch e {
    case ENOENT, ENOTDIR: return .missing
    case EPERM: return .denied
    default: return .failed
    }
}

func describe(errno e: Int32) -> String {
    let names: [Int32: String] = [
        ENOENT: "ENOENT", ENOTDIR: "ENOTDIR", EPERM: "EPERM", EACCES: "EACCES", EISDIR: "EISDIR",
    ]
    return "\(names[e] ?? "errno \(e)"): \(String(cString: strerror(e)))"
}

func looksDenied(_ stderr: String) -> Bool {
    let s = stderr.lowercased()
    return s.contains("operation not permitted") || s.contains("sandbox") || s.contains("not authorized")
}

private func firstLines(_ s: String) -> String {
    let lines = s.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    let text = lines.prefix(2).joined(separator: " / ")
    return text.count > 200 ? String(text.prefix(200)) + "..." : text
}

private func statSummary(_ s: FileStat) -> String {
    let type = s.isSymlink ? "link" : s.isDirectory ? "dir" : "file"
    return "\(type), mode \(String(s.permissions, radix: 8)), uid \(s.uid)"
}

/// The Diagnoser for the machine we're on.
public final class RealDiagnoser: Diagnoser {
    public init() {}

    public func openErrno(_ path: String) -> Int32? {
        let fd = open(path, O_RDONLY)
        if fd < 0 { return errno }
        close(fd)
        return nil
    }

    public func statErrno(_ path: String, follow: Bool) -> Int32? {
        var st = posixStat()
        let rc = follow ? traceStat(path, &st) : traceLstat(path, &st)
        return rc == 0 ? nil : errno
    }

    public func rerun(_ argv: [String], timeout: TimeInterval) -> (launchErrno: Int32?, exit: Int32?, stderr: String) {
        guard let exe = argv.first else { return (EINVAL, nil, "") }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = Array(argv.dropFirst())
        p.environment = ["PATH": safePath, "LC_ALL": "C", "HOME": "/var/empty"]
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = FileHandle.nullDevice
        let pipe = Pipe()
        p.standardError = pipe
        let done = DispatchSemaphore(value: 0)
        p.terminationHandler = { _ in done.signal() }
        do {
            try p.run()
        } catch {
            let ns = error as NSError
            let posix = (ns.userInfo[NSUnderlyingErrorKey] as? NSError).flatMap {
                $0.domain == NSPOSIXErrorDomain ? Int32($0.code) : nil
            }
            if let posix { return (posix, nil, "") }
            if ns.domain == NSPOSIXErrorDomain { return (Int32(ns.code), nil, "") }
            // Foundation's "file doesn't exist" errors carry no POSIX code.
            return (FileManager.default.fileExists(atPath: exe) ? EPERM : ENOENT, nil, "")
        }
        let limit = timeout > 0 ? timeout : defaultTimeout
        if done.wait(timeout: .now() + limit) == .timedOut {
            p.terminate()
            _ = done.wait(timeout: .now() + 1)
            return (nil, nil, "")
        }
        let err = pipe.fileHandleForReading.readDataToEndOfFile()
        return (nil, p.terminationStatus, String(decoding: err, as: UTF8.self))
    }

    public func processCount() -> Int? {
        #if os(macOS)
            let n = proc_listallpids(nil, 0)
            return n > 0 ? Int(n) : nil
        #else
            return nil
        #endif
    }
}

private func traceStat(_ p: String, _ st: inout posixStat) -> Int32 { stat(p, &st) }
private func traceLstat(_ p: String, _ st: inout posixStat) -> Int32 { lstat(p, &st) }

// MARK: - A probe run, and comparing two

/// One run of every check, with its trace: what the probe app saves and
/// compares.
public struct ProbeReport: Sendable, Codable {
    public var sandboxed: Bool
    /// The sandbox container's ID, from APP_SANDBOX_CONTAINER_ID.
    public var container: String?
    public var generated: Date
    public var checkErrors: [String]
    public var trace: [TraceEntry]
    public var facts: Facts

    enum CodingKeys: String, CodingKey {
        case sandboxed, container, generated, checkErrors = "check_errors", trace, facts
    }
}

/// Loads the checks from `sources` and gathers the facts through a
/// TracingSystem, the way `hipreport facts` does.
public func runProbe(
    system: System = RealSystem(), diagnose: Diagnoser? = RealDiagnoser(), sources: [Source],
    environment: [String: String] = ProcessInfo.processInfo.environment
) -> ProbeReport {
    let tracer = TracingSystem(system, diagnose: diagnose)
    let (set, errs) = loadChecks(tracer, sources)
    var req = Request()
    req.userName = environment["USER"] ?? loginName()
    let facts = collect(Env(tracer), set, req)
    let container = environment["APP_SANDBOX_CONTAINER_ID"]
    return ProbeReport(
        sandboxed: container != nil, container: container, generated: system.now(),
        checkErrors: errs.map(\.description), trace: tracer.entries, facts: facts)
}

/// One line of a comparison: a call or a reported value, outside the
/// sandbox and in it.
public struct ProbeDifference: Sendable, Equatable, Identifiable {
    public enum Section: String, Sendable { case value, call }
    public var section: Section
    public var key: String
    /// nil when that run didn't have it.
    public var outside: String?
    public var inside: String?
    public var id: String { "\(section.rawValue) \(key)" }
    public var same: Bool { outside == inside }
}

/// Every reported value and every call, from both runs, values first. The
/// facts that differ are what the sandbox costs.
public func compare(outside: ProbeReport, inside: ProbeReport) -> [ProbeDifference] {
    func merge(_ a: [(String, String)], _ b: [(String, String)], _ s: ProbeDifference.Section) -> [ProbeDifference] {
        let bm = Dictionary(b, uniquingKeysWith: { x, _ in x })
        let am = Dictionary(a, uniquingKeysWith: { x, _ in x })
        var keys = a.map(\.0)
        for (k, _) in b where am[k] == nil { keys.append(k) }
        var seen = Set<String>()
        return keys.filter { seen.insert($0).inserted }.map {
            ProbeDifference(section: s, key: $0, outside: am[$0], inside: bm[$0])
        }
    }
    let calls = { (r: ProbeReport) in r.trace.map { ($0.key, "\($0.outcome.rawValue): \($0.detail)") } }
    return merge(reportedValues(outside.facts), reportedValues(inside.facts), .value)
        + merge(calls(outside), calls(inside), .call)
}

/// The values a HIP report would carry, flattened to "what = value".
public func reportedValues(_ f: Facts) -> [(String, String)] {
    var out: [(String, String)] = [
        ("os version", f.osVersion), ("host name", f.hostName), ("host-id", f.hostID),
        ("network ports", f.interfaces.map { "\($0.device) \($0.mac)" }.joined(separator: ", ")),
    ]
    for p in f.products {
        let name = "\(p.category): \(p.name)"
        if let r = p.plist {
            out.append(("\(name) \(r.path)", r.exists ? "exists" : "absent"))
            for k in r.keys { out.append(("\(name) \(r.path) \(k.key)", k.exists ? k.value : "absent")) }
            continue
        }
        for (field, v) in p.fields.sorted(by: { $0.key < $1.key }) {
            let shown = v.drives.map { $0.map { "\($0.name)=\($0.state)" }.joined(separator: " ") } ?? v.value
            out.append(("\(name) \(field)", shown))
        }
    }
    let mp = f.missingPatches
    out.append(("missing patches", mp.error.map { "error: \($0)" } ?? "\(mp.patches.count): \(mp.how)"))
    return out
}
