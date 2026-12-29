import AppKit
import HIPCore
import SwiftUI
import UniformTypeIdentifiers

/// Runs every hipreport check inside the App Sandbox and shows what each
/// call gave, to see what a Mac App Store build of Albi could report on its
/// own. The same source builds twice: SandboxProbe (sandboxed) and
/// SandboxProbeOpen (not). Save a report from one and compare it in the
/// other to see which reported values the sandbox changes.
@main
struct SandboxProbeApp: App {
    @State private var model = ProbeModel()

    var body: some Scene {
        Window(model.sandboxed ? "Sandbox Probe" : "Sandbox Probe (no sandbox)", id: "probe") {
            ProbeView(model: model)
                .frame(minWidth: 900, minHeight: 560)
                .task { model.run() }
        }
    }
}

@MainActor @Observable
final class ProbeModel {
    let sandboxed = ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil
    var report: ProbeReport?
    /// A report from the other build, to compare with.
    var reference: ProbeReport?
    var running = false
    var devFolders: [URL] = []
    var message: String?

    func run() {
        guard !running else { return }
        running = true
        message = nil
        let sources =
            [Source.builtin, Source(dir: defaultChecksDir)] + devFolders.map { Source(dir: $0.path, dev: true) }
        Task {
            let r = await Task.detached { runProbe(sources: sources) }.value
            report = r
            running = false
        }
    }

    func addFolder() {
        let p = NSOpenPanel()
        p.canChooseDirectories = true
        p.canChooseFiles = false
        p.allowsMultipleSelection = true
        p.message = "Choose folders of check files, such as albi/contrib/patch-management"
        guard p.runModal() == .OK else { return }
        // Panel URLs stay readable to the sandboxed app until it quits.
        for u in p.urls where !devFolders.contains(u) {
            _ = u.startAccessingSecurityScopedResource()
            devFolders.append(u)
        }
        run()
    }

    func save() {
        guard let report else { return }
        let p = NSSavePanel()
        p.allowedContentTypes = [.json]
        p.nameFieldStringValue = sandboxed ? "probe-sandboxed.json" : "probe-unsandboxed.json"
        p.message = "The report holds this Mac's host name and MAC addresses."
        guard p.runModal() == .OK, let url = p.url else { return }
        do {
            try encode(report).write(to: url, options: .atomic)
        } catch {
            message = "Couldn't save: \(error.localizedDescription)"
        }
    }

    func loadReference() {
        let p = NSOpenPanel()
        p.allowedContentTypes = [.json]
        p.message = "Choose a report saved by the other build"
        guard p.runModal() == .OK, let url = p.url else { return }
        do {
            let dec = JSONDecoder()
            dec.dateDecodingStrategy = .iso8601
            reference = try dec.decode(ProbeReport.self, from: Data(contentsOf: url))
            if reference?.sandboxed == sandboxed {
                message = "That report comes from a \(sandboxed ? "sandboxed" : "unsandboxed") run too, like this one."
            }
        } catch {
            message = "Couldn't read that report: \(error.localizedDescription)"
        }
    }

    /// The outside and inside runs, when there are both.
    var pair: (outside: ProbeReport, inside: ProbeReport)? {
        guard let report, let reference else { return nil }
        return report.sandboxed ? (reference, report) : (report, reference)
    }

    var differences: [ProbeDifference] {
        pair.map { compare(outside: $0.outside, inside: $0.inside) } ?? []
    }

    /// Plain text to paste into a chat or an issue: no host name or MACs.
    func summaryText() -> String {
        guard let report else { return "" }
        let skip: Set<String> = ["host name", "host-id", "network ports"]
        var lines = [
            "Albi sandbox probe, macOS \(report.facts.osVersion), \(report.sandboxed ? "sandboxed" : "not sandboxed")"
        ]
        if !report.checkErrors.isEmpty {
            lines.append("\nCheck errors:")
            lines += report.checkErrors.map { "- \($0)" }
        }
        if pair != nil {
            let changed = differences.filter { !$0.same && !skip.contains($0.key) }
            lines.append("\nDifferences, outside the sandbox vs in it (\(changed.count)):")
            for d in changed {
                lines.append(
                    "- [\(d.section.rawValue)] \(d.key)\n    outside: \(d.outside ?? "(none)")\n    inside:  \(d.inside ?? "(none)")"
                )
            }
        } else {
            lines.append("\nReported values:")
            for (k, v) in reportedValues(report.facts) where !skip.contains(k) { lines.append("- \(k) = \(v)") }
        }
        let notOK = report.trace.filter { $0.outcome != .ok }
        lines.append("\nCalls that didn't simply work (\(notOK.count) of \(report.trace.count)):")
        for t in notOK { lines.append("- \(t.outcome.rawValue): \(t.key): \(t.detail)") }
        return lines.joined(separator: "\n") + "\n"
    }

    func copySummary() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(summaryText(), forType: .string)
        message = "Copied a summary without the host name or MAC addresses."
    }

    private func encode(_ r: ProbeReport) throws -> Data {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        return try enc.encode(r)
    }
}

struct ProbeView: View {
    @Bindable var model: ProbeModel
    @State private var tab = Pane.calls
    @State private var onlyProblems = false

    enum Pane: String, CaseIterable, Identifiable {
        case calls = "Calls", values = "Reported values", compare = "Compare"
        var id: String { rawValue }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            header
            Picker("", selection: $tab) {
                ForEach(Pane.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            Toggle(tab == .compare ? "Only differences" : "Only calls that didn't work", isOn: $onlyProblems)
            if let r = model.report {
                switch tab {
                case .calls: CallsTable(entries: onlyProblems ? r.trace.filter { $0.outcome != .ok } : r.trace)
                case .values: ValuesTable(rows: reportedValues(r.facts).map { ValueRow(key: $0.0, value: $0.1) })
                case .compare: compareView
                }
            } else {
                ProgressView("Running checks…").frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .padding()
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(
                    model.sandboxed ? "In the App Sandbox" : "Not sandboxed",
                    systemImage: model.sandboxed ? "lock.shield" : "lock.open"
                )
                .font(.headline)
                if let c = model.report?.container { Text(c).foregroundStyle(.secondary).font(.caption) }
                Spacer()
                if model.running { ProgressView().controlSize(.small) }
                Button("Run again", action: model.run).disabled(model.running)
                Button("Add check folder…", action: model.addFolder)
                Button("Save report…", action: model.save).disabled(model.report == nil)
                Button("Compare with report…", action: model.loadReference)
                Button("Copy summary", action: model.copySummary).disabled(model.report == nil)
            }
            if let r = model.report {
                let counts = Dictionary(grouping: r.trace, by: \.outcome).mapValues(\.count)
                Text(
                    Outcome.allCases.compactMap { o in counts[o].map { "\($0) \(o.rawValue)" } }.joined(
                        separator: " · ")
                        + "  (\(r.trace.count) distinct calls)"
                )
                .foregroundStyle(.secondary)
                ForEach(r.checkErrors, id: \.self) { Text($0).foregroundStyle(.orange).font(.caption) }
            }
            if !model.devFolders.isEmpty {
                Text("Also loading: " + model.devFolders.map(\.lastPathComponent).joined(separator: ", "))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let m = model.message { Text(m).font(.caption).foregroundStyle(.orange) }
        }
    }

    @ViewBuilder private var compareView: some View {
        if model.pair == nil {
            ContentUnavailableView(
                "Nothing to compare yet",
                systemImage: "arrow.left.arrow.right",
                description: Text(
                    "Run the other build (\(model.sandboxed ? "SandboxProbeOpen" : "SandboxProbe")), save its report, then choose Compare with report… here."
                ))
        } else {
            let all = model.differences
            CompareTable(rows: onlyProblems ? all.filter { !$0.same } : all)
        }
    }
}

struct ValueRow: Identifiable {
    var key: String
    var value: String
    var id: String { key }
}

struct CallsTable: View {
    var entries: [TraceEntry]

    var body: some View {
        Table(entries) {
            TableColumn("") { e in OutcomeBadge(outcome: e.outcome) }.width(80)
            TableColumn("Call") { e in Text(e.kind.rawValue).foregroundStyle(.secondary) }.width(80)
            TableColumn("Target") { e in Text(e.target).textSelection(.enabled).help(e.target) }
            TableColumn("What happened") { e in Text(e.detail).textSelection(.enabled).help(e.detail) }
            TableColumn("Time") { e in Text(String(format: "%.2f s", e.seconds)).monospacedDigit() }.width(60)
        }
    }
}

struct ValuesTable: View {
    var rows: [ValueRow]

    var body: some View {
        Table(rows) {
            TableColumn("What") { r in Text(r.key).textSelection(.enabled) }
            TableColumn("Value") { r in Text(r.value).textSelection(.enabled).help(r.value) }
        }
    }
}

struct CompareTable: View {
    var rows: [ProbeDifference]

    var body: some View {
        Table(rows) {
            TableColumn("") { d in
                Image(systemName: d.same ? "equal" : "exclamationmark.triangle.fill")
                    .foregroundStyle(d.same ? Color.secondary : Color.orange)
            }
            .width(24)
            TableColumn("What") { d in Text(d.key).textSelection(.enabled).help(d.key) }
            TableColumn("Outside the sandbox") { d in
                Text(d.outside ?? "—").textSelection(.enabled).help(d.outside ?? "")
            }
            TableColumn("In the sandbox") { d in Text(d.inside ?? "—").textSelection(.enabled).help(d.inside ?? "") }
        }
    }
}

struct OutcomeBadge: View {
    var outcome: Outcome

    var body: some View {
        Text(outcome.rawValue)
            .font(.caption.bold())
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.2), in: Capsule())
            .foregroundStyle(color)
    }

    private var color: Color {
        switch outcome {
        case .ok: .green
        case .empty, .missing: .secondary
        case .partial: .yellow
        case .denied: .red
        case .failed: .orange
        }
    }
}
