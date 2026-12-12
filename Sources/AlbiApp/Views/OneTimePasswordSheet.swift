#if canImport(SwiftUI)
    import AppKit
    import GPCore
    import SwiftUI
    import UniformTypeIdentifiers

    /// Adds a profile's authenticator secret: paste its `otpauth://` URI,
    /// scan its QR code from a window, or drop or paste an image of the code.
    /// The secret itself is never shown.
    struct OneTimePasswordSheet: View {
        let model: AppModel
        let profileID: VPNProfile.ID
        let onSaved: () -> Void
        @Environment(\.dismiss) private var dismiss

        @State private var uri = ""
        @State private var error: String?
        @State private var scanning = false
        @State private var saving = false
        @State private var scanner = QRScanner()

        private var parsed: Result<OneTimePassword, OTPError>? {
            let s = uri.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !s.isEmpty else { return nil }
            do { return .success(try OneTimePassword(uri: s)) } catch { return .failure(error) }
        }

        var body: some View {
            VStack(alignment: .leading, spacing: 14) {
                Text("Add Authenticator").font(.headline)
                Text(
                    "Give Albi the same secret an authenticator app would get: the otpauth:// URI, or the QR code that holds it. Albi keeps it in your keychain and makes the codes itself."
                )
                .fixedSize(horizontal: false, vertical: true)

                TextField("URI", text: $uri, prompt: Text("otpauth://totp/…"), axis: .vertical)
                    .lineLimit(2...4)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))

                HStack {
                    Button("Scan QR Code in a Window…") { Task { await scanWindow() } }
                        .disabled(scanning)
                    Button("Paste Image") { pasteImage() }
                    Spacer()
                    if scanning { ProgressView().controlSize(.small) }
                }
                Text("Or drop an image of the QR code here.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                status

                HStack {
                    Spacer()
                    Button("Cancel", role: .cancel) { dismiss() }
                        .keyboardShortcut(.cancelAction)
                    Button("Save") { Task { await save() } }
                        .keyboardShortcut(.defaultAction)
                        .disabled(saving || (try? parsed?.get()) == nil)
                }
            }
            .padding(20)
            .frame(width: 480)
            .onDrop(of: [.image, .fileURL, .plainText], isTargeted: nil) { providers in
                load(providers)
                return true
            }
        }

        @ViewBuilder private var status: some View {
            if let error {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            } else if let parsed {
                switch parsed {
                case .success(let otp):
                    Label(
                        [otp.displayName, otp.summary].filter { !$0.isEmpty }.joined(separator: ": "),
                        systemImage: "checkmark.circle.fill"
                    )
                    .foregroundStyle(.green)
                    .font(.callout)
                    if otp.kind == .hotp {
                        Text(
                            "HOTP codes count up, and the server takes each one once. Use this secret only in Albi on this Mac: an app or another computer making codes from it would reuse counts the server has already seen. Register a separate authenticator for each device instead."
                        )
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }
                case .failure(let e):
                    Label(e.description, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }

        private func scanWindow() async {
            scanning = true
            defer { scanning = false }
            do throws(QRScanner.Failure) {
                take(try await scanner.scanWindow())
            } catch .cancelled {
                return
            } catch {
                self.error = error.description
            }
        }

        private func pasteImage() {
            let pb = NSPasteboard.general
            if let image = (pb.readObjects(forClasses: [NSImage.self]) as? [NSImage])?.first {
                take(QRScanner.qrPayloads(in: image), from: "the pasted image")
            } else if let text = pb.string(forType: .string) {
                error = nil
                uri = text
            } else {
                error = "The clipboard has no image."
            }
        }

        private func load(_ providers: [NSItemProvider]) {
            for p in providers {
                if p.canLoadObject(ofClass: URL.self) {
                    _ = p.loadObject(ofClass: URL.self) { url, _ in
                        let payloads = url.flatMap(NSImage.init(contentsOf:)).map(QRScanner.qrPayloads(in:)) ?? []
                        Task { @MainActor in take(payloads, from: "the file") }
                    }
                    return
                }
                if p.canLoadObject(ofClass: NSImage.self) {
                    _ = p.loadObject(ofClass: NSImage.self) { object, _ in
                        let payloads = (object as? NSImage).map(QRScanner.qrPayloads(in:)) ?? []
                        Task { @MainActor in take(payloads, from: "the image") }
                    }
                    return
                }
                if p.canLoadObject(ofClass: String.self) {
                    _ = p.loadObject(ofClass: String.self) { text, _ in
                        guard let text else { return }
                        Task { @MainActor in
                            error = nil
                            uri = text
                        }
                    }
                    return
                }
            }
        }

        private func take(_ payloads: [String], from source: String = "the window") {
            guard let best = QRScanner.best(payloads) else {
                error = "No QR code was found in \(source)."
                return
            }
            error = nil
            uri = best
        }

        private func save() async {
            guard case .success(let otp)? = parsed else { return }
            saving = true
            defer { saving = false }
            if let e = await model.setOneTimePassword(otp.uri, for: profileID) {
                error = e
                return
            }
            uri = ""
            onSaved()
            dismiss()
        }
    }
#endif
