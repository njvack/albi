#if canImport(SwiftUI)
    import AppKit
    import CoreGraphics
    import ScreenCaptureKit
    import Vision

    /// Reads an `otpauth://` QR code from one window the user picks, or from
    /// an image. The window comes from the system's content-sharing picker
    /// (ScreenCaptureKit), which grants a capture of just that window without
    /// the Screen Recording permission. One frame is captured and decoded with
    /// Vision; nothing else is kept.
    @MainActor
    final class QRScanner {
        enum Failure: Error, CustomStringConvertible {
            case cancelled
            case capture(String)
            case noCode

            var description: String {
                switch self {
                case .cancelled: "No window was chosen."
                case .capture(let why): "Couldn't capture the window: \(why)"
                case .noCode: "No QR code was found. Make the code larger in its window and try again."
                }
            }
        }

        private let observer = PickerObserver()

        /// Asks the user for a window and returns the QR codes in it.
        func scanWindow() async throws(Failure) -> [String] {
            let picker = SCContentSharingPicker.shared
            var config = SCContentSharingPickerConfiguration()
            config.allowedPickerModes = [.singleWindow]
            picker.defaultConfiguration = config
            picker.add(observer)
            picker.isActive = true
            defer {
                picker.remove(observer)
                picker.isActive = false
            }
            let picked = await withCheckedContinuation { c in
                observer.begin(c)
                picker.present(using: .window)
            }
            guard let filter = picked?.filter else { throw .cancelled }
            let image: CGImage
            do {
                image = try await Self.capture(filter)
            } catch {
                throw .capture(error.localizedDescription)
            }
            let codes = Self.qrPayloads(in: image)
            if codes.isEmpty { throw .noCode }
            return codes
        }

        private nonisolated static func capture(_ filter: SCContentFilter) async throws -> CGImage {
            let config = SCStreamConfiguration()
            let scale = CGFloat(filter.pointPixelScale)
            config.width = max(1, Int(filter.contentRect.width * scale))
            config.height = max(1, Int(filter.contentRect.height * scale))
            config.showsCursor = false
            return try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
        }

        /// The QR codes' text in `image`, in the order Vision finds them.
        nonisolated static func qrPayloads(in image: CGImage) -> [String] {
            let request = VNDetectBarcodesRequest()
            request.symbologies = [.qr]
            do {
                try VNImageRequestHandler(cgImage: image).perform([request])
            } catch {
                return []
            }
            return (request.results ?? []).compactMap(\.payloadStringValue)
        }

        nonisolated static func qrPayloads(in image: NSImage) -> [String] {
            guard let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else { return [] }
            return qrPayloads(in: cg)
        }

        /// Of several codes, the one that is an otpauth URI, else the first
        /// (so its error says what it is).
        nonisolated static func best(_ payloads: [String]) -> String? {
            payloads.first { $0.lowercased().hasPrefix("otpauth://") } ?? payloads.first
        }
    }

    /// The picker's answer, as a Sendable value.
    struct PickedContent: @unchecked Sendable {
        var filter: SCContentFilter
    }

    /// Hands the picker's one answer to whoever waits for it. The picker calls
    /// back on its own queue.
    private final class PickerObserver: NSObject, SCContentSharingPickerObserver, @unchecked Sendable {
        private let lock = NSLock()
        private var waiting: CheckedContinuation<PickedContent?, Never>?

        func begin(_ c: CheckedContinuation<PickedContent?, Never>) {
            let old = lock.withLock {
                defer { waiting = c }
                return waiting
            }
            old?.resume(returning: nil)
        }

        private func finish(_ value: PickedContent?) {
            let c = lock.withLock {
                defer { waiting = nil }
                return waiting
            }
            c?.resume(returning: value)
        }

        func contentSharingPicker(_ picker: SCContentSharingPicker, didCancelFor stream: SCStream?) {
            finish(nil)
        }

        func contentSharingPicker(
            _ picker: SCContentSharingPicker, didUpdateWith filter: SCContentFilter, for stream: SCStream?
        ) {
            finish(PickedContent(filter: filter))
        }

        func contentSharingPickerStartDidFailWithError(_ error: any Error) {
            finish(nil)
        }
    }
#endif
