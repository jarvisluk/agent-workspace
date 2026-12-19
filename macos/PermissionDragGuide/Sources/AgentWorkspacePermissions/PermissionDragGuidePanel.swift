import Foundation
import SwiftUI

#if os(macOS)
import AppKit
import ApplicationServices
import CoreGraphics
import Security

enum PermissionID: String, CaseIterable, Identifiable {
    case screenRecording = "screen_recording"
    case accessibility = "accessibility"
    case fullDiskAccess = "full_disk_access"
    case filesAndFolders = "files_and_folders"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .screenRecording:
            return "Screen Recording"
        case .accessibility:
            if ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 27 {
                return "Device Control and Data Access"
            }
            return "Accessibility"
        case .fullDiskAccess:
            return "Full Disk Access"
        case .filesAndFolders:
            return "Files and Folders"
        }
    }

    var privacyURI: String {
        switch self {
        case .screenRecording:
            return "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
        case .accessibility:
            return "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
        case .fullDiskAccess:
            return "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
        case .filesAndFolders:
            return "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders"
        }
    }

    var tccServices: [String] {
        switch self {
        case .screenRecording:
            return ["ScreenCapture"]
        case .accessibility:
            return ["Accessibility"]
        case .fullDiskAccess:
            return ["SystemPolicyAllFiles"]
        case .filesAndFolders:
            return [
                "SystemPolicyDesktopFolder",
                "SystemPolicyDocumentsFolder",
                "SystemPolicyDownloadsFolder",
            ]
        }
    }

    static func parse(_ raw: String) -> PermissionID {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: "-", with: "_")
        {
        case "screen_recording", "screencapture", "screen_capture", "sr":
            return .screenRecording
        case "accessibility", "ax":
            return .accessibility
        case "full_disk_access", "fda", "all_files":
            return .fullDiskAccess
        case "files_and_folders", "files", "folders", "files_folders":
            return .filesAndFolders
        default:
            return .screenRecording
        }
    }
}

enum PermissionGrantStatus: String {
    case granted
    case denied
    case notDetermined = "not_determined"

    var label: String {
        switch self {
        case .granted: return "Granted"
        case .denied: return "Denied"
        case .notDetermined: return "Not Set"
        }
    }
}

enum TCCHelper {
    static let defaultBundleID = "dev.agent-workspace-mcp.server"
    private static let signProfileKey = "dev.agent-workspace-mcp.lastCodeSignProfile"

    static func isSafeBundleID(_ value: String) -> Bool {
        guard !value.isEmpty else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            let v = scalar.value
            return (v >= 97 && v <= 122) || (v >= 65 && v <= 90)
                || (v >= 48 && v <= 57) || v == 46 || v == 95 || v == 45
        }
    }

    static func checkStatus(for id: PermissionID) -> PermissionGrantStatus {
        switch id {
        case .screenRecording:
            return CGPreflightScreenCaptureAccess() ? .granted : .notDetermined
        case .accessibility:
            return AXIsProcessTrusted() ? .granted : .notDetermined
        case .fullDiskAccess:
            let home = FileManager.default.homeDirectoryForCurrentUser.path
            for rel in ["Library/Application Support/com.apple.TCC/TCC.db", "Library/Mail"] {
                let path = (home as NSString).appendingPathComponent(rel)
                var isDir: ObjCBool = false
                guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir) else {
                    continue
                }
                if isDir.boolValue {
                    return (try? FileManager.default.contentsOfDirectory(atPath: path)) != nil
                        ? .granted : .denied
                }
                return FileManager.default.isReadableFile(atPath: path) ? .granted : .denied
            }
            return .notDetermined
        case .filesAndFolders:
            let home = FileManager.default.homeDirectoryForCurrentUser.path
            var sawAny = false
            var sawDenied = false
            for folder in ["Desktop", "Documents", "Downloads"] {
                let path = (home as NSString).appendingPathComponent(folder)
                var isDir: ObjCBool = false
                guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue else {
                    continue
                }
                sawAny = true
                if (try? FileManager.default.contentsOfDirectory(atPath: path)) == nil {
                    sawDenied = true
                }
            }
            if !sawAny { return .notDetermined }
            return sawDenied ? .denied : .granted
        }
    }

    static func openSettings(for id: PermissionID) {
        guard let url = URL(string: id.privacyURI) else { return }
        NSWorkspace.shared.open(url)
    }

    static func revealInFinder(_ url: URL) {
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    static func reset(services: [String], bundleID: String, dryRun: Bool = false) -> Bool {
        guard isSafeBundleID(bundleID) else { return false }
        var anyOK = false
        for svc in services {
            if dryRun {
                print("[dry-run] /usr/bin/tccutil reset \(svc) \(bundleID)")
                anyOK = true
                continue
            }
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/tccutil")
            proc.arguments = ["reset", svc, bundleID]
            do {
                try proc.run()
                proc.waitUntilExit()
                if proc.terminationStatus == 0 {
                    anyOK = true
                }
            } catch {
                continue
            }
        }
        return anyOK
    }

    /// Detects the active code-signing profile matching Pebble's `detectCurrentCodeSignProfile`.
    static func detectCodeSignProfile() -> String {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let selfCode = code else { return "" }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, [], &staticCode) == errSecSuccess, let sc = staticCode else {
            return ""
        }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(sc, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any]
        else { return "" }
        let team = (info[kSecCodeInfoTeamIdentifier as String] as? String) ?? ""
        if let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate], let leaf = certs.first {
            var cn: CFString?
            let summary = (SecCertificateCopyCommonName(leaf, &cn) == errSecSuccess ? (cn as String?) : nil)
                ?? (SecCertificateCopySubjectSummary(leaf) as String? ?? "")
            if summary.hasPrefix("Developer ID Application") { return "devid:\(team)" }
            if summary.hasPrefix("Apple Development") { return "appledev:\(team)" }
            if !summary.isEmpty { return "cert:\(summary):\(team)" }
        }
        return team.isEmpty ? "adhoc" : "team:\(team)"
    }

    static func checkSignatureChanged() -> Bool {
        let cur = detectCodeSignProfile()
        guard !cur.isEmpty else { return false }
        let prev = UserDefaults.standard.string(forKey: signProfileKey) ?? ""
        UserDefaults.standard.set(cur, forKey: signProfileKey)
        return !prev.isEmpty && prev != cur
    }
}

final class FloatingGuidePanel: NSPanel {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

final class DraggableTargetIconNSView: NSView, NSDraggingSource {
    private(set) var targetURL: URL
    private let imageView = NSImageView()
    private var cachedIcon: NSImage?
    private var mouseDownPoint: NSPoint?
    private var cursorPushed = false

    override var mouseDownCanMoveWindow: Bool { false }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    init(targetURL: URL) {
        self.targetURL = targetURL
        super.init(frame: NSRect(x: 0, y: 0, width: 64, height: 64))
        imageView.imageScaling = .scaleProportionallyUpOrDown
        imageView.frame = bounds
        imageView.autoresizingMask = [.width, .height]
        addSubview(imageView)
        refreshIcon()
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    func updateTargetURL(_ url: URL) {
        guard targetURL != url else { return }
        targetURL = url
        refreshIcon()
    }

    private func resolveIcon() -> NSImage {
        NSWorkspace.shared.icon(forFile: targetURL.path)
    }

    private func refreshIcon() {
        let icon = resolveIcon()
        icon.size = NSSize(width: 60, height: 60)
        cachedIcon = icon
        imageView.image = icon
    }

    override func layout() {
        super.layout()
        imageView.frame = bounds
    }

    override func resetCursorRects() {
        addCursorRect(bounds, cursor: .openHand)
    }

    private func popCursorIfNeeded() {
        guard cursorPushed else { return }
        cursorPushed = false
        NSCursor.pop()
    }

    override func mouseDown(with event: NSEvent) {
        mouseDownPoint = convert(event.locationInWindow, from: nil)
        if !cursorPushed {
            cursorPushed = true
            NSCursor.closedHand.push()
        }
    }

    override func mouseUp(with event: NSEvent) {
        mouseDownPoint = nil
        popCursorIfNeeded()
    }

    override func mouseDragged(with event: NSEvent) {
        guard let start = mouseDownPoint else { return }
        let cur = convert(event.locationInWindow, from: nil)
        if hypot(cur.x - start.x, cur.y - start.y) < 3 { return }
        mouseDownPoint = nil
        popCursorIfNeeded()

        let item = NSDraggingItem(pasteboardWriter: targetURL as NSURL)
        let icon = cachedIcon ?? resolveIcon()
        icon.size = NSSize(width: 60, height: 60)
        item.setDraggingFrame(bounds, contents: icon)
        beginDraggingSession(with: [item], event: event, source: self)
    }

    func draggingSession(_ session: NSDraggingSession, sourceOperationMaskFor context: NSDraggingContext) -> NSDragOperation {
        [.copy, .generic]
    }
}

struct DraggableTargetIcon: NSViewRepresentable {
    let targetURL: URL

    func makeNSView(context: Context) -> DraggableTargetIconNSView {
        DraggableTargetIconNSView(targetURL: targetURL)
    }

    func updateNSView(_ nsView: DraggableTargetIconNSView, context: Context) {
        nsView.updateTargetURL(targetURL)
    }
}

@MainActor
final class GuideViewModel: ObservableObject {
    enum DockSide {
        case rightOfSettings
        case leftOfSettings
        case floating
    }

    @Published var activePermission: PermissionID
    @Published var statuses: [PermissionID: PermissionGrantStatus] = [:]
    @Published var dockSide: DockSide = .floating
    @Published var signatureChanged: Bool
    @Published var feedback: String = ""

    let targetURL: URL
    let bundleID: String

    init(targetURL: URL, bundleID: String, initialPermission: PermissionID) {
        self.targetURL = targetURL
        self.bundleID = bundleID
        self.activePermission = initialPermission
        self.signatureChanged = TCCHelper.checkSignatureChanged()
        refreshStatuses()
    }

    func refreshStatuses() {
        var next: [PermissionID: PermissionGrantStatus] = [:]
        for perm in PermissionID.allCases {
            next[perm] = TCCHelper.checkStatus(for: perm)
        }
        statuses = next
    }

    func selectAndOpen(_ perm: PermissionID) {
        activePermission = perm
        TCCHelper.openSettings(for: perm)
        feedback = "Opened \(perm.displayName) in System Settings."
    }

    func resetActive() {
        let ok = TCCHelper.reset(services: activePermission.tccServices, bundleID: bundleID)
        signatureChanged = false
        feedback = ok
            ? "Reset \(activePermission.displayName) TCC entry. Drag icon again and re-enable."
            : "No existing entry reset (or reset skipped). Re-add via drag-and-drop."
        refreshStatuses()
        TCCHelper.openSettings(for: activePermission)
    }

    func resetAll() {
        let services = PermissionID.allCases.flatMap(\.tccServices)
        let ok = TCCHelper.reset(services: services, bundleID: bundleID)
        signatureChanged = false
        feedback = ok
            ? "Reset all TCC entries for \(bundleID). Drag icon to re-grant."
            : "Reset finished. Drag icon into System Settings to grant permissions."
        refreshStatuses()
        TCCHelper.openSettings(for: activePermission)
    }
}

struct PermissionDragGuideView: View {
    @ObservedObject var model: GuideViewModel
    let onClose: () -> Void
    @State private var pulse = false

    private var directionIconName: String {
        switch model.dockSide {
        case .rightOfSettings: return "arrow.left"
        case .leftOfSettings: return "arrow.right"
        case .floating: return "arrow.up.left.and.arrow.down.right"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "hand.draw.fill")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
                Text("Drag to Grant · \(model.activePermission.displayName)")
                    .font(.system(size: 13, weight: .semibold))
                    .lineLimit(1)
                Spacer(minLength: 4)
                Button(action: onClose) {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(minWidth: 24, minHeight: 24)
                }
                .buttonStyle(.plain)
            }

            if model.signatureChanged {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text("Code signature changed. Click Reset to clear stale TCC entries.")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            HStack(spacing: 14) {
                ZStack(alignment: .bottomTrailing) {
                    DraggableTargetIcon(targetURL: model.targetURL)
                        .frame(width: 64, height: 64)
                        .padding(8)
                        .background(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .fill(Color.accentColor.opacity(pulse ? 0.16 : 0.07))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                                        .strokeBorder(style: StrokeStyle(lineWidth: 1.5, dash: [5, 4]))
                                        .foregroundStyle(Color.accentColor.opacity(pulse ? 0.85 : 0.40))
                                )
                        )
                    Image(systemName: directionIconName)
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(.white)
                        .frame(width: 22, height: 22)
                        .background(Color.accentColor, in: Circle())
                        .offset(x: 4, y: 4)
                        .allowsHitTesting(false)
                }
                .animation(.easeInOut(duration: 1.2).repeatForever(autoreverses: true), value: pulse)

                VStack(alignment: .leading, spacing: 5) {
                    Text("Drag into System Settings")
                        .font(.system(size: 12, weight: .semibold))
                    Text("Drop \(model.targetURL.lastPathComponent) into the list to register \(model.bundleID).")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .onAppear { pulse = true }
            .onDisappear { pulse = false }

            VStack(spacing: 6) {
                ForEach(PermissionID.allCases) { perm in
                    let status = model.statuses[perm] ?? .notDetermined
                    Button {
                        model.selectAndOpen(perm)
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: status == .granted ? "checkmark.circle.fill" : "circle.dashed")
                                .foregroundStyle(status == .granted ? .green : .secondary)
                            Text(perm.displayName)
                                .font(.system(size: 11, weight: perm == model.activePermission ? .semibold : .regular))
                            Spacer()
                            Text(status.label)
                                .font(.system(size: 10, weight: .medium))
                                .foregroundStyle(status == .granted ? .green : .secondary)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(perm == model.activePermission ? Color.accentColor.opacity(0.12) : Color.clear)
                        )
                    }
                    .buttonStyle(.plain)
                }
            }

            if !model.feedback.isEmpty {
                Text(model.feedback)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()

            HStack(spacing: 8) {
                Button("Reset Entry") {
                    model.resetActive()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Reset All") {
                    model.resetAll()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer(minLength: 4)

                Button("Reveal") {
                    TCCHelper.revealInFinder(model.targetURL)
                }
                .buttonStyle(.borderless)
                .controlSize(.small)
                .foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .frame(width: 344)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(.primary.opacity(0.14), lineWidth: 1)
        )
    }
}

@MainActor
final class PermissionDragGuideController {
    private static let systemSettingsBundleID = "com.apple.systempreferences"
    private let model: GuideViewModel
    private var panel: FloatingGuidePanel?
    private var timer: Timer?

    init(targetURL: URL, bundleID: String, initialPermission: PermissionID) {
        self.model = GuideViewModel(
            targetURL: targetURL,
            bundleID: bundleID,
            initialPermission: initialPermission
        )
    }

    func show() {
        let view = PermissionDragGuideView(model: model) {
            NSApp.terminate(nil)
        }
        let hosting = NSHostingController(rootView: view)
        hosting.sizingOptions = []
        let size = NSSize(width: 344, height: 360)
        hosting.view.frame = NSRect(origin: .zero, size: size)

        let p = FloatingGuidePanel(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.nonactivatingPanel, .borderless],
            backing: .buffered,
            defer: false
        )
        p.isFloatingPanel = true
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = true
        p.level = .floating
        p.hidesOnDeactivate = false
        p.isMovableByWindowBackground = true
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        p.contentViewController = hosting
        panel = p

        positionNearSystemSettings()
        p.orderFrontRegardless()
        TCCHelper.openSettings(for: model.activePermission)

        timer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.model.refreshStatuses()
                self?.positionNearSystemSettings()
            }
        }
    }

    private func positionNearSystemSettings() {
        guard let panel else { return }
        let fallbackVisible = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame
            ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        var origin = NSPoint(
            x: fallbackVisible.maxX - panel.frame.width - 28,
            y: fallbackVisible.maxY - panel.frame.height - 64
        )
        var nextSide: GuideViewModel.DockSide = .floating

        let pids = Set(
            NSRunningApplication.runningApplications(withBundleIdentifier: Self.systemSettingsBundleID)
                .map(\.processIdentifier)
        )
        if !pids.isEmpty,
           let primaryHeight = (NSScreen.screens.first(where: { $0.frame.origin == .zero }) ?? NSScreen.screens.first)?.frame.height,
           let rect = Self.findSystemSettingsWindowFrame(settingsPIDs: pids, primaryHeight: primaryHeight)
        {
            let gap: CGFloat = 14
            let rightX = rect.maxX + gap
            let leftX = rect.minX - panel.frame.width - gap
            let targetY = min(
                max(rect.maxY - panel.frame.height - 48, fallbackVisible.minY + 16),
                fallbackVisible.maxY - panel.frame.height - 16
            )
            if rightX + panel.frame.width <= fallbackVisible.maxX - 8 {
                origin = NSPoint(x: rightX, y: targetY)
                nextSide = .rightOfSettings
            } else if leftX >= fallbackVisible.minX + 8 {
                origin = NSPoint(x: leftX, y: targetY)
                nextSide = .leftOfSettings
            }
        }
        model.dockSide = nextSide
        panel.setFrameOrigin(origin)
    }

    private static func findSystemSettingsWindowFrame(settingsPIDs: Set<pid_t>, primaryHeight: CGFloat) -> NSRect? {
        guard let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID)
            as? [[String: Any]]
        else { return nil }
        var bestRect: NSRect?
        var bestArea: CGFloat = 0
        for info in list {
            guard let pid = info[kCGWindowOwnerPID as String] as? pid_t,
                  settingsPIDs.contains(pid),
                  let layer = info[kCGWindowLayer as String] as? Int, layer == 0,
                  let bounds = info[kCGWindowBounds as String] as? [String: CGFloat],
                  let x = bounds["X"], let y = bounds["Y"],
                  let w = bounds["Width"], let h = bounds["Height"],
                  w >= 400, h >= 300
            else { continue }
            let area = w * h
            if area > bestArea {
                bestArea = area
                bestRect = NSRect(x: x, y: primaryHeight - y - h, width: w, height: h)
            }
        }
        return bestRect
    }

    func writeSnapshot(to path: String) -> Bool {
        guard let view = panel?.contentView else { return false }
        view.layoutSubtreeIfNeeded()
        guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return false }
        view.cacheDisplay(in: view.bounds, to: rep)
        guard let png = rep.representation(using: .png, properties: [:]) else { return false }
        do {
            try png.write(to: URL(fileURLWithPath: path))
            return true
        } catch {
            return false
        }
    }
}
#endif
