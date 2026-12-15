import NetworkExtension
import ServiceManagement
import SwiftUI
import SystemExtensions

/// Farfield Shield's app: installs and switches on the filter extension and
/// the bridge LaunchAgent, and nothing else. Rules are made in farfield.
@main
struct ShieldApp: App {
    @StateObject private var model = ShieldModel()

    var body: some Scene {
        WindowGroup("Farfield Shield") {
            ShieldView(model: model)
                .frame(minWidth: 420, minHeight: 300)
                .task { await model.launch() }
        }
        .windowResizability(.contentSize)
    }
}

struct ShieldView: View {
    @ObservedObject var model: ShieldModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Farfield Shield").font(.title2.bold())
            Text("Lets farfield silence services and block destinations. It filters connections on this Mac and sends nothing anywhere.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Divider()
            row("Filter", model.filterState)
            row("Bridge to farfield", model.bridgeState)
            Text("Switching the filter on or off resets this Mac's connections for a moment: a call or download in progress may drop.")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let message = model.message {
                Text(message).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            HStack {
                if model.active {
                    Button("Turn off", role: .destructive) { Task { await model.deactivate() } }
                } else {
                    Button("Turn on") { Task { await model.activate() } }.keyboardShortcut(.defaultAction)
                }
                Spacer()
                Button("Uninstall…") { model.confirmUninstall = true }
                Button("Check again") { Task { await model.refresh() } }
            }
            .disabled(model.busy)
        }
        .padding(20)
        .confirmationDialog("Uninstall Farfield Shield?", isPresented: $model.confirmUninstall) {
            Button("Uninstall", role: .destructive) { Task { await model.uninstall() } }
        } message: {
            Text("Every silence, block and airlock is removed. farfield keeps watching.")
        }
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
            Spacer()
            Text(value).foregroundStyle(.secondary)
        }
    }
}

@MainActor
final class ShieldModel: NSObject, ObservableObject, OSSystemExtensionRequestDelegate {
    static let filterID = "com.nearfield.farfield.shield.filter"
    static let agentPlist = "com.nearfield.farfield.shield.bridge.plist"

    @Published var filterState = "Checking…"
    @Published var bridgeState = "Checking…"
    @Published var message: String?
    @Published var busy = false
    @Published var active = false
    @Published var confirmUninstall = false

    private var pending: CheckedContinuation<Bool, Never>?
    private var agent: SMAppService { SMAppService.agent(plistName: Self.agentPlist) }

    func refresh() async {
        let mgr = NEFilterManager.shared()
        try? await mgr.loadFromPreferences()
        let on = mgr.isEnabled && mgr.providerConfiguration != nil
        filterState = on ? "On" : (mgr.providerConfiguration == nil ? "Not installed" : "Off")
        bridgeState = switch agent.status {
        case .enabled: "Running"
        case .requiresApproval: "Needs approval in System Settings → Login Items"
        case .notRegistered: "Not installed"
        case .notFound: "Missing from the app (reinstall Farfield Shield)"
        @unknown default: "Unknown"
        }
        active = on && agent.status == .enabled
    }

    /// An installed filter is brought up to the extension in this app, so
    /// installing a new app updates a filter that is on. For the same
    /// version this changes nothing (the replacement is cancelled); for
    /// another, macOS restarts the filter, which resets connections once.
    func launch() async {
        let mgr = NEFilterManager.shared()
        try? await mgr.loadFromPreferences()
        if mgr.providerConfiguration != nil {
            busy = true
            _ = await submitActivation()
            busy = false
        }
        await refresh()
    }

    /// Activates the system extension (the first time, asks the user to
    /// allow it). True when it is in place.
    private func submitActivation() async -> Bool {
        let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: Self.filterID, queue: .main)
        request.delegate = self
        return await withCheckedContinuation { c in
            pending = c
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func activate() async {
        busy = true
        defer { busy = false }
        message = nil
        // 1. The system extension.
        guard await submitActivation() else { return await refresh() }
        // 2. The content filter configuration. Saving it, even unchanged,
        // makes macOS reinstall the filter, which resets connections
        // (FaceTime calls drop): leave a filter that is already on alone.
        let mgr = NEFilterManager.shared()
        do {
            try await mgr.loadFromPreferences()
            if mgr.isEnabled, let c = mgr.providerConfiguration, c.filterSockets, !c.filterPackets {
                return await startBridge()
            }
            let config = NEFilterProviderConfiguration()
            config.filterSockets = true
            config.filterPackets = false
            mgr.providerConfiguration = config
            mgr.localizedDescription = "Farfield Shield"
            mgr.isEnabled = true
            try await mgr.saveToPreferences()
        } catch {
            message = "The filter could not be switched on: \(error.localizedDescription)"
        }
        await startBridge()
    }

    /// 3. The bridge LaunchAgent.
    private func startBridge() async {
        do {
            if agent.status != .enabled { try agent.register() }
        } catch {
            message = "The bridge could not start: \(error.localizedDescription). Allow Farfield Shield in System Settings → General → Login Items."
        }
        await refresh()
    }

    /// Turning off removes the filter, so nothing is enforced any more; the
    /// extension stays installed for a quick turn on.
    func deactivate() async {
        busy = true
        defer { busy = false }
        let mgr = NEFilterManager.shared()
        do {
            try await mgr.loadFromPreferences()
            mgr.isEnabled = false
            try await mgr.saveToPreferences()
            try? await agent.unregister()
            message = nil
        } catch {
            message = "Could not turn off: \(error.localizedDescription)"
        }
        await refresh()
    }

    /// Removing the filter configuration makes the extension delete its
    /// rules (stopFilter with .configurationRemoved); then the bridge and
    /// the extension go. Afterwards the app can go to the Trash.
    func uninstall() async {
        busy = true
        defer { busy = false }
        let mgr = NEFilterManager.shared()
        try? await mgr.loadFromPreferences()
        do {
            if mgr.providerConfiguration != nil { try await mgr.removeFromPreferences() }
        } catch {
            message = "Could not remove the filter: \(error.localizedDescription)"
            return await refresh()
        }
        try? await agent.unregister()
        let request = OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: Self.filterID, queue: .main)
        request.delegate = self
        let removed = await withCheckedContinuation { c in
            pending = c
            OSSystemExtensionManager.shared.submitRequest(request)
        }
        if removed { message = "Farfield Shield is uninstalled. No rules are left behind; you can move the app to the Trash." }
        await refresh()
    }

    // MARK: OSSystemExtensionRequestDelegate

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            if result == .willCompleteAfterReboot { self.message = "Restart your Mac to finish installing Farfield Shield." }
            self.finish(result == .completed)
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        // Only we cancel, when the installed extension is this version.
        if (error as? OSSystemExtensionError)?.code == .requestCanceled {
            Task { @MainActor in self.finish(true) }
            return
        }
        Task { @MainActor in
            self.message = "The extension could not be installed: \(error.localizedDescription)"
            self.finish(false)
        }
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            self.message = "Allow Farfield Shield in System Settings → General → Login Items & Extensions → Network Extensions."
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        // Replacing restarts the running filter: only for another version.
        existing.bundleVersion == ext.bundleVersion && existing.bundleShortVersion == ext.bundleShortVersion ? .cancel : .replace
    }

    private func finish(_ ok: Bool) {
        pending?.resume(returning: ok)
        pending = nil
    }
}
