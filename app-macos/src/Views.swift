// Native SwiftUI views for OwO Control.app styled strictly from .owo-spec/tokens/tokens.json.
// Zone B1: strictly zero network calls, zero force unwraps, backed by sibling `owo` CLI.
import AppKit
import SwiftUI

extension Color {
    init(owoHex: String) {
        let cleaned = owoHex.hasPrefix("#") ? String(owoHex.dropFirst()) : owoHex
        var value: UInt64 = 0
        Scanner(string: cleaned).scanHexInt64(&value)
        let r = Double((value >> 16) & 0xFF) / 255.0
        let g = Double((value >> 8) & 0xFF) / 255.0
        let b = Double(value & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: 1.0)
    }

    static let owoCanvas = Color(owoHex: OwOTokens.canvasHex)
    static let owoSidebar = Color(owoHex: OwOTokens.sidebarHex)
    static let owoRecessed = Color(owoHex: OwOTokens.recessedHex)
    static let owoElevated = Color(owoHex: OwOTokens.elevatedHex)
    static let owoBrass = Color(owoHex: OwOTokens.brassHex)
    static let owoBrassHighlight = Color(owoHex: OwOTokens.brassHighlightHex)
    static let owoInk = Color(owoHex: OwOTokens.warmInkHex)
    static let owoMuted = Color(owoHex: OwOTokens.mutedHex)
    static let owoGreen = Color(owoHex: OwOTokens.statusGreenHex)
    static let owoAmber = Color(owoHex: OwOTokens.workingAmberHex)
    static let owoCoral = Color(owoHex: OwOTokens.alertCoralHex)
    static let owoCyan = Color(owoHex: OwOTokens.telemetryCyanHex)
    static let owoHairline = Color.white.opacity(0.085)
    static let owoBrassSubtle = Color(owoHex: OwOTokens.brassHex).opacity(0.34)
}

enum ModuleActionSheet: Identifiable {
    case install(InstallableComponent)
    case uninstall(InstallableComponent)

    var id: String {
        switch self {
        case .install(let c): return "install-\(c.rawValue)"
        case .uninstall(let c): return "uninstall-\(c.rawValue)"
        }
    }
}

final class ControlAppState: ObservableObject {
    @Published var selectedPane: ControlPane = .overview
    @Published var status: OwOStatusReport?
    @Published var doctor: OwODoctorReport?
    @Published var profiles: OwOProfileListReport?
    @Published var themePreset: String = "owo-brass"
    @Published var accentHex: String = "#C8A86B"
    @Published var fontFamilyMono: String = "JetBrains Mono"
    @Published var selectedAgent: SupportedMcpAgent = .claude
    @Published var mcpSnippet: String = ""
    @Published var validationBanner: String?
    @Published var errorBanner: String?
    @Published var activeSheet: ModuleActionSheet?
    @Published var copiedFeedback: String?

    private let bridge = OwOCLIBridge()

    init() {
        refreshAll()
    }

    func refreshAll() {
        errorBanner = nil
        do {
            status = try bridge.fetchStatus()
            doctor = try bridge.fetchDoctor()
            profiles = try bridge.fetchProfiles()
            themePreset = (try? bridge.getConfigValue(key: "theme.preset")) ?? "owo-brass"
            accentHex = (try? bridge.getConfigValue(key: "theme.accent_hex")) ?? "#C8A86B"
            fontFamilyMono = (try? bridge.getConfigValue(key: "theme.font_family_mono")) ?? "JetBrains Mono"
            refreshMcpSnippet()
        } catch {
            errorBanner = "\(error)"
        }
    }

    func refreshMcpSnippet() {
        do {
            mcpSnippet = try bridge.mcpPrintSnippet(agent: selectedAgent)
        } catch {
            mcpSnippet = "# Could not run `owo mcp print`: \(error)"
        }
    }

    func applyConfig(key: String, value: String) {
        do {
            let msg = try bridge.setConfigValue(key: key, value: value)
            validationBanner = msg
            refreshAll()
        } catch {
            errorBanner = "\(error)"
        }
    }

    func switchProfile(to name: String) {
        do {
            let msg = try bridge.useProfile(name: name)
            validationBanner = msg
            refreshAll()
        } catch {
            errorBanner = "\(error)"
        }
    }

    func runValidation() {
        do {
            validationBanner = try bridge.validateConfig()
        } catch {
            errorBanner = "\(error)"
        }
    }

    func copyToClipboard(_ text: String, label: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copiedFeedback = "Copied \(label)"
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
            if self?.copiedFeedback == "Copied \(label)" {
                self?.copiedFeedback = nil
            }
        }
    }

    func handleIncomingURL(_ url: URL) {
        guard let route = OwOControlRoute.parse(url: url) else {
            errorBanner = "Ignored invalid owocontrol:// URL"
            return
        }
        switch route {
        case .open(let pane):
            selectedPane = pane
        case .install(let component):
            selectedPane = .overview
            activeSheet = .install(component)
        }
    }
}

struct OwOControlRootView: View {
    @ObservedObject var state: ControlAppState

    var body: some View {
        HStack(spacing: 0) {
            SidebarView(state: state)
                .frame(width: OwOTokens.sidebarWidthPt)
                .background(Color.owoSidebar)

            Rectangle()
                .fill(Color.owoHairline)
                .frame(width: 1)

            VStack(spacing: 0) {
                TopHeaderBar(state: state)
                Rectangle()
                    .fill(Color.owoHairline)
                    .frame(height: 1)

                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        if let err = state.errorBanner {
                            StatusBanner(text: err, color: .owoCoral)
                        }
                        if let note = state.validationBanner {
                            StatusBanner(text: note, color: .owoGreen)
                        }

                        switch state.selectedPane {
                        case .overview:
                            OverviewPaneView(state: state)
                        case .identity:
                            IdentityPaneView(state: state)
                        case .bridges:
                            BridgesMcpPaneView(state: state)
                        case .health:
                            HealthTccPaneView(state: state)
                        case .mux, .speak, .hardware, .harness:
                            ProductOverlayPaneView(pane: state.selectedPane, state: state)
                        }
                    }
                    .padding(24)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .background(Color.owoCanvas)
            }
        }
        .background(Color.owoCanvas)
        .foregroundColor(Color.owoInk)
        .sheet(item: $state.activeSheet) { sheet in
            ModuleConfirmSheetView(sheet: sheet, state: state)
        }
    }
}

private struct SidebarView: View {
    @ObservedObject var state: ControlAppState

    var body: some View {
        let productPanes = OwOModuleVisibility.visibleProductPanes(from: state.status)
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Circle()
                    .fill(Color.owoBrass)
                    .frame(width: 8, height: 8)
                Text("OwO Control")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundColor(.owoInk)
            }
            .padding(.horizontal, 16)
            .padding(.top, 18)
            .padding(.bottom, 10)

            Text("CONTROL PLANE")
                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                .foregroundColor(.owoMuted)
                .padding(.horizontal, 16)
                .padding(.bottom, 2)

            ForEach(ControlPane.corePanes) { pane in
                SidebarRow(pane: pane, selected: state.selectedPane == pane) {
                    state.selectedPane = pane
                }
            }

            if !productPanes.isEmpty {
                Text("INSTALLED PRODUCTS")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundColor(.owoMuted)
                    .padding(.horizontal, 16)
                    .padding(.top, 14)
                    .padding(.bottom, 2)

                ForEach(productPanes) { pane in
                    SidebarRow(pane: pane, selected: state.selectedPane == pane) {
                        state.selectedPane = pane
                    }
                }
            }

            Spacer()

            VStack(alignment: .leading, spacing: 4) {
                Text("Zone B1 · Zero Network")
                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                    .foregroundColor(.owoBrass)
                Text("Apple Silicon arm64")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.owoMuted)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.owoRecessed)
            .overlay(
                Rectangle()
                    .frame(height: 1)
                    .foregroundColor(.owoHairline),
                alignment: .top
            )
        }
    }
}

private struct SidebarRow: View {
    let pane: ControlPane
    let selected: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Rectangle()
                    .fill(selected ? Color.owoBrass : Color.clear)
                    .frame(width: 2, height: 22)
                Image(systemName: pane.systemImage)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(selected ? .owoBrass : .owoMuted)
                    .frame(width: 16)
                Text(pane.title)
                    .font(.system(size: 13, weight: selected ? .semibold : .regular))
                    .foregroundColor(selected ? .owoInk : .owoMuted)
                Spacer()
            }
            .padding(.vertical, 6)
            .padding(.trailing, 12)
            .background(selected ? Color.owoElevated : Color.clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct TopHeaderBar: View {
    @ObservedObject var state: ControlAppState

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(state.selectedPane.title)
                    .font(.system(size: 16, weight: .bold))
                    .foregroundColor(.owoInk)
                Text("Backed by sibling `owo` CLI · ~/.config/owo/")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.owoMuted)
            }
            Spacer()
            if let copied = state.copiedFeedback {
                Text(copied)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundColor(.owoGreen)
                    .padding(.horizontal, 8)
            }
            Button("Validate") {
                state.runValidation()
            }
            .buttonStyle(OwOSecondaryButtonStyle())

            Button("Refresh") {
                state.refreshAll()
            }
            .buttonStyle(OwOPrimaryButtonStyle())
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 14)
        .background(Color.owoSidebar)
    }
}

// MARK: - Overview & Modules Pane

private struct OverviewPaneView: View {
    @ObservedObject var state: ControlAppState

    var body: some View {
        let installed = state.status.map { OwOModuleVisibility.installedProducts(from: $0) } ?? []

        RecessedCard(title: "Active Profile & System Summary") {
            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("ACTIVE PROFILE")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(.owoMuted)
                    Text(state.status?.active_profile ?? "default")
                        .font(.system(size: 15, weight: .semibold, design: .monospaced))
                        .foregroundColor(.owoBrass)
                }

                Spacer()

                if let profs = state.profiles, !profs.profiles.isEmpty {
                    Menu("Switch Profile") {
                        Button("default") { state.switchProfile(to: "default") }
                        ForEach(profs.profiles, id: \.self) { name in
                            Button(name) { state.switchProfile(to: name) }
                        }
                    }
                    .buttonStyle(OwOSecondaryButtonStyle())
                }

                PillBadge(
                    text: (state.status?.mcp_policy_valid == true) ? "MCP Policy 0600" : "MCP Fail-Closed",
                    color: (state.status?.mcp_policy_valid == true) ? .owoGreen : .owoAmber
                )
            }
        }

        RecessedCard(title: "Modular Products (À-la-Carte · Zero Mandatory Monolith)") {
            VStack(spacing: 10) {
                ForEach(InstallableComponent.allCases) { component in
                    let isInstalled = installed.contains(component)
                    HStack(alignment: .center, spacing: 12) {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 8) {
                                Text(component.displayName)
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundColor(.owoInk)
                                PillBadge(text: component.footprintBadge, color: .owoCyan)
                                PillBadge(text: component.tccBadge, color: component.tccBadge.contains("Zero") ? .owoGreen : .owoAmber)
                            }
                            Text(component.summary)
                                .font(.system(size: 12))
                                .foregroundColor(.owoMuted)
                        }
                        Spacer()
                        if isInstalled {
                            PillBadge(text: "Installed", color: .owoGreen)
                            Button("Uninstall") {
                                state.activeSheet = .uninstall(component)
                            }
                            .buttonStyle(OwOSecondaryButtonStyle())
                        } else {
                            Button("Install") {
                                state.activeSheet = .install(component)
                            }
                            .buttonStyle(OwOPrimaryButtonStyle())
                        }
                    }
                    .padding(12)
                    .background(Color.owoElevated.opacity(0.6))
                    .cornerRadius(6)
                    .overlay(
                        RoundedRectangle(cornerRadius: 6)
                            .stroke(Color.owoHairline, lineWidth: 1)
                    )
                }
            }
        }
    }
}

// MARK: - Identity & Agents Pane

private struct IdentityPaneView: View {
    @ObservedObject var state: ControlAppState
    @State private var presetInput: String = ""
    @State private var accentInput: String = ""

    private let presets = ["owo-brass", "midnight", "obsidian", "slate"]

    var body: some View {
        RecessedCard(title: "Theme & Design Tokens (owo.toml)") {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    Text("Preset:")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(.owoMuted)
                        .frame(width: 90, alignment: .leading)
                    ForEach(presets, id: \.self) { preset in
                        Button(preset) {
                            state.applyConfig(key: "theme.preset", value: preset)
                        }
                        .buttonStyle(
                            state.themePreset == preset
                                ? AnyOwOButtonStyle(isPrimary: true)
                                : AnyOwOButtonStyle(isPrimary: false)
                        )
                    }
                }

                HStack(spacing: 10) {
                    Text("Accent Hex:")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(.owoMuted)
                        .frame(width: 90, alignment: .leading)
                    TextField("#C8A86B", text: $accentInput)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 140)
                        .onAppear { accentInput = state.accentHex }
                    Button("Save Accent") {
                        state.applyConfig(key: "theme.accent_hex", value: accentInput)
                    }
                    .buttonStyle(OwOSecondaryButtonStyle())
                }

                HStack(spacing: 10) {
                    Text("Mono Font:")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(.owoMuted)
                        .frame(width: 90, alignment: .leading)
                    Text(state.fontFamilyMono)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(.owoInk)
                }
            }
        }

        RecessedCard(title: "Zone 1 Config Files Loaded") {
            let files = state.status?.loaded_config_files ?? []
            if files.isEmpty {
                Text("Using schema defaults (no TOML overrides written yet in \(state.status?.config_dir ?? "~/.config/owo")).")
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(.owoMuted)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(files, id: \.self) { file in
                        Text("• \(file)")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundColor(.owoInk)
                    }
                }
            }
        }
    }
}

// MARK: - Bridges & MCP Pane

private struct BridgesMcpPaneView: View {
    @ObservedObject var state: ControlAppState

    var body: some View {
        RecessedCard(title: "Fail-Closed MCP Service Policy (~/.config/owo/mcp-policy.toml)") {
            VStack(alignment: .leading, spacing: 10) {
                Text("Human-edited only (0600, immutable via MCP). `speak` defaults off; `config` and `harness` are strictly read-only.")
                    .font(.system(size: 12))
                    .foregroundColor(.owoMuted)

                let pairs = state.status?.mcpTierPairs ?? []
                ForEach(pairs, id: \.service) { pair in
                    HStack {
                        Text("owo_\(pair.service)_*")
                            .font(.system(size: 12, weight: .semibold, design: .monospaced))
                            .foregroundColor(.owoInk)
                        Spacer()
                        PillBadge(
                            text: pair.tier,
                            color: pair.tier == "off" ? .owoMuted : (pair.tier == "read-only" ? .owoCyan : .owoBrass)
                        )
                    }
                    .padding(.vertical, 4)
                }
            }
        }

        RecessedCard(title: "Copy-Paste Agent Registration Snippets (ADR-0004: Read-Only)") {
            VStack(alignment: .leading, spacing: 12) {
                Text("OwO Control never silently mutates ~/.claude.json, ~/.codex, or ~/.gemini. Select your agent and copy the snippet:")
                    .font(.system(size: 12))
                    .foregroundColor(.owoMuted)

                HStack(spacing: 8) {
                    ForEach(SupportedMcpAgent.allCases) { agent in
                        Button(agent.displayName) {
                            state.selectedAgent = agent
                            state.refreshMcpSnippet()
                        }
                        .buttonStyle(
                            state.selectedAgent == agent
                                ? AnyOwOButtonStyle(isPrimary: true)
                                : AnyOwOButtonStyle(isPrimary: false)
                        )
                    }
                }

                ScrollView(.horizontal) {
                    Text(state.mcpSnippet)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.owoInk)
                        .textSelection(.enabled)
                        .padding(12)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.owoCanvas)
                .cornerRadius(6)
                .overlay(
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.owoHairline, lineWidth: 1)
                )

                Button("Copy Snippet to Clipboard") {
                    state.copyToClipboard(state.mcpSnippet, label: "\(state.selectedAgent.displayName) MCP snippet")
                }
                .buttonStyle(OwOPrimaryButtonStyle())
            }
        }
    }
}

// MARK: - Health & TCC Pane

private struct HealthTccPaneView: View {
    @ObservedObject var state: ControlAppState

    var body: some View {
        RecessedCard(title: "MCP Doctor & Permission Hygiene (0700 / 0600)") {
            if let doc = state.doctor {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) {
                        PillBadge(text: doc.healthy ? "HEALTHY" : "ATTENTION REQUIRED", color: doc.healthy ? .owoGreen : .owoAmber)
                        PillBadge(text: doc.config_dir_ok ? "Config Dir 0700" : "Check Config Dir", color: doc.config_dir_ok ? .owoGreen : .owoCoral)
                        PillBadge(text: doc.policy_valid ? "Policy 0600 Valid" : "Policy Fail-Closed", color: doc.policy_valid ? .owoGreen : .owoAmber)
                    }

                    if !doc.recommendations.isEmpty {
                        ForEach(doc.recommendations, id: \.self) { rec in
                            Text("• \(rec)")
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundColor(.owoAmber)
                        }
                    }
                }
            } else {
                Text("Run Refresh to probe `owo mcp doctor`.")
                    .font(.system(size: 12))
                    .foregroundColor(.owoMuted)
            }
        }

        RecessedCard(title: "Local 0600 AF_UNIX Sockets (getpeereid Verified)") {
            let sockets = state.status?.discovery.sockets ?? []
            VStack(alignment: .leading, spacing: 8) {
                ForEach(sockets) { sock in
                    HStack {
                        Text(sock.service)
                            .font(.system(size: 12, weight: .semibold, design: .monospaced))
                            .frame(width: 90, alignment: .leading)
                        Text(sock.socket_path)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.owoMuted)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        PillBadge(
                            text: sock.reachable ? "live" : (sock.exists ? "offline" : "not running"),
                            color: sock.reachable ? .owoGreen : .owoMuted
                        )
                    }
                }
            }
        }

        RecessedCard(title: "macOS Privacy & Security (TCC)") {
            HStack(spacing: 10) {
                Text("OwO Control itself requires Zero TCC permissions.")
                    .font(.system(size: 12))
                    .foregroundColor(.owoMuted)
                Spacer()
                Button("Open Accessibility Settings") {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
                        NSWorkspace.shared.open(url)
                    }
                }
                .buttonStyle(OwOSecondaryButtonStyle())
            }
        }
    }
}

// MARK: - Dynamic Installed Product Pane

private struct ProductOverlayPaneView: View {
    let pane: ControlPane
    @ObservedObject var state: ControlAppState

    var body: some View {
        RecessedCard(title: "\(pane.title) Overlay") {
            VStack(alignment: .leading, spacing: 10) {
                Text("Discovered via OS-native Info.plist OwOComponent or live 0600 socket probe.")
                    .font(.system(size: 12))
                    .foregroundColor(.owoMuted)
                let matchingSockets = (state.status?.discovery.sockets ?? []).filter { $0.service == pane.rawValue }
                ForEach(matchingSockets) { sock in
                    HStack {
                        Text("Socket: \(sock.socket_path)")
                            .font(.system(size: 12, design: .monospaced))
                        Spacer()
                        PillBadge(text: sock.reachable ? "live" : "not running", color: sock.reachable ? .owoGreen : .owoMuted)
                    }
                }
            }
        }
    }
}

// MARK: - Install / Uninstall Confirmation Sheet

private struct ModuleConfirmSheetView: View {
    let sheet: ModuleActionSheet
    @ObservedObject var state: ControlAppState

    var body: some View {
        let isInstall: Bool
        let component: InstallableComponent
        switch sheet {
        case .install(let c):
            isInstall = true
            component = c
        case .uninstall(let c):
            isInstall = false
            component = c
        }

        let command = isInstall ? component.brewInstallHint : component.brewUninstallHint

        return VStack(alignment: .leading, spacing: 14) {
            Text(isInstall ? "Install \(component.displayName)" : "Uninstall \(component.displayName)")
                .font(.system(size: 16, weight: .bold))
                .foregroundColor(.owoInk)

            Text(
                isInstall
                    ? "OwO Control (Zone B1) holds zero network entitlements. Run the verified Homebrew command below or verify an offline .owo-pkg via Zone B2 `owo-fetch --from-file`:"
                    : "Standard Tier-1 uninstall removes the app bundle while keeping ~/.config/owo/ intact:"
            )
            .font(.system(size: 12))
            .foregroundColor(.owoMuted)

            HStack(spacing: 8) {
                PillBadge(text: component.footprintBadge, color: .owoCyan)
                PillBadge(text: component.tccBadge, color: .owoAmber)
            }

            Text(command)
                .font(.system(size: 12, design: .monospaced))
                .foregroundColor(.owoBrassHighlight)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.owoCanvas)
                .cornerRadius(6)
                .textSelection(.enabled)

            HStack {
                Spacer()
                Button("Close") {
                    state.activeSheet = nil
                }
                .buttonStyle(OwOSecondaryButtonStyle())

                Button("Copy Command") {
                    state.copyToClipboard(command, label: "\(component.displayName) command")
                    state.activeSheet = nil
                }
                .buttonStyle(OwOPrimaryButtonStyle())
            }
        }
        .padding(22)
        .frame(width: 480)
        .background(Color.owoSidebar)
    }
}

// MARK: - Shared OwO Line Primitives

private struct RecessedCard<Content: View>: View {
    let title: String
    let content: Content

    init(title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title)
                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                .foregroundColor(.owoBrass)
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.owoRecessed)
        .cornerRadius(8)
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(Color.owoHairline, lineWidth: 1)
        )
    }
}

private struct PillBadge: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold, design: .monospaced))
            .foregroundColor(color)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(0.14))
            .cornerRadius(999)
    }
}

private struct StatusBanner: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.system(size: 12, design: .monospaced))
            .foregroundColor(color)
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(color.opacity(0.12))
            .cornerRadius(6)
            .overlay(
                RoundedRectangle(cornerRadius: 6)
                    .stroke(color.opacity(0.35), lineWidth: 1)
            )
    }
}

private struct OwOPrimaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .semibold))
            .foregroundColor(.owoCanvas)
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(configuration.isPressed ? Color.owoBrassHighlight : Color.owoBrass)
            .cornerRadius(6)
    }
}

private struct OwOSecondaryButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .medium))
            .foregroundColor(.owoInk)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(configuration.isPressed ? Color.owoElevated : Color.owoRecessed)
            .cornerRadius(6)
            .overlay(
                RoundedRectangle(cornerRadius: 6)
                    .stroke(Color.owoHairline, lineWidth: 1)
            )
    }
}

private struct AnyOwOButtonStyle: ButtonStyle {
    let isPrimary: Bool
    func makeBody(configuration: Configuration) -> some View {
        if isPrimary {
            OwOPrimaryButtonStyle().makeBody(configuration: configuration)
        } else {
            OwOSecondaryButtonStyle().makeBody(configuration: configuration)
        }
    }
}
