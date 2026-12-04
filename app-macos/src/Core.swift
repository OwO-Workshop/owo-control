// Pure zero-network core logic for OwO Control.app (Zone B1).
// Compiled into both OwOControl.app and app-macos/tests/tests.swift.
// Zone B1 strictly offline core: zero network APIs, zero force unwraps.
import Foundation

// MARK: - Canonical Design Tokens (.owo-spec/tokens/tokens.json)

public enum OwOTokens {
    public static let canvasHex = "#101113"          // Anodized Black
    public static let sidebarHex = "#17191D"         // Milled Panel
    public static let recessedHex = "#121417"        // Recessed
    public static let elevatedHex = "#1F2228"        // Elevated
    public static let brassHex = "#C8A86B"           // Satin Brass
    public static let brassHighlightHex = "#DEC084"  // Brass Highlight
    public static let warmInkHex = "#ECEAE4"         // Warm Ink
    public static let mutedHex = "#8C8F96"           // Muted
    public static let statusGreenHex = "#56D364"     // Happy / Passing
    public static let workingAmberHex = "#E3B341"    // Working / Caution
    public static let alertCoralHex = "#FF6A5C"      // Alert / Fail-closed
    public static let telemetryCyanHex = "#39C5CF"   // Thinking / Info
    public static let idleVioletHex = "#7C5CFF"      // Idle
    public static let sidebarWidthPt: Double = 216.0
}

// MARK: - Strict Compile-Time URL Scheme Enums (Zero Arbitrary Arguments)

public enum ControlPane: String, CaseIterable, Identifiable, Codable {
    case overview
    case identity
    case bridges
    case health
    // Dynamic panes shown when the corresponding product is installed
    case mux
    case speak
    case hardware
    case harness

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .overview: return "Overview & Modules"
        case .identity: return "Identity & Agents"
        case .bridges: return "Bridges & MCP"
        case .health: return "Health & TCC"
        case .mux: return "OwO Mux"
        case .speak: return "OwO Speak"
        case .hardware: return "OwO Hardware"
        case .harness: return "OwO Harness"
        }
    }

    public var systemImage: String {
        switch self {
        case .overview: return "square.grid.2x2"
        case .identity: return "slider.horizontal.3"
        case .bridges: return "point.3.connected.trianglepath.dotted"
        case .health: return "checkmark.shield"
        case .mux: return "terminal"
        case .speak: return "waveform"
        case .hardware: return "cpu"
        case .harness: return "wrench.and.screwdriver"
        }
    }

    public var isCorePane: Bool {
        switch self {
        case .overview, .identity, .bridges, .health: return true
        case .mux, .speak, .hardware, .harness: return false
        }
    }

    public static let corePanes: [ControlPane] = [.overview, .identity, .bridges, .health]
}

public enum InstallableComponent: String, CaseIterable, Identifiable, Codable {
    case mux
    case speak
    case hardware
    case helper
    case harness

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .mux: return "OwO Mux"
        case .speak: return "OwO Speak"
        case .hardware: return "OwO Hardware Broker"
        case .helper: return "OwO Helper"
        case .harness: return "OwO Harness"
        }
    }

    public var summary: String {
        switch self {
        case .mux: return "Native Metal/GPUI Agent Cockpit for parallel coding sessions"
        case .speak: return "On-device Apple Neural Engine voice dictation with .owoe AEAD vaults"
        case .hardware: return "Socket-activated USB CDC broker for OwO Terminal (VID 0x303A Port 2)"
        case .helper: return "F13-F18 macro & Hop key companion for OwO Pad"
        case .harness: return "Pull-only agent skills, runbooks, and audit workflows ($OWO_HOME)"
        }
    }

    public var footprintBadge: String {
        switch self {
        case .mux: return "~14 MB arm64"
        case .speak: return "~22 MB + local model"
        case .hardware: return "< 2 MB arm64"
        case .helper: return "~2 MB arm64"
        case .harness: return "< 1 MB docs/CLI"
        }
    }

    public var tccBadge: String {
        switch self {
        case .mux: return "Zero TCC"
        case .speak: return "Microphone · Accessibility"
        case .hardware: return "Zero TCC (USB CDC)"
        case .helper: return "Accessibility · AppleEvents"
        case .harness: return "Zero TCC"
        }
    }

    public var brewInstallHint: String {
        switch self {
        case .mux: return "brew install --cask owo-workshop/tap/owo-mux"
        case .speak: return "brew install --cask owo-workshop/tap/owo-speak"
        case .hardware: return "brew install owo-workshop/tap/owo-control"
        case .helper: return "brew install --cask owo-workshop/tap/owo-helper"
        case .harness: return "brew install owo-workshop/tap/owo-harness"
        }
    }

    public var brewUninstallHint: String {
        switch self {
        case .mux: return "brew uninstall --cask owo-mux"
        case .speak: return "brew uninstall --cask owo-speak"
        case .hardware: return "brew uninstall owo-control"
        case .helper: return "brew uninstall --cask owo-helper"
        case .harness: return "brew uninstall owo-harness"
        }
    }

    public var correspondingPane: ControlPane? {
        switch self {
        case .mux: return .mux
        case .speak: return .speak
        case .hardware, .helper: return .hardware
        case .harness: return .harness
        }
    }
}

public enum OwOControlRoute: Equatable {
    case open(ControlPane)
    case install(InstallableComponent)

    /// Strictly validates `owocontrol://open?pane=<ControlPane>` and
    /// `owocontrol://install?component=<InstallableComponent>`.
    /// Rejects unknown schemes, unknown hosts, extra paths, extra query params,
    /// unknown enum values, or any injection characters.
    public static func parse(url: URL) -> OwOControlRoute? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return nil
        }
        guard components.scheme == "owocontrol" else {
            return nil
        }
        guard components.user == nil, components.password == nil, components.port == nil else {
            return nil
        }
        guard components.path.isEmpty else {
            return nil
        }
        guard components.fragment == nil else {
            return nil
        }
        guard let host = components.host else {
            return nil
        }
        guard let items = components.queryItems, items.count == 1, let item = items.first else {
            return nil
        }
        guard let rawValue = item.value, !rawValue.isEmpty else {
            return nil
        }
        // Only lowercase ASCII letters permitted in compile-time enum identifiers
        guard rawValue.unicodeScalars.allSatisfy({ $0.value >= 97 && $0.value <= 122 }) else {
            return nil
        }

        switch host {
        case "open":
            guard item.name == "pane", let pane = ControlPane(rawValue: rawValue) else {
                return nil
            }
            return .open(pane)
        case "install":
            guard item.name == "component", let comp = InstallableComponent(rawValue: rawValue) else {
                return nil
            }
            return .install(comp)
        default:
            return nil
        }
    }

    public static func parse(string: String) -> OwOControlRoute? {
        guard let url = URL(string: string) else {
            return nil
        }
        return parse(url: url)
    }
}

// MARK: - Codable Models matching `owo status --json` and `owo mcp doctor --json`

public struct OwOConfigDiagnostic: Codable, Equatable, Identifiable {
    public let file: String
    public let message: String

    public var id: String { "\(file):\(message)" }
}

public struct OwODiscoveredApp: Codable, Equatable, Identifiable {
    public let name: String
    public let path: String
    public let bundle_id: String?
    public let version: String?
    public let product_id: String?
    public let schema_version: Int?
    public let socket_path: String?
    public let capabilities: [String]
    public let code_signed: Bool

    public var id: String { path }
}

public struct OwOSocketProbe: Codable, Equatable, Identifiable {
    public let service: String
    public let socket_path: String
    public let source: String
    public let exists: Bool
    public let permissions_ok: Bool
    public let reachable: Bool
    public let peer_uid: UInt32?
    public let peer_pid: Int32?
    public let error: String?

    public var id: String { "\(service):\(socket_path)" }
}

public struct OwODiscoverySnapshot: Codable, Equatable {
    public let owo_home: String?
    public let owo_home_exists: Bool
    public let apps: [OwODiscoveredApp]
    public let sockets: [OwOSocketProbe]
}

public struct OwOStatusReport: Codable, Equatable {
    public let config_dir: String
    public let runtime_dir: String
    public let active_profile: String
    public let loaded_config_files: [String]
    public let mcp_policy_valid: Bool
    public let mcp_tiers: [[String]]
    public let config_diagnostics: [OwOConfigDiagnostic]
    public let discovery: OwODiscoverySnapshot

    public var mcpTierPairs: [(service: String, tier: String)] {
        mcp_tiers.compactMap { pair in
            guard pair.count == 2 else { return nil }
            return (service: pair[0], tier: pair[1])
        }
    }
}

public struct OwOAgentConfigCheck: Codable, Equatable, Identifiable {
    public let agent: String
    public let path: String
    public let exists: Bool
    public let mentions_owo: Bool

    public var id: String { agent }
}

public struct OwODoctorReport: Codable, Equatable {
    public let healthy: Bool
    public let config_dir: String
    public let config_dir_ok: Bool
    public let policy_path: String
    public let policy_valid: Bool
    public let policy_error: String?
    public let service_tiers: [[String]]
    public let owo_home: String?
    public let owo_home_exists: Bool
    public let sockets: [OwOSocketProbe]
    public let agent_configs: [OwOAgentConfigCheck]
    public let recommendations: [String]
}

public struct OwOProfileListReport: Codable, Equatable {
    public let active_profile: String
    public let profiles: [String]
}

// MARK: - Dynamic Sidebar Module Visibility Filtering

public enum OwOModuleVisibility {
    /// Computes the set of installed product identifiers discovered by `owo status --json`
    /// without relying on any mutable `installed.json` manifest.
    public static func installedProducts(from report: OwOStatusReport) -> Set<InstallableComponent> {
        var installed: Set<InstallableComponent> = []

        for app in report.discovery.apps {
            let pid = (app.product_id ?? "").lowercased()
            let lowerName = app.name.lowercased()
            if pid == "mux" || lowerName.contains("owo mux") {
                installed.insert(.mux)
            } else if pid == "speak" || lowerName.contains("owo speak") {
                installed.insert(.speak)
            } else if pid == "helper" || lowerName.contains("owo helper") {
                installed.insert(.helper)
            } else if pid == "hardware" || lowerName.contains("owo studio") {
                installed.insert(.hardware)
            }
        }

        for sock in report.discovery.sockets where sock.reachable {
            switch sock.service {
            case "mux": installed.insert(.mux)
            case "speak": installed.insert(.speak)
            case "hardware": installed.insert(.hardware)
            default: break
            }
        }

        if report.discovery.owo_home_exists {
            installed.insert(.harness)
        }

        return installed
    }

    /// Returns the ordered list of dynamic product panes visible in the sidebar.
    /// Single-product installs only see their installed products plus the 4 core panes.
    public static func visibleProductPanes(from report: OwOStatusReport?) -> [ControlPane] {
        guard let report = report else {
            return []
        }
        let installed = installedProducts(from: report)
        var panes: [ControlPane] = []
        if installed.contains(.mux) { panes.append(.mux) }
        if installed.contains(.speak) { panes.append(.speak) }
        if installed.contains(.hardware) || installed.contains(.helper) { panes.append(.hardware) }
        if installed.contains(.harness) { panes.append(.harness) }
        return panes
    }

    /// Returns all visible sidebar panes (4 core panes + installed dynamic product panes).
    public static func visibleSidebarPanes(from report: OwOStatusReport?) -> [ControlPane] {
        return ControlPane.corePanes + visibleProductPanes(from: report)
    }
}

// MARK: - Supported Coding Agents (ADR-0004 read-only MCP snippet printer)

public enum SupportedMcpAgent: String, CaseIterable, Identifiable {
    case claude
    case codex
    case agy
    case opencode
    case goose
    case cursor

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .claude: return "Claude Code"
        case .codex: return "OpenAI Codex"
        case .agy: return "Antigravity"
        case .opencode: return "OpenCode"
        case .goose: return "Goose"
        case .cursor: return "Cursor"
        }
    }
}

// MARK: - Zero-Network Sibling `owo` CLI Bridge (RULE-027: zero duplicate TOML logic)

public struct CLICommandResult: Equatable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public var succeeded: Bool { exitCode == 0 }
}

public enum OwOCLIBridgeError: Error, CustomStringConvertible {
    case binaryNotFound
    case launchFailed(String)
    case commandFailed(Int32, String)
    case decodeFailed(String)

    public var description: String {
        switch self {
        case .binaryNotFound:
            return "Could not find sibling `owo` binary (checked bundle, ~/.cargo/bin/owo, /opt/homebrew/bin/owo)"
        case .launchFailed(let msg):
            return "Failed to launch `owo`: \(msg)"
        case .commandFailed(let code, let stderr):
            return "`owo` exited with status \(code): \(stderr)"
        case .decodeFailed(let msg):
            return "Failed to decode `owo` JSON output: \(msg)"
        }
    }
}

public final class OwOCLIBridge {
    public let binaryURL: URL?

    public init(explicitPath: String? = nil) {
        if let explicit = explicitPath {
            self.binaryURL = URL(fileURLWithPath: explicit)
            return
        }
        self.binaryURL = OwOCLIBridge.locateOwoBinary()
    }

    public static func locateOwoBinary() -> URL? {
        let fm = FileManager.default
        var candidates: [String] = []

        if let envOverride = ProcessInfo.processInfo.environment["OWO_CLI_PATH"], !envOverride.isEmpty {
            candidates.append(envOverride)
        }
        if let bundleExec = Bundle.main.executableURL {
            let macOSDir = bundleExec.deletingLastPathComponent()
            candidates.append(macOSDir.appendingPathComponent("owo").path)
            let helpers = macOSDir.deletingLastPathComponent().appendingPathComponent("Helpers/owo").path
            candidates.append(helpers)
        }
        let home = fm.homeDirectoryForCurrentUser.path
        candidates.append("\(home)/.cargo/bin/owo")
        candidates.append("\(home)/.local/bin/owo")
        candidates.append("/opt/homebrew/bin/owo")
        candidates.append("/usr/local/bin/owo")

        for path in candidates {
            if fm.isExecutableFile(atPath: path) {
                return URL(fileURLWithPath: path)
            }
        }
        return nil
    }

    /// Runs `owo` directly via `Process` with explicit argv array (zero shell interpolation).
    public func run(arguments: [String]) throws -> CLICommandResult {
        guard let url = binaryURL else {
            throw OwOCLIBridgeError.binaryNotFound
        }
        let process = Process()
        process.executableURL = url
        process.arguments = arguments

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe

        do {
            try process.run()
        } catch {
            throw OwOCLIBridgeError.launchFailed(error.localizedDescription)
        }

        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()

        let stdout = String(data: outData, encoding: .utf8) ?? ""
        let stderr = String(data: errData, encoding: .utf8) ?? ""
        return CLICommandResult(exitCode: process.terminationStatus, stdout: stdout, stderr: stderr)
    }

    public func fetchStatus() throws -> OwOStatusReport {
        let res = try run(arguments: ["status", "--json"])
        guard res.succeeded else {
            throw OwOCLIBridgeError.commandFailed(res.exitCode, res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return try OwOCLIBridge.decodeStatusJSON(res.stdout)
    }

    public func fetchDoctor() throws -> OwODoctorReport {
        let res = try run(arguments: ["mcp", "doctor", "--json"])
        guard res.succeeded else {
            throw OwOCLIBridgeError.commandFailed(res.exitCode, res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return try OwOCLIBridge.decodeDoctorJSON(res.stdout)
    }

    public func fetchProfiles() throws -> OwOProfileListReport {
        let res = try run(arguments: ["config", "profile", "list", "--json"])
        guard res.succeeded else {
            throw OwOCLIBridgeError.commandFailed(res.exitCode, res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        guard let data = res.stdout.data(using: .utf8) else {
            throw OwOCLIBridgeError.decodeFailed("non-UTF-8 output")
        }
        do {
            return try JSONDecoder().decode(OwOProfileListReport.self, from: data)
        } catch {
            throw OwOCLIBridgeError.decodeFailed(error.localizedDescription)
        }
    }

    public func getConfigValue(key: String) throws -> String {
        let res = try run(arguments: ["config", "get", key])
        guard res.succeeded else {
            throw OwOCLIBridgeError.commandFailed(res.exitCode, res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func setConfigValue(key: String, value: String) throws -> String {
        let res = try run(arguments: ["config", "set", key, value])
        guard res.succeeded else {
            throw OwOCLIBridgeError.commandFailed(res.exitCode, res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func useProfile(name: String) throws -> String {
        let res = try run(arguments: ["config", "profile", "use", name])
        guard res.succeeded else {
            throw OwOCLIBridgeError.commandFailed(res.exitCode, res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func validateConfig() throws -> String {
        let res = try run(arguments: ["config", "validate"])
        if res.succeeded {
            return res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func mcpPrintSnippet(agent: SupportedMcpAgent) throws -> String {
        let res = try run(arguments: ["mcp", "print", "--agent", agent.rawValue])
        guard res.succeeded else {
            throw OwOCLIBridgeError.commandFailed(res.exitCode, res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        return res.stdout
    }

    public static func decodeStatusJSON(_ jsonString: String) throws -> OwOStatusReport {
        guard let data = jsonString.data(using: .utf8) else {
            throw OwOCLIBridgeError.decodeFailed("non-UTF-8 status JSON")
        }
        do {
            return try JSONDecoder().decode(OwOStatusReport.self, from: data)
        } catch {
            throw OwOCLIBridgeError.decodeFailed(error.localizedDescription)
        }
    }

    public static func decodeDoctorJSON(_ jsonString: String) throws -> OwODoctorReport {
        guard let data = jsonString.data(using: .utf8) else {
            throw OwOCLIBridgeError.decodeFailed("non-UTF-8 doctor JSON")
        }
        do {
            return try JSONDecoder().decode(OwODoctorReport.self, from: data)
        } catch {
            throw OwOCLIBridgeError.decodeFailed(error.localizedDescription)
        }
    }
}
