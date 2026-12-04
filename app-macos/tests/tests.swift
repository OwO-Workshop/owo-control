// Pure-Swift unit test suite for OwO Control.app (runs via ./app-macos/install.sh test).
// Tests URL scheme enum validation, status/doctor JSON decoding, dynamic module visibility,
// and token hex parity with .owo-spec/tokens/tokens.json.
import Foundation

var passed = 0
var failed = 0

func expect(_ condition: Bool, _ message: String) {
    if condition {
        passed += 1
    } else {
        failed += 1
        fputs("FAIL: \(message)\n", stderr)
    }
}

func testURLSchemeValidation() {
    // Valid open routes
    expect(OwOControlRoute.parse(string: "owocontrol://open?pane=overview") == .open(.overview), "open overview")
    expect(OwOControlRoute.parse(string: "owocontrol://open?pane=identity") == .open(.identity), "open identity")
    expect(OwOControlRoute.parse(string: "owocontrol://open?pane=bridges") == .open(.bridges), "open bridges")
    expect(OwOControlRoute.parse(string: "owocontrol://open?pane=health") == .open(.health), "open health")
    expect(OwOControlRoute.parse(string: "owocontrol://open?pane=mux") == .open(.mux), "open mux")
    expect(OwOControlRoute.parse(string: "owocontrol://open?pane=hardware") == .open(.hardware), "open hardware")

    // Valid install routes
    expect(OwOControlRoute.parse(string: "owocontrol://install?component=mux") == .install(.mux), "install mux")
    expect(OwOControlRoute.parse(string: "owocontrol://install?component=speak") == .install(.speak), "install speak")
    expect(OwOControlRoute.parse(string: "owocontrol://install?component=helper") == .install(.helper), "install helper")

    // Strictly rejected URLs (unknown components, arbitrary args, injection, wrong schemes)
    let invalid = [
        "https://open?pane=overview",
        "owocontrol://open?pane=unknown",
        "owocontrol://open?pane=mux&extra=1",
        "owocontrol://open/extra?pane=mux",
        "owocontrol://open?pane=mux#frag",
        "owocontrol://install?component=evil",
        "owocontrol://install?component=mux;rm%20-rf%20/",
        "owocontrol://install?component=../mux",
        "owocontrol://install?pane=mux",
        "owocontrol://open?component=mux",
        "owocontrol://exec?cmd=id",
        "owocontrol://user@open?pane=mux",
        "owocontrol://open:8080?pane=mux",
        "owocontrol://open?pane=MUX",
    ]
    for raw in invalid {
        expect(OwOControlRoute.parse(string: raw) == nil, "must reject invalid URL: \(raw)")
    }
}

func testStatusJSONDecodingAndModuleVisibility() {
    let emptyInstallJSON = """
    {
      "config_dir": "~/.config/owo",
      "runtime_dir": "~/Library/Application Support/owo",
      "active_profile": "default",
      "loaded_config_files": ["owo.toml"],
      "mcp_policy_valid": false,
      "mcp_tiers": [
        ["mux", "off"],
        ["speak", "off"],
        ["hardware", "off"],
        ["config", "off"],
        ["harness", "off"]
      ],
      "config_diagnostics": [],
      "discovery": {
        "owo_home": "~/.owo",
        "owo_home_exists": false,
        "apps": [],
        "sockets": [
          {
            "service": "hardware",
            "socket_path": "~/Library/Application Support/owo/hardware/control.sock",
            "source": "canonical",
            "exists": false,
            "permissions_ok": false,
            "reachable": false,
            "peer_uid": null,
            "peer_pid": null,
            "error": null
          }
        ]
      }
    }
    """

    do {
        let report = try OwOCLIBridge.decodeStatusJSON(emptyInstallJSON)
        expect(report.active_profile == "default", "active_profile decoded")
        expect(report.mcp_policy_valid == false, "fail-closed policy flag decoded")
        expect(report.mcpTierPairs.count == 5, "5 service tiers decoded")
        let panes = OwOModuleVisibility.visibleSidebarPanes(from: report)
        expect(panes == ControlPane.corePanes, "empty install shows only 4 core panes")
    } catch {
        expect(false, "failed to decode emptyInstallJSON: \(error)")
    }

    let installedJSON = """
    {
      "config_dir": "~/.config/owo",
      "runtime_dir": "~/Library/Application Support/owo",
      "active_profile": "focus",
      "loaded_config_files": ["owo.toml", "mcp-policy.toml"],
      "mcp_policy_valid": true,
      "mcp_tiers": [
        ["mux", "read-only"],
        ["speak", "off"],
        ["hardware", "allow"],
        ["config", "read-only"],
        ["harness", "read-only"]
      ],
      "config_diagnostics": [],
      "discovery": {
        "owo_home": "~/.owo",
        "owo_home_exists": true,
        "apps": [
          {
            "name": "OwO Mux.app",
            "path": "/Applications/OwO Mux.app",
            "bundle_id": "dev.constdecimalserrno.owo-mux",
            "version": "0.2.0",
            "product_id": "mux",
            "schema_version": 1,
            "socket_path": "~/Library/Application Support/owo/mux/control.sock",
            "capabilities": ["terminal"],
            "code_signed": true
          }
        ],
        "sockets": [
          {
            "service": "hardware",
            "socket_path": "~/Library/Application Support/owo/hardware/control.sock",
            "source": "service-descriptor",
            "exists": true,
            "permissions_ok": true,
            "reachable": true,
            "peer_uid": 501,
            "peer_pid": 4242,
            "error": null
          }
        ]
      }
    }
    """

    do {
        let report = try OwOCLIBridge.decodeStatusJSON(installedJSON)
        expect(report.active_profile == "focus", "focus profile decoded")
        expect(report.mcp_policy_valid == true, "valid policy decoded")
        let productPanes = OwOModuleVisibility.visibleProductPanes(from: report)
        expect(productPanes == [.mux, .hardware, .harness], "shows installed mux + live hardware + owo_home harness, hides uninstalled speak")
    } catch {
        expect(false, "failed to decode installedJSON: \(error)")
    }
}

func testDesignTokensMatchSpec() {
    expect(OwOTokens.canvasHex == "#101113", "canvas Anodized Black token")
    expect(OwOTokens.sidebarHex == "#17191D", "sidebar Milled Panel token")
    expect(OwOTokens.recessedHex == "#121417", "recessed card token")
    expect(OwOTokens.brassHex == "#C8A86B", "Satin Brass rail token")
    expect(OwOTokens.warmInkHex == "#ECEAE4", "Warm Ink token")
    expect(OwOTokens.mutedHex == "#8C8F96", "Muted token")
    expect(OwOTokens.sidebarWidthPt == 216.0, "216px sidebar width")
}

@main
enum OwOControlTestRunner {
    static func main() {
        testURLSchemeValidation()
        testStatusJSONDecodingAndModuleVisibility()
        testDesignTokensMatchSpec()

        if failed > 0 {
            fputs("owo-control swift tests: \(passed) passed, \(failed) failed\n", stderr)
            exit(1)
        }
        print("owo-control swift tests: \(passed) passed, 0 failed")
    }
}
