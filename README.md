<p align="center">
  <img src=".owo-spec/assets/product-icons/svg/owo-control.svg" alt="OwO Control" width="96" height="96">
</p>

# OwO Control (`owo` + `libexec/{owod,owo-hw-broker,owo-fetch}`)

Unified, zero-network, native Apple Silicon (`aarch64-apple-darwin`) configuration hub, on-demand local WebView UI server, local IPC foundation, modular MCP gateway, USB CDC hardware broker, and isolated zero-TCC artifact fetcher for **The OwO Line** ([`OwO-Workshop`](https://github.com/OwO-Workshop)).

> **One Master CLI / UI / MCP & Open-World Manifest Architecture:** Standalone SwiftUI `OwO Control.app` is retired so `OwO Mux.app` remains the sole full desktop GUI. `bin/owo` is the single user-facing CLI on `$PATH` (internal helpers live off `$PATH` in `libexec/{owod,owo-hw-broker,owo-fetch}`). Core surfaces (`config`, `setup`, `install`, `approve`) plus any open-world component discovered via drop-in `<service_id>.json` manifests (including fail-closed `ui_surface.bundle_dir` static UI bundles) are served on demand by **`owo ui [<surface>[/<path>]]`** styled from compile-time embedded `.owo-spec/ui-kit/`, `.owo-spec/themes/` (9 shared presets, default `owo_brass`, zero external URLs), and `.owo-spec/assets/product-icons/svg/` — over `0600` `AF_UNIX` (`owo-ui://`, 0 TCP ports) inside `OwO Mux`, or over an ephemeral hardened `127.0.0.1:0` loopback server in any standalone browser.

## Architecture

| Component | Trust Zone | License | Purpose |
|---|---|---|---|
| [`crates/owo-config`](crates/owo-config) | Zone B1 (Zero-Network) | `MIT OR Apache-2.0` | Shared `~/.config/owo/*.toml` engine: `0700`/`0600` + `O_NOFOLLOW`, `flock` atomic writes, comment-preserving `toml_edit`, Draft 2020-12 validation against `.owo-spec/schemas/v1/*.schema.json`, open-world drop-in component manifest discovery (`<service_id>.json` in `share/owo/components` & `.app` bundles, including `ui_surface.bundle_dir`), secret-pattern rejection, Last-Known-Good `EffectiveConfig` profile resolution, and `kqueue` (`QOS_CLASS_UTILITY`) hot reload. |
| [`crates/owo-ipc`](crates/owo-ipc) | Zone B1 (Zero-Network) | `Apache-2.0` | Local `0700`/`0600` `AF_UNIX` transport with macOS `getpeereid()`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` verification, bounded `1 MiB` NDJSON framing, and Service RPC v1 (`ping`, `health`, `service/describe`, `tools/call`). |
| [`crates/owo-cli`](crates/owo-cli) | Zone B1 (Zero-Network; isolated loopback UI fallback) | `Apache-2.0` | Single user-facing `< 2 MB` `arm64` CLI binary on `$PATH` (**`bin/owo`**): One Master CLI (`owo <service> <action>`, `owo abilities`/`health`/`run`, `owo state`, `owo daemon`, `owo update`, `owo status`, `owo config`, `owo setup`/`install`/`uninstall`/`doctor`), One Master UI (**`owo ui`** over `AF_UNIX` + hardened ephemeral `127.0.0.1:0` with dynamic manifest sidebar, `ui_surface.bundle_dir` mounting, and Concept C Micro-Approval Cards), and standalone One Master MCP (**`owo mcp`** JSON-RPC 2.0 stdio gateway). |
| [`crates/owod`](crates/owod) | Zone B1 (Zero-Network; isolated loopback UI fallback) | `Apache-2.0` | Optional `launchd` socket-activated hub daemon installed off `$PATH` in **`libexec/owod`**: `0600` `AF_UNIX` (`owod.sock`) `kqueue` reactor, live `owo-ctl/v1` `Registry` (`AbilityManifest` + offline cache), `StateTable` + `state.watch` fan-out, health/event routing, warm `ui.sock`, and Pillar 5 `command.invoke` gating. |
| [`crates/owo-hw-broker`](crates/owo-hw-broker) | Zone B1 (Zero-Network) | `Apache-2.0` | Native `arm64` USB CDC & Vial Raw HID hardware broker installed off `$PATH` in **`libexec/owo-hw-broker`**: socket-activated via `launchd` (`install-agent`/`uninstall-agent`) and wired onto `owod` (`owod.sock` `AbilityManifest` registration, `StateTable` publishing, and `state.watch` integration; legacy `services/hardware.json` retired), multiplexing exclusive Port 2 (`VID 0x303A`, excluding CP2102N `VID 0x10C4`) COBS + `CRC-16/CCITT-FALSE` Wire Protocol v1 and Vial HID (`0xFF60/0x61`) over `0600` `AF_UNIX` while gating `system_factory_wipe`, `espflash`, and Vial EEPROM writes strictly behind Pillar 5 `prompt-user` high-risk Micro-Approval Cards (never silently auto-applied). |
| [`crates/owo-fetch`](crates/owo-fetch) | Zone B2 (`network.client` only, zero TCC) + Zone B3 verifier | `Apache-2.0` | Isolated one-shot downloader & offline air-gap verifier installed off `$PATH` in **`libexec/owo-fetch`**: allowlisted TLS 1.3 HTTPS host validation, pinned SHA-256 verification, symlink/`..`/absolute-path archive rejection, `codesign`/`xcrun stapler` validation, and `--from-file` air-gap import into owned `0700` staging. |

## CLI Overview

```bash
# OS-native component discovery, $OWO_HOME resolution, and live 0600 socket health probes
owo status
owo status --json

# One Master CLI: inspect open-world component abilities, health, and invoke service commands
owo abilities
owo health --probe-live
owo <service> <action> --json
owo run <service>.<command> --args '{"key":"value"}'

# Live StateTable queries and streaming watches backed by owod (with ephemeral read-only SQL)
owo state list
owo state get <service>.<key>
owo state watch
owo state query "SELECT service, key, status FROM state"

# Modular declarative configuration (~/.config/owo/{owo,mux,speak,hardware,harness,mcp-policy}.toml)
owo config get theme.preset
owo config set theme.preset midnight
owo config profile list
owo config profile use focus
owo config validate
owo config export-env --format sh

# One Master Local WebView UI (.owo-spec/ui-kit + .owo-spec/themes; core surfaces + open-world drop-in manifests & ui_surface.bundle_dir)
owo ui config                                # tries OwO Mux first; falls back to hardened 127.0.0.1:0 browser
owo ui approve --browser                     # open Concept C Micro-Approval Cards in standalone browser
owo ui serve-socket                          # serve over 0600 AF_UNIX (~/Library/Application Support/owo/ui.sock) for OwO Mux WKWebView

# Standalone zero-network MCP JSON-RPC 2.0 stdio gateway & read-only snippets (ADR-0004)
owo mcp
owo mcp --profile dev                         # Persona Suite: control, config, harness, mux, speak, macros
owo mcp --profile maker                       # Persona Suite: maker, print
owo mcp --profile hardware                    # Persona Suite: hardware
owo mcp --service control --service config --service harness
owo mcp print --agent all --profile dev
owo mcp doctor

# Optional socket-activated hub daemon (installed off $PATH in libexec/owod)
owo daemon install
owo daemon status
owo daemon restart
owo daemon drain

# Centralized update orchestration across installed components
owo update --check
owo update --all

# Internal helpers live off $PATH in libexec/ (invoked via `owo install`, `owo daemon`, or LaunchAgents)
/opt/homebrew/opt/owo/libexec/owo-hw-broker --list-ports
/opt/homebrew/opt/owo/libexec/owo-hw-broker install-agent
/opt/homebrew/opt/owo/libexec/owo-fetch --from-file release.owo-pkg --sha256sums SHA256SUMS.txt --verify-codesign
```

## Security Guarantees

- **Strict Trust Zone Separation (B1 / B2 / B3):** Zone B1 binaries (`bin/owo`, `libexec/owod`, `libexec/owo-hw-broker`) link zero HTTP/TLS/network crates (`Cargo.lock` audited), open zero UDP sockets, and never initiate outbound TCP connections. Inside `OwO Mux` and `owod`, `ui.sock` and `owod.sock` serve strictly over `0600` `AF_UNIX` (`getpeereid()` verified, 0 TCP ports). Standalone browser fallback is isolated in `crates/owo-cli/src/ui_http.rs` on ephemeral `127.0.0.1:0` with 32-hex CSPRNG `X-OwO-Token`, strict `Host`/`Origin` validation rejecting DNS rebinding, `CSP: default-src 'self'; connect-src 'self'`, `64 KiB` body / `64` JSON depth caps, and idle/close auto-exit. Open-world component manifests (`share/owo/components/<service_id>.json`) and mounted `ui_surface.bundle_dir` static bundles are verified fail-closed (`O_NOFOLLOW`, no path traversal, pinned SHA-256 `bundle-manifest.json`). Zone B2 `libexec/owo-fetch` carries only `app-sandbox` + `network.client` (zero TCC permissions) in [`entitlements/owo-fetch.plist`](entitlements/owo-fetch.plist).
- **Fail-closed MCP policy & Pillar 5 Action Parity:** `~/.config/owo/mcp-policy.toml` must be a non-symlink `0600` regular file owned by the current user. Missing, malformed, or group/world-accessible policy files immediately fail closed to `off` across all services. Privileged control mutations (`owo_control_install_component`, `owo_control_update_mcp_policy`) never silently auto-apply — they stage a `prompt-user` Concept C Micro-Approval Card in `owo ui approve`.
- **No silent agent config edits (`ADR-0004`):** `owo mcp print`, `owo mcp doctor`, and `owo ui` never mutate `~/.claude.json`, `~/.codex`, `~/.gemini`, or Cursor configs.
- **Apple Silicon native (`aarch64-apple-darwin`):** No Intel slices, no async runtime bloat, `kqueue` directory watching on `QOS_CLASS_UTILITY` Efficiency cores, and native IOKit `IOSerialBSDClient` enumeration.

## Build & Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
./scripts/ci.sh
cargo build --release --locked --bins
install -m 0755 target/release/owo ~/.local/bin/owo
install -d -m 0755 ~/.local/libexec
install -m 0755 target/release/owod target/release/owo-fetch target/release/owo-hw-broker ~/.local/libexec/
```

## Licensing

- Repository & `owo-ipc` / `owo-cli` / `owod` / `owo-fetch` / `owo-hw-broker`: [Apache-2.0](LICENSE)
- `crates/owo-config`: dual-licensed under `MIT OR Apache-2.0`
- No CLA (Inbound = Outbound) — see [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [TRADEMARK.md](TRADEMARK.md).
