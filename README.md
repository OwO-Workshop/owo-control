# OwO Control (`OwO Control.app` / `owo` / `owo-hw-broker` / `owo-fetch`)

Unified, zero-network, native Apple Silicon (`aarch64-apple-darwin`) configuration hub, local IPC foundation, modular MCP gateway, USB CDC hardware broker, and isolated zero-TCC artifact fetcher for **The OwO Line** ([`OwO-Workshop`](https://github.com/OwO-Workshop)).

## Architecture

| Component | Trust Zone | License | Purpose |
|---|---|---|---|
| [`crates/owo-config`](crates/owo-config) | Zone B1 (Zero-Network) | `MIT OR Apache-2.0` | Shared `~/.config/owo/*.toml` engine: `0700`/`0600` + `O_NOFOLLOW`, `flock` atomic writes, comment-preserving `toml_edit`, Draft 2020-12 validation against `.owo-spec/schemas/v1/*.schema.json`, secret-pattern rejection, Last-Known-Good `EffectiveConfig` profile resolution, and `kqueue` (`QOS_CLASS_UTILITY`) hot reload. |
| [`crates/owo-ipc`](crates/owo-ipc) | Zone B1 (Zero-Network) | `Apache-2.0` | Local `0700`/`0600` `AF_UNIX` transport with macOS `getpeereid()`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` verification, bounded `1 MiB` NDJSON framing, and Service RPC v1 (`ping`, `health`, `service/describe`, `tools/call`). |
| [`crates/owo-cli`](crates/owo-cli) | Zone B1 (Zero-Network) | `Apache-2.0` | Native `< 2 MB` `arm64` CLI binary **`owo`** (`owo status`, `owo config`, and standalone zero-network `owo mcp` JSON-RPC 2.0 stdio gateway). |
| [`crates/owo-hw-broker`](crates/owo-hw-broker) | Zone B1 (Zero-Network) | `Apache-2.0` | Native `arm64` USB CDC hardware broker (**`owo-hw-broker`**): exclusive Port 2 (`VID 0x303A`, excluding CP2102N `VID 0x10C4`) COBS + `CRC-16/CCITT-FALSE` Wire Protocol v1 multiplexer over `0600` `AF_UNIX`, exposing the 6 safe `owo_hardware_*` tools while permanently refusing `factory_wipe`/flashing/Vial writes. |
| [`crates/owo-fetch`](crates/owo-fetch) | Zone B2 (`network.client` only, zero TCC) + Zone B3 verifier | `Apache-2.0` | Isolated one-shot downloader & offline air-gap verifier (**`owo-fetch`**): allowlisted TLS 1.3 HTTPS host validation, pinned SHA-256 verification, symlink/`..`/absolute-path archive rejection, `codesign`/`xcrun stapler` validation, and `--from-file` air-gap import into owned `0700` staging. |
| [`app-macos`](app-macos) | Zone B1 (Zero-Network) | `Apache-2.0` | Native SwiftUI + AppKit **`OwO Control.app`** (`dev.constdecimalserrno.owo-control`, `arm64-apple-macos15.0`) styled strictly from `.owo-spec/tokens/tokens.json`, driven by the sibling `owo` CLI with strict compile-time `owocontrol://` URL enum validation. |

## CLI & App Overview

```bash
# OS-native component discovery, $OWO_HOME resolution, and live 0600 socket health probes
owo status
owo status --json

# Modular declarative configuration (~/.config/owo/{owo,mux,speak,hardware,harness,mcp-policy}.toml)
owo config get theme.preset
owo config set theme.preset midnight
owo config profile list
owo config profile use focus
owo config validate
owo config export-env --format sh

# Standalone zero-network MCP JSON-RPC 2.0 stdio gateway & read-only snippets (ADR-0004)
owo mcp
owo mcp --service config --service harness
owo mcp print --agent all
owo mcp doctor

# Native USB CDC hardware broker (VID 0x303A Port 2; idle-timeout auto-exit)
owo-hw-broker --list-ports
owo-hw-broker --idle-timeout-secs 300

# Isolated Zone B2 / B3 offline air-gap or allowlisted TLS 1.3 artifact verification
owo-fetch --from-file release.owo-pkg --sha256sums SHA256SUMS.txt --verify-codesign
owo-fetch verify-url https://github.com/OwO-Workshop/owo-control/releases/download/v0.1.0/owo.tar.gz

# Native Apple Silicon OwO Control.app (pure swiftc, zero Xcode project sprawl)
./app-macos/install.sh test
./app-macos/install.sh build
./app-macos/install.sh install
```

## Security Guarantees

- **Strict Trust Zone Separation (B1 / B2 / B3):** Zone B1 binaries (`owo`, `owo-hw-broker`, `OwO Control.app`) link zero HTTP/TLS/network crates, declare zero network entitlements, and never make network calls. Zone B2 `owo-fetch` carries only `app-sandbox` + `network.client` (zero TCC permissions) in [`entitlements/owo-fetch.plist`](entitlements/owo-fetch.plist), enforces a strict host/redirect allowlist + pinned SHA-256, and supports 100% air-gap `--from-file` verification.
- **Fail-closed MCP policy:** `~/.config/owo/mcp-policy.toml` must be a non-symlink `0600` regular file owned by the current user. Missing, malformed, or group/world-accessible policy files immediately fail closed to `off` across all services. `speak` defaults `off`; `config` and `harness` remain strictly `read-only`; `owo-hw-broker` permanently refuses `factory_wipe`, flashing, and Vial EEPROM writes.
- **No silent agent config edits (`ADR-0004`):** `owo mcp print`, `owo mcp doctor`, and `OwO Control.app` never mutate `~/.claude.json`, `~/.codex`, `~/.gemini`, or Cursor configs.
- **Apple Silicon native (`aarch64-apple-darwin`):** No Intel slices, no async runtime bloat, `kqueue` directory watching on `QOS_CLASS_UTILITY` Efficiency cores, and native IOKit `IOSerialBSDClient` enumeration.

## Build & Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
./scripts/ci.sh
cargo install --path crates/owo-cli --locked --force
cargo install --path crates/owo-fetch --locked --force
cargo install --path crates/owo-hw-broker --locked --force
```

## Licensing

- Repository & `owo-ipc` / `owo-cli` / `owo-fetch` / `owo-hw-broker` / `OwO Control.app`: [Apache-2.0](LICENSE)
- `crates/owo-config`: dual-licensed under `MIT OR Apache-2.0`
- No CLA (Inbound = Outbound) — see [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [TRADEMARK.md](TRADEMARK.md).
