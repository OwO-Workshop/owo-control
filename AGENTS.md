# OwO Control (`OwO-Workshop/owo-control`) — Agent Rules

Part of **The OwO Line** (`OwO-Workshop`). The master charter, policies, product docs, and schemas synced into `.owo-spec/` (`CHARTER.md`, `policies/security.md`, `policies/apple-silicon-performance.md`, `products/owo-control.md`, `schemas/v1/*.schema.json`) are binding — never hand-edit `.owo-spec/`.

## Non-Negotiable Core Pillars

1. **100% Free & Open Source Forever (`Apache-2.0` repo; `MIT OR Apache-2.0` for `crates/owo-config`, No-CLA):** Zero telemetry, zero analytics, zero phone-home, zero cloud APIs.
2. **Security-Focused to a Fault (Fail Closed):**
   - **Strict Trust Zone Separation (B1 / B2 / B3):**
     - **Zone B1 (Zero-Network Runtime):** `owo-config`, `owo-ipc`, `owo-cli` (`owo` / `owo mcp`), `owo-hw-broker`, and `app-macos/` (`OwO Control.app`) MUST NEVER link HTTP/TLS/network crates (`reqwest`, `hyper`, `ureq`, `curl`, `tokio`, `rustls`, `socket2`, etc.), call `URLSession`/`CFNetwork`/`Network`, open TCP/UDP sockets, or declare network entitlements. Enforced in CI via `cargo-deny`, lockfile/source audits, and signed entitlements lint.
     - **Zone B2 (Isolated Zero-TCC Fetcher):** `crates/owo-fetch` (`entitlements/owo-fetch.plist`: `app-sandbox = true` + `network.client = true` ONLY, zero TCC) enforces strict HTTPS TLS 1.3 allowlist + pinned SHA-256 + symlink/`..`/absolute-path archive rejection + `--from-file` air-gap mode.
   - **Strict permissions:** `0700` on config/state/socket/staging directories, `0600` on config files and Unix domain sockets, `O_NOFOLLOW` symlink refusal, `flock` advisory locking, and atomic temp + `fsync` + `rename(2)` writes (never `/tmp`).
   - **Fail-closed MCP policy:** `~/.config/owo/mcp-policy.toml` is human-only, immutable via MCP, and degrades immediately to `off` on missing, malformed, symlinked, or group/world-accessible files. `speak` defaults `off`; `config` and `harness` are strictly read-only; `owo-hw-broker` permanently refuses `factory_wipe`, flashing, and Vial EEPROM writes.
   - **Zero `.unwrap()`, `.expect()`, or `panic!()`:** Enforced across workspace and test targets via `[workspace.lints.clippy]`. Zero force unwraps (`!`) in Swift. Every `unsafe` block must document its invariants in a `// SAFETY:` comment.
   - **`ADR-0004` compliance:** `owo mcp` and `OwO Control.app` never silently edit third-party agent config files (`~/.claude.json`, `~/.codex`, `~/.gemini`, Cursor, OpenCode, Goose). Only `owo mcp print` and read-only `owo mcp doctor` are shipped.
   - **`ADR-0002` privacy gate:** Strictly `constdecimalserrno` / `OwO-Workshop` identity; zero absolute user/volume paths, Tailscale CGNAT IPs, or secret prefixes in tracked files.
3. **Apple Silicon M-Series Macs Only (`aarch64-apple-darwin`) + Max Performance:**
   - Native `arm64` binaries (`< 2 MB` stripped release each, `< 5 ms` cold start, zero async runtime bloat) and pure `swiftc -target arm64-apple-macos15.0 -O` `OwO Control.app`.
   - `kqueue` directory-FD watcher running on `QOS_CLASS_UTILITY` Efficiency cores with `2 ms` trailing debounce and `(ino, mtime, blake3)` echo suppression.
   - Native IOKit `IOSerialBSDClient` enumeration (`VID 0x303A` Port 2 only; strictly excluding CP2102N `VID 0x10C4`), `getpeereid()`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` peer verification over `AF_UNIX`.

## Workspace Components

- `crates/owo-config` (`MIT OR Apache-2.0`): shared config engine (`~/.config/owo/*.toml`), JSON Schema Draft 2020-12 validation against `.owo-spec/schemas/v1/*.schema.json`, secret-pattern rejection, atomic `flock` + comment-preserving `toml_edit` writes, profile resolution, Last-Known-Good `EffectiveConfig`, and `kqueue` watcher.
- `crates/owo-ipc` (`Apache-2.0`): `0700`/`0600` `AF_UNIX` transport, macOS peer verification (`getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, PID-ancestry checks), bounded 1 MiB NDJSON framing, and Service RPC v1 types.
- `crates/owo-cli` (`Apache-2.0`, binary `owo`): `owo status`, `owo config get|set|profile|validate|export-env`, and standalone `owo mcp` JSON-RPC 2.0 stdio gateway + `owo mcp print` + `owo mcp doctor`.
- `crates/owo-hw-broker` (`Apache-2.0`, binary `owo-hw-broker`): zero-network USB CDC Wire Protocol v1 (COBS + `CRC-16/CCITT-FALSE`) hardware multiplexer over `0600` `AF_UNIX`, registering `~/.config/owo/services/hardware.json`, exposing only the 6 safe `owo_hardware_*` tools with idle-timeout auto-exit.
- `crates/owo-fetch` (`Apache-2.0`, binary `owo-fetch`): Zone B2 isolated zero-TCC downloader and Zone B3 air-gap verifier (`--from-file`, allowlisted TLS 1.3 HTTPS, SHA-256, archive safety, `codesign`/`stapler`).
- `app-macos/` (`Apache-2.0`, `OwO Control.app`): native SwiftUI/AppKit GUI driven by sibling `owo` CLI with compile-time `owocontrol://` URL enum validation.

## Verification Commands

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --locked`
- `./app-macos/install.sh test && ./app-macos/install.sh build`
- `./scripts/ci.sh`

## Ticket runbook

- **Deploy:** local macOS `arm64` binaries (`cargo install --path crates/owo-cli --locked --force`, `crates/owo-fetch`, `crates/owo-hw-broker`) + `./app-macos/install.sh install`
- **Merge deploys:** no
- **Deploy window / freeze:** none
- **Shared code & critical path:** `crates/owo-config`, `crates/owo-ipc`, `crates/owo-cli/src/mcp.rs`, `crates/owo-hw-broker`, `crates/owo-fetch`, `app-macos/src/Core.swift`, `entitlements/`, `deny.toml`, `.github/workflows/`
- **Merge level:** Free rein (`OwO-Workshop/*`, per `RULE-013`)
- **Confirmed expected outages:** none
