# OwO Control (`OwO-Workshop/owo-control`) — Agent Rules

Part of **The OwO Line** (`OwO-Workshop`). The master charter, policies, product docs, schemas, themes, and UI kit synced into `.owo-spec/` (`CHARTER.md`, `policies/security.md`, `policies/apple-silicon-performance.md`, `products/owo-control.md`, `schemas/v1/*.schema.json`, `themes/`, `ui-kit/`) are binding — never hand-edit `.owo-spec/`.

## Non-Negotiable Core Pillars

1. **100% Free & Open Source Forever (`Apache-2.0` repo; `MIT OR Apache-2.0` for `crates/owo-config`, No-CLA):** Zero telemetry, zero analytics, zero phone-home, zero cloud APIs.
2. **Security-Focused to a Fault (Fail Closed):**
   - **Strict Trust Zone Separation (B1 / B2 / B3):**
     - **Zone B1 (Zero-Network Runtime):** `owo-config`, `owo-ipc`, `owo-cli` (`bin/owo` — One Master CLI / UI / MCP), `owod` (`libexec/owod`), and `owo-hw-broker` (`libexec/owo-hw-broker`) MUST NEVER link HTTP/TLS/network crates (`reqwest`, `hyper`, `ureq`, `curl`, `tokio`, `rustls`, `socket2`, etc.), open UDP sockets, initiate outbound TCP connections, or bind non-loopback addresses (`0.0.0.0`/`::`). The sole TCP socket in Zone B1 is the ephemeral `127.0.0.1:0` loopback browser fallback strictly isolated inside `crates/owo-cli/src/ui_http.rs` (also delegated to by `owod` when opening a standalone browser; hardened with 32-hex CSPRNG `X-OwO-Token`, strict `Host`/`Origin` validation, `CSP: default-src 'self'; connect-src 'self'`, `64 KiB` body / `64` depth caps, and idle/close auto-exit), while `OwO Mux` integration and daemon control serve strictly over `0600` `AF_UNIX` (`~/Library/Application Support/owo/ui.sock` and `owod.sock`, `getpeereid()` verified, **0 TCP ports**). Enforced in CI via `cargo-deny` and lockfile/source audits.
     - **Zone B2 (Isolated Zero-TCC Fetcher):** `crates/owo-fetch` (`libexec/owo-fetch`, `entitlements/owo-fetch.plist`: `app-sandbox = true` + `network.client = true` ONLY, zero TCC) enforces strict HTTPS TLS 1.3 allowlist + pinned SHA-256 + symlink/`..`/absolute-path archive rejection + `--from-file` air-gap mode.
   - **One Master CLI / UI / MCP & Open-World Drop-In Manifests (Standalone SwiftUI `app-macos/` Retired):** `OwO Mux.app` is the sole full native desktop GUI. `bin/owo` is the single user-facing binary on `$PATH` (internal daemons and helpers live off `$PATH` in `libexec/{owod,owo-hw-broker,owo-fetch}`). `owo ui [<surface>[/<path>]]` serves core surfaces (`config`, `setup`, `install`, `approve`) plus open-world component surfaces discovered from drop-in `<service_id>.json` manifests (mounting verified `ui_surface.bundle_dir` static bundles fail-closed with SHA-256 `bundle-manifest.json` checks), styled from compile-time embedded `.owo-spec/{tokens,themes,ui-kit}/` assets with zero external URLs and Concept C Micro-Approval Cards for trust-boundary actions.
   - **Strict permissions:** `0700` on config/state/socket/staging directories, `0600` on config files, approval cards, and Unix domain sockets, `O_NOFOLLOW` symlink refusal, `flock` advisory locking, and atomic temp + `fsync` + `rename(2)` writes (never `/tmp`).
   - **Fail-closed MCP policy & Pillar 5 Parity:** `~/.config/owo/mcp-policy.toml` is human-only, immutable via silent MCP writes, and degrades immediately to `off` on missing, malformed, symlinked, or group/world-accessible files. `owo mcp` exposes read-only `owo_config_*` / `owo_harness_*` and `owo_control_*` actions while staging privileged mutations (`install_component`, `update_mcp_policy`) and destructive/privileged hardware actions (`system_factory_wipe`, `espflash`, Vial EEPROM writes) strictly through `prompt-user` Concept C Micro-Approval Cards in `owo ui approve` (never silently auto-applied even under `[services.hardware].mode = "allow"`). `speak` defaults `off`.
   - **Zero `.unwrap()`, `.expect()`, or `panic!()`:** Enforced across workspace and test targets via `[workspace.lints.clippy]`. Every `unsafe` block must document its invariants in a `// SAFETY:` comment.
   - **`ADR-0004` compliance:** `owo mcp` and `owo ui` never silently edit third-party agent config files (`~/.claude.json`, `~/.codex`, `~/.gemini`, Cursor, OpenCode, Goose). Only `owo mcp print` and read-only `owo mcp doctor` are shipped.
   - **`ADR-0002` privacy gate:** Strictly `constdecimalserrno` / `OwO-Workshop` identity; zero absolute user/volume paths, Tailscale CGNAT IPs, or secret prefixes in tracked files.
3. **Apple Silicon M-Series Macs Only (`aarch64-apple-darwin`) + Max Performance:**
   - Native `arm64` binaries (`< 2 MB` stripped release each, `< 5 ms` cold start, zero async runtime bloat).
   - `kqueue` directory-FD watcher running on `QOS_CLASS_UTILITY` Efficiency cores with `2 ms` trailing debounce and `(ino, mtime, blake3)` echo suppression.
   - Native IOKit `IOSerialBSDClient` enumeration (`VID 0x303A` Port 2 only; strictly excluding CP2102N `VID 0x10C4`), `getpeereid()`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` peer verification over `AF_UNIX`.

## Workspace Components

- `crates/owo-config` (`MIT OR Apache-2.0`): shared config engine (`~/.config/owo/*.toml`), JSON Schema Draft 2020-12 validation against `.owo-spec/schemas/v1/*.schema.json`, open-world drop-in component manifest discovery (`<service_id>.json` in `share/owo/components` and `.app` bundles, including `ui_surface.bundle_dir`), secret-pattern rejection, atomic `flock` + comment-preserving `toml_edit` writes, profile resolution, Last-Known-Good `EffectiveConfig`, and `kqueue` watcher.
- `crates/owo-ipc` (`Apache-2.0`): `0700`/`0600` `AF_UNIX` transport, macOS peer verification (`getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, PID-ancestry checks), bounded 1 MiB NDJSON framing, and Service RPC v1 types.
- `crates/owo-cli` (`Apache-2.0`, binary `bin/owo` on `$PATH`): One Master CLI (`owo <service> <action>`, `owo abilities`, `owo health`, `owo run`, `owo state <get|list|watch|query>`, `owo daemon <install|uninstall|status|restart|drain>`, `owo update`, `owo setup`, `owo install`/`uninstall`, `owo doctor`, `owo status`, `owo config get|set|profile|validate|export-env`), One Master UI (`owo ui [<surface>[/<path>]]` / `owo ui serve-socket` with open-world manifest sidebar, `ui_surface.bundle_dir` mounting, and Concept C Micro-Approval Cards), and standalone One Master MCP (`owo mcp` JSON-RPC 2.0 stdio gateway + `owo mcp print` + `owo mcp doctor`).
- `crates/owod` (`Apache-2.0`, binary `libexec/owod` off `$PATH`): optional `launchd` socket-activated Zone B1 `owo-ctl/v1` hub daemon over `0600` `AF_UNIX` (`~/Library/Application Support/owo/owod.sock`), running a `kqueue` reactor, six authoritative in-memory hub tables including `StateTable` (with `state.watch` streaming) and `Registry` (`AbilityManifest` + offline ability cache), warm `ui.sock`, and Pillar 5 `command.invoke` / approval gating.
- `crates/owo-hw-broker` (`Apache-2.0`, binary `libexec/owo-hw-broker` off `$PATH`): zero-network USB CDC Wire Protocol v1 (COBS + `CRC-16/CCITT-FALSE`) and Vial Raw HID (`0xFF60/0x61`) hardware multiplexer over `0600` `AF_UNIX`, socket-activated via `launchd` (`install-agent`/`uninstall-agent`) and wired onto `owod` (`owod.sock` `AbilityManifest` registration, `StateTable` publishing, and `state.watch` integration; legacy `~/.config/owo/services/hardware.json` retired), running everyday `owo_hardware_*` controls directly while gating `system_factory_wipe`, `espflash`, and Vial writes strictly behind Pillar 5 `prompt-user` Concept C Micro-Approval Cards with idle-timeout auto-exit.
- `crates/owo-fetch` (`Apache-2.0`, binary `libexec/owo-fetch` off `$PATH`): Zone B2 isolated zero-TCC downloader and Zone B3 air-gap verifier (`--from-file`, allowlisted TLS 1.3 HTTPS, SHA-256, archive safety, `codesign`/`stapler`).

## Verification Commands

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --locked`
- `./scripts/ci.sh`

## Ticket runbook

- **Deploy:** local macOS `arm64` binaries (`bin/owo` on `$PATH` + `libexec/{owod,owo-hw-broker,owo-fetch}` off `$PATH`; `cargo build --release --locked --bins`)
- **Merge deploys:** no
- **Deploy window / freeze:** none
- **Shared code & critical path:** `crates/owo-config`, `crates/owo-ipc`, `crates/owod`, `crates/owo-cli/src/mcp.rs`, `crates/owo-cli/src/ui_guard.rs`, `crates/owo-cli/src/ui_http.rs`, `crates/owo-hw-broker`, `crates/owo-fetch`, `entitlements/`, `deny.toml`, `.github/workflows/`
- **Merge level:** Free rein (`OwO-Workshop/*`, per `RULE-013`)
- **Confirmed expected outages:** none
