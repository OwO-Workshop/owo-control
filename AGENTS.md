# OwO Control (`OwO-Workshop/owo-control`) — Agent Rules

Part of **The OwO Line** (`OwO-Workshop`). The master charter, policies, product docs, and schemas synced into `.owo-spec/` (`CHARTER.md`, `policies/security.md`, `policies/apple-silicon-performance.md`, `products/owo-control.md`, `schemas/v1/*.schema.json`) are binding — never hand-edit `.owo-spec/`.

## Non-Negotiable Core Pillars

1. **100% Free & Open Source Forever (`Apache-2.0` repo; `MIT OR Apache-2.0` for `crates/owo-config`, No-CLA):** Zero telemetry, zero analytics, zero phone-home, zero cloud APIs.
2. **Security-Focused to a Fault (Fail Closed):**
   - **Zero-network Zone B1 crates:** `owo-config`, `owo-ipc`, and `owo-cli` (`owo` / `owo mcp`) MUST NEVER link HTTP/TLS/network crates (`reqwest`, `hyper`, `ureq`, `curl`, `tokio`, `rustls`, `socket2`, etc.) or open TCP/UDP sockets. Enforced in CI via `cargo-deny` and lockfile/source audits.
   - **Strict permissions:** `0700` on config/state/socket directories, `0600` on config files and Unix domain sockets, `O_NOFOLLOW` symlink refusal, `flock` advisory locking, and atomic `mkstemp` + `fsync` + `rename(2)` writes (never `/tmp`).
   - **Fail-closed MCP policy:** `~/.config/owo/mcp-policy.toml` is human-only, immutable via MCP, and degrades immediately to `off` on missing, malformed, symlinked, or group/world-accessible files. `speak` defaults `off`; `config` and `harness` are strictly read-only.
   - **Zero `.unwrap()`, `.expect()`, or `panic!()`:** Enforced across workspace and test targets via `[workspace.lints.clippy]`. Every `unsafe` block must document its invariants in a `// SAFETY:` comment.
   - **`ADR-0004` compliance:** `owo mcp` never silently edits third-party agent config files (`~/.claude.json`, `~/.codex`, `~/.gemini`, Cursor, OpenCode, Goose). Only `owo mcp print` and read-only `owo mcp doctor` are shipped.
   - **`ADR-0002` privacy gate:** Strictly `constdecimalserrno` / `OwO-Workshop` identity; zero absolute user/volume paths, Tailscale CGNAT IPs, or secret prefixes in tracked files.
3. **Apple Silicon M-Series Macs Only (`aarch64-apple-darwin`) + Max Performance:**
   - Native `arm64` binary (`< 2 MB` stripped release, `< 5 ms` cold start, zero async runtime bloat).
   - `kqueue` directory-FD watcher running on `QOS_CLASS_UTILITY` Efficiency cores with `2 ms` trailing debounce and `(ino, mtime, blake3)` echo suppression.
   - Native `getpeereid()`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` peer verification over `AF_UNIX`.

## Workspace Crates

- `crates/owo-config` (`MIT OR Apache-2.0`): shared config engine (`~/.config/owo/*.toml`), JSON Schema Draft 2020-12 validation against `.owo-spec/schemas/v1/*.schema.json`, secret-pattern rejection, atomic `flock` + comment-preserving `toml_edit` writes, profile resolution, Last-Known-Good `EffectiveConfig`, and `kqueue` watcher.
- `crates/owo-ipc` (`Apache-2.0`): `0700`/`0600` `AF_UNIX` transport, macOS peer verification (`getpeereid`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, PID-ancestry checks), bounded 1 MiB NDJSON framing, and Service RPC v1 types.
- `crates/owo-cli` (`Apache-2.0`, binary `owo`): `owo status`, `owo config get|set|profile|validate|export-env`, and standalone `owo mcp` JSON-RPC 2.0 stdio gateway + `owo mcp print` + `owo mcp doctor`.

## Verification Commands

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --locked`
- `./scripts/ci.sh`

## Ticket runbook

- **Deploy:** local macOS `arm64` CLI binary (`cargo install --path crates/owo-cli --locked --force`)
- **Merge deploys:** no
- **Deploy window / freeze:** none
- **Shared code & critical path:** `crates/owo-config`, `crates/owo-ipc`, `crates/owo-cli/src/mcp.rs`, `deny.toml`, `.github/workflows/`
- **Merge level:** Free rein (`OwO-Workshop/*`, per `RULE-013`)
- **Confirmed expected outages:** none
