# OwO Control (`owo` / `owo mcp`)

Unified, zero-network, native Apple Silicon (`aarch64-apple-darwin`) configuration engine, local IPC foundation, and modular MCP gateway for **The OwO Line** ([`OwO-Workshop`](https://github.com/OwO-Workshop)).

## Architecture

| Crate | License | Purpose |
|---|---|---|
| [`crates/owo-config`](crates/owo-config) | `MIT OR Apache-2.0` | Shared `~/.config/owo/*.toml` engine: `0700`/`0600` + `O_NOFOLLOW`, `flock` atomic writes, comment-preserving `toml_edit`, Draft 2020-12 validation against `.owo-spec/schemas/v1/*.schema.json`, secret-pattern rejection, Last-Known-Good `EffectiveConfig` profile resolution, and `kqueue` (`QOS_CLASS_UTILITY`) hot reload. |
| [`crates/owo-ipc`](crates/owo-ipc) | `Apache-2.0` | Local `0700`/`0600` `AF_UNIX` transport with macOS `getpeereid()`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` verification, bounded `1 MiB` NDJSON framing, and Service RPC v1 (`ping`, `health`, `service/describe`, `tools/call`). |
| [`crates/owo-cli`](crates/owo-cli) | `Apache-2.0` | Native `< 2 MB` `arm64` CLI binary **`owo`** (`owo status`, `owo config`, and standalone zero-network `owo mcp` JSON-RPC 2.0 stdio gateway). |

## CLI Overview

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

# Standalone zero-network MCP JSON-RPC 2.0 stdio gateway
owo mcp
owo mcp --service config --service harness
owo mcp --profile coding

# Copy-paste MCP registration snippets for all 6 supported agents (ADR-0004: never silently edits agent configs)
owo mcp print --agent all
owo mcp print --agent claude

# Read-only MCP security and policy diagnostics
owo mcp doctor
```

## Security Guarantees

- **Zero network in Zone B1:** `owo-config`, `owo-ipc`, and `owo-cli` link zero HTTP, TLS, or network socket crates and never initiate or accept network connections.
- **Fail-closed MCP policy:** `~/.config/owo/mcp-policy.toml` must be a non-symlink `0600` regular file owned by the current user. Missing, malformed, or group/world-accessible policy files immediately fail closed to `off` across all services. `speak` defaults `off`; `config` and `harness` remain strictly `read-only` with zero write or execution tools.
- **No silent agent config edits (`ADR-0004`):** `owo mcp print` and `owo mcp doctor` are strictly read-only.
- **Apple Silicon native (`aarch64-apple-darwin`):** No Intel slices, no async runtime bloat, `kqueue` directory watching on `QOS_CLASS_UTILITY` Efficiency cores.

## Build & Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
./scripts/ci.sh
cargo install --path crates/owo-cli --locked --force
```

## Licensing

- Repository & `owo-ipc` / `owo-cli`: [Apache-2.0](LICENSE)
- `crates/owo-config`: dual-licensed under `MIT OR Apache-2.0`
- No CLA (Inbound = Outbound) — see [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [TRADEMARK.md](TRADEMARK.md).
