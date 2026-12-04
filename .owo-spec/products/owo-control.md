# Product Design Document: OwO Control & Unified CLI (`owo` / `owo mcp`)

**OwO Control** and the unified **`owo`** CLI/TUI form the **Layer 1 Control Plane** of **The OwO Line** (`OwO-Workshop/owo-control`). Together with standalone **`owo mcp`**, the ephemeral **`owo-fetch`** downloader, and the socket-activated **`owo-hw-broker`**, they unify configuration, modular MCP routing, native hardware control, and à-la-carte verified installation across every OwO product while keeping **`OwO Mux`** ruthlessly focused as an Agent Cockpit.

---

## 1. Product Description

### OwO Control (`OwO Control.app`) + `owo` CLI/TUI (Option 4 + Option 1)
An optional native Apple Silicon (`aarch64-apple-darwin`) SwiftUI + AppKit + Metal configuration hub styled in Anodized Black (`#101113`) and Satin Brass (`#C8A86B`), paired with a 100%-feature-parity Rust CLI/TUI (`owo`). Both surfaces share a single pure-Rust core library (**`owo-config-core`**, dual-licensed `MIT OR Apache-2.0`) that owns `~/.config/owo/*.toml` validation, comment-preserving atomic writes, and `< 5 ms` (`2.5-4 ms`) `kqueue` hot reload across every running OwO product.

Pressing `Cmd+,` inside any installed OwO app jumps straight to that product's pane in `OwO Control.app` (falling back gracefully to the app's lean built-in settings when `OwO Control.app` is not installed).

### Standalone `owo mcp` & `owo-hw-broker`
A standalone, zero-network `~2 MB` `arm64` Rust MCP stdio router (`< 5 ms` cold start) living strictly **outside** `OwO Mux.app`. It routes underscore-named wire tools (`owo_<service>_<action>`) over `0600` `AF_UNIX` sockets governed by a fail-closed, human-only `~/.config/owo/mcp-policy.toml`. For desk hardware on macOS, a `launchd` socket-activated Rust daemon (**`owo-hw-broker`**) holds exclusive ownership of USB CDC Port 2 (`VID 0x303A`) with `0%` idle CPU/RAM when unplugged, replacing the `60-90 MB` per-agent Node.js `@owo-workshop/mcp` bridge.

### 3-Zone Modular Installer (`owo-fetch` + Offline Verifier)
An à-la-carte package manager and add-on installer backed by `OwO-Workshop/homebrew-tap` and offline `.owo-pkg` air-gap bundles. It splits runtime UI/TCC/vaults (**Zone B1**, zero network), network download (**Zone B2**, `owo-fetch`, zero TCC), and cryptographic verification (**Zone B3**, offline SHA-256 + SLSA + notarization + zero-network entitlements lint) into separate OS trust boundaries.

### Who It Is For
- Apple Silicon developers using one or more products in The OwO Line who want one clean, keyboard-first GUI or CLI/TUI for shared themes, profiles, MCP permissions, hardware tuning, and verified add-ons - without forcing any transitive installs or turning `OwO Mux` into a bloated "everything app."

### What It Is NOT
- **Not a mandatory monolith:** Every OwO product (`OwO Mux`, `OwO Speak`, `OwO Helper`, `OwO Harness`, `OwO Monitor`, `owo mcp`) installs and runs standalone with zero requirement to install `OwO Control.app`.
- **Not an Electron or WebView shell:** Pure native SwiftUI + AppKit + Metal (`OwO Control.app`) and Rust (`owo`, `owo mcp`, `owo-hw-broker`, `owo-config-core`). Zero Chromium, zero bundled HTTP server, zero runtime network entitlements.
- **Not an auto-mutator of external agent configs (`ADR-0004`):** Never silently edits `~/.claude.json`, `~/.codex`, `~/.gemini`, or Cursor config files. Ships `owo mcp print`, `owo mcp doctor`, and interactive-TTY-only `owo mcp register --apply`.

---

## 2. Canonical Identity

| Surface | OwO Control / `owo` | Standalone `owo mcp` | `owo-hw-broker` | `owo-fetch` |
|---|---|---|---|---|
| **GitHub Repo** | `OwO-Workshop/owo-control` (future target) + `owo-spec/schemas/v1/` | `OwO-Workshop/owo-control` (`crates/owo-mcp`) | `OwO-Workshop/owo-control` (`crates/owo-hw-broker`) | `OwO-Workshop/owo-control` (`crates/owo-fetch`) |
| **CLI / Binary** | `owo` (`config`, `mcp`, `install`, `uninstall`, `doctor`, `tui`) | `owo mcp` (standalone formula `owo-mcp`) | `owo-hw-broker` (`launchd` socket-activated) | `owo-fetch` (ephemeral internal helper) |
| **macOS App & Bundle ID** | `OwO Control.app` · `dev.constdecimalserrno.owo-control` | CLI binary (`~2 MB` `arm64`) | LaunchAgent (`dev.constdecimalserrno.owo-hw-broker`) | App-Sandboxed helper (`dev.constdecimalserrno.owo-fetch`) |
| **Trust Zone** | Zone B1 (zero network) + Zone B3 (offline verifier) | Zone B1 (zero network) | Zone B1 (zero network) | Zone B2 (`network.client` ONLY, zero TCC) |
| **Config & Policy** | `~/.config/owo/owo.toml` + per-product `*.toml` overlays (`0700`/`0600`) | `~/.config/owo/mcp-policy.toml` (`0600`, human-only) | `~/.config/owo/hardware.toml` | Allowlisted TLS 1.3 or `--from-file .owo-pkg` |
| **Runtime & Sockets** | LaunchServices + `Info.plist` `OwOComponent` + live socket probes | `~/Library/Application Support/owo/mcp/audit.jsonl` | `~/Library/Application Support/owo/hardware/broker.sock` (`0600`) | Ephemeral `0700` staging dir (atomic handoff to B3) |
| **Shared Libraries** | `owo-config-core` (`MIT OR Apache-2.0`, C FFI `libowo_config.a`), `owo-ipc` | `owo-config-core`, `owo-ipc` | `owo-ipc`, USB CDC COBS+CRC16 Wire v1 | Pinned SHA-256 + TLS 1.3 only |
| **Distribution** | Homebrew Cask `owo-control` + Formula `owo` (`aarch64-apple-darwin`) | Homebrew Formula `owo-mcp` (`~2 MB`) | Bundled with `owo-control` / `owo-mcp` | Bundled inside signed `OwO Control.app` / `owo` |
| **License** | Apache-2.0 (apps/daemons) · `MIT OR Apache-2.0` (`owo-config-core`) | Apache-2.0 | Apache-2.0 | Apache-2.0 |

---

## 3. Architecture & Key Components

### 3-Zone Filesystem & Configuration Split

1. **Zone 1 - Declarative Non-Secret Config (`~/.config/owo/`, dir `0700`, files `0600`):**
   - `owo.toml` (shared hub: `[theme]`, `[agents.*]`, `[hotkeys]`, `[security]`, `[profiles.*]`).
   - Optional per-product overlays (`mux.toml`, `speak.toml`, `hardware.toml`, `harness.toml`) validated against canonical JSON Schema Draft 2020-12 files in `owo-spec/schemas/v1/*.schema.json`. Single-product installations have zero dead config sections.
   - `mcp-policy.toml` (fail-closed, human-editable only, immutable via MCP).
   - Zero secrets, zero PII, zero personal dictation dictionaries or snippets.
2. **Zone 2 - Runtime State & AEAD Vaults (`~/Library/Application Support/owo/`, dir `0700`, files `0600`):**
   - Per-product runtime directories (`mux/`, `speak/`, `hardware/`, `mcp/`): `AF_UNIX` control sockets, `sessions.json`, MCP audit logs, and `.owoe` authenticated-encrypted vaults (`AES-256-GCM` ARMv8 hardware crypto + macOS Keychain / Secure Enclave `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).
   - Ephemeral OpenSSH `ControlMaster` sockets live strictly in per-user `$DARWIN_USER_TEMP_DIR/owo-ssh/` (`0700`), never world-writable `/tmp`.
3. **Zone 3 - Harness Workspace (`$OWO_HOME`, default `~/.owo`, Trust Zone A):**
   - Pull-only workflow rules, guides, and skills. Signed Zone B apps never auto-execute Zone A scripts.

### `owo-config-core` & `< 5 ms` Hot-Reload Engine
- **Single parser, zero re-parse drift:** Replaces fragmented config parsing across products with one pure-Rust library (`MIT OR Apache-2.0`), exposed to SwiftUI/AppKit via static C FFI (`libowo_config.a`) and to Bash/Python scripts via `owo config export-env`.
- **Event-driven watcher:** Directory-FD `kqueue` opened with `O_EVTONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` on a dedicated `QOS_CLASS_UTILITY` Efficiency-core thread. `2 ms` trailing debounce plus `(ino, mtime, blake3)` echo suppression delivers **`2.5-4 ms`** end-to-end reload at **`0%` idle CPU**.
- **Atomic writes & fail-closed rollback:** Writes acquire an advisory `flock` lockfile, edit via comment-preserving `toml_edit`, write to a `0600` `mkstemp` file in the same directory, call `fsync`, and atomically swap via `rename(2)`. Any syntax or schema violation retains the Last-Known-Good `Arc<EffectiveConfig>` and emits a non-fatal diagnostic banner without dropping live PTYs or recordings.

### Standalone Modular MCP Router (`owo mcp`)
- **Dual granularity:** Run unified `owo mcp` (all installed & policy-allowed services) or tightly scoped `owo mcp --service mux|speak|hardware|harness|config` / `owo mcp --profile <name>`.
- **Wire tool naming & live updates:** Every MCP tool uses strict underscore naming (`owo_<service>_<action>`) because Anthropic, OpenAI, and Cursor reject dots in tool identifiers. `kqueue` + IOKit hotplug listeners emit `notifications/tools/list_changed` immediately when apps start/stop or hardware plugs/unplugs.
- **Service policy matrix (governed by `~/.config/owo/mcp-policy.toml`):**

| Service | Wire Prefix | Default Tier | IPC Verification | Hard Denials (Non-Overridable) |
|---|---|---|---|---|
| **OwO Mux** | `owo_mux_*` | `read-only` (or `allow` for non-PTY callers) | `AF_UNIX 0600` + `getpeereid()` + `LOCAL_PEERTOKEN` + `LOCAL_PEERPID` | Blocks PTY-descendant agents from `send_keys` / `read_terminal` / `orchestrate` |
| **OwO Speak** | `owo_speak_*` | **`off`** (opt-in `prompt-user`) | Touch ID / AppKit modal + PID-scoped RAM lease | `16 KiB` max window, `10-min` TTL; raw audio & `.owoe` vault keys never exposed |
| **Hardware Broker** | `owo_hardware_*` | `allow` (safe controls only) | `launchd` socket + `getpeereid()` + `LOCAL_PEERTOKEN` | Never exposes `system.factory_wipe`, `espflash`, or Vial EEPROM writes |
| **Config** | `owo_config_*` | `read-only` | Local read via `owo-config-core` | Never mutates `*.toml` or `mcp-policy.toml` via MCP |
| **Harness** | `owo_harness_*` | `read-only` | Static read of `$OWO_HOME` | Never auto-executes Trust Zone A scripts from Zone B |

### Native 2-Phase Hardware Studio inside `OwO Control.app`
Eliminates Chrome WebSerial/WebHID permission popups and fixes web charter drift (external font/GitHub API fetches):
- **Phase 1 (Immediate):** Native macOS IOKit Serial (`VID 0x303A`, Hub Port 2 via `owo-hw-broker`) + IOKit Vial HID (`0xFF60/0x61`) + unified **OwO Pad** 4-layer keymap editor and **OwO Helper** `F16`-`F18` macro editor directly inside `OwO Control.app`.
- **Phase 2:** Native Metal 3D Digital Twin rendering `.glb` assets exported from **Blender 5.2.1 LTS** + embedded `espflash` recovery flasher. Web `OwO Studio` remains strictly a public demo and non-Mac recovery fallback.

### 3-Zone Installer, LaunchServices Discovery & Tier-2 Crypto-Shred
- **Zero fragile `installed.json`:** Component discovery uses macOS **LaunchServices** + code-signed `Info.plist` `OwOComponent` dictionaries (declaring product ID, schema version, socket path, and capabilities) + live `lstat()` / `getpeereid()` socket probes.
- **3-Zone install pipeline:**
  1. **Zone B1 (`OwO Control.app` / `owo`):** Zero network entitlements. User clicks *Install* / *Update* or runs `owo install`.
  2. **Zone B2 (`owo-fetch`):** App-Sandboxed, one-shot helper holding `com.apple.security.network.client` **only** (zero Microphone, zero Accessibility, zero Keychain, zero home-dir reads). Fetches from allowlisted TLS 1.3 origins or reads a local air-gapped `--from-file <bundle>.owo-pkg`.
  3. **Zone B3 (Offline Verifier):** Zero-network fail-closed gate verifying **pinned SHA-256**, **SLSA Sigstore `.sigstore.json`** provenance, **Developer ID Team ID**, **dual-stapled Apple notarization**, and **zero-network entitlements lint** before committing via atomic `rename(2)` into `/Applications` or `~/.local/bin`.
- **2-Tier Clean Uninstall:**
  - **Tier 1 (Standard):** Removes `.app` bundle / binary and `launchd` plists; preserves `~/.config/owo/` and encrypted `.owoe` vaults for clean reinstalls.
  - **Tier 2 (`owo uninstall <product> --purge-data` / `brew uninstall --zap`):**
    1. **Crypto-shreds the macOS Keychain key FIRST** (`SecItemDelete`), immediately rendering all APFS snapshots and SSD wear-level blocks of `.owoe` vaults cryptographically unrecoverable.
    2. Deletes `~/Library/Application Support/owo/<component>/` and optional per-product overlay TOML.
    3. Resets component TCC grants via `tccutil reset All <bundle-id>`.

---

## 4. Apple Silicon M-Series Performance Design

Per [`policies/apple-silicon-performance.md`](../policies/apple-silicon-performance.md):

- **Native `aarch64-apple-darwin` Only:** SwiftUI/AppKit/Metal (`-O -whole-module-optimization`) and Rust (`-C target-cpu=apple-m1`, LTO, `panic = "abort"`, `--locked`). Zero Intel slices, zero Electron/WebView tax, zero Node.js runtime overhead on macOS.
- **`< 5 ms` Live Reload at `0%` Idle CPU:** `kqueue` dir-FD watching on `QOS_CLASS_UTILITY` Efficiency cores avoids polling completely (`2.5-4 ms` reload latency).
- **`~2 MB` / `< 5 ms` MCP Router & `0%` Idle Hardware Broker:** `owo mcp` starts in `< 5 ms` with `~2 MB` RSS (vs `60-90 MB` RSS per agent for Node `@owo-terminal/mcp`), and `owo-hw-broker` is `launchd` socket-activated so it consumes `0%` CPU and `0 MB` RAM when desk hardware is unplugged.
- **120 Hz Metal UI with 0 Hz Idle:** `OwO Control.app` and the Phase 2 Metal 3D Digital Twin run on Apple Silicon Unified Memory at up to 120 Hz ProMotion while interactive and drop to `0 Hz` when idle or closed.

---

## 5. Security-to-a-Fault Threat Model & Invariants

Per [`CHARTER.md`](../CHARTER.md) Pillar 2 and [`policies/security.md`](../policies/security.md):

| Surface | Threat | Enforced Invariant |
|---|---|---|
| **3-Zone Privilege Separation (B1/B2/B3)** | A single bug combining TCC/vault access with network exfiltration | Zone B1 runtime apps hold zero network entitlements (CI-linted); Zone B2 `owo-fetch` holds `network.client` only with zero TCC/Keychain/user-file access; Zone B3 verifies SHA-256 + SLSA + Dev ID + notarization + zero-net entitlements offline before atomic `rename(2)`. |
| **`mcp-policy.toml` & Peer Auth** | Compromised agent escalating MCP permissions or driving sibling Mux PTYs | `mcp-policy.toml` is human-only (`0600`), immutable via MCP, and fails closed to `off` on any syntax/permission error. `owo-ipc` verifies `getpeereid()` UID, `LOCAL_PEERTOKEN` code signature, and `LOCAL_PEERPID` PTY-ancestry on every `AF_UNIX` connection. |
| **Hardware Safety via `owo-hw-broker`** | Concurrent serial corruption or malicious agent bricking/wiping hardware | Exclusive Port 2 (`VID 0x303A`) ownership eliminates `/dev/cu.usbmodem*` lock collisions; MCP tier permanently blocks `system.factory_wipe`, `espflash`, and Vial EEPROM keymap writes. |
| **Component Discovery** | Spoofed unsigned app impersonating an OwO component | Discovery inspects LaunchServices + code-signed `Info.plist` `OwOComponent` dicts (`SecStaticCodeCheckValidity` against Developer ID Team ID) plus `lstat()` non-symlink `0600` sockets. |
| **APFS Snapshot Data Persistence** | Deleted encrypted vaults recovered from local APFS snapshots or SSD blocks | Tier-2 `--purge-data` invokes `SecItemDelete` on the `WhenUnlockedThisDeviceOnly` Keychain key **before** unlinking `.owoe` files and resetting TCC. |

---

## 6. Interfaces & Integration Points

- **With OwO Spec:** Syncs `.owo-spec/` (including `schemas/v1/*.schema.json` and `tokens/tokens.json`) via `scripts/sync-spec.sh` with zero-drift CI.
- **With OwO Mux:** Receives `Cmd+,` settings jumps and quiet `+` Add-ons *Install in OwO Control* handoffs; serves `owo_mux_*` over `owo mcp` with `LOCAL_PEERPID` PTY-ancestry protection.
- **With OwO Speak:** Edits non-secret `~/.config/owo/speak.toml` (`public_glossary`, ASR/cleanup/pill/meetings), manages Touch ID / AppKit `prompt-user` MCP policy, and orchestrates Zone B2/B3 model downloads or air-gap `.owo-pkg` imports without ever reading plaintext personal vaults.
- **With OwO Hardware (`Terminal`, `Pad`, `Helper`):** Houses Phase 1/2 Native Hardware Studio (IOKit Serial + Vial HID + F16-F18 macros + Metal 3D Digital Twin) and `owo-hw-broker` serial multiplexing.
- **With OwO Harness & OwO Monitor:** Edits `~/.config/owo/harness.toml`, exports shell env via `owo config export-env`, and exposes strictly read-only `owo_harness_*` inspection over `owo mcp`.

---

## 7. Non-Goals & Open Architecture Decisions

### Non-Goals
- Requiring `OwO Control.app` to run as a background resident daemon or mandatory dependency for any standalone OwO app.
- Absorbing terminal multiplexing, ticket triage, ASR inference, or agent execution (those belong strictly to `OwO Mux` and `OwO Speak`).
- Auto-editing third-party agent config files (`~/.claude.json`, Cursor, Codex, Antigravity) without explicit interactive TTY confirmation.
- Supporting Intel (`x86_64`), Linux, or Windows native GUI builds.

### Open Architecture Decisions
1. **Shared `owo-config-core` Crate Hosting:** Keep canonical JSON Schemas in `owo-spec/schemas/v1/` and decide whether `owo-config-core` lives in `OwO-Workshop/owo-control` (workspace crate) or a dedicated crate path inside `owo-spec/crates/owo-config/` once `OwO-Workshop/owo-control` is initialized.
2. **`owo-hw-broker` Cross-Platform Note:** On Apple Silicon macOS (`aarch64-apple-darwin`), `owo-hw-broker` + `owo mcp` completely replaces Node `@owo-workshop/mcp`; evaluate whether `@owo-workshop/mcp` stays maintained strictly as a fallback for non-Mac hosts or is archived once `owo-hw-broker` reaches v1.0.
3. **`.owo-pkg` Air-Gap Bundle Manifest Format:** Lock exact CBOR/JSON manifest fields (artifact digests, `.sigstore.json` bundle embedding, target `OwOComponent` metadata) before cutting the first `owo-control` release.
