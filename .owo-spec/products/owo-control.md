# Product Design Document: OwO Control & Unified CLI (`owo` / `owo ui` / `owo mcp`)

**OwO Control** and the unified **`owo`** CLI form the **Layer 1 Control Plane** of **The OwO Line** (`OwO-Workshop/owo-control`). Together with the on-demand **`owo ui <surface>`** local WebView server, standalone **`owo mcp`**, the ephemeral **`owo-fetch`** downloader, and the socket-activated **`owo-hw-broker`**, they unify configuration, modular MCP routing, hardware control, and à-la-carte verified installation across every OwO product — distributed cleanly via **`Formula/owo.rb`** with **zero separate SwiftUI `.app`** while keeping **`OwO Mux`** focused as the single native Agent Cockpit.

> **Architecture Decision (Headless OwO Line, Mandatory Shared Runtime Core & Standalone SwiftUI `OwO Control.app` Retired):** The OwO Line is **headless**: `OwO Mux.app` is the one app window, `OwO Speak`'s `Fn` dictation pill is the one runtime overlay, and no product ships a native settings window or a menu-bar status item. Under the **Mandatory Shared Runtime Core Rule**, `owo-control` (`owo` CLI / `Formula/owo.rb`) is the one lightweight shared runtime core (`depends_on "owo"` in Homebrew for OwO products) so `owo ui <product>`, `owo config`, `owo mcp`, and Micro-Approval Cards always work out of the box, while every other product stays 100% optional and à-la-carte. Every product's settings, inspector, hardware configuration (`owo ui hardware`), and trust-boundary approval UI opens through the one trusted path **`owo ui <surface>[/<path>]`** (or the **`/owo`** OwO Helper agent skill) using `.owo-spec/ui-kit/` + `.owo-spec/themes/` — as a webview session in `OwO Mux` over `owo-ui://` (`0600` `AF_UNIX`, **0 TCP ports**) OR in a hardened ephemeral `127.0.0.1` + 32-hex `X-OwO-Token` browser tab (`ui_guard.rs`) that auto-exits on close. See [§3a `owo ui` Launcher Contract (Normative)](#3a-owo-ui-launcher-contract-normative).

---

## 1. Product Description

### `owo` CLI + On-Demand `owo ui <surface>` Local WebView Server
A pure-Rust Apple Silicon (`aarch64-apple-darwin`) CLI and on-demand local WebView server built on **`owo-config-core`** (dual-licensed `MIT OR Apache-2.0`), owning `~/.config/owo/*.toml` validation, comment-preserving atomic writes, and `< 5 ms` (`2.5-4 ms`) `kqueue` hot reload across every running OwO product.

Running **`owo ui <surface>[/<path>]`** (one of the [canonical surfaces](#canonical-surfaces): `config`, `mux`, `speak`, `hardware`, `macros`, `maker`, `harness`, `install`, `approve`, `print`) opens a machined-metal local WebView styled by **`.owo-spec/ui-kit/`** and **`.owo-spec/themes/`** (9 shared presets, default `owo_brass`, `< 30 kB` self-hosted OFL fonts, zero external URLs):
- **Inside `OwO Mux.app` (primary):** Opens as a [webview session](#mux-webview-sessions) in `OwO Mux`'s `WKWebView` via custom scheme **`owo-ui://`** bridged to a `0600` `AF_UNIX` socket (`getpeereid()` + `LOCAL_PEERTOKEN`) — **0 TCP ports**.
- **Outside `OwO Mux` (zero lock-in):** Spawns an ephemeral `127.0.0.1` loopback server hardened by `ui_guard.rs` (`Origin`/`Host` loopback allowlist, 32-hex `X-OwO-Token` header, `64 KiB` body / `64` JSON depth caps), opens the user's browser, and exits automatically when the tab closes or idles out.
- **Agent-invocable (`/owo` OwO Helper skill, `skills/owo/SKILL.md`):** Any coding agent can bootstrap all installed OwO MCPs, launch targeted inspectors, or surface **Micro-Approval Cards** (`OwOUI.confirmApproval`) for trust-boundary actions (MCP policy edits, package installs, firmware flashes, Touch ID transcript leases) using the exact same shared UI kit and fail-closed verification path.

### Standalone `owo mcp` & `owo-hw-broker`
A standalone, zero-network `~2 MB` `arm64` Rust MCP stdio router (`< 5 ms` cold start) living strictly **outside** `OwO Mux.app`. It routes underscore-named wire tools (`owo_<service>_<action>`) over `0600` `AF_UNIX` sockets governed by a fail-closed, human-only `~/.config/owo/mcp-policy.toml`. For desk hardware on macOS, a `launchd` socket-activated Rust daemon (**`owo-hw-broker`**) holds exclusive ownership of USB CDC Port 2 (`VID 0x303A`) and IOKit Vial HID (`0xFF60/0x61`) with `0%` idle CPU/RAM when unplugged, replacing the `60-90 MB` per-agent Node.js `@owo-workshop/mcp` bridge.

### 3-Zone Modular Installer (`owo-fetch` + Offline Verifier)
An à-la-carte package manager and add-on installer backed by `OwO-Workshop/homebrew-owo` and offline `.owo-pkg` air-gap bundles. It splits runtime UI/TCC/vaults (**Zone B1**, zero network), network download (**Zone B2**, `owo-fetch`, zero TCC), and cryptographic verification (**Zone B3**, offline SHA-256 + SLSA + notarization + zero-network entitlements lint) into separate OS trust boundaries.

### Who It Is For
- Apple Silicon developers using one or more products in The OwO Line who want one crisp, theme-synced control plane for shared themes, profiles, MCP permissions, hardware tuning, and verified add-ons — via CLI, as an `OwO Mux` webview session, or in any browser — without installing a second heavyweight desktop `.app` or turning `OwO Mux` into a bloated "everything app."

### What It Is NOT
- **Not a standalone SwiftUI `.app`:** Standalone `OwO Control.app` is retired in favor of `owo` + `owo ui <product>` distributed via `Formula/owo.rb`.
- **Not a resident background daemon or forced sibling-product monolith:** While `owo` (`Formula/owo.rb`) serves as the one lightweight shared runtime core (`depends_on "owo"` in Homebrew so `owo ui <product>`, `owo config`, `owo mcp`, and Micro-Approval Cards work out of the box), it never forces installs of sibling products (`OwO Mux`, `OwO Speak`, `OwO Macros`, `OwO Maker`, `OwO Print`, `OwO Harness`), daemons still run standalone if a user hand-edits `~/.config/owo/*.toml`, and `owo ui` starts on demand and exits cleanly when closed.
- **Not an Electron bundle or cloud web app:** Uses macOS's built-in `WKWebView` (inside `OwO Mux`) or the user's existing browser with `< 30 kB` self-hosted OFL fonts, strict CSP, and zero external network fetches.
- **Not an auto-mutator of external agent configs (`ADR-0004`):** Never silently edits `~/.claude.json`, `~/.codex`, `~/.gemini`, or Cursor config files. Ships `owo mcp print`, `owo mcp doctor`, and interactive-TTY / Micro-Approval-gated `owo mcp register --apply`.

---

## 2. Canonical Identity

| Surface | OwO Control (`owo` / `owo ui`) | Standalone `owo mcp` | `owo-hw-broker` | `owo-fetch` |
|---|---|---|---|---|
| **GitHub Repo** | `OwO-Workshop/owo-control` (future target) + `owo-spec/{schemas/v1,themes,ui-kit}/` | `OwO-Workshop/owo-control` (`crates/owo-mcp`) | `OwO-Workshop/owo-control` (`crates/owo-hw-broker`) | `OwO-Workshop/owo-control` (`crates/owo-fetch`) |
| **CLI / Binary** | `owo` (`ui`, `config`, `mcp`, `install`, `uninstall`, `doctor`) | `owo mcp` (standalone formula `owo-mcp`) | `owo-hw-broker` (`launchd` socket-activated) | `owo-fetch` (ephemeral internal helper) |
| **macOS App & Bundle ID** | CLI + on-demand `owo ui <surface>` WebView (zero `.app`) | CLI binary (`~2 MB` `arm64`) | LaunchAgent (`dev.constdecimalserrno.owo-hw-broker`) | App-Sandboxed helper (`dev.constdecimalserrno.owo-fetch`) |
| **Trust Zone** | Zone B1 (zero network) + Zone B3 (offline verifier) | Zone B1 (zero network) | Zone B1 (zero network) | Zone B2 (`network.client` ONLY, zero TCC) |
| **Config & Policy** | `~/.config/owo/owo.toml` + per-product `*.toml` overlays (`0700`/`0600`) | `~/.config/owo/mcp-policy.toml` (`0600`, human-only) | `~/.config/owo/hardware.toml` | Allowlisted TLS 1.3 or `--from-file .owo-pkg` |
| **Runtime & Sockets** | `owo-ui://` (`0600` `AF_UNIX` in Mux) or ephemeral `127.0.0.1` + `X-OwO-Token`; LaunchServices + `OwOComponent` probes | `~/Library/Application Support/owo/mcp/audit.jsonl` | `~/Library/Application Support/owo/hardware/broker.sock` (`0600`) | Ephemeral `0700` staging dir (atomic handoff to B3) |
| **Shared Libraries** | `owo-config-core` (`MIT OR Apache-2.0`), `owo-ipc`, `.owo-spec/{ui-kit,themes}/` | `owo-config-core`, `owo-ipc` | `owo-ipc`, USB CDC COBS+CRC16 Wire v1, IOKit Vial HID | Pinned SHA-256 + TLS 1.3 only |
| **Distribution** | Homebrew Formula `Formula/owo.rb` (`aarch64-apple-darwin`) | Homebrew Formula `owo-mcp` (`~2 MB`) | Bundled with `Formula/owo.rb` / `owo-mcp` | Bundled with signed `Formula/owo.rb` |
| **License** | Apache-2.0 (CLI/daemons) · `MIT OR Apache-2.0` (`owo-config-core`) | Apache-2.0 | Apache-2.0 | Apache-2.0 |

---

## 3. Architecture & Key Components

### 3-Zone Filesystem & Configuration Split

1. **Zone 1 - Declarative Non-Secret Config (`~/.config/owo/`, dir `0700`, files `0600`):**
   - `owo.toml` (shared hub: `[theme]` with canonical 9-preset enum from `themes/themes.json`, `[agents.*]`, `[hotkeys]`, `[security]`, `[profiles.*]`).
   - Optional per-product overlays (`mux.toml`, `speak.toml`, `hardware.toml`, `macros.toml`, `print.toml`, `maker.toml`, `harness.toml`) validated against canonical JSON Schema Draft 2020-12 files in `owo-spec/schemas/v1/*.schema.json`. Single-product installations have zero dead config sections.
   - `mcp-policy.toml` (fail-closed, human-editable only, immutable via MCP).
   - Zero secrets, zero PII, zero personal dictation dictionaries or snippets.
2. **Zone 2 - Runtime State & AEAD Vaults (`~/Library/Application Support/owo/`, dir `0700`, files `0600`):**
   - Per-product runtime directories (`mux/`, `speak/`, `hardware/`, `macros/`, `print/`, `maker/`, `mcp/`): `AF_UNIX` control sockets, `sessions.json`, MCP audit logs, and `.owoe` authenticated-encrypted vaults (`AES-256-GCM` ARMv8 hardware crypto + macOS Keychain / Secure Enclave `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).
   - Ephemeral OpenSSH `ControlMaster` sockets live strictly in per-user `$DARWIN_USER_TEMP_DIR/owo-ssh/` (`0700`), never world-writable `/tmp`.
3. **Zone 3 - Harness Workspace (`$OWO_HOME`, default `~/.owo`, Trust Zone A):**
   - Pull-only workflow rules, guides, and skills (including `/owo` in `skills/owo/SKILL.md`). Signed Zone B apps never auto-execute Zone A scripts.

### `owo-config-core` & `< 5 ms` Hot-Reload Engine
- **Single parser, zero re-parse drift:** Replaces fragmented config parsing across products with one pure-Rust library (`MIT OR Apache-2.0`), exposed to Swift surfaces via static C FFI (`libowo_config.a`) and to Bash/Python scripts via `owo config export-env`.
- **Event-driven watcher:** Directory-FD `kqueue` opened with `O_EVTONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` on a dedicated `QOS_CLASS_UTILITY` Efficiency-core thread. `2 ms` trailing debounce plus `(ino, mtime, blake3)` echo suppression delivers **`2.5-4 ms`** end-to-end reload at **`0%` idle CPU**.
- **Atomic writes & fail-closed rollback:** Writes acquire an advisory `flock` lockfile, edit via comment-preserving `toml_edit`, write to a `0600` `mkstemp` file in the same directory, call `fsync`, and atomically swap via `rename(2)`. Any syntax or schema violation retains the Last-Known-Good `Arc<EffectiveConfig>` and emits a non-fatal diagnostic banner without dropping live PTYs or recordings.

### On-Demand Local WebView Server (`owo ui <surface>`)
- **Single design system & theme source:** Embeds `.owo-spec/tokens/tokens.css`, `.owo-spec/themes/themes.css`, `.owo-spec/ui-kit/owo-ui.css`, `.owo-spec/ui-kit/owo-ui.js`, and `.owo-spec/ui-kit/fonts/` (`< 30 kB` OFL-1.1 fonts). Changing `[theme].preset` updates `document.documentElement.dataset.owoTheme` instantaneously across every open WebView, `OwO Mux`, and `OwO Speak`'s Metal pill.
- **Dual zero-lock-in transport:**
  1. **`OwO Mux` webview session:** While `OwO Mux` is running (including Mux's own `Cmd+,` and quiet `+` Add-ons), `owo ui` serves over a `0600` `AF_UNIX` socket mounted into `OwO Mux`'s `WKURLSchemeHandler` under **`owo-ui://`** — **0 TCP ports** opened on the host.
  2. **Standalone browser fallback:** Outside `OwO Mux`, `owo ui` binds an ephemeral `127.0.0.1:0` loopback socket guarded by `ui_guard.rs` (`Origin`/`Host` loopback allowlist, per-session 32-hex `X-OwO-Token`, `64 KiB` body / `64` JSON depth caps) and auto-exits cleanly on tab close or idle timeout.
- **Hardware Configurator (`owo ui hardware`) & OwO Macros (`owo ui macros`):** `owo ui hardware` serves the hardware configuration bundle built in `owo-hardware` (OwO Terminal AMOLED/RGB/Foley, OwO Pad 4-layer Vial keymaps, WebGL 3D Digital Twin `.glb` exported via `owo-maker` / **Blender 5.2.1 LTS**, backed by `owo-hw-broker` `IOKit` USB CDC Port 2 `VID 0x303A` + `IOKit` Vial HID `0xFF60/0x61`, zero Chrome WebSerial permission popups; inside `OwO Mux` `WKWebView` reaches the Pad through `owo-hw-broker` Vial HID, while `owo-hardware/host/web/` remains a public demo and non-Mac recovery fallback — "OwO Studio" is retired as a separate product). `owo ui macros` (and `owo ui macros/setup`) serves the standalone [**OwO Macros**](owo-macros.md) configuration, keypad profiles (`owo-pad`, `wooting-uwu`, `custom`), `F13` Hop / `F16`–`F18` macro actions, and Accessibility/Automation permission status with the OwO Macros logo.

### Standalone Modular MCP Router (`owo mcp`) & 100% Agent-User Action Parity (`CHARTER.md` Pillar 5)
- **Mandatory per-product MCP + zero GUI-only capabilities:** Every OwO product exposes its own local `0600` `AF_UNIX` **Service RPC v1** MCP surface (`owo_control_*` / `owo_config_*`, `owo_mux_*`, `owo_speak_*`, `owo_hardware_*`, `owo_macros_*`, `owo_print_*`, `owo_maker_*`, `owo_harness_*`), invokable both standalone and via `owo mcp` / `owo mcp --service <product>`. Anything a human user can do in any OwO product routes through the exact same core command layer and is invokable by an agent via MCP.
- **Dual granularity, 3 Persona Suite profiles & live updates:** Run unified `owo mcp` (all installed & policy-allowed services), tightly scoped `owo mcp --service control|config|mux|speak|hardware|macros|print|maker|harness`, or the 3 canonical **Persona Suite profiles**: `owo mcp --profile dev` (`owo-control`, `owo-harness`, `owo-mux`, `owo-speak`, `owo-macros`), `owo mcp --profile maker` (`owo-maker`, `owo-print`, paired alongside official Figma MCP), and `owo mcp --profile hardware` (`owo-hardware-terminal`, `owo-hardware-pad`). Every wire tool uses strict underscore naming (`owo_<service>_<action>`), and `kqueue` + IOKit hotplug listeners emit `notifications/tools/list_changed` immediately when apps start/stop or hardware plugs/unplugs.
- **Fail-closed trust-boundary pairing:** Everyday/non-destructive actions execute directly per `~/.config/owo/mcp-policy.toml`. Privileged or trust-boundary mutations remain **100% agent-invokable**, resolving to **`prompt-user`** — staging the exact diff/action into a 1-click human **Micro-Approval Card** (`owo ui` / `OwO Mux` `WKWebView`) or macOS Touch ID confirmation so prompt-injected agents never silently cross trust boundaries:

| Service | Wire Prefix | Default Tier | IPC Verification | `prompt-user` Trust-Boundary Gate (Never Silently Auto-Applied) |
|---|---|---|---|---|
| **OwO Control & Config** | `owo_control_*`, `owo_config_*` | `read-only` (writes `prompt-user`) | `AF_UNIX 0600` + `owo-config-core` | Every `~/.config/owo/*.toml` write, `mcp-policy.toml` proposal, and `owo install` / `uninstall` stages a 1-click Micro-Approval Card |
| **OwO Mux** | `owo_mux_*` | `read-only` (or `allow` for non-PTY callers) | `AF_UNIX 0600` + `getpeereid()` + `LOCAL_PEERTOKEN` + `LOCAL_PEERPID` | Enabling `allow_orchestrate` and cross-pane `send_keys` / `read_terminal` / `orchestrate` from PTY descendants require human confirmation |
| **OwO Speak** | `owo_speak_*` | **`off`** (opt-in `prompt-user`) | Touch ID / Micro-Approval Card + PID-scoped RAM lease | Unlocking encrypted `.owoe` transcripts/vaults requires Touch ID / Micro-Approval (`16 KiB` cap, `10-min` TTL); raw audio & vault keys never exported |
| **OwO Hardware** | `owo_hardware_*` | `allow` (everyday controls direct) | `launchd` socket + `getpeereid()` + `LOCAL_PEERTOKEN` | `system.factory_wipe`, `espflash`, and Vial EEPROM keymap writes are agent-invokable via `prompt-user` Micro-Approval Cards |
| **OwO Macros** | `owo_macros_*` | `read-only` (writes/exec `prompt-user`) | `AF_UNIX 0600` + `getpeereid()` + `LOCAL_PEERTOKEN` | Every `~/.config/owo/macros.toml` mutation (actions, keypad profile, hop hotkey) and macro execution stages a 1-click Micro-Approval Card |
| **OwO Maker** | `owo_maker_*` | `read-only` (writes `prompt-user`) | `AF_UNIX 0600` + `getpeereid()` + `LOCAL_PEERTOKEN` | Zero cloud uploads (`ADR-0014`); overwriting baseline CAD/ECAD sources or `~/.config/owo/maker.toml` stages a 1-click Micro-Approval Card |
| **OwO Print** | `owo_print_*` | `prompt-user` (read/slice direct) | `AF_UNIX 0600` + `getpeereid()` + `LOCAL_PEERTOKEN` | All physical printer & plate-gate actions (`start_print`, `set_temps`, `stop_print`, `send_gcode`, etc.) always stage a 1-click Micro-Approval Card with live bed camera frame |
| **OwO Harness & Monitor** | `owo_harness_*` | `read-only` (actions `prompt-user`) | `AF_UNIX 0600` / local Zone A read | Zone A mutations/script invocations stage an explicit human Micro-Approval Card (never silently auto-executed from Zone B) |

### 3-Zone Installer, LaunchServices Discovery & Tier-2 Crypto-Shred
- **Zero fragile `installed.json`:** Component discovery uses macOS **LaunchServices** + code-signed `Info.plist` `OwOComponent` dictionaries (declaring product ID, schema version, socket path, and capabilities) + live `lstat()` / `getpeereid()` socket probes.
- **3-Zone install pipeline:**
  1. **Zone B1 (`owo` / `owo ui`):** Zero network entitlements. User clicks *Install* / *Update* in a Micro-Approval Card or runs `owo install`.
  2. **Zone B2 (`owo-fetch`):** App-Sandboxed, one-shot helper holding `com.apple.security.network.client` **only** (zero Microphone, zero Accessibility, zero Keychain, zero home-dir reads). Fetches from allowlisted TLS 1.3 origins or reads a local air-gapped `--from-file <bundle>.owo-pkg`.
  3. **Zone B3 (Offline Verifier):** Zero-network fail-closed gate verifying **pinned SHA-256**, **SLSA Sigstore `.sigstore.json`** provenance, **Developer ID Team ID**, **dual-stapled Apple notarization**, and **zero-network entitlements lint** before committing via atomic `rename(2)` into `/Applications` or `~/.local/bin`.
- **2-Tier Clean Uninstall:**
  - **Tier 1 (Standard):** Removes `.app` bundle / binary and `launchd` plists; preserves `~/.config/owo/` and encrypted `.owoe` vaults for clean reinstalls.
  - **Tier 2 (`owo uninstall <product> --purge-data` / `brew uninstall --zap`):**
    1. **Crypto-shreds the macOS Keychain key FIRST** (`SecItemDelete`), immediately rendering all APFS snapshots and SSD wear-level blocks of `.owoe` vaults cryptographically unrecoverable.
    2. Deletes `~/Library/Application Support/owo/<component>/` and optional per-product overlay TOML.
    3. Resets component TCC grants via `tccutil reset All <bundle-id>`.

---

## 3a. `owo ui` Launcher Contract (Normative)

The OwO Line is **headless**: `OwO Mux.app` is the one app window (keeping its standard macOS app menu bar), `OwO Speak`'s dictation pill is the one runtime overlay (never settings), and no product ships a native settings window or a menu-bar status item/menu. Every product's settings, inspector, and approval UI opens through this one trusted path. Product docs link here instead of restating it.

### Three Surfaces for Product Settings & Shared Visual Identity
- **Three equal surfaces:** All product settings and configuration across The OwO Line can be done through three surfaces backed by the same core command layer and `owo-config-core` (`~/.config/owo/*.toml`):
  1. **MCP** (`owo_<service>_*` via standalone `<product> mcp` or unified `owo mcp --service <product>`, Pillar 5 100% Agent-User Action Parity),
  2. **Standalone WebView** (`owo ui <surface>[/<path>]` in a hardened ephemeral `127.0.0.1` + 32-hex `X-OwO-Token` browser tab outside `OwO Mux` or with `--browser`),
  3. **Mux Session** (`owo ui <surface>[/<path>]` opened as a first-class `OwO Mux` [webview session](#mux-webview-sessions) over `owo-ui://` `0600` `AF_UNIX`, 0 TCP ports — including via click-through from a `--surface`-targeted [External App Session](owo-mux.md#generic-session-kinds-3-kinds)).
- **Shared visual identity + per-product logo:** Every product surface (both standalone WebView and `OwO Mux` session) shares The OwO Line's visual identity (`.owo-spec/tokens/`, `.owo-spec/themes/` 9 presets, `.owo-spec/ui-kit/`), while displaying **its own product logo** in the surface header and Mux session chrome so products remain unmistakable at a glance.

### Launcher Contract
- **Command:** `owo ui <surface>[/<path>] [--detach] [--json] [--browser] [--no-open] [--idle-timeout-secs <n>]` is the only way any OwO product opens its settings, inspector, or approval UI (`owo ui serve-socket` is the internal `owo-ui://` backend Mux talks to, not a launcher).
- **Routing:** If `OwO Mux` is running, the surface opens as a [Mux webview session](#mux-webview-sessions) over `owo-ui://` (`0600` `AF_UNIX`, 0 TCP ports). Otherwise (or with `--browser`) it opens a hardened loopback browser tab: `127.0.0.1` + 32-hex `X-OwO-Token`, guarded by `owo-control`'s `crates/owo-cli/src/ui_guard.rs` (`Origin`/`Host` loopback allowlist, `64 KiB` body / `64` JSON depth caps, auto-exit on tab close or idle). `--no-open` prints the URL instead of launching a browser.
- **`--detach`:** Returns as soon as the surface is open instead of blocking for the browser-tab server's lifetime. Daemons always pass `--detach`.
- **`--json`:** Prints one object `{"opened_in": "mux" | "browser" | "none", "url"?: "<loopback url>"}`; `"none"` means `--no-open` (nothing launched); `url` is present for `"browser"` and `"none"`.
- **One transport owner:** Only `owo-control` serves product UI (`owo-ui://` into Mux, loopback in a browser). Product-private UI transports are forbidden ([`policies/security.md` §9](../policies/security.md#9-web-on-demand-local-webview-owo-ui--artifact-hardening)).

### Canonical Surfaces
- **Surfaces:** `config` (shared `owo.toml`, themes, profiles, MCP policy view), `mux`, `speak`, `hardware` (Terminal & Pad configurator), `macros` (OwO Macros hotkeys, keypad profiles, actions, permissions), `maker` (OwO Maker local CAD/ECAD/Blender/DFM), `harness`, `install` (add-ons, updates, `.owo-pkg` import), `approve` (Micro-Approval Cards, incl. `mcp-policy.toml` proposals), `print`. There are no others (`owo ui control` / `owo ui mcp` are `config` / `approve`); unknown surfaces fail closed.
- **Deep links:** `<surface>/<path>` opens a sub-page of that surface, e.g. `owo ui macros/setup` or `owo ui hardware/setup`. Paths are relative and validated like `OwOUI.call` endpoints (no `..`, no control characters).

### Permission Request Contract
- **Daemon raises TCC:** macOS TCC prompts (Accessibility, Microphone, System Audio, Automation) are raised only by the daemon that needs the grant, never by `owo-control`, the page, or `OwO Mux`.
- **Page asks via RPC proxy:** Pages call `owo-control`'s product RPC proxy `/api/svc/<service>/<tool>`, which forwards into that daemon's `0600` `AF_UNIX` Service RPC v1 under the same token, guard, and `mcp-policy.toml` rules as any other call.
- **Three tools per daemon:** Every daemon that needs a grant exposes a **status** tool (per-permission state), a **request** tool (raises the TCC prompt in-process), and an **open-settings** tool (opens the matching System Settings pane).

### Headless Daemon Lifecycle
- **Relaunch opens settings:** On first run, and whenever the user relaunches an already-running headless daemon (`OwO Macros`, `OwO Speak`; e.g. opening the app again from Finder or Spotlight), the daemon opens its settings with `owo ui <surface> --detach` (`macros` / `macros/setup` or `speak`). Login-item autostart opens nothing.
- **`owo` absent:** The daemon posts a macOS notification with the install command `brew install OwO-Workshop/owo/owo`. No fallback window, UI, or transport.

### Mux Webview Sessions
- **Sessions, not overlays:** Inside `OwO Mux`, each opened surface is a **webview session**: a sidebar session like any other (folders, title, Buddy), several open at once, persisted in `sessions.json`.
- **Never takes over:** Opening a surface creates the webview session for that `<surface>[/<path>]`, or focuses it if it already exists. A surface is never rendered as a Center Stage override on top of another session.
- **`Cmd+,` is Mux-only:** `Cmd+,` inside `OwO Mux` opens `owo ui mux` as a webview session. It is not a line-wide shortcut (other products are headless).

---

## 4. Apple Silicon M-Series Performance Design

Per [`policies/apple-silicon-performance.md`](../policies/apple-silicon-performance.md):

- **Native `aarch64-apple-darwin` Only:** Pure Rust (`-C target-cpu=apple-m1`, LTO, `panic = "abort"`, `--locked`). Zero Intel slices, zero separate SwiftUI desktop `.app` bloat, zero Electron/Chromium bundle, zero Node.js runtime overhead on macOS.
- **`0%` Idle Footprint:** `owo ui <surface>` spawns on demand and exits cleanly when the WebView tab closes; `owo-hw-broker` is `launchd` socket-activated (`0%` CPU / `0 MB` RAM when desk hardware is unplugged).
- **`< 5 ms` Live Reload at `0%` Idle CPU:** `kqueue` dir-FD watching on `QOS_CLASS_UTILITY` Efficiency cores avoids polling completely (`2.5-4 ms` reload latency).
- **`~2 MB` / `< 5 ms` MCP Router:** `owo mcp` starts in `< 5 ms` with `~2 MB` RSS (vs `60-90 MB` RSS per agent for Node `@owo-workshop/mcp`).

---

## 5. Security-to-a-Fault Threat Model & Invariants

Per [`CHARTER.md`](../CHARTER.md) Pillar 2 and [`policies/security.md`](../policies/security.md):

| Surface | Threat | Enforced Invariant |
|---|---|---|
| **Local WebView Transports (`owo ui`)** | Cross-origin CSRF, DNS rebinding, rogue local process talking to `owo ui`, or XSS/CDN exfiltration | Inside `OwO Mux`: `owo-ui://` over `0600` `AF_UNIX` (`getpeereid()` + `LOCAL_PEERTOKEN`) opens **0 TCP ports**. In browser fallback: `127.0.0.1` + `ui_guard.rs` (`Origin`/`Host` loopback allowlist, 32-hex `X-OwO-Token`, `64 KiB` body / `64` depth caps, auto-exit on close). Strict CSP (`connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`), zero external URLs, zero `eval`/`innerHTML`. |
| **3-Zone Privilege Separation (B1/B2/B3)** | A single bug combining TCC/vault access with network exfiltration | Zone B1 runtime binaries hold zero network entitlements (CI-linted); Zone B2 `owo-fetch` holds `network.client` only with zero TCC/Keychain/user-file access; Zone B3 verifies SHA-256 + SLSA + Dev ID + notarization + zero-net entitlements offline before atomic `rename(2)`. |
| **`mcp-policy.toml` & Peer Auth** | Compromised agent escalating MCP permissions or driving sibling Mux PTYs | `mcp-policy.toml` (`0600`) fails closed to `off` on any syntax/permission error and never allows silent policy mutations (agent proposals stage a human `prompt-user` Micro-Approval Card). `owo-ipc` verifies `getpeereid()` UID, `LOCAL_PEERTOKEN` code signature, and `LOCAL_PEERPID` PTY-ancestry on every `AF_UNIX` connection. |
| **Hardware Safety via `owo-hw-broker`** | Concurrent serial corruption or malicious agent bricking/wiping hardware | Exclusive Port 2 (`VID 0x303A`) ownership eliminates `/dev/cu.usbmodem*` lock collisions; everyday `owo_hardware_*` commands run directly while `system.factory_wipe`, `espflash`, and Vial EEPROM keymap writes always resolve to `prompt-user` Micro-Approval Cards (never silently auto-applied). |
| **Component Discovery** | Spoofed unsigned app impersonating an OwO component | Discovery inspects LaunchServices + code-signed `Info.plist` `OwOComponent` dicts (`SecStaticCodeCheckValidity` against Developer ID Team ID) plus `lstat()` non-symlink `0600` sockets. |
| **APFS Snapshot Data Persistence** | Deleted encrypted vaults recovered from local APFS snapshots or SSD blocks | Tier-2 `--purge-data` invokes `SecItemDelete` on the `WhenUnlockedThisDeviceOnly` Keychain key **before** unlinking `.owoe` files and resetting TCC. |

---

## 6. Interfaces & Integration Points

- **With OwO Spec:** Syncs `.owo-spec/` (including `schemas/v1/*.schema.json`, `tokens/`, `themes/`, and `ui-kit/`) via `scripts/sync-spec.sh` with zero-drift CI.
- **With OwO Mux:** Opens `owo ui <surface>` as [Mux webview sessions](#mux-webview-sessions) over `owo-ui://` (`0600` `AF_UNIX`, 0 TCP ports) on Mux's `Cmd+,`, quiet `+` Add-ons handoff, or CLI invocation; serves `owo_mux_*` over `owo mcp` with `LOCAL_PEERPID` PTY-ancestry protection.
- **With OwO Speak:** Serves `owo ui speak` (opened by the headless daemon per the [lifecycle](#headless-daemon-lifecycle)) for non-secret `~/.config/owo/speak.toml` (`public_glossary`, ASR/cleanup/pill/meetings), Touch ID / Micro-Approval MCP policy, and Zone B2/B3 model downloads or air-gap `.owo-pkg` imports without ever reading plaintext personal vaults.
- **With OwO Hardware (`owo-hardware-terminal`, `owo-hardware-pad`):** Serves `owo ui hardware` (hardware configurator bundle built in `owo-hardware`) backed by `owo-hw-broker` (IOKit Serial + Vial HID + OwO Pad 4-layer keymaps + 3D Digital Twin) and `owo mcp` (`owo_hardware_*` / `--profile hardware`).
- **With OwO Maker (`OwO-Workshop/owo-maker`) & OwO Print (`OwO-Workshop/owo-print`):** Serves `owo ui maker` and `owo ui print`, and routes `owo_maker_*` + `owo_print_*` via `owo mcp --profile maker` alongside official Figma MCP.
- **With OwO Macros (`OwO-Workshop/owo-macros`):** Serves `owo ui macros` (and `owo ui macros/setup`, opened by the headless daemon per the [lifecycle](#headless-daemon-lifecycle)) for `~/.config/owo/macros.toml` keypad profiles, `F13` Hop / `F16`–`F18` macro actions, Accessibility/Automation permissions, and `owo mcp --service macros` (`owo_macros_*`).
- **With OwO Harness & OwO Monitor:** Edits `~/.config/owo/harness.toml` via `owo ui harness`, exports shell env via `owo config export-env`, powers the `/owo` OwO Helper agent skill (`skills/owo/SKILL.md`), and exposes strictly read-only `owo_harness_*` inspection over `owo mcp`.

---

## 7. Non-Goals & Open Architecture Decisions

### Non-Goals
- Shipping a separate standalone SwiftUI `OwO Control.app` GUI (retired in favor of `owo` + `owo ui <surface>` via `Formula/owo.rb`).
- Requiring `owo` to run as a resident background daemon or forcing installs of sibling OwO products (daemons still run standalone if a user hand-edits `~/.config/owo/*.toml`, while `depends_on "owo"` provides the lightweight on-demand CLI/UI/MCP runtime core).
- Absorbing terminal multiplexing, ticket triage, ASR inference, or agent execution (those belong strictly to `OwO Mux` and `OwO Speak`).
- Auto-editing third-party agent config files (`~/.claude.json`, Cursor, Codex, Antigravity) without explicit interactive TTY or Micro-Approval Card confirmation.
- Supporting Intel (`x86_64`), Linux, or Windows native GUI builds.

### Open Architecture Decisions
1. **Shared `owo-config-core` Crate Hosting:** Keep canonical JSON Schemas in `owo-spec/schemas/v1/` and decide whether `owo-config-core` lives in `OwO-Workshop/owo-control` (workspace crate) or a dedicated crate path inside `owo-spec/crates/owo-config/` once `OwO-Workshop/owo-control` is initialized.
2. **`owo-hw-broker` Cross-Platform Note:** On Apple Silicon macOS (`aarch64-apple-darwin`), `owo-hw-broker` + `owo mcp` completely replaces Node `@owo-workshop/mcp`; evaluate whether `@owo-workshop/mcp` stays maintained strictly as a fallback for non-Mac hosts or is archived once `owo-hw-broker` reaches v1.0.
3. **`.owo-pkg` Air-Gap Bundle Manifest Format:** Lock exact CBOR/JSON manifest fields (artifact digests, `.sigstore.json` bundle embedding, target `OwOComponent` metadata) before cutting the first `owo-control` release.
