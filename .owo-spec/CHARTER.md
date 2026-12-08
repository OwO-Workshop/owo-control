# The OwO Line - Master Charter

This charter is the single enforceable specification for every repository under [`OwO-Workshop`](https://github.com/OwO-Workshop) (**The OwO Line**). All product definitions, system design documents ([`products/`](products/README.md)), canonical JSON config schemas ([`schemas/v1/`](schemas/v1/)), security, release/versioning, and Apple Silicon policies ([`policies/`](policies/)), design tokens ([`tokens/`](tokens/)), shared themes ([`themes/`](themes/)), zero-network local WebView UI kit ([`ui-kit/`](ui-kit/)), and governance templates ([`templates/`](templates/)) live here in `OwO-Workshop/owo-spec` as the master guiding principles. Product repos inherit these files into `.owo-spec/` via `scripts/sync-spec.sh` and verify zero drift in CI, while we dogfood `OwO-Workshop/owo-harness` to build every repository.

If a local repo doc or convenience shortcut conflicts with this charter, this charter wins.

---

## 1. The Six Non-Negotiable Pillars

### Pillar 1 - Free & Open Source Forever
- **Zero telemetry, zero analytics, zero phone-home.** No crash reporters, usage pings, update nagware, license checks, or silent background requests.
- **Zero SaaS or account walls.** Every tool runs locally on your machine with no login, cloud backend, or paid tier.
- **Clean-room open licensing & 100% FOSS hardware toolchain (`ADR-0014`):** OSI-approved software licenses (`Apache-2.0` or `MIT`; `MIT OR Apache-2.0` for shared `owo-config-core`), `CERN-OHL-P-2.0` for open hardware designs, self-hosted `OFL-1.1` webfonts, and explicit GPLv2 source notices for any distributed QMK/Vial `.uf2` firmware. Zero proprietary blobs, fonts, or sprites - and **zero proprietary cloud-tethered CAD/ECAD** (no Autodesk Fusion 360, EAGLE, or cloud URNs): all enclosures, PCBs, 3D assemblies, and CNC drawings use 100% local FOSS Apple Silicon tooling (`build123d` + `KiCad 10` `kicad-cli` + `Blender 5.2.1 LTS`, plus optional `FreeCAD 1.1.4`).
- **No CLA (Inbound = Outbound).** Contributors keep their copyright and license patches under the repository's existing open license (optional DCO `Signed-off-by` supported). Unilateral closed-source relicensing is off the table.
- **Zero vendor or agent lock-in.** Every tool works with any CLI or MCP coding agent - Claude Code, Codex, Antigravity, OpenCode, Goose, Aider, or plain shell scripts. Agent-specific hooks stay optional adapters, never hard requirements.

### Pillar 2 - Security-Focused to a Fault (Fail Closed)
Every default fails closed. Convenience never overrides isolation or input validation.
- **Zero-Network OwO Core & 3-Zone Installer Privilege Separation (Zones B1 / B2 / B3):** Across the entire OwO Line, NO Zone B1 runtime binary, daemon, XPC service, web UI, or hardware firmware may initiate or accept internet network connections (zero telemetry, zero update checks, zero cloud APIs, zero external CDN fetches). The **sole exceptions** are (1) user-launched coding agents, shells, or SSH sessions running *inside* an `OwO Mux` PTY, (2) isolated, explicitly user-invoked one-shot Zone B2 fetchers (`owo-fetch`) that hold `network.client` **only** (zero TCC, zero Keychain, zero home-dir reads), hand off to a zero-network Zone B3 offline verifier (SHA-256 + SLSA Sigstore `.sigstore.json` + Developer ID + dual-stapled notarization + zero-network entitlements lint), and support full air-gap `--from-file .owo-pkg` local import, and (3) the **strictly scoped LAN-only local-hardware peripheral boundary** in `OwO Print` (`OwO-Workshop/owo-print`), which permits TLS connections **exclusively** to user-pinned RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) or IPv4 link-local (`169.254/16`, excluding cloud metadata endpoints `169.254.169.254` IMDS and `169.254.170.2` AWS ECS task metadata) LAN 3D printer IPs (`MQTT :8883`, `FTPS :990`, local camera stream) — **zero internet, zero Bambu Cloud, and public IPs / cloud metadata endpoints / DNS hostnames rejected fail-closed**. Sandboxed core processes enforce zero network entitlements (`app-sandbox = true`, no `network.client` / `network.server`), and builds are audited against accidental HTTP/network dependencies.
- **3-Zone Config/Vault Layout & Encrypted `.owoe` Storage at Rest:** Non-secret declarative config lives in `~/.config/owo/{owo,mux,speak,hardware,macros,print,maker,harness,mcp-policy}.toml` (`0700`/`0600`, validated against `schemas/v1/*.schema.json`). Sensitive user data persisted on disk (`OwO Speak` transcripts, personal `dictionary.owoe`, `snippets.owoe`, and any opt-in retained audio) MUST live in `~/Library/Application Support/owo/` encrypted at rest using the versioned **`.owoe`** authenticated envelope (`AES-256-GCM` ARMv8 hardware crypto with unique per-record CSPRNG nonces and AAD). Keys and local peripheral credentials (including `OwO Print` Bambu LAN Access Codes) live exclusively in the macOS Keychain / Secure Enclave (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, zero iCloud sync, zero plaintext keys on disk), sensitive RAM buffers are zeroized on drop, Tier-2 uninstall (`--purge-data`) calls `SecItemDelete` on the Keychain key **first**, and cross-product access flows strictly over opt-in `getpeereid()`/`LOCAL_PEERTOKEN`-authenticated `0600` Unix sockets. OpenSSH `ControlPath` sockets live strictly in per-user `$DARWIN_USER_TEMP_DIR/owo-ssh/` (`0700`), never world-writable `/tmp`.
- **Strict permissions, local-only IPC, Unified Local-WebView UI & Anti-Everything-App Guardrail:** `0700` on config, state, cache, and socket directories; `0600` on sockets, caches, and state files. Local daemons bind strictly to Unix domain sockets (`getpeereid()`, `LOCAL_PEERTOKEN`, and `LOCAL_PEERPID` PTY-ancestry verification) or `127.0.0.1` - never `0.0.0.0`. The OwO Line enforces a **Unified Local-WebView UI Architecture**:
  - **Headless Line, 1 App Window:** `OwO Mux.app` (Agent Cockpit + `WKWebView` webview sessions over `owo-ui://` -> `0600` `AF_UNIX`, **0 TCP ports**) is the one app window and keeps its standard macOS app menu bar. Every other product is a headless daemon or CLI: zero native settings windows, zero menu-bar status items/menus. `OwO Speak`'s floating `Fn` 120 Hz Metal dictation pill is the one runtime overlay (never settings).
  - **Every Product's Config / Inspector / Approval UI = On-Demand Local WebView:** Styled by `.owo-spec/ui-kit/` + `.owo-spec/themes/` (9 shared presets, default `owo_brass`, `< 30 kB` self-hosted OFL fonts, zero external URLs), opened only via **`owo ui <surface>[/<path>]`** or the **`/owo`** OwO Helper agent skill (`skills/owo/SKILL.md`): a webview session in `OwO Mux` when it is running, else a hardened loopback browser tab (ephemeral `127.0.0.1` + 32-hex `X-OwO-Token` + `ui_guard.rs`, auto-exits on close, zero lock-in). Product-private UI transports are forbidden. Normative contract: [`products/owo-control.md` §3a](products/owo-control.md#3a-owo-ui-launcher-contract-normative). Standalone SwiftUI `OwO Control.app` is retired; `OwO Control` ships as `owo` CLI + `owo ui` + `owo mcp` + `owo-fetch` + `owo-hw-broker` via `Formula/owo.rb`, keeping `OwO Mux` strictly an Agent Cockpit.
- **Zero injection & strict validation:** Never pass untrusted input to `eval`, `sh -c`, or shell interpolation. Validate and bound every untrusted input (IPC frames, CLI args, env vars, config files, serial/USB/HID packets, URLs, paths). Reject path traversal (`..`) and symlink escapes.
- **Safe atomic writes:** Write via `mktemp` (`0600`/`0700`) inside an owned directory on the same filesystem, then rename atomically. Never use predictable `/tmp` paths.
- **Explicit secrets hygiene:** Allowlist environment variables passed to child processes and MCP servers. Never log, persist, or forward tokens, API keys, or unrelated env vars across IPC, statuslines, or crash output.
- **Memory & error safety:** Handle every error with context. Zero `.unwrap()` or `.expect()` on untrusted input in Rust (`RULE-025`), zero force unwraps in Swift, strict TypeScript + schema validation, and zero bare `except:` in Python.
- **Supply-chain, web & privacy gates:** Lockfiles committed, CodeQL + dependency audits in CI, strict Content-Security-Policy with zero third-party runtime fetches on static web fallback surfaces (`owo-hardware` `host/web/`), and `ADR-0002` zero personal/machine leaks (strictly `constdecimalserrno` / `OwO-Workshop` public identity).

See [policies/security.md](policies/security.md) for the concrete checklist and CI gate rules, and [policies/release-and-versioning.md](policies/release-and-versioning.md) for SemVer tags, `SHA256SUMS.txt`, keyless SLSA Sigstore build provenance, and CI self-verification gates.

### Pillar 3 - Apple Silicon M-Series Macs Only (`aarch64-apple-darwin`) + Max Performance
We trade broad OS portability for native speed, battery life, and zero abstraction tax.
- **Host platform:** Apple Silicon M-series Macs (`M1`, `M2`, `M3`, `M4+`) running macOS (`aarch64-apple-darwin`) only. Intel (`x86_64`), universal fat binaries, and Linux/Windows host shims are explicitly out of scope for now.
- **Hardware-native execution:** Build directly on Metal / GPUI rendering, Apple Unified Memory zero-copy paths, CoreML / Apple Neural Engine (ANE) for local inference, and native IOKit / Mach / `IOReport` / AppleSMC telemetry.
- **Benchmark-gated low-level optimization:** Safe idiomatic Rust comes first. `aarch64` NEON, AMX/Accelerate, or inline assembly (`core::arch::asm!`) is encouraged where hot paths benefit - strictly gated on a committed microbenchmark proving a clear speedup plus a safe Rust reference implementation and equivalence tests.

See [policies/apple-silicon-performance.md](policies/apple-silicon-performance.md) for compiler flags, frame budgets, and the assembly/SIMD gate.

### Pillar 4 - Dogfooding via `OwO Harness`
We build every repository in The OwO Line using [`OwO-Workshop/owo-harness`](https://github.com/OwO-Workshop/owo-harness) (Layer 0):
- Test-first development (TDD) on every behavioral change and bug fix.
- Clean-slate discipline: triage, work, or close open issues and PRs before piling on new work.
- One agent per git worktree, ticket-driven branches, automated review, and evidence-backed completion reports.
- Whenever a workflow rule or tool hurts while building `owo-mux`, `owo-hardware`, `owo-macros`, or `owo-spec`, fix it in `owo-harness` first.

### Pillar 5 - Mandatory Per-Product MCP & 100% Agent-User Action Parity
Every product in The OwO Line is agent-first by construction — **anything a human user can do, an agent can do via MCP**:
- **Mandatory per-product MCP surface:** Every OwO product MUST expose its own local MCP surface over `0600` `AF_UNIX` **Service RPC v1**, invokable both standalone (`<product> mcp` / `owo mcp --service <product>`) and through the unified router (`owo mcp` / `owo mcp --profile {dev,maker,hardware}`) using canonical underscore wire names (`owo_<service>_<action>`: `owo_control_*` / `owo_config_*`, `owo_mux_*`, `owo_speak_*`, `owo_hardware_*`, `owo_macros_*`, `owo_print_*`, `owo_maker_*`, `owo_harness_*`).
- **100% Agent-User Action Parity (zero GUI-only capabilities):** Every user-facing capability — config edits, theme/layout/view switches, session/folder management, hardware/keypad/macro configuration, local 3D printer slicing/inspection/control, transcript search, and modular package installs — MUST route through the exact same core command layer and be invokable by an agent via MCP.
- **Fail-closed trust-boundary pairing (`prompt-user` Micro-Approval Cards):** Everyday, non-destructive actions execute directly via MCP according to `~/.config/owo/mcp-policy.toml`. Privileged or trust-boundary actions (installing software, modifying `mcp-policy.toml`, enabling `allow_orchestrate`, unlocking encrypted `OwO Speak` transcripts/vaults, destructive hardware resets/flashes, Vial EEPROM writes, or physical 3D printer actions `start_print` / `set_temps` / `stop_print` / `send_gcode`) remain **100% invokable by the agent via MCP**, resolving to `prompt-user`: the service stages the exact diff/action (including live bed camera frame, temps, and Vortek/AMS filament mapping for `OwO Print`) and opens a 1-click human **Micro-Approval Card** (via `owo ui`, in an `OwO Mux` webview session or a loopback browser tab) or macOS Touch ID confirmation so prompt-injected agents can never silently cross trust boundaries.

### Pillar 6 - UX First & "Just Works"
Everything in The OwO Line is **UX first** — every product should **"Just Work"** out of the box:
- **Zero manual setup tax:** Installing and launching any OwO app, CLI, or `owo ui` surface MUST work immediately without forcing the user to hand-edit TOML files, fix `chmod 0600` permissions, or hunt through docs to unblock basic actions.
- **Self-healing first-run & upgrades:** Missing or legacy config files (e.g. absent `~/.config/owo/mcp-policy.toml`, missing `schema_version = 1`, or legacy `0644` permissions) MUST auto-bootstrap sensible defaults, auto-migrate cleanly on load, or offer an obvious 1-click repair right where the user sees the issue — never silently locking the UI into dead-end `403` or uneditable read-only screens.
- **Fail-closed for untrusted callers, effortless for the human:** Pillar 2's fail-closed gates protect against untrusted agents, prompt injection, and network exposure — they must never degrade the human user's own local controls into cryptic errors. Every error state must say what happened in plain English and give a direct 1-click recovery path.

---

## 2. Target Platform Matrix (Host vs MCU Boundary)

| Surface | Repositories / Artifacts | Supported Target | Explicitly Out of Scope |
|---|---|---|---|
| **Host apps & daemons** | `owo-control` (`owo`, `owo ui`, `owo mcp`, `owo-hw-broker`, `owo-fetch`), `owo-mux` (`OwO Mux.app`, `owo-mux`), `owo-speak` (`OwO Speak.app`, `owo-core.xpc`, `owo-speak`), `owo-macros` (`OwO Macros.app`, `OwOMacros`), `owo-print` (`owo-print`, `owo-printd`), `owo-maker` (`owo-maker`), `owo-harness` (`owo-monitor`, CLI tools) | `aarch64-apple-darwin` (Apple Silicon M1-M4+ macOS; `owo-speak` macOS 15/26+) | `x86_64-apple-darwin`, Universal `lipo` binaries, Linux/Windows host builds, separate SwiftUI settings apps, native settings windows, menu-bar status items |
| **Static web configurator fallback** | `owo-hardware` (`host/web/` public demo / non-Mac recovery fallback for `owo ui hardware`) | Self-hosted static web app (Chromium WebSerial / WebHID) | Cloud backends, CDNs, third-party runtime fetches, GitHub API calls |
| **Maker CAD/ECAD/DFM toolchain (`ADR-0014`)** | `owo-maker` (`OwO-Workshop/owo-maker`, consumed by `owo-hardware`) | 100% local FOSS `arm64`: `build123d` + `KiCad 10` (`kicad-cli`) + `Blender 5.2.1 LTS` + offline PCBWay/DFM (+ optional `FreeCAD 1.1.4`) | Autodesk Fusion 360, EAGLE, proprietary cloud-tethered CAD/ECAD URNs, remote fab uploads |
| **Desk companion MCU** | `owo-hardware` (`OwO Terminal` S1-Audio firmware) | `ESP32-S3` (AMOLED + I2S audio + SK6812MINI-E RGB + USB CDC) | Closed-source wireless/cloud stacks |
| **Macro keypad MCU** | `owo-hardware` (`OwO Pad` firmware) | `RP2040` (QMK / Vial open-source firmware, GPLv2 source notice) | Proprietary keymap clouds |

---

## 3. Repository Stack

| Layer | Repository | Public Product(s) | License |
|---|---|---|---|
| **Common Hub** | `OwO-Workshop/owo-spec` | **OwO Spec** (master charter, policies, [product catalog & design docs](products/README.md), JSON Schemas `schemas/v1/`, Brand Kit, tokens, shared `themes/`, local WebView `ui-kit/`, sprites, governance templates) | Apache-2.0 |
| **Layer 0** | `OwO-Workshop/owo-harness` | **OwO Harness**, **OwO Monitor** | MIT |
| **Layer 1 (Control)** | `OwO-Workshop/owo-control` *(future target)* | **OwO Control**, **`owo` CLI**, **`owo ui`** local WebView server, standalone **`owo mcp`**, **`owo-hw-broker`**, **`owo-fetch`** | Apache-2.0 (`owo-config-core`: `MIT OR Apache-2.0`) |
| **Layer 1** | `OwO-Workshop/owo-mux` | **OwO Mux**, **OwO Buddy** | Apache-2.0 |
| **Layer 1** | `OwO-Workshop/owo-speak` | **OwO Speak** | Apache-2.0 |
| **Layer 2 (Hardware)** | `OwO-Workshop/owo-hardware` | **OwO Terminal** (`owo-hardware-terminal`), **OwO Pad** (`owo-hardware-pad`) — physical desk products configured via `owo ui hardware` (+ static web fallback; "OwO Studio" retired as a separate product) and built with `owo-maker` + `owo-print` | Apache-2.0 + CERN-OHL-P-2.0 (+ GPLv2 QMK notice) |
| **Layer 2 (Dev)** | `OwO-Workshop/owo-macros` | **OwO Macros** (`OwO Macros.app`, `owo ui macros`, `owo_macros_*` MCP — headless global-hotkey & macro daemon) | Apache-2.0 |
| **Layer 2 (Maker)** | `OwO-Workshop/owo-maker` *(future target)* | **OwO Maker** (`owo-maker`, `owo ui maker`, `owo_maker_*` MCP — local-only `ADR-0014` `build123d` MCAD, `KiCad 10` ECAD, `Blender` & offline PCBWay/DFM) | Apache-2.0 |
| **Layer 2 (Maker)** | `OwO-Workshop/owo-print` | **OwO Print** (`owo-print`, `owo-printd`, `owo ui print`, `owo_print_*` MCP — lean standalone LAN-only 3D printer control & headless slicing) | Apache-2.0 |
| **Distribution** | `OwO-Workshop/homebrew-owo` | À-la-carte formulae & casks (`depends_on "owo"` Mandatory Shared Runtime Core Rule; zero forced sibling installs) + 3 Persona Suite meta-formulae (**OwO Dev**, **OwO Maker**, **OwO Hardware**) (`aarch64-apple-darwin` only) | MIT |
| **Org Automation** | `OwO-Workshop/.github` | Org profile, community health defaults, reusable drift-check CI | MIT |

---

## 4. Propagation & Drift Contract

1. **Single source of truth:** Canonical charter, policies, [product catalog & design docs](products/README.md), JSON Schemas (`schemas/v1/`), design tokens (`tokens/`), shared themes (`themes/`), zero-network local WebView UI kit (`ui-kit/`), runtime OwO Buddy branding assets (`assets/owo-buddies/`), canonical product icons (`assets/product-icons/`), and governance templates live exclusively in `OwO-Workshop/owo-spec`. Never edit synced copies under `<repo>/.owo-spec/` by hand.
2. **Synced payload:** `scripts/sync-spec.sh` mirrors `CHARTER.md`, `policies/`, `products/`, `schemas/`, `tokens/`, `themes/`, `ui-kit/`, `templates/`, runtime `assets/owo-buddies/` (`owo-buddies-sheet.png`, `markers.png`, `owo-buddies.json`, `svg/*.svg`), `assets/product-icons/` (`manifest.json`, `svg/*.svg`, `png/*.png`), and a `SPEC_VERSION` commit pin into `<target-repo>/.owo-spec/`.
3. **Automated propagation:** Changes to synced paths on `OwO-Workshop/owo-spec` `main` trigger `.github/workflows/propagate-spec.yml`, which opens clean sync PRs across downstream repositories.
4. **CI drift enforcement:** Every product repository calls the reusable workflow `OwO-Workshop/.github/.github/workflows/check-owo-spec.yml@main` on pull requests and `main` pushes. Any hand-edit or stale pin fails CI with an exact unified diff.
5. **Local verification:** Contributors and agents can check or refresh a local checkout at any time:
   ```bash
   bash /path/to/owo-spec/scripts/sync-spec.sh --check --target /path/to/repo
   bash /path/to/owo-spec/scripts/sync-spec.sh --target /path/to/repo
   ```
