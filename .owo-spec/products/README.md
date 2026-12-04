# The OwO Line - Product Catalog & System Architecture

This directory is the canonical **Product Catalog and Design Document Hub** for every product in **The OwO Line** (`OwO-Workshop`). Every repository, architecture review, and coding agent relies back on `OwO-Workshop/owo-spec` as the master guiding principles, design contracts, visual tokens, and security/performance invariants.

We dogfood [`OwO-Workshop/owo-harness`](https://github.com/OwO-Workshop/owo-harness) (Layer 0) to build every repository in the line, and we keep `CHARTER.md`, `policies/`, `products/`, `schemas/`, `tokens/`, and `templates/` mirrored into each product repo's `.owo-spec/` folder with automated zero-drift CI.

> **Core promise:** Works with any CLI or MCP coding agent - Claude Code, Codex, Antigravity, OpenCode, Goose, Aider, or plain shell scripts. Free and open source forever, zero telemetry, zero vendor lock-in, fail-closed security, and Apple Silicon M-series native performance.

---

## 1. Complete Product Index (11 Product Families Across 6 Core Repositories)

| Layer | Product | Repository / Path | Role | Platform Target | License | Design Doc |
|---|---|---|---|---|---|---|
| **Hub** | **OwO Spec** | `OwO-Workshop/owo-spec` | Master charter, security & Apple Silicon policies, JSON Schemas (`schemas/v1/`), Brand Kit, design tokens, legal templates, and canonical product design docs | Docs / Schemas / Shell (`sync-spec.sh`) | Apache-2.0 | [CHARTER.md](../CHARTER.md) · [README.md](../README.md) |
| **Layer 0** | **OwO Harness** | `OwO-Workshop/owo-harness` | Dogfooded pull-only workflow engine: rules (`AGENTS.md`), guides (`programming`, `voice`, `extensions`), skills (`ticket-runbook`, audits, fuzzing), macros, artifact opener, and browser control panel | macOS (`aarch64-apple-darwin`) + portable shell/Markdown | MIT | [owo-harness.md](owo-harness.md) |
| **Layer 0** | **OwO Monitor** | `OwO-Workshop/owo-harness` (`tools/monitor/`) | Native Apple Silicon Rust TUI dashboard for CPU/RAM/disk/project size, active agent sessions, per-process network, keep-awake, and plan usage gauges + `statusline.py` | `aarch64-apple-darwin` (Rust CLI/TUI) | MIT | [owo-harness.md](owo-harness.md#part-2-owo-monitor) |
| **Layer 1 (Control)** | **OwO Control & `owo` CLI/TUI** | `OwO-Workshop/owo-control` *(future target)* | Optional native SwiftUI/AppKit/Metal configuration hub + 100%-parity `owo` CLI/TUI (`owo-config-core`), standalone zero-network `owo mcp` router, `launchd` `owo-hw-broker`, Phase 1/2 native IOKit Hardware Studio, and 3-zone installer (`owo-fetch` + offline verifier) | `aarch64-apple-darwin` (`OwO Control.app`, `owo`, `owo mcp`, `owo-hw-broker`, `owo-fetch`) | Apache-2.0 (`owo-config-core`: `MIT OR Apache-2.0`) | [owo-control.md](owo-control.md) |
| **Layer 1** | **OwO Mux** | `OwO-Workshop/owo-mux` | Native Apple Silicon Rust/GPUI Metal Agent Cockpit (strictly non-"everything-app") for running parallel local PTY and remote SSH (`tmux -CC`) coding agent sessions with Sticky Sessions, Collapsible Folders, Right-Click Context Menu, Tickets, Artifacts, and quiet `+` Add-ons handoff | `aarch64-apple-darwin` (`OwO Mux.app`, `owo-mux`) | Apache-2.0 | [owo-mux.md](owo-mux.md) |
| **Layer 1** | **OwO Buddy** | `OwO-Workshop/owo-mux` + `owo-spec/assets/owo-buddies/` | Clean-room 2-color pixel companion kit (`IconPackId::OwOStandard`, 8 Pincer-family critters on `16x16` logical grid @4x `64x64` Retina, 4 poses x 8 frames, Figma master) | GPUI Metal sprites + SVG/PNG kit | Apache-2.0 | [owo-mux.md](owo-mux.md#part-2-owo-buddy) |
| **Layer 1** | **OwO Speak** | `OwO-Workshop/owo-speak` | Native Apple Silicon zero-network 3-fabric local dictation (`Fn` / Talk key, 120 Hz Metal `o w o` pill) and encrypted dual-stream raw meeting transcription (`Me` AUHAL + `Others` Core Audio Process Taps) with `.owoe` `AES-256-GCM` vaults for transcripts, personal dictionary, and snippets | `aarch64-apple-darwin` macOS 15/26+ (`OwO Speak.app`, `owo-core.xpc`, `owo-fetch`, `owo-speak`) | Apache-2.0 | [owo-speak.md](owo-speak.md) |
| **Layer 2** | **OwO Terminal** | `OwO-Workshop/owo-hardware` (`hardware/`, `firmware/`, `host/protocol/`) | CNC 6061 aluminum + satin-brass desk companion (`S1-Audio V3`, 100% FOSS `build123d` + `KiCad 10` + `Blender 5.2.1 LTS` per `ADR-0014`) with `2.41"` `600x450` AMOLED, rear `300 Hz` Foley micro-speaker, coplanar RGB rim, 4-port USB 2.0 hub, and open COBS+CRC16 Wire Protocol v1 (driven on macOS by `owo-hw-broker` + `owo mcp`) | `ESP32-S3-WROOM-1-N16R8` MCU + `aarch64-apple-darwin` `owo-hw-broker` | Apache-2.0 (sw/fw) + CERN-OHL-P-2.0 (hw) | [owo-hardware.md](owo-hardware.md#part-1-owo-terminal-s1-audio-v3) |
| **Layer 2** | **OwO Pad** | `OwO-Workshop/owo-hardware` (`hardware/`, `firmware/owo-pad/`) | Detachable CNC aluminum/brass `2x1` smooth-top 3-key MX hot-swap keypad that snaps magnetically onto OwO Terminal's 5-pin pogo dock or runs standalone over rear USB-C | `RP2040` MCU (QMK + Vial HID) | Apache-2.0 (core) + CERN-OHL-P-2.0 (hw) + GPLv2 QMK `.uf2` notice | [owo-hardware.md](owo-hardware.md#part-2-owo-pad) |
| **Layer 2** | **OwO Studio** | `OwO-Workshop/owo-hardware` (`host/web/`) + `OwO Control.app` | Native IOKit/Metal Hardware Studio inside `OwO Control.app` (primary on macOS) + zero-install static web configurator (GitHub Pages public demo & non-Mac recovery fallback, strict CSP, zero external fetches) | `aarch64-apple-darwin` (`OwO Control.app`) + Chromium static web fallback | Apache-2.0 | [owo-hardware.md](owo-hardware.md#part-3-owo-studio) |
| **Layer 2** | **OwO Helper** | `OwO-Workshop/owo-hardware` (`host/helper-macos/`) | Native Apple Silicon macOS menu-bar hotkey bridge (`OwO Helper.app`, Developer ID + notarized) turning OwO Pad or Wooting UwU keys into one-hand Hop + Macro controls targeting `owo-mux` first, then iTerm2/Ghostty | `aarch64-apple-darwin` (Swift/AppKit/Carbon) | Apache-2.0 | [owo-hardware.md](owo-hardware.md#part-4-owo-helper) |

Supporting org repositories:
- **`OwO-Workshop/homebrew-tap`** (MIT): À-la-carte distribution tap shipping standalone Apple Silicon (`aarch64-apple-darwin`) casks (`owo-mux`, `owo-speak`, `owo-helper`, `owo-control`) and formulae (`owo`, `owo-mcp`, `owo-monitor`, `owo-harness`) with zero forced transitive installs and zero silent edits to agent configs.
- **`OwO-Workshop/.github`** (MIT): Org profile, community health defaults, and reusable `check-owo-spec.yml` CI drift enforcement.

---

## 2. How Everything Fits Together (System Architecture & Trust Boundaries)

Every product in The OwO Line works standalone with zero lock-in, and upgrades cleanly over narrow, audited interfaces when paired.

```mermaid
flowchart LR
    subgraph HUB["Master Contract Hub (OwO-Workshop/owo-spec)"]
        SPEC["OwO Spec\nCHARTER + policies/ + products/\nschemas/v1/ + tokens/ + templates/"]
    end

    subgraph ZONE_A["Trust Zone A: Mutable User Workspace ($OWO_HOME / ~/.owo, mode 0700)"]
        HARNESS["OwO Harness (Layer 0, MIT)\nrules/AGENTS.md + guides/ + skills/\nmacros + artifact.sh + control-panel"]
        MONITOR["OwO Monitor (Layer 0, MIT)\nowo-monitor TUI + statusline.py\nreads/writes cache/usage.txt"]
        STATE["Machine-Local State (out of git)\ncredentials/ + secret-access/\nextensions/ + machine.env"]
    end

    subgraph ZONE_B1["Trust Zone B1: Signed Zero-Network Apple Silicon Apps & Daemons (aarch64-apple-darwin)"]
        CONTROL["OwO Control.app + owo CLI/TUI\nowo-config-core (<5ms kqueue) + IOKit Studio\nZone B3 offline SLSA/Notarized verifier"]
        MCP["Standalone owo mcp (~2 MB Rust)\nowo_<service>_<action> + mcp-policy.toml\ngetpeereid + LOCAL_PEERTOKEN + LOCAL_PEERPID"]
        MUX["OwO Mux.app + OwO Buddy (Cockpit Only)\nGPUI Metal + libghostty-vt + Sticky Folders\n0600 control.sock + Quiet '+' Add-ons"]
        SPEAK["OwO Speak.app + owo-core.xpc\nZero-net XPC · CPU/ANE/Metal GPU\n.owoe AES-256-GCM vaults (Keychain/SE)"]
        BROKER["owo-hw-broker (launchd Rust)\n0% idle unplugged · USB CDC 0x303A mux"]
        HELPER["OwO Helper.app (Dev ID + Notarized)\nSwift menu-bar hotkey bridge\nF13 Hop + F16-F18 Macros"]
    end

    subgraph ZONE_B2["Trust Zone B2: Ephemeral Sandboxed Fetcher (Zero TCC)"]
        FETCH["owo-fetch (network.client ONLY)\nAllowlisted TLS 1.3 or --from-file .owo-pkg"]
    end

    subgraph ZONE_C["Trust Zone C: Static Web Demo / Fallback (Strict CSP)"]
        STUDIO["OwO Studio (GitHub Pages)\nPublic demo & non-Mac recovery fallback\nWebSerial + Vial WebHID + 3D Twin"]
    end

    subgraph ZONE_D["Trust Zone D: 100% FOSS Open Desk Hardware MCUs (ADR-0014: build123d + KiCad 10 + Blender 5.2.1)"]
        TERM["OwO Terminal S1-Audio V3\nESP32-S3 + 2.41 AMOLED + 300 Hz Audio\n6x RGB + 4-port USB 2.0 Hub"]
        PAD["OwO Pad (2x1 3-Key)\nRP2040 QMK/Vial + MX Hot-Swap\n5-pin Magnetic Pogo / USB-C"]
    end

    SPEC -. "sync-spec.sh -> .owo-spec/ (zero drift CI)" .-> HARNESS
    SPEC -. "sync-spec.sh -> .owo-spec/ (zero drift CI)" .-> CONTROL
    SPEC -. "sync-spec.sh -> .owo-spec/ (zero drift CI)" .-> MUX
    SPEC -. "sync-spec.sh -> .owo-spec/ (zero drift CI)" .-> SPEAK
    SPEC -. "sync-spec.sh -> .owo-spec/ (zero drift CI)" .-> TERM

    CONTROL -- "Zone B2 fetch -> Zone B3 verify" --> FETCH
    CONTROL -. "<5ms kqueue ~/.config/owo/*.toml" .-> MUX
    CONTROL -. "<5ms kqueue ~/.config/owo/*.toml" .-> SPEAK
    CONTROL -- "IOKit Serial / Vial HID" --> BROKER
    CONTROL -- "IOKit Vial HID (0xFF60/61)" --> PAD
    MUX -. "Cmd-, & Quiet '+' handoff" .-> CONTROL

    MCP -- "AF_UNIX 0600 + PTY-ancestry guard" --> MUX
    MCP -- "opt-in Touch ID 16 KiB lease" --> SPEAK
    MCP -- "safe hardware commands only" --> BROKER
    MCP -. "read-only Zone A" .-> HARNESS

    HARNESS -- "allowlisted 0600 ctl IPC\n(sessions create / artifact open)" --> MUX
    MONITOR -. "read-only 6-col TSV\n(cache/usage.txt)" .-> MUX
    HARNESS -. "dogfooding loop builds\nevery OwO repo" .-> SPEC

    SPEAK -. "opt-in 0600 control.sock (getpeereid)\nTranscripts tab (zero plaintext on disk)" .-> MUX
    HELPER -- "Hop: owo-mux ctl first\n(fallback: iTerm2/Ghostty)" --> MUX
    MUX -. "opt-in [terminal_bridge]" .-> BROKER
    BROKER -- "USB CDC Wire v1\n(COBS + CRC16, VID 0x303A)" --> TERM
    STUDIO -. "demo / non-Mac recovery" .-> TERM
    PAD -- "5-pin Magnetic Pogo\n(resistive POGO_DOCK_ID)" --> TERM
    PAD -- "USB HID (F13 / F16-F18 /\nRight Ctrl / Return)" --> HELPER
    PAD -. "Talk key (KC_RCTL / Fn)\nlocal dictation trigger" .-> SPEAK
```

### Trust Boundary Rules

1. **Zero-Network OwO Core & 3-Zone Installer Separation (Zones B1 / B2 / B3):**
   - **Zone B1 (Runtime Apps & Daemons):** `OwO Mux.app`, `OwO Speak.app` / `owo-core.xpc`, `OwO Control.app`, `OwO Helper.app`, `owo`, `owo mcp`, and `owo-hw-broker` hold UI, TCC grants, and encrypted vaults with **zero network entitlements** (CI-linted). The sole network activity during normal use comes from user-launched coding agents, shells, or SSH sessions running *inside* an `OwO Mux` PTY.
   - **Zone B2 (`owo-fetch`):** Ephemeral, App-Sandboxed one-shot downloader holding `com.apple.security.network.client` **only** (zero Microphone, zero Accessibility, zero Keychain, zero home-dir access), fetching from allowlisted TLS 1.3 origins or importing local air-gapped `.owo-pkg` bundles (`--from-file`).
   - **Zone B3 (Offline Verifier):** Zero-network fail-closed verifier validating pinned SHA-256, SLSA Sigstore `.sigstore.json`, Developer ID Team ID, dual-stapled Apple notarization, and zero-network entitlements lint before atomic `rename(2)`.
2. **3-Zone Config/Vault Layout & Encrypted `.owoe` Rest Storage:**
   - Non-secret declarative config lives in `~/.config/owo/{owo,mux,speak,hardware,harness,mcp-policy}.toml` (`0700`/`0600`, validated against `schemas/v1/*.schema.json`). Sensitive user data (`OwO Speak` transcripts, personal `dictionary.owoe`, `snippets.owoe`, and any opt-in retained audio) lives exclusively in `~/Library/Application Support/owo/speak/vault/` encrypted at rest with versioned `.owoe` `AES-256-GCM` ARMv8 hardware crypto + macOS Keychain / Secure Enclave (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), zeroized in RAM on drop, and Keychain-first crypto-shredded (`SecItemDelete`) on Tier-2 `--purge-data` uninstall.
   - OpenSSH `ControlPath` sockets live strictly in per-user `$DARWIN_USER_TEMP_DIR/owo-ssh/` (`0700`), never world-writable `/tmp`.
   - Cross-product transcript access (`OwO Mux` optional `Transcripts` tab <- `OwO Speak`) flows strictly through an opt-in, `getpeereid()`/`LOCAL_PEERTOKEN`-authenticated `0600` Unix socket (`~/Library/Application Support/owo/speak/control.sock`).
3. **Anti-Everything-App Guardrail (`OwO Mux` vs `OwO Control` & `owo mcp`):**
   - `OwO Mux` is strictly the Agent Cockpit (multiplex agents, tickets, artifacts, opt-in read-only sibling feeds, Sticky Sessions + Collapsible Folders). Global configuration, installer/updates, Hardware Studio, and standalone MCP routing live outside `OwO Mux.app` in `OwO Control.app`, `owo`, and `owo mcp`.
4. **Zone A (`$OWO_HOME`, user-mutable) never merges into Zone B1 (signed `.app` bundles):**
   - `OwO Mux.app`, `OwO Speak.app`, `OwO Control.app`, and `OwO Helper.app` are Developer-ID-signed, Apple-notarized native bundles. `OwO Harness` is a `0.16 MiB` pull-only git clone (`$OWO_HOME/harness/`) iterated daily via `git pull`.
   - Zone B1 apps never auto-execute hooks from `$OWO_HOME/extensions/`, never source `$OWO_HOME/machine.env` with a shell, never read `$OWO_HOME/credentials/` or `secret-access/`, and never silently modify agent configs (`~/.claude`, `~/.codex`, `~/.gemini`).
5. **Zone B1 (Host) <-> Zone D (100% FOSS MCU Hardware, `ADR-0014`):**
   - All hardware MCAD/ECAD/3D work uses 100% local FOSS Apple Silicon tooling (`build123d` + `KiCad 10` `kicad-cli` + `Blender 5.2.1 LTS`, zero Autodesk Fusion/EAGLE/cloud URNs).
   - All OwO Terminal runtime traffic runs over native USB CDC (`VID 0x303A`, Hub Port 2) exclusively owned by `owo-hw-broker` on macOS, using canonical COBS framing, `CRC-16/CCITT-FALSE`, and a `4096`-byte raw frame cap. Destructive commands (`system.factory_wipe`, `espflash`, Vial EEPROM writes) are permanently blocked from MCP.
   - Hub Port 3 (`CP2102N`, `VID 0x10C4`) is strictly isolated for flashing/recovery; Hub Port 4 (`Mill-Max 829` magnetic pogo dock) stays at `0.00 V` until firmware verifies OwO Pad's resistive `10 kΩ` `POGO_DOCK_ID` inside the `1.35-1.95 V` ADC window (`ADR-0012`).
6. **Zone C (Web `OwO Studio`) has zero backend and zero third-party runtime fetches:**
   - Static files only, strict Content-Security-Policy (`connect-src 'none'`), self-hosted subsetted OFL webfonts (`< 30 kB`), zero GitHub API fetches, and WebSerial / WebHID access requested solely on explicit user click.

---

## 3. Ownership & Governance Matrix

**Guiding rule:** Product definitions, architecture contracts, security/performance policies, visual tokens, and legal templates live in `OwO-Workshop/owo-spec`. Implementation code, tests, hardware CAD/ECAD, and releases live in their dedicated product repos. Every repo is built by dogfooding `OwO-Workshop/owo-harness`.

| Concern | Single Source of Truth | Enforced By |
|---|---|---|
| **Four Locked Pillars & Target Matrix** | `owo-spec/CHARTER.md` | `.owo-spec/` zero-drift CI (`check-owo-spec.yml`) |
| **Security-to-a-Fault Invariants** | `owo-spec/policies/security.md` | CodeQL, `clippy -D warnings`, `cargo audit`, `npm audit`, `ADR-0002` privacy gate |
| **Apple Silicon Performance & SIMD/ASM Gate** | `owo-spec/policies/apple-silicon-performance.md` | `macos-15` CI, `-C target-cpu=apple-m1`, committed microbenchmarks + scalar equivalence tests |
| **Product Catalog & Design Docs** | `owo-spec/products/` (`README.md`, `owo-harness.md`, `owo-control.md`, `owo-mux.md`, `owo-speak.md`, `owo-hardware.md`) | Synced into every repo's `.owo-spec/products/` via `scripts/sync-spec.sh` |
| **Unified Config & Policy Schemas** | `owo-spec/schemas/v1/` (`owo`, `mux`, `speak`, `hardware`, `harness`, `mcp-policy` JSON Schema Draft 2020-12) | Synced into `.owo-spec/schemas/v1/`; validated in CI and enforced by `owo-config-core` |
| **Color, State, Typography & Buddy Tokens** | `owo-spec/tokens/tokens.json`, `tokens.css`, `BRAND-KIT.md`, `assets/owo-buddies/` | Automated 2-color sprite invariant test & token parity checks |
| **Legal & Governance Templates** | `owo-spec/templates/` (Apache-2.0, MIT, No-CLA `CONTRIBUTING.md`, `SECURITY.md`, `TRADEMARK.md`) | Verbatim byte-equality check in CI |
| **Day-to-Day Engineering Workflow (Dogfooding)** | `OwO-Workshop/owo-harness` (`rules/AGENTS.md`, `skills/ticket-runbook/`, `guides/`) | TDD (`RULE-030`), 1 agent per worktree (`RULE-034`), clean-slate audits (`RULE-018`) |

---

## 4. Shared Technical Identity & Cross-Product Seams

| Seam | Canonical Contract | Producers | Consumers |
|---|---|---|---|
| **Unified Config Hub** | `~/.config/owo/{owo,mux,speak,hardware,harness}.toml` (`0700`/`0600`, `schemas/v1/*.schema.json`) | User / `OwO Control.app` / `owo` | Every installed OwO product via `owo-config-core` (`< 5 ms` `kqueue`) |
| **Unified MCP Policy & Router** | `~/.config/owo/mcp-policy.toml` (`0600`, human-only, fail-closed) + `owo_<service>_<action>` | Human / `OwO Control.app` | Standalone `owo mcp` -> `owo-mux`, `owo-speak`, `owo-hw-broker`, `owo-harness`, `owo-config-core` |
| **Harness root** | `$OWO_HOME` (`$OWO_HOME` -> `~/.owo` -> `~/context` fallback -> `~/.owo`) | `owo-harness/tools/lib/owo-home.sh` | `owo-harness`, `owo-monitor`, `statusline.py`, `owo-mux` (read-only) |
| **Usage telemetry TSV** | `$OWO_HOME/cache/usage.txt` (`epoch\t5h%\t5h_reset\t7d%\t7d_reset\tpace`) | `statusline.py` | `owo-monitor`, `owo-mux` (optional read-only pill) |
| **Mux control IPC** | `~/Library/Application Support/owo/mux/control.sock` (`0700`/`0600`, `getpeereid()` + `LOCAL_PEERTOKEN` + `LOCAL_PEERPID`) | `OwO Mux.app` | `owo-mux ctl`, standalone `owo mcp`, `OwO Helper.app`, `owo-harness` macros/artifacts |
| **Speak encrypted vault & IPC** | `~/Library/Application Support/owo/speak/{vault/{dictionary.owoe,snippets.owoe,transcripts/},control.sock}` (`AES-256-GCM`, Keychain `WhenUnlockedThisDeviceOnly`, opt-in `0600` IPC) | `OwO Speak.app` / `owo-core.xpc` | `OwO Mux.app` (optional read-only `Transcripts` tab), `owo mcp` (default `off`, opt-in `prompt-user` Touch ID lease) |
| **Hardware broker & Wire v1** | `~/Library/Application Support/owo/hardware/broker.sock` (`launchd` `0%` idle) + COBS + `CRC-16/CCITT-FALSE` (`VID 0x303A`) | `owo-hw-broker` / `OwO Terminal` (`ESP32-S3`) | `OwO Control.app` (Phase 1/2 Studio), standalone `owo mcp`, `OwO Mux` (opt-in bridge), web `OwO Studio` (fallback) |
| **SSH ControlPath sockets** | `$DARWIN_USER_TEMP_DIR/owo-ssh/` (`0700`, non-symlink; never `/tmp`) | `OwO Mux.app` | Remote SSH `tmux -CC` sessions |
| **6-State Vocabulary** | `idle` (`#7C5CFF`), `thinking` (`#39C5CF`), `working` (`#E3B341`), `happy` (`#56D364`), `alert` (`#FF6A5C`), `sleeping` (`#282A5C`) | `owo-spec/tokens/tokens.json` | Every product (AMOLED, RGB rim, Mux sidebar, Buddy poses, Monitor gauges, Control Studio, Studio 3D twin) |

---

## 5. Product Design Documents

Read the detailed design document for each product family:

1. [**OwO Harness & OwO Monitor**](owo-harness.md) - Layer 0 dogfooded rules, skills, tools, browser control panel, `$OWO_HOME` contract, and native Apple Silicon TUI telemetry dashboard.
2. [**OwO Control & Unified CLI (`owo` / `owo mcp`)**](owo-control.md) - Layer 1 Control Plane: optional native SwiftUI/AppKit/Metal hub, `owo-config-core` (`< 5 ms` `kqueue` hot reload), standalone zero-network `owo mcp` + `owo-hw-broker`, Phase 1/2 native Hardware Studio, and 3-zone verified installer + Tier-2 crypto-shred uninstall.
3. [**OwO Mux & OwO Buddy**](owo-mux.md) - Layer 1 native Apple Silicon Rust/GPUI Metal Agent Cockpit (anti-everything-app boundary), Sticky Sessions + Collapsible Folders, `libghostty-vt`, remote SSH `tmux -CC`, `LOCAL_PEERPID` PTY-ancestry guard, and 2-color Pincer-family sprite kit.
4. [**OwO Speak**](owo-speak.md) - Layer 1 native Apple Silicon (macOS 15/26+) zero-network 3-fabric local dictation (`Fn` / Talk key, 120 Hz Metal pill) and encrypted dual-stream raw meeting transcription (`Me` / `Others`, `.owoe` `AES-256-GCM` vaults for transcripts/dictionary/snippets, opt-in `control.sock`).
5. [**OwO Hardware (Terminal, Pad, Studio & Helper)**](owo-hardware.md) - Layer 2 `ADR-0014` 100% FOSS (`build123d` + `KiCad 10` + `Blender 5.2.1 LTS`) CNC aluminum/brass `S1-Audio V3` desk companion, magnetic `2x1` hot-swap keypad, native Hardware Studio migration + static web demo fallback, `owo-hw-broker`, and notarized macOS hotkey bridge.
