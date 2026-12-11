# UI Design Governance (Figma-First, Walled-Garden Cohesion & Minimal Human Friction)

This policy is enforceable across every UI-bearing repository in **The OwO Line** (`OwO-Workshop/*`). It pairs with [`../CHARTER.md`](../CHARTER.md) Pillar 6 (*UX First & "Just Works"*) and [`../design/ui-grid-and-chrome.md`](../design/ui-grid-and-chrome.md).

---

## 1. North Star: Figma Master File

The canonical visual source of truth for **The OwO Line** is the **Figma Master File** (`fileKey: vEAXvPK7qIWqYlbe8EB2Zc`, **19 Pages · 65 Frames**):

- **Master File:** `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc`
- **Canonical Spec Companion:** [`../design/ui-grid-and-chrome.md`](../design/ui-grid-and-chrome.md)
- **Offline Frame Archive:** [`../design/figma/manifest.json`](../design/figma/manifest.json) (versioned PNG snapshots of all 19 pages / 65 frames for offline review and agent inspection)
- **Pre-Overhaul Baseline Archive:** `OwO-Workshop/old-design-ui` baseline archive (reference snapshot only; never re-introduce retired chrome).

### All 19 Locked Figma Pages

| Page | Scope | Frames | Canonical URL |
|---|---|---:|---|
| `01` | Before, After & Spec | 4 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-2` |
| `02` | Coupled Driver & Live Artifacts | 5 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-3` |
| `03` | Sidebar UX & OwO Iconography | 3 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-4` |
| `04` | Manage, Right Drawers & ⌘K | 6 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-5` |
| `05` | OwO Mux (PTY & Monitor) | 2 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-6` |
| `06` | OwO Print | 4 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-7` |
| `07` | OwO Control | 6 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-8` |
| `08` | OwO Speak | 5 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-9` |
| `09` | OwO Maker | 3 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-10` |
| `10` | OwO Pixel | 1 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-11` |
| `11` | OwO Engine | 3 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-12` |
| `12` | OwO Room | 3 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-13` |
| `13` | OwO Hardware | 3 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-14` |
| `14` | OwO Macros | 2 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-15` |
| `15` | OwO Harness | 2 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-16` |
| `16` | Vector Art Buddies & Ambient | 3 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=46-17` |
| `17` | Iconography, Flourishes & Design Rules | 4 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=78-2` |
| `18` | Bottom Bar Contexts (Row 3 · 26px) | 3 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=157-93` |
| `19` | Tickets & Kanban Board | 3 | `https://www.figma.com/design/vEAXvPK7qIWqYlbe8EB2Zc?node-id=160-93` |

### Canonical Figma Component Library (Page 17 — 24 Components)

Page 17 (`node-id=78-2`, 4 frames) locks **24 canonical Figma components** reused across every product surface (zero third-party icon packs):

- **8 Chrome / Action Icons:** `icon/tickets` (fanned Admit One), `icon/artifacts` (folded document), `icon/dictation` (capsule mic w/ grille), `icon/helper` (Sparkle Terminal `>_✦`), `icon/close`, `icon/refresh`, `icon/external-link`, `icon/link`.
- **16 `#4 Anodized Duo-Tone` Vector Buddies:** All 16 theme-adaptive silhouettes (`owo_bot`, `neko`, `hoot`, `bolt`, `byte`, `clack`, `cloud`, `hex`, `moth`, `pincer`, `pip`, `shell`, `spark`, `sprout`, `squid`, `wisp`) bound to semantic color slots via `themes/themes.json` `buddySlotMap` with warm-white eyes.

---

## 2. Mandatory Figma-First Rule

**No agent or contributor may write or modify UI code without first consulting the corresponding Figma Master File page and `design/ui-grid-and-chrome.md`.**

1. **Before coding any UI change:** Identify the owning Figma page (`01`–`20`), verify layout geometry, tab count/names, chrome suppression (`[data-owo-embedded="true"]`), and semantic color slots against the locked frames.
2. **New views or layout changes:** Update the Figma Master File and `owo-spec` (`design/ui-grid-and-chrome.md` + `products/owo-*.md`) **before** implementing UI code in a product repository.
3. **Zero ad-hoc chrome:** Never invent extra tabs, redundant search/filter pills, secondary toolbars, synthetic terminal input boxes, or unapproved modal dialogs that contradict the locked frames.

---

## 3. Walled-Garden Cohesion (Apple Ecosystem Feel)

Every product in The OwO Line renders as one unified, machined desktop environment:

- **Zero third-party icon packs:** Do not bundle or import external icon libraries (FontAwesome, Lucide, Heroicons, Material Icons, Nerd Font glyph hacks, emoji-as-UI-chrome). Use only canonical OwO SVG iconography (`.owo-spec/assets/product-icons/`, `.owo-spec/assets/ui-icons/`, `.owo-spec/assets/owo-buddies/`, and crisp inline vector SVGs matching `design/ui-grid-and-chrome.md`).
- **Zero per-app chrome overrides:** Embedded WebView products MUST inherit `.owo-spec/themes/themes.css` and `.owo-spec/ui-kit/owo-ui.css` verbatim under `html[data-owo-embedded="true"]`. Products MUST NOT override host grid geometry, top-bar chrome, or sidebar framing.
- **Zero MCP visual, layout, or styling overrides:** **MCP servers MUST NOT alter the look, layout, CSS, theme tokens, or chrome styling** of `OwO Mux` or any embedded session. MCP tools operate strictly on domain state and actions; visual presentation is owned exclusively by the host shell, `.owo-spec/themes/`, and user theme configuration in `OwO Control → Config`.
- **100% Customizable Color Slots:** Every distinct visual element binds to a named semantic color token in `themes/themes.json` (default: `owo_brass`), allowing user overrides in `owo.toml` `[theme.color_overrides]` while keeping all 16 Vector Buddies and Vector Ambient bars harmonized automatically.

---

## 4. Minimal Human Friction & Agent-First Philosophy

**Simple, clean, fun.** The OwO Line is an interconnected harness built for AI agents to operate — not a manual point-and-click GUI suite.

Human input is intentionally minimized to three high-leverage actions:

1. **Voice Dictation (`⌘O` double-tap)** — speak intent directly without leaving flow.
2. **2-Keystroke Context Switching (`⌘K`, `⌘↑↓`)** — jump across sessions, tickets, artifacts, and actions instantly.
3. **Approvals & Steering** — Keep/Revert diffs, Plate-Cleared safety gate, and central Pillar 5 Micro-Approvals in `OwO Control → Approvals`.

Otherwise, **the agent does everything**. UI views exist to serve live telemetry, spatial visualization, and 1-click steering — never redundant manual forms.

---

## 5. Unified Agent & Model Defaults, Quick-Open & Suites

Both the **Global OwO Helper** and **coupled Browser Driver Agent Terminals** inherit one canonical configuration under `owo.toml` `[defaults]` (edited in **OwO Control → Config**):

- `defaults.default_coding_agent` — canonical default coding agent profile/command (local model CLI or hosted coding CLI).
- `defaults.default_model` — canonical default model identifier.
- `defaults.lazy_start_coupled_driver` (default `true`) — coupled Agent Terminals start lazily on first interaction or explicit activation; when a Unified Browser session shares a suite/folder with an active Terminal PTY, it binds to that folder's existing driver rather than spawning a duplicate agent.

### Quick-Open Tools & Multi-Tool Suites

Opening any installed OwO tool or multi-tool workspace suite stays 2-keystroke fast with 100% Agent-User Action Parity:

- **`⌘K` Omni-Search (`>` Actions):** `> Open OwO <Tool>` opens or focuses any installed product WebView session; `> Launch Suite` spawns a named `[suites.<slug>]` workspace folder (or built-in default suite).
- **`+` Sub-Bar Picker:** Clicking `+` in `◈ Sessions` offers a compact Quick-Open picker for New Terminal, installed OwO Tools, and Suites without adding extra sidebar chrome.
- **CLI & MCP Parity:** `owo open <tool|suite>` and `owo_mux_open_suite` (`mux.open_suite`) invoke the exact same core launcher path.

---

## 6. Destructive Action Confirmation (Click-and-Hold Mandate)

Every destructive **cancel**, **delete**, or **bulk-close/clear** action across **all OwO products** — both native GPUI/SwiftUI shells and WebView `owo-ui` surfaces — **MUST require click-and-hold confirmation**. Single-click or accidental double-click execution of destructive actions is forbidden.

1. **Hold duration & visual feedback:** Hold duration MUST be **`>= 800 ms`** with a continuous visual progress fill sweeping across the button background (or crimson radial ring on compact icon buttons).
2. **Fail-safe cancellation:** Releasing the pointer/key early, dragging the pointer off the button, blurring focus, or pressing `Escape` MUST cancel immediately with **zero side effects**.
3. **Accessible keyboard parity:** Every hold-to-confirm control MUST support holding `Space` or `Enter` (ignoring key-repeat events) for the same `>= 800 ms` duration, and respect `prefers-reduced-motion` while keeping the full hold timer enforced.
4. **Shared WebView implementation:** WebView `owo-ui` surfaces MUST use `.owo-hold-btn` (`ui-kit/owo-ui.css`) and `OwOUI.bindHoldAction(el, onConfirm, opts)` (`ui-kit/owo-ui.js`) rather than ad-hoc timers or `window.confirm()`.
5. **Scope & explicit exemptions:**
   - **Requires click-and-hold:** Cancelling a running job, print, build, recording, or active session; deleting presets, files, recordings, layers, keys, or workspaces; bulk-closing tabs/sessions or clearing history, logs, queues, or caches.
   - **Exempt (single-click allowed):** Non-destructive modal/drawer dismiss ("Cancel" or `Esc` that discards nothing or closes a read-only dialog/inspector).
