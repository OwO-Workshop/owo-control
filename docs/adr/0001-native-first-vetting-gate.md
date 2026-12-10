---
status: accepted
---

# ADR-0001: Native-First Rule and Structural Override Vetting Gate

OwO Control adopts a **Native-First Rule** across its Zone B1 runtime (`owo-config`, `owo-ipc`, `owo-cli`, `owod`, `owo-hw-broker`), Zone B2 fetcher (`owo-fetch`), and embedded `owo ui` assets: shared workspace crates (`owo-config`, `owo-ipc`), Rust standard library / macOS native APIs (`kqueue`, `launchd`, `IOKit`, `Security`), and `.owo-spec` canonical assets are the default. Duplicated FFI wrappers, god-files, and silent error drops are technical debt that must only move downward.

## Mandatory 4-Question Vetting Checklist

Every Ticket and PR that introduces a new `unsafe` block, duplicates platform FFI, adds a bespoke UI/protocol wrapper, or touches critical-path modules **must** answer these four questions in its plan or PR body before merge:

1. **Native capability:** Does Rust stdlib, macOS (`launchd`/`kqueue`/`IOKit`), `owo-ipc`, `owo-config`, or `.owo-spec` already provide this natively?
2. **Upstream / shared fix:** Can we unify or fix this in `owo-ipc`, `owo-config`, or `.owo-spec` instead of copying it into a leaf binary?
3. **Shadow state / silent drops:** Does this add a second source of truth or silently discard I/O, permission, reload, or IPC errors? *(Default decision: **reject**.)*
4. **Live proof:** What unmocked real-world test (e.g., live `kqueue` watcher, real `AF_UNIX` peer auth, or HIL smoke test) proves it works?

## Hard Ratchet Ceilings

`python3 scripts/check-override-ratchet.py` (backed by `scripts/override-ceiling.json`) enforces five non-increasing structural ceilings in `scripts/ci.sh` and `.github/workflows/ci.yml`. Whenever a PR reduces a metric, the ceiling must be ratcheted down in the same PR:

- **`max_file_loc`:** Maximum line count of any production Rust source or UI JS asset file (baseline: `4750` in `crates/owo-cli/assets/app.js`).
- **`max_rust_src_file_loc`:** Maximum line count of any `crates/*/src/**/*.rs` file (baseline: `3129` in `crates/owod/src/router.rs`; target: `<= 1500` for decomposed modules).
- **`max_prod_unsafe`:** Total production `unsafe` tokens across `crates/*/src/**/*.rs` excluding `#[cfg(test)]` modules (baseline: `161`).
- **`unsafe_file_allowlist`:** Closed sorted allowlist of `crates/*/src/**/*.rs` files permitted to contain production `unsafe`. Adding any new file requires an accepted ADR.
- **`max_silent_drops`:** Total production silent-drop sites across reload/audit/permission/write/IPC `let _ =` patterns and empty JS `catch` blocks (baseline: `32`; **target: `0`**).

## Consequences

- CI fails closed on any ceiling or `unsafe_file_allowlist` breach and emits ratchet-down hints whenever measured counts drop below their ceiling.
- Duplicated `launch_activate_socket` and `flock` lockfile code can be retired in Wave 1 with guaranteed non-regression.
- God-file decomposition (Waves 2–3) and silent-drop elimination (Wave 2) permanently lower the ceilings.
