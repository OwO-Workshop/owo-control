#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd -- "$ROOT_DIR"

echo "==> Checking verbatim 201-line Apache-2.0 LICENSE"
if grep -q "certain conditions" LICENSE; then
  echo "ERROR: LICENSE contains mutated GPL wording" >&2
  exit 1
fi
if [ "$(wc -l < LICENSE | tr -d ' ')" -ne 201 ]; then
  echo "ERROR: LICENSE must be verbatim 201-line official Apache-2.0 text" >&2
  exit 1
fi

echo "==> Running ADR-0002 privacy leak gate"
if git grep -nE '(/Users/[a-zA-Z0-9._-]+/|/Volumes/[a-zA-Z0-9._-]+/|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+|BEGIN .* PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9]{10,}|sk-proj-[A-Za-z0-9]{10,})' -- ':!scripts/ci.sh' ':!.owo-spec/**' ':!crates/owo-config/src/secrets.rs'; then
  echo "ERROR: ADR-0002 privacy leak detected!" >&2
  exit 1
fi

echo "==> Auditing Cargo.lock, owod dep tree, crates/, and entitlements/ for zero-network & loopback-isolation compliance"
BANNED_CRATE_NAMES='reqwest|hyper|hyper-util|ureq|curl|curl-sys|socket2|tokio|tokio-rustls|rustls|native-tls|openssl-sys|h2|quinn|tungstenite|surf|isahc|attohttpc|http|mio|async-std|smol|tonic'
BANNED_CRATES="name = \"(${BANNED_CRATE_NAMES})\""
if [ -f "Cargo.lock" ] && grep -nE "$BANNED_CRATES" Cargo.lock; then
  echo "ERROR: Banned network/async crate detected in Cargo.lock!" >&2
  exit 1
fi
OWOD_TREE="$(cargo tree -p owod --locked)"
if printf '%s\n' "$OWOD_TREE" | grep -nE "\b(${BANNED_CRATE_NAMES})\b"; then
  echo "ERROR: Banned network/async crate detected in owod dependency tree!" >&2
  exit 1
fi
if git grep -nE '\bUdpSocket\b' -- 'crates/'; then
  echo "ERROR: UDP socket usage detected in crates/!" >&2
  exit 1
fi
# Isolate loopback-only std::net::TcpListener strictly to crates/owo-cli/src/ui_http.rs and crates/owod/src/ui.rs (plus UI integration tests).
if git grep -nE '\b(TcpStream|TcpListener)\b' -- 'crates/' ':!crates/owo-cli/src/ui_http.rs' ':!crates/owod/src/ui.rs' ':!crates/owo-cli/tests/ui_server_tests.rs' ':!crates/owo-cli/tests/ui_launcher_tests.rs'; then
  echo "ERROR: TCP socket usage outside isolated loopback modules (ui_http.rs / owod/src/ui.rs)!" >&2
  exit 1
fi
for loopback_mod in crates/owo-cli/src/ui_http.rs crates/owod/src/ui.rs; do
  if [ -f "$loopback_mod" ]; then
    if grep -nE '\bTcpStream\b|UNSPECIFIED|ToSocketAddrs|0\.0\.0\.0|\[::\]' "$loopback_mod"; then
      echo "ERROR: Outbound TCP connect or non-loopback bind detected in ${loopback_mod}!" >&2
      exit 1
    fi
  fi
done
if [ -f "crates/owo-cli/src/ui_assets.rs" ] || [ -d "crates/owo-cli/assets" ]; then
  if grep -rnE 'https?://' crates/owo-cli/src/ui_assets.rs crates/owo-cli/assets 2>/dev/null; then
    echo "ERROR: External http(s) URL detected in embedded UI assets!" >&2
    exit 1
  fi
fi
if [ -d "app-macos" ] || [ -f "entitlements/owo-control.plist" ]; then
  echo "ERROR: Retired SwiftUI app-macos/ or entitlements/owo-control.plist still present!" >&2
  exit 1
fi
if ! grep -q 'com.apple.security.app-sandbox' entitlements/owo-fetch.plist || \
   ! grep -q 'com.apple.security.network.client' entitlements/owo-fetch.plist || \
   grep -qE 'network\.server|audio-input|camera|files\.user-selected|apple-events' entitlements/owo-fetch.plist; then
  echo "ERROR: Zone B2 entitlements/owo-fetch.plist violates zero-TCC sandbox contract!" >&2
  exit 1
fi
if command -v cargo-deny >/dev/null 2>&1 && [ -f "deny.toml" ]; then
  cargo deny check bans
fi

echo "==> Checking structural override ratchet (ADR-0001)"
python3 scripts/check-override-ratchet.py

echo "==> Checking scripts/uninstall.sh (Bash 3.2 syntax + dry-run + tests)"
/bin/bash -n scripts/test-uninstall.sh
/bin/bash ./scripts/test-uninstall.sh

echo "==> Running cargo fmt --check across workspace crates (excluding vendored .owo-spec)"
cargo fmt -p owo-config -p owo-ipc -p owo-cli -p owo-fetch -p owo-hw-broker -p owod -- --check

echo "==> Running cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> Running cargo test --workspace --locked"
cargo test --workspace --locked

echo "==> Running release-build zero-sim-symbol gate (VERIFICATION.md §3.3) & 2 MiB size check"
for pkg in owod owo-cli; do
  PKG_FEATURES="$(cargo tree -p "$pkg" -e features --locked)"
  if printf '%s\n' "$PKG_FEATURES" | grep -q 'owo-ctl feature "sim"'; then
    echo "ERROR: owo-ctl sim feature enabled in default ${pkg} build!" >&2
    exit 1
  fi
done
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
SIM_PATTERN='owo_ctl[0-9a-z_]*sim|InMemoryTransport|InMemoryListener|SimClock|SimPeerAuth'
FOUND_RLIB=0
while IFS= read -r rlib; do
  if [ ! -f "$rlib" ]; then
    continue
  fi
  FOUND_RLIB=1
  ALL_SYMS="$(nm -g "$rlib")"
  SYM_COUNT="$(printf '%s\n' "$ALL_SYMS" | grep -c 'owo_ctl' || true)"
  if [ "$SYM_COUNT" -eq 0 ]; then
    echo "ERROR: nm -g parsed zero owo_ctl symbols from ${rlib}" >&2
    exit 1
  fi
  SIM_SYMS="$(printf '%s\n' "$ALL_SYMS" | grep -E "$SIM_PATTERN" || true)"
  if [ -n "$SIM_SYMS" ]; then
    printf 'ERROR: sim symbols leaked into %s:\n%s\n' "$rlib" "$SIM_SYMS" >&2
    exit 1
  fi
done < <(find "${TARGET_DIR}/debug" -name 'libowo_ctl*.rlib' -type f)
if [ "$FOUND_RLIB" -eq 0 ]; then
  echo "ERROR: missing default-feature libowo_ctl*.rlib artifact under ${TARGET_DIR}/debug for zero-sim-symbol gate" >&2
  exit 1
fi
cargo build --release --locked --bins
for bin_name in owo owod owo-fetch owo-hw-broker; do
  BIN="${TARGET_DIR}/release/${bin_name}"
  if [ ! -f "$BIN" ]; then
    echo "ERROR: missing release binary: ${BIN}" >&2
    exit 1
  fi
  BIN_STRINGS="$(strings "$BIN")"
  SIM_BIN_STRINGS="$(printf '%s\n' "$BIN_STRINGS" | grep -E 'InMemoryTransport|InMemoryListener|SimClock|SimPeerAuth|owo_ctl::sim' || true)"
  if [ -n "$SIM_BIN_STRINGS" ]; then
    printf 'ERROR: sim strings leaked into release binary %s:\n%s\n' "$BIN" "$SIM_BIN_STRINGS" >&2
    exit 1
  fi
  SIZE_BYTES="$(stat -f '%z' "$BIN")"
  echo "${bin_name} release binary size: ${SIZE_BYTES} bytes"
  if [ "$SIZE_BYTES" -gt 2097152 ]; then
    echo "ERROR: ${bin_name} binary exceeds 2 MiB budget (${SIZE_BYTES} bytes)" >&2
    exit 1
  fi
done

echo "==> All CI checks passed"
