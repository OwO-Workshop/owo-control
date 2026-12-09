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

echo "==> Auditing Cargo.lock, crates/, and entitlements/ for zero-network & loopback-isolation compliance"
BANNED_CRATES='name = "(reqwest|hyper|hyper-util|ureq|curl|curl-sys|socket2|tokio|tokio-rustls|rustls|native-tls|openssl-sys|h2|quinn|tungstenite|surf|isahc|attohttpc|http|mio|async-std|smol)"'
if [ -f "Cargo.lock" ] && grep -nE "$BANNED_CRATES" Cargo.lock; then
  echo "ERROR: Banned network/async crate detected in Cargo.lock!" >&2
  exit 1
fi
if git grep -nE '\bUdpSocket\b' -- 'crates/'; then
  echo "ERROR: UDP socket usage detected in crates/!" >&2
  exit 1
fi
# Isolate loopback-only std::net::TcpListener strictly to crates/owo-cli/src/ui_http.rs (and its integration tests).
if git grep -nE '\b(TcpStream|TcpListener)\b' -- 'crates/' ':!crates/owo-cli/src/ui_http.rs' ':!crates/owo-cli/tests/ui_server_tests.rs' ':!crates/owo-cli/tests/ui_launcher_tests.rs'; then
  echo "ERROR: TCP socket usage outside isolated crates/owo-cli/src/ui_http.rs!" >&2
  exit 1
fi
if [ -f "crates/owo-cli/src/ui_http.rs" ]; then
  if grep -nE '\bTcpStream\b|UNSPECIFIED|ToSocketAddrs|0\.0\.0\.0|\[::\]' crates/owo-cli/src/ui_http.rs; then
    echo "ERROR: Outbound TCP connect or non-loopback bind detected in ui_http.rs!" >&2
    exit 1
  fi
fi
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

echo "==> Checking scripts/uninstall.sh (Bash 3.2 syntax + dry-run + tests)"
/bin/bash -n scripts/test-uninstall.sh
/bin/bash ./scripts/test-uninstall.sh

echo "==> Running cargo fmt --check across workspace crates (excluding vendored .owo-spec)"
cargo fmt -p owo-config -p owo-ipc -p owo-cli -p owo-fetch -p owo-hw-broker -p owod -- --check

echo "==> Running cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> Running cargo test --workspace --locked"
cargo test --workspace --locked

echo "==> All CI checks passed"
