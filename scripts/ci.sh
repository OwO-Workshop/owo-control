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

echo "==> Auditing Cargo.lock, crates/, app-macos/, and entitlements/ for zero-network compliance"
BANNED_CRATES='name = "(reqwest|hyper|hyper-util|ureq|curl|curl-sys|socket2|tokio|tokio-rustls|rustls|native-tls|openssl-sys|h2|quinn|tungstenite|surf|isahc|attohttpc|http|mio|async-std|smol)"'
if [ -f "Cargo.lock" ] && grep -nE "$BANNED_CRATES" Cargo.lock; then
  echo "ERROR: Banned network/async crate detected in Cargo.lock!" >&2
  exit 1
fi
if grep -rnE '\b(TcpStream|TcpListener|UdpSocket)\b' crates/; then
  echo "ERROR: TCP/UDP network socket usage detected in crates/!" >&2
  exit 1
fi
if grep -rnE '\b(URLSession|CFNetwork|NSURLConnection|WKWebView|AF_INET)\b|^[[:space:]]*import[[:space:]]+Network\b' app-macos/src/; then
  echo "ERROR: Forbidden network API detected in Zone B1 app-macos/src/!" >&2
  exit 1
fi
if grep -qE 'com\.apple\.security\.network\.(client|server)' entitlements/owo-control.plist; then
  echo "ERROR: Zone B1 entitlements/owo-control.plist must declare zero network entitlements!" >&2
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

echo "==> Running cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "==> Running cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> Running cargo test --workspace --locked"
cargo test --workspace --locked

echo "==> Running Swift unit tests and Apple Silicon build for OwO Control.app"
bash -n app-macos/install.sh
./app-macos/install.sh test
./app-macos/install.sh build

echo "==> All CI checks passed"
