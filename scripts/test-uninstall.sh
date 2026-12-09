#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
UNINSTALL_SCRIPT="${ROOT_DIR}/scripts/uninstall.sh"

is_safe_temp_base() {
  local d="$1"
  [ -n "$d" ] && [ -d "$d" ] || return 1
  case "$d" in
    /tmp|/tmp/*|/private/tmp|/private/tmp/*) return 1 ;;
  esac
  return 0
}

TEST_BASE=""
for candidate in "${RUNNER_TEMP:-}" "${TMPDIR:-}" "$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null || true)"; do
  if is_safe_temp_base "$candidate"; then
    TEST_BASE="$candidate"
    break
  fi
done
if [ -z "$TEST_BASE" ]; then
  echo "ERROR: Could not resolve non-/tmp temp base directory (RUNNER_TEMP/TMPDIR/DARWIN_USER_TEMP_DIR)" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TEST_BASE%/}/owo-uninstall-test.XXXXXX")"
chmod 0700 "$WORK_DIR"
cleanup() {
  rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT INT TERM

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

assert_exists() {
  if [ ! -e "$1" ] && [ ! -L "$1" ]; then
    fail "expected path to exist: $1"
  fi
}

assert_absent() {
  if [ -e "$1" ] || [ -L "$1" ]; then
    fail "expected path to be absent: $1"
  fi
}

setup_mock_bin() {
  local mock_bin="$1"
  local call_log="$2"
  local sentinel_file="$3"
  local sec_fail_code="${4:-0}"

  mkdir -p -- "$mock_bin"
  : > "$call_log"

  local cmd
  for cmd in launchctl pkill tccutil; do
    cat > "${mock_bin}/${cmd}" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '${cmd} %s\n' "\$*" >> "${call_log}"
exit 0
EOF
    chmod 0755 "${mock_bin}/${cmd}"
  done

  cat > "${mock_bin}/security" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ "${sec_fail_code}" -ne 0 ]; then
  exit "${sec_fail_code}"
fi
if [ -n "${sentinel_file}" ] && [ ! -f "${sentinel_file}" ]; then
  printf 'ERROR: sentinel already deleted before security call\n' >&2
  exit 99
fi
printf 'security %s\n' "\$*" >> "${call_log}"
STATE_FILE="${mock_bin}/.sec-seen-\$(printf '%s' "\$*" | tr -c 'A-Za-z0-9' '_')"
if [ -f "\$STATE_FILE" ]; then
  exit 44
fi
: > "\$STATE_FILE"
exit 0
EOF
  chmod 0755 "${mock_bin}/security"
}

populate_fake_home() {
  local fake_home="$1"
  local fake_darwin_tmp="$2"
  local with_sibling="$3"

  mkdir -p -- \
    "${fake_home}/.local/bin" \
    "${fake_home}/.local/libexec" \
    "${fake_home}/.cargo/bin" \
    "${fake_home}/Library/LaunchAgents" \
    "${fake_home}/Library/Application Support/owo/control" \
    "${fake_home}/Library/Application Support/owo/hardware" \
    "${fake_home}/Library/Application Support/owo/approvals" \
    "${fake_home}/Library/Application Support/owo/mcp" \
    "${fake_home}/Library/Application Support/owo/cache/abilities" \
    "${fake_home}/Library/Logs/owo" \
    "${fake_home}/Library/Caches/owo-fetch" \
    "${fake_home}/.config/owo/services" \
    "${fake_darwin_tmp}/owo-fetch"

  printf '#!/bin/sh\nexit 0\n' > "${fake_home}/.local/bin/owo"
  printf '#!/bin/sh\nexit 0\n' > "${fake_home}/.local/bin/owod"
  printf '#!/bin/sh\nexit 0\n' > "${fake_home}/.local/bin/owo-fetch"
  printf '#!/bin/sh\nexit 0\n' > "${fake_home}/.cargo/bin/owo-hw-broker"
  printf '#!/bin/sh\nexit 0\n' > "${fake_home}/.local/libexec/owod"
  printf '#!/bin/sh\nexit 0\n' > "${fake_home}/.local/libexec/owo-fetch"
  printf '#!/bin/sh\nexit 0\n' > "${fake_home}/.local/libexec/owo-hw-broker"
  chmod 0755 \
    "${fake_home}/.local/bin/owo" \
    "${fake_home}/.local/bin/owod" \
    "${fake_home}/.local/bin/owo-fetch" \
    "${fake_home}/.cargo/bin/owo-hw-broker" \
    "${fake_home}/.local/libexec/owod" \
    "${fake_home}/.local/libexec/owo-fetch" \
    "${fake_home}/.local/libexec/owo-hw-broker"

  printf '<plist/>\n' > "${fake_home}/Library/LaunchAgents/dev.constdecimalserrno.owod.plist"
  printf '<plist/>\n' > "${fake_home}/Library/LaunchAgents/dev.constdecimalserrno.owo-hw-broker.plist"
  : > "${fake_home}/Library/Application Support/owo/owod.sock"
  : > "${fake_home}/Library/Application Support/owo/.owod.lock"
  : > "${fake_home}/Library/Application Support/owo/ui.sock"
  : > "${fake_home}/Library/Application Support/owo/hardware/control.sock"
  : > "${fake_home}/Library/Application Support/owo/hardware/broker.sock"
  printf '{}\n' > "${fake_home}/Library/Application Support/owo/cache/abilities/mux.json"
  : > "${fake_darwin_tmp}/owo-ui-test.sock"
  : > "${fake_darwin_tmp}/owo-fetch/stage.tmp"
  printf 'owod log\n' > "${fake_home}/Library/Logs/owo/owod.out.log"
  printf 'owod err\n' > "${fake_home}/Library/Logs/owo/owod.err.log"
  printf 'broker log\n' > "${fake_home}/Library/Logs/owo/hw-broker.out.log"
  printf 'broker err\n' > "${fake_home}/Library/Logs/owo/hw-broker.err.log"

  printf 'state\n' > "${fake_home}/Library/Application Support/owo/control/state.dat"
  printf '{}\n' > "${fake_home}/Library/Application Support/owo/approvals/card.json"
  printf '{}\n' > "${fake_home}/Library/Application Support/owo/mcp/audit.jsonl"

  printf 'profile = "default"\n' > "${fake_home}/.config/owo/owo.toml"
  printf '[services]\n' > "${fake_home}/.config/owo/mcp-policy.toml"
  printf '{}\n' > "${fake_home}/.config/owo/services/hardware.json"
  : > "${fake_home}/.config/owo/.owo-config.lock"
  : > "${fake_home}/.config/owo/services/.owo-config.lock"

  if [ "$with_sibling" = "1" ]; then
    mkdir -p -- "${fake_home}/Library/Application Support/owo/speak" "${fake_darwin_tmp}/owo-ssh"
    printf 'encrypted\n' > "${fake_home}/Library/Application Support/owo/speak/vault.owoe"
    printf 'enabled = true\n' > "${fake_home}/.config/owo/speak.toml"
    : > "${fake_darwin_tmp}/owo-ssh/mux-control.sock"
  fi
}

echo "==> Test 1: Bash 3.2 syntax and static security checks"
if [ ! -x "$UNINSTALL_SCRIPT" ]; then
  fail "scripts/uninstall.sh must exist and be executable"
fi
/bin/bash -n "$UNINSTALL_SCRIPT"
if ! head -n 5 "$UNINSTALL_SCRIPT" | grep -q 'set -euo pipefail'; then
  fail "scripts/uninstall.sh must set -euo pipefail"
fi
if grep -v '^[[:space:]]*#' "$UNINSTALL_SCRIPT" | grep -nE '(^|[[:space:];|&])(eval|sh[[:space:]]+-c|bash[[:space:]]+-c)\b'; then
  fail "scripts/uninstall.sh must not use eval, sh -c, or bash -c"
fi

echo "==> Test 2: --help and unknown flag fail-closed"
HELP_OUT="$(/bin/bash "$UNINSTALL_SCRIPT" --help)"
printf '%s\n' "$HELP_OUT" | grep -q -- '--dry-run' || fail "--help missing --dry-run"
printf '%s\n' "$HELP_OUT" | grep -q -- '--purge-data' || fail "--help missing --purge-data"
printf '%s\n' "$HELP_OUT" | grep -q -- '--yes' || fail "--help missing --yes"

if /bin/bash "$UNINSTALL_SCRIPT" --bogus >/dev/null 2>&1; then
  fail "unknown flag --bogus should fail closed"
fi

echo "==> Test 3: Non-TTY without --yes and HOME=// fail closed"
T3_HOME="${WORK_DIR}/t3-home"
T3_TMP="${WORK_DIR}/t3-tmp"
T3_BIN="${WORK_DIR}/t3-bin"
T3_LOG="${WORK_DIR}/t3-calls.log"
populate_fake_home "$T3_HOME" "$T3_TMP" 0
setup_mock_bin "$T3_BIN" "$T3_LOG" ""
if HOME="$T3_HOME" DARWIN_USER_TEMP_DIR="$T3_TMP" PATH="${T3_BIN}:${PATH}" \
   /bin/bash "$UNINSTALL_SCRIPT" </dev/null >/dev/null 2>&1; then
  fail "non-TTY uninstall without --yes should fail closed"
fi
if HOME="//" /bin/bash "$UNINSTALL_SCRIPT" --dry-run >/dev/null 2>&1; then
  fail "HOME=// should fail closed"
fi
assert_exists "${T3_HOME}/.local/bin/owo"
assert_exists "${T3_HOME}/Library/LaunchAgents/dev.constdecimalserrno.owo-hw-broker.plist"

echo "==> Test 4: --dry-run (Tier-1) and --purge-data --dry-run (Tier-2) modify nothing"
T4_HOME="${WORK_DIR}/t4-home"
T4_TMP="${WORK_DIR}/t4-tmp"
T4_BIN="${WORK_DIR}/t4-bin"
T4_LOG="${WORK_DIR}/t4-calls.log"
populate_fake_home "$T4_HOME" "$T4_TMP" 1
setup_mock_bin "$T4_BIN" "$T4_LOG" ""

DRY1_OUT="$(HOME="$T4_HOME" DARWIN_USER_TEMP_DIR="$T4_TMP" PATH="${T4_BIN}:${PATH}" \
  /bin/bash "$UNINSTALL_SCRIPT" --dry-run)"
printf '%s\n' "$DRY1_OUT" | grep -q 'dev.constdecimalserrno.owod' || fail "Tier-1 dry-run missing owod LaunchAgent"
printf '%s\n' "$DRY1_OUT" | grep -q 'dev.constdecimalserrno.owo-hw-broker' || fail "Tier-1 dry-run missing hw-broker LaunchAgent"
printf '%s\n' "$DRY1_OUT" | grep -q 'libexec/owod' || fail "Tier-1 dry-run missing libexec/owod"
printf '%s\n' "$DRY1_OUT" | grep -q 'owo-fetch' || fail "Tier-1 dry-run missing owo-fetch"
if printf '%s\n' "$DRY1_OUT" | grep -q 'security delete-generic-password'; then
  fail "Tier-1 dry-run should not mention Keychain deletion"
fi

DRY2_OUT="$(HOME="$T4_HOME" DARWIN_USER_TEMP_DIR="$T4_TMP" PATH="${T4_BIN}:${PATH}" \
  /bin/bash "$UNINSTALL_SCRIPT" --purge-data --dry-run)"
printf '%s\n' "$DRY2_OUT" | grep -q 'security delete-generic-password' || fail "Tier-2 dry-run missing Keychain crypto-shred"
printf '%s\n' "$DRY2_OUT" | grep -q 'tccutil reset All' || fail "Tier-2 dry-run missing tccutil reset"

if [ -s "$T4_LOG" ]; then
  fail "dry-run invoked external commands: $(cat "$T4_LOG")"
fi
assert_exists "${T4_HOME}/.local/bin/owo"
assert_exists "${T4_HOME}/Library/Application Support/owo/control/state.dat"
assert_exists "${T4_HOME}/.config/owo/owo.toml"

echo "==> Test 5: Tier-1 (--yes) removes binaries/agent/sockets and preserves config/vaults/owo-ssh"
T5_HOME="${WORK_DIR}/t5-home"
T5_TMP="${WORK_DIR}/t5-tmp"
T5_BIN="${WORK_DIR}/t5-bin"
T5_LOG="${WORK_DIR}/t5-calls.log"
populate_fake_home "$T5_HOME" "$T5_TMP" 1
setup_mock_bin "$T5_BIN" "$T5_LOG" ""

HOME="$T5_HOME" DARWIN_USER_TEMP_DIR="$T5_TMP" PATH="${T5_BIN}:${PATH}" \
  /bin/bash "$UNINSTALL_SCRIPT" --yes >/dev/null

grep -q 'launchctl bootout gui/.*dev.constdecimalserrno.owod' "$T5_LOG" || fail "Tier-1 did not call launchctl bootout for owod"
grep -q 'launchctl bootout gui/.*dev.constdecimalserrno.owo-hw-broker' "$T5_LOG" || fail "Tier-1 did not call launchctl bootout for owo-hw-broker"
grep -qE 'pkill -u [0-9]+ -x owod' "$T5_LOG" || fail "Tier-1 did not stop owod with UID scope"
grep -qE 'pkill -u [0-9]+ -x owo-hw-broker' "$T5_LOG" || fail "Tier-1 did not stop owo-hw-broker with UID scope"
if grep -q 'security ' "$T5_LOG"; then
  fail "Tier-1 must not touch Keychain"
fi
if grep -q 'tccutil ' "$T5_LOG"; then
  fail "Tier-1 must not run tccutil"
fi

assert_absent "${T5_HOME}/.local/bin/owo"
assert_absent "${T5_HOME}/.local/bin/owod"
assert_absent "${T5_HOME}/.local/bin/owo-fetch"
assert_absent "${T5_HOME}/.cargo/bin/owo-hw-broker"
assert_absent "${T5_HOME}/.local/libexec/owod"
assert_absent "${T5_HOME}/.local/libexec/owo-fetch"
assert_absent "${T5_HOME}/.local/libexec/owo-hw-broker"
assert_absent "${T5_HOME}/Library/LaunchAgents/dev.constdecimalserrno.owod.plist"
assert_absent "${T5_HOME}/Library/LaunchAgents/dev.constdecimalserrno.owo-hw-broker.plist"
assert_absent "${T5_HOME}/Library/Application Support/owo/owod.sock"
assert_absent "${T5_HOME}/Library/Application Support/owo/.owod.lock"
assert_absent "${T5_HOME}/Library/Application Support/owo/ui.sock"
assert_absent "${T5_HOME}/Library/Application Support/owo/hardware/control.sock"
assert_absent "${T5_HOME}/Library/Application Support/owo/hardware/broker.sock"
assert_absent "${T5_HOME}/Library/Application Support/owo/cache/abilities"
assert_absent "${T5_TMP}/owo-ui-test.sock"
assert_absent "${T5_TMP}/owo-fetch"
assert_absent "${T5_HOME}/Library/Caches/owo-fetch"
assert_absent "${T5_HOME}/Library/Logs/owo/owod.out.log"
assert_absent "${T5_HOME}/Library/Logs/owo/owod.err.log"
assert_absent "${T5_HOME}/Library/Logs/owo/hw-broker.out.log"
assert_absent "${T5_HOME}/Library/Logs/owo/hw-broker.err.log"

assert_exists "${T5_HOME}/.config/owo/owo.toml"
assert_exists "${T5_HOME}/.config/owo/mcp-policy.toml"
assert_exists "${T5_HOME}/.config/owo/speak.toml"
assert_exists "${T5_HOME}/Library/Application Support/owo/control/state.dat"
assert_exists "${T5_HOME}/Library/Application Support/owo/speak/vault.owoe"
assert_exists "${T5_TMP}/owo-ssh/mux-control.sock"

echo "==> Test 6: Tier-2 (--purge-data --yes) crypto-shreds Keychain FIRST and preserves sibling products"
T6_HOME="${WORK_DIR}/t6-home"
T6_TMP="${WORK_DIR}/t6-tmp"
T6_BIN="${WORK_DIR}/t6-bin"
T6_LOG="${WORK_DIR}/t6-calls.log"
populate_fake_home "$T6_HOME" "$T6_TMP" 1
setup_mock_bin "$T6_BIN" "$T6_LOG" "${T6_HOME}/Library/Application Support/owo/control/state.dat"

HOME="$T6_HOME" DARWIN_USER_TEMP_DIR="$T6_TMP" PATH="${T6_BIN}:${PATH}" \
  /bin/bash "$UNINSTALL_SCRIPT" --purge-data --yes >/dev/null

grep -q 'security delete-generic-password' "$T6_LOG" || fail "Tier-2 did not delete Keychain items"
grep -q 'tccutil reset All dev.constdecimalserrno.owo-control' "$T6_LOG" || fail "Tier-2 did not run tccutil reset"

assert_absent "${T6_HOME}/Library/Application Support/owo/control"
assert_absent "${T6_HOME}/Library/Application Support/owo/hardware"
assert_absent "${T6_HOME}/Library/Application Support/owo/approvals"
assert_absent "${T6_HOME}/Library/Application Support/owo/mcp"
assert_absent "${T6_HOME}/.config/owo/owo.toml"
assert_absent "${T6_HOME}/.config/owo/mcp-policy.toml"
assert_absent "${T6_HOME}/.config/owo/services/hardware.json"

assert_exists "${T6_HOME}/.config/owo/speak.toml"
assert_exists "${T6_HOME}/Library/Application Support/owo/speak/vault.owoe"
assert_exists "${T6_TMP}/owo-ssh/mux-control.sock"

echo "==> Test 7: Tier-2 prunes empty OwO parent directories including .owo-config.lock"
T7_HOME="${WORK_DIR}/t7-home"
T7_TMP="${WORK_DIR}/t7-tmp"
T7_BIN="${WORK_DIR}/t7-bin"
T7_LOG="${WORK_DIR}/t7-calls.log"
populate_fake_home "$T7_HOME" "$T7_TMP" 0
setup_mock_bin "$T7_BIN" "$T7_LOG" "${T7_HOME}/Library/Application Support/owo/control/state.dat"

HOME="$T7_HOME" DARWIN_USER_TEMP_DIR="$T7_TMP" PATH="${T7_BIN}:${PATH}" \
  /bin/bash "$UNINSTALL_SCRIPT" --purge-data --yes >/dev/null

assert_absent "${T7_HOME}/.config/owo"
assert_absent "${T7_HOME}/Library/Application Support/owo"

echo "==> Test 8: Symlink targets are refused in preflight before any mutation"
T8_HOME="${WORK_DIR}/t8-home"
T8_TMP="${WORK_DIR}/t8-tmp"
T8_BIN="${WORK_DIR}/t8-bin"
T8_LOG="${WORK_DIR}/t8-calls.log"
T8_DECOY="${WORK_DIR}/t8-decoy.txt"
printf 'keep me\n' > "$T8_DECOY"
populate_fake_home "$T8_HOME" "$T8_TMP" 0
setup_mock_bin "$T8_BIN" "$T8_LOG" ""

rm -f -- "${T8_HOME}/Library/LaunchAgents/dev.constdecimalserrno.owo-hw-broker.plist"
ln -s -- "$T8_DECOY" "${T8_HOME}/Library/LaunchAgents/dev.constdecimalserrno.owo-hw-broker.plist"

if HOME="$T8_HOME" DARWIN_USER_TEMP_DIR="$T8_TMP" PATH="${T8_BIN}:${PATH}" \
   /bin/bash "$UNINSTALL_SCRIPT" --yes >/dev/null 2>&1; then
  fail "symlink LaunchAgent plist should fail closed"
fi
assert_exists "$T8_DECOY"
assert_exists "${T8_HOME}/.local/bin/owo"

T8B_HOME="${WORK_DIR}/t8b-home"
T8B_TMP="${WORK_DIR}/t8b-tmp"
T8B_LOG="${WORK_DIR}/t8b-calls.log"
T8B_BIN="${WORK_DIR}/t8b-bin"
populate_fake_home "$T8B_HOME" "$T8B_TMP" 0
setup_mock_bin "$T8B_BIN" "$T8B_LOG" ""
rm -f -- "${T8B_HOME}/.config/owo/owo.toml"
ln -s -- "$T8_DECOY" "${T8B_HOME}/.config/owo/owo.toml"

if HOME="$T8B_HOME" DARWIN_USER_TEMP_DIR="$T8B_TMP" PATH="${T8B_BIN}:${PATH}" \
   /bin/bash "$UNINSTALL_SCRIPT" --purge-data --yes >/dev/null 2>&1; then
  fail "symlink config file should fail closed"
fi
assert_exists "$T8_DECOY"
assert_exists "${T8B_HOME}/Library/Application Support/owo/control/state.dat"
if [ -s "$T8B_LOG" ]; then
  fail "preflight symlink refusal must abort before Keychain/launchctl mutations"
fi

T8C_HOME="${WORK_DIR}/t8c-home"
T8C_TMP="${WORK_DIR}/t8c-tmp"
T8C_LOG="${WORK_DIR}/t8c-calls.log"
T8C_BIN="${WORK_DIR}/t8c-bin"
populate_fake_home "$T8C_HOME" "$T8C_TMP" 0
setup_mock_bin "$T8C_BIN" "$T8C_LOG" ""
rm -f -- "${T8C_HOME}/Library/LaunchAgents/dev.constdecimalserrno.owod.plist"
ln -s -- "$T8_DECOY" "${T8C_HOME}/Library/LaunchAgents/dev.constdecimalserrno.owod.plist"

if HOME="$T8C_HOME" DARWIN_USER_TEMP_DIR="$T8C_TMP" PATH="${T8C_BIN}:${PATH}" \
   /bin/bash "$UNINSTALL_SCRIPT" --yes >/dev/null 2>&1; then
  fail "symlink owod LaunchAgent plist should fail closed"
fi
assert_exists "$T8_DECOY"
assert_exists "${T8C_HOME}/.local/libexec/owod"

T8D_HOME="${WORK_DIR}/t8d-home"
T8D_TMP="${WORK_DIR}/t8d-tmp"
T8D_LOG="${WORK_DIR}/t8d-calls.log"
T8D_BIN="${WORK_DIR}/t8d-bin"
populate_fake_home "$T8D_HOME" "$T8D_TMP" 0
setup_mock_bin "$T8D_BIN" "$T8D_LOG" ""
rm -f -- "${T8D_HOME}/.local/libexec/owod"
ln -s -- "$T8_DECOY" "${T8D_HOME}/.local/libexec/owod"

if HOME="$T8D_HOME" DARWIN_USER_TEMP_DIR="$T8D_TMP" PATH="${T8D_BIN}:${PATH}" \
   /bin/bash "$UNINSTALL_SCRIPT" --yes >/dev/null 2>&1; then
  fail "symlink libexec/owod helper should fail closed"
fi
assert_exists "$T8_DECOY"
assert_exists "${T8D_HOME}/.local/bin/owo"

echo "==> Test 9: Keychain error during Tier-2 fails closed before deleting disk data"
T9_HOME="${WORK_DIR}/t9-home"
T9_TMP="${WORK_DIR}/t9-tmp"
T9_BIN="${WORK_DIR}/t9-bin"
T9_LOG="${WORK_DIR}/t9-calls.log"
populate_fake_home "$T9_HOME" "$T9_TMP" 0
setup_mock_bin "$T9_BIN" "$T9_LOG" "" 36

if HOME="$T9_HOME" DARWIN_USER_TEMP_DIR="$T9_TMP" PATH="${T9_BIN}:${PATH}" \
   /bin/bash "$UNINSTALL_SCRIPT" --purge-data --yes >/dev/null 2>&1; then
  fail "Keychain exit 36 should fail closed during Tier-2 purge"
fi
assert_exists "${T9_HOME}/Library/Application Support/owo/control/state.dat"
assert_exists "${T9_HOME}/.config/owo/owo.toml"

echo "==> All uninstall.sh tests passed"
