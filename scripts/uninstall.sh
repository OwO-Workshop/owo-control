#!/usr/bin/env bash
set -euo pipefail

# Clean removal contract for OwO Control (Tier-1 default, Tier-2 --purge-data).

DRY_RUN=0
PURGE_DATA=0
ASSUME_YES=0

OWOD_LAUNCH_AGENT_LABEL="dev.constdecimalserrno.owod"
HW_BROKER_LAUNCH_AGENT_LABEL="dev.constdecimalserrno.owo-hw-broker"
TCC_BUNDLE_ID="dev.constdecimalserrno.owo-control"

usage() {
  cat <<'EOF'
Usage: scripts/uninstall.sh [OPTIONS]

Cleanly removes OwO Control (bin/owo, libexec/{owod,owo-hw-broker,owo-fetch},
LaunchAgents, runtime sockets, and abilities cache) following The OwO Line
clean removal contract.

Options:
  --purge-data   Tier-2 crypto-shred: delete macOS Keychain keys FIRST, then
                 remove OwO Control config, runtime state, and reset TCC.
  --dry-run      Print every action and path without modifying the system.
  --yes, -y      Non-interactive confirmation (required when stdin is not a TTY).
  -h, --help     Show this help message and exit.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      ;;
    --purge-data)
      PURGE_DATA=1
      ;;
    --yes|-y)
      ASSUME_YES=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'ERROR: unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

strip_trailing_slashes() {
  local p="$1"
  while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do
    p="${p%/}"
  done
  printf '%s' "$p"
}

if [ -z "${HOME:-}" ]; then
  printf 'ERROR: HOME environment variable is not set\n' >&2
  exit 1
fi

case "$HOME" in
  /*) ;;
  *)
    printf 'ERROR: HOME must be an absolute path: %s\n' "$HOME" >&2
    exit 1
    ;;
esac

HOME_DIR="$(strip_trailing_slashes "$HOME")"
if [ "$HOME_DIR" = "/" ]; then
  printf 'ERROR: refusing to operate with HOME=/\n' >&2
  exit 1
fi
case "/${HOME_DIR}/" in
  */../*)
    printf 'ERROR: refusing HOME with .. traversal: %s\n' "$HOME_DIR" >&2
    exit 1
    ;;
esac
case "$HOME_DIR" in
  *$'\n'*|*$'\r'*)
    printf 'ERROR: refusing HOME containing control characters\n' >&2
    exit 1
    ;;
esac

validate_safe_path() {
  local p="$1"
  if [ -z "$p" ]; then
    printf 'ERROR: refusing empty path\n' >&2
    exit 1
  fi
  case "$p" in
    /*) ;;
    *)
      printf 'ERROR: refusing non-absolute path: %s\n' "$p" >&2
      exit 1
      ;;
  esac
  local norm
  norm="$(strip_trailing_slashes "$p")"
  if [ "$norm" = "/" ] || [ "$norm" = "$HOME_DIR" ]; then
    printf 'ERROR: refusing protected root path: %s\n' "$p" >&2
    exit 1
  fi
  case "$norm" in
    /tmp|/tmp/*|/private/tmp|/private/tmp/*)
      printf 'ERROR: refusing /tmp path: %s\n' "$p" >&2
      exit 1
      ;;
  esac
  case "/${norm}/" in
    */../*)
      printf 'ERROR: refusing path with .. traversal: %s\n' "$p" >&2
      exit 1
      ;;
  esac
  case "$norm" in
    *$'\n'*|*$'\r'*)
      printf 'ERROR: refusing path containing control characters\n' >&2
      exit 1
      ;;
  esac
}

refuse_if_symlink() {
  local p="$1"
  if [ -L "$p" ]; then
    printf 'ERROR: refusing symlink target: %s\n' "$p" >&2
    exit 1
  fi
}

resolve_darwin_tmp_dir() {
  local raw="${DARWIN_USER_TEMP_DIR:-}"
  if [ -z "$raw" ]; then
    raw="$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null || true)"
  fi
  if [ -z "$raw" ]; then
    return 0
  fi
  case "$raw" in
    /*) ;;
    *) return 0 ;;
  esac
  local norm
  norm="$(strip_trailing_slashes "$raw")"
  if [ "$norm" = "/" ] || [ "$norm" = "$HOME_DIR" ]; then
    return 0
  fi
  case "$norm" in
    /tmp|/tmp/*|/private/tmp|/private/tmp/*|*$'\n'*|*$'\r'*)
      return 0
      ;;
  esac
  case "/${norm}/" in
    */../*)
      return 0
      ;;
  esac
  if [ -d "$norm" ] && [ ! -L "$norm" ]; then
    printf '%s' "$norm"
  fi
}

safe_rm_file() {
  local p="$1"
  validate_safe_path "$p"
  refuse_if_symlink "$p"
  if [ ! -e "$p" ]; then
    return 0
  fi
  if [ -d "$p" ]; then
    printf 'ERROR: expected file/socket but found directory: %s\n' "$p" >&2
    exit 1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] rm -f -- %s\n' "$p"
  else
    rm -f -- "$p"
    printf 'Removed: %s\n' "$p"
  fi
}

safe_rm_dir() {
  local d="$1"
  validate_safe_path "$d"
  refuse_if_symlink "$d"
  if [ ! -e "$d" ]; then
    return 0
  fi
  if [ ! -d "$d" ]; then
    printf 'ERROR: expected directory but found non-directory: %s\n' "$d" >&2
    exit 1
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] rm -rf -- %s\n' "$d"
  else
    rm -rf -- "$d"
    printf 'Removed directory: %s\n' "$d"
  fi
}

safe_rmdir_if_empty() {
  local d="$1"
  validate_safe_path "$d"
  refuse_if_symlink "$d"
  if [ ! -d "$d" ]; then
    return 0
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] rmdir -- %s (if empty)\n' "$d"
  else
    if rmdir -- "$d" 2>/dev/null; then
      printf 'Removed empty directory: %s\n' "$d"
    fi
  fi
}

preflight_validate() {
  local launch_agents_dir="${HOME_DIR}/Library/LaunchAgents"
  local app_support_owo="${HOME_DIR}/Library/Application Support/owo"
  local config_owo="${HOME_DIR}/.config/owo"
  local logs_owo="${HOME_DIR}/Library/Logs/owo"
  local caches_fetch="${HOME_DIR}/Library/Caches/owo-fetch"
  local dir
  local bin_name

  refuse_if_symlink "$launch_agents_dir"
  refuse_if_symlink "${launch_agents_dir}/${OWOD_LAUNCH_AGENT_LABEL}.plist"
  refuse_if_symlink "${launch_agents_dir}/${HW_BROKER_LAUNCH_AGENT_LABEL}.plist"
  refuse_if_symlink "$app_support_owo"
  refuse_if_symlink "${app_support_owo}/hardware"
  refuse_if_symlink "${app_support_owo}/owod.sock"
  refuse_if_symlink "${app_support_owo}/.owod.lock"
  refuse_if_symlink "${app_support_owo}/ui.sock"
  refuse_if_symlink "${app_support_owo}/.ui.sock.lock"
  refuse_if_symlink "${app_support_owo}/cache"
  refuse_if_symlink "${app_support_owo}/cache/abilities"
  refuse_if_symlink "${app_support_owo}/hardware/control.sock"
  refuse_if_symlink "${app_support_owo}/hardware/.control.sock.lock"
  refuse_if_symlink "${app_support_owo}/hardware/broker.sock"
  refuse_if_symlink "${app_support_owo}/hardware/.broker.sock.lock"
  refuse_if_symlink "$logs_owo"
  refuse_if_symlink "${logs_owo}/owod.out.log"
  refuse_if_symlink "${logs_owo}/owod.err.log"
  refuse_if_symlink "${logs_owo}/hw-broker.out.log"
  refuse_if_symlink "${logs_owo}/hw-broker.err.log"
  refuse_if_symlink "$caches_fetch"

  refuse_if_symlink "${HOME_DIR}/.local/libexec"
  for bin_name in owod owo-hw-broker owo-fetch; do
    refuse_if_symlink "${HOME_DIR}/.local/libexec/${bin_name}"
  done

  for dir in "${HOME_DIR}/.local/bin" "${HOME_DIR}/.cargo/bin"; do
    refuse_if_symlink "$dir"
    for bin_name in owo owod owo-hw-broker owo-fetch; do
      refuse_if_symlink "${dir}/${bin_name}"
    done
  done

  if [ "$PURGE_DATA" -eq 1 ]; then
    refuse_if_symlink "$config_owo"
    refuse_if_symlink "${config_owo}/services"
    refuse_if_symlink "${config_owo}/owo.toml"
    refuse_if_symlink "${config_owo}/mcp-policy.toml"
    refuse_if_symlink "${config_owo}/.owo-config.lock"
    refuse_if_symlink "${config_owo}/services/hardware.json"
    refuse_if_symlink "${config_owo}/services/.owo-config.lock"
    refuse_if_symlink "${app_support_owo}/control"
    refuse_if_symlink "${app_support_owo}/approvals"
    refuse_if_symlink "${app_support_owo}/mcp"
  fi
}

confirm_or_abort() {
  if [ "$DRY_RUN" -eq 1 ] || [ "$ASSUME_YES" -eq 1 ]; then
    return 0
  fi
  if [ ! -t 0 ]; then
    printf 'ERROR: non-interactive shell requires --yes (or --dry-run)\n' >&2
    exit 1
  fi
  if [ "$PURGE_DATA" -eq 1 ]; then
    printf 'Tier-2 uninstall (--purge-data) will crypto-shred Keychain keys and delete OwO Control config & data.\n'
  else
    printf 'Tier-1 uninstall will stop owod and owo-hw-broker and remove binaries, libexec/ helpers, LaunchAgents, runtime sockets, and abilities cache (keeping config & data).\n'
  fi
  printf 'Proceed? [y/N] '
  local reply=""
  if ! IFS= read -r reply; then
    printf 'Aborted.\n' >&2
    exit 1
  fi
  case "$reply" in
    y|Y|yes|YES)
      return 0
      ;;
    *)
      printf 'Aborted.\n' >&2
      exit 1
      ;;
  esac
}

stop_services_and_launch_agent() {
  local uid_num
  uid_num="$(id -u)"
  local label
  local proc_name

  for label in "$OWOD_LAUNCH_AGENT_LABEL" "$HW_BROKER_LAUNCH_AGENT_LABEL"; do
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] launchctl bootout gui/%s/%s\n' "$uid_num" "$label"
    else
      if command -v launchctl >/dev/null 2>&1; then
        launchctl bootout "gui/${uid_num}/${label}" >/dev/null 2>&1 || true
      fi
    fi
  done

  for proc_name in owod owo-hw-broker; do
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] pkill -u %s -x %s\n' "$uid_num" "$proc_name"
    else
      if command -v pkill >/dev/null 2>&1; then
        pkill -u "$uid_num" -x "$proc_name" >/dev/null 2>&1 || true
      fi
    fi
  done

  for label in "$OWOD_LAUNCH_AGENT_LABEL" "$HW_BROKER_LAUNCH_AGENT_LABEL"; do
    safe_rm_file "${HOME_DIR}/Library/LaunchAgents/${label}.plist"
  done
}

crypto_shred_keychain() {
  if [ "$DRY_RUN" -eq 0 ] && ! command -v security >/dev/null 2>&1; then
    printf 'ERROR: macOS security CLI not found; refusing Tier-2 purge without Keychain crypto-shred\n' >&2
    exit 1
  fi

  local svc
  for svc in "dev.constdecimalserrno.owo-control" "dev.constdecimalserrno.owo" "owo-control"; do
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] security delete-generic-password -s %s\n' "$svc"
      continue
    fi
    local attempts=0
    local drained=0
    while [ "$attempts" -lt 64 ]; do
      local rc=0
      security delete-generic-password -s "$svc" >/dev/null 2>&1 || rc=$?
      if [ "$rc" -eq 0 ]; then
        printf 'Deleted Keychain item for service: %s\n' "$svc"
        attempts=$((attempts + 1))
      elif [ "$rc" -eq 44 ]; then
        drained=1
        break
      else
        printf 'ERROR: Keychain crypto-shred failed for service %s (security exit %s); aborting before deleting disk data\n' "$svc" "$rc" >&2
        exit 1
      fi
    done
    if [ "$drained" -eq 0 ]; then
      printf 'ERROR: Keychain crypto-shred hit iteration cap for service %s; aborting before deleting disk data\n' "$svc" >&2
      exit 1
    fi
  done
}

remove_binaries() {
  local dir
  local bin_name
  for bin_name in owod owo-hw-broker owo-fetch; do
    safe_rm_file "${HOME_DIR}/.local/libexec/${bin_name}"
  done
  for dir in "${HOME_DIR}/.local/bin" "${HOME_DIR}/.cargo/bin"; do
    for bin_name in owo owod owo-hw-broker owo-fetch; do
      safe_rm_file "${dir}/${bin_name}"
    done
  done

  if [ -e "/opt/homebrew/bin/owo" ] || [ -L "/opt/homebrew/bin/owo" ]; then
    printf 'Note: Homebrew-managed binaries detected under /opt/homebrew/bin; run `brew uninstall owo` to remove the Homebrew formula.\n'
  fi
}

remove_runtime_sockets_and_logs() {
  local app_support_owo="${HOME_DIR}/Library/Application Support/owo"
  local logs_owo="${HOME_DIR}/Library/Logs/owo"

  safe_rm_file "${app_support_owo}/owod.sock"
  safe_rm_file "${app_support_owo}/.owod.lock"
  safe_rm_file "${app_support_owo}/ui.sock"
  safe_rm_file "${app_support_owo}/.ui.sock.lock"
  safe_rm_file "${app_support_owo}/hardware/control.sock"
  safe_rm_file "${app_support_owo}/hardware/.control.sock.lock"
  safe_rm_file "${app_support_owo}/hardware/broker.sock"
  safe_rm_file "${app_support_owo}/hardware/.broker.sock.lock"
  safe_rm_dir "${app_support_owo}/cache/abilities"
  safe_rm_file "${logs_owo}/owod.out.log"
  safe_rm_file "${logs_owo}/owod.err.log"
  safe_rm_file "${logs_owo}/hw-broker.out.log"
  safe_rm_file "${logs_owo}/hw-broker.err.log"
  safe_rm_dir "${HOME_DIR}/Library/Caches/owo-fetch"

  local darwin_tmp
  darwin_tmp="$(resolve_darwin_tmp_dir)"
  if [ -n "$darwin_tmp" ]; then
    # Scope strictly to owo-control entries so sibling products (e.g. owo-ssh) are untouched.
    local entry
    for entry in "${darwin_tmp}"/owo-fetch "${darwin_tmp}"/owo-control* "${darwin_tmp}"/owo-ui* "${darwin_tmp}"/owo-hw-broker* "${darwin_tmp}"/owod*; do
      if [ ! -e "$entry" ] && [ ! -L "$entry" ]; then
        continue
      fi
      if [ -d "$entry" ] && [ ! -L "$entry" ]; then
        safe_rm_dir "$entry"
      else
        safe_rm_file "$entry"
      fi
    done
    if [ -d "${darwin_tmp}/owo" ] && [ ! -L "${darwin_tmp}/owo" ]; then
      safe_rm_file "${darwin_tmp}/owo/owod.sock"
      safe_rm_file "${darwin_tmp}/owo/.owod.lock"
      safe_rm_file "${darwin_tmp}/owo/ui.sock"
      safe_rm_file "${darwin_tmp}/owo/.ui.sock.lock"
    fi
  fi
}

purge_control_data_and_config() {
  local app_support_owo="${HOME_DIR}/Library/Application Support/owo"
  local config_owo="${HOME_DIR}/.config/owo"
  local logs_owo="${HOME_DIR}/Library/Logs/owo"

  safe_rm_dir "${app_support_owo}/control"
  safe_rm_dir "${app_support_owo}/hardware"
  safe_rm_dir "${app_support_owo}/approvals"
  safe_rm_dir "${app_support_owo}/mcp"

  safe_rm_file "${config_owo}/owo.toml"
  safe_rm_file "${config_owo}/mcp-policy.toml"
  safe_rm_file "${config_owo}/services/hardware.json"
  safe_rm_file "${config_owo}/services/.owo-config.lock"
  safe_rm_file "${config_owo}/.owo-config.lock"

  safe_rmdir_if_empty "${config_owo}/services"
  safe_rmdir_if_empty "$config_owo"
  safe_rmdir_if_empty "$logs_owo"
  safe_rmdir_if_empty "${app_support_owo}/cache"
  safe_rmdir_if_empty "$app_support_owo"
}

reset_tcc() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] tccutil reset All %s\n' "$TCC_BUNDLE_ID"
  else
    if command -v tccutil >/dev/null 2>&1; then
      tccutil reset All "$TCC_BUNDLE_ID" >/dev/null 2>&1 || true
    fi
  fi
}

confirm_or_abort
preflight_validate

if [ "$PURGE_DATA" -eq 1 ]; then
  # Tier-2 crypto-shred order: delete Keychain keys FIRST before touching any data on disk.
  crypto_shred_keychain
fi

stop_services_and_launch_agent
remove_binaries
remove_runtime_sockets_and_logs

if [ "$PURGE_DATA" -eq 1 ]; then
  purge_control_data_and_config
  reset_tcc
fi

if [ "$DRY_RUN" -eq 1 ]; then
  printf 'Dry run complete. No files or system state were modified.\n'
else
  printf 'OwO Control uninstall complete.\n'
fi
