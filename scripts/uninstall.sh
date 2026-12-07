#!/usr/bin/env bash
set -euo pipefail

# Clean removal contract for OwO Control (Tier-1 default, Tier-2 --purge-data).

DRY_RUN=0
PURGE_DATA=0
ASSUME_YES=0

LAUNCH_AGENT_LABEL="dev.constdecimalserrno.owo-hw-broker"
TCC_BUNDLE_ID="dev.constdecimalserrno.owo-control"

usage() {
  cat <<'EOF'
Usage: scripts/uninstall.sh [OPTIONS]

Cleanly removes OwO Control (owo, owo-hw-broker, owo-fetch, LaunchAgent, and
runtime sockets) following The OwO Line clean removal contract.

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

if [ "$HOME" = "/" ]; then
  printf 'ERROR: refusing to operate with HOME=/\n' >&2
  exit 1
fi

HOME_DIR="${HOME%/}"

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
  if [ "$p" = "/" ] || [ "$p" = "$HOME_DIR" ]; then
    printf 'ERROR: refusing protected root path: %s\n' "$p" >&2
    exit 1
  fi
  case "$p" in
    /tmp|/tmp/*|/private/tmp|/private/tmp/*)
      printf 'ERROR: refusing /tmp path: %s\n' "$p" >&2
      exit 1
      ;;
  esac
  case "/${p}/" in
    */../*)
      printf 'ERROR: refusing path with .. traversal: %s\n' "$p" >&2
      exit 1
      ;;
  esac
  case "$p" in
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
    printf 'Tier-1 uninstall will stop owo-hw-broker and remove binaries, LaunchAgent, and runtime sockets (keeping config & data).\n'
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
  local launch_agents_dir="${HOME_DIR}/Library/LaunchAgents"
  local plist_path="${launch_agents_dir}/${LAUNCH_AGENT_LABEL}.plist"

  refuse_if_symlink "$launch_agents_dir"

  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] launchctl bootout gui/%s/%s\n' "$uid_num" "$LAUNCH_AGENT_LABEL"
    printf '[dry-run] pkill -x owo-hw-broker\n'
  else
    if command -v launchctl >/dev/null 2>&1; then
      launchctl bootout "gui/${uid_num}/${LAUNCH_AGENT_LABEL}" >/dev/null 2>&1 || true
    fi
    if command -v pkill >/dev/null 2>&1; then
      pkill -x owo-hw-broker >/dev/null 2>&1 || true
    fi
  fi

  safe_rm_file "$plist_path"
}

crypto_shred_keychain() {
  local svc
  for svc in "dev.constdecimalserrno.owo-control" "dev.constdecimalserrno.owo" "owo-control"; do
    if [ "$DRY_RUN" -eq 1 ]; then
      printf '[dry-run] security delete-generic-password -s %s\n' "$svc"
    else
      if command -v security >/dev/null 2>&1; then
        local attempts=0
        while [ "$attempts" -lt 64 ]; do
          if security delete-generic-password -s "$svc" >/dev/null 2>&1; then
            printf 'Deleted Keychain item for service: %s\n' "$svc"
            attempts=$((attempts + 1))
          else
            break
          fi
        done
      fi
    fi
  done
}

remove_binaries() {
  local dir
  local bin_name
  for dir in "${HOME_DIR}/.local/bin" "${HOME_DIR}/.cargo/bin"; do
    refuse_if_symlink "$dir"
    for bin_name in owo owo-hw-broker owo-fetch; do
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

  refuse_if_symlink "$app_support_owo"
  refuse_if_symlink "${app_support_owo}/hardware"
  refuse_if_symlink "$logs_owo"

  safe_rm_file "${app_support_owo}/ui.sock"
  safe_rm_file "${app_support_owo}/hardware/control.sock"
  safe_rm_file "${app_support_owo}/hardware/broker.sock"
  safe_rm_file "${logs_owo}/hw-broker.out.log"
  safe_rm_file "${logs_owo}/hw-broker.err.log"

  local darwin_tmp="${DARWIN_USER_TEMP_DIR:-}"
  if [ -z "$darwin_tmp" ]; then
    darwin_tmp="$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null || true)"
  fi
  if [ -n "$darwin_tmp" ]; then
    darwin_tmp="${darwin_tmp%/}"
    if [ -d "$darwin_tmp" ] && [ ! -L "$darwin_tmp" ]; then
      case "$darwin_tmp" in
        /tmp|/tmp/*|/private/tmp|/private/tmp/*)
          ;;
        *)
          local entry
          for entry in "${darwin_tmp}"/owo-*; do
            if [ ! -e "$entry" ] && [ ! -L "$entry" ]; then
              continue
            fi
            if [ -d "$entry" ] && [ ! -L "$entry" ]; then
              safe_rm_dir "$entry"
            else
              safe_rm_file "$entry"
            fi
          done
          ;;
      esac
    fi
  fi
}

purge_control_data_and_config() {
  local app_support_owo="${HOME_DIR}/Library/Application Support/owo"
  local config_owo="${HOME_DIR}/.config/owo"
  local logs_owo="${HOME_DIR}/Library/Logs/owo"

  refuse_if_symlink "$app_support_owo"
  refuse_if_symlink "$config_owo"
  refuse_if_symlink "${config_owo}/services"
  refuse_if_symlink "$logs_owo"

  safe_rm_dir "${app_support_owo}/control"
  safe_rm_dir "${app_support_owo}/hardware"
  safe_rm_dir "${app_support_owo}/approvals"
  safe_rm_dir "${app_support_owo}/mcp"

  safe_rm_file "${config_owo}/owo.toml"
  safe_rm_file "${config_owo}/mcp-policy.toml"
  safe_rm_file "${config_owo}/services/hardware.json"

  safe_rmdir_if_empty "${config_owo}/services"
  safe_rmdir_if_empty "$config_owo"
  safe_rmdir_if_empty "$logs_owo"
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
