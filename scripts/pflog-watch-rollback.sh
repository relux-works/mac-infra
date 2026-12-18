#!/usr/bin/env bash
# Attended root rollback script for works.relux.mac-infra.pflog-watch.
# Applies full ancestor, ACL, ownership, digest, and codesign parity checks before
# removing or restoring any privileged artifact. Never mutates PF rules.
set -euo pipefail

readonly LABEL="works.relux.mac-infra.pflog-watch"
readonly HELPER_PARENT="/Library/PrivilegedHelperTools/works.relux.mac-infra"
readonly HELPER_DIR="/Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch"
readonly HELPER_BIN="${HELPER_DIR}/mac-pflog-watch"
readonly PLIST_DEST="/Library/LaunchDaemons/${LABEL}.plist"
readonly CODESIGN_ID="works.relux.mac-pflog-watch"

RESTORE_BAK=0
EXPECTED_BAK_BIN_SHA=""
EXPECTED_BAK_PLIST_SHA=""

usage() {
  cat >&2 <<EOF
Usage:
  Remove install cleanly:
    sudo $0
  Restore verified pre-dir187 backup (requires explicit digests):
    sudo $0 --restore-bak --expected-bak-sha256 HEX64 --expected-bak-plist-sha256 HEX64
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --restore-bak) RESTORE_BAK=1; shift ;;
    --expected-bak-sha256) EXPECTED_BAK_BIN_SHA="${2:-}"; shift 2 ;;
    --expected-bak-plist-sha256) EXPECTED_BAK_PLIST_SHA="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || { echo "must run as root under attended sudo" >&2; exit 1; }
if [[ "$RESTORE_BAK" == "1" ]]; then
  [[ "$EXPECTED_BAK_BIN_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "missing/invalid --expected-bak-sha256" >&2; exit 2; }
  [[ "$EXPECTED_BAK_PLIST_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "missing/invalid --expected-bak-plist-sha256" >&2; exit 2; }
fi

verify_trusted_dir() {
  local dir="$1" allow_sticky="${2:-0}"
  [[ -d "$dir" && ! -L "$dir" ]] || { echo "untrusted directory: $dir" >&2; exit 1; }
  local info uid gid mode
  info="$(/usr/bin/stat -f '%u %g %Lp' "$dir")"
  read -r uid gid mode <<< "$info"
  [[ "$uid" == "0" && "$gid" == "0" ]] || { echo "directory $dir not root:wheel" >&2; exit 1; }
  local oct=$((8#$mode))
  if (( (oct & 0022) != 0 || (oct & 06000) != 0 )); then
    echo "directory $dir has unsafe mode: $mode" >&2; exit 1
  fi
  if [[ "$allow_sticky" != "1" ]] && (( (oct & 01000) != 0 )); then
    echo "directory $dir unexpectedly sticky: $mode" >&2; exit 1
  fi
  local acl_lines
  acl_lines="$(/bin/ls -lde "$dir" | /usr/bin/wc -l | /usr/bin/tr -d ' ')"
  [[ "$acl_lines" == "1" ]] || { echo "directory $dir has extended ACL entries" >&2; exit 1; }
}

verify_trusted_file() {
  local path="$1" want_mode="$2" want_sha="$3"
  [[ -f "$path" && ! -L "$path" ]] || { echo "not a regular file: $path" >&2; exit 1; }
  local info uid gid mode nlink
  info="$(/usr/bin/stat -f '%u %g %Lp %l' "$path")"
  read -r uid gid mode nlink <<< "$info"
  [[ "$uid" == "0" && "$gid" == "0" && "$nlink" == "1" && "$mode" == "$want_mode" ]] || {
    echo "custody mismatch on $path" >&2; exit 1
  }
  local acl_lines
  acl_lines="$(/bin/ls -le "$path" | /usr/bin/wc -l | /usr/bin/tr -d ' ')"
  [[ "$acl_lines" == "1" ]] || { echo "file $path has extended ACL entries" >&2; exit 1; }
  local got_sha
  got_sha="$(/usr/bin/shasum -a 256 "$path" | /usr/bin/awk '{print $1}')"
  [[ "$got_sha" == "$want_sha" ]] || { echo "SHA-256 mismatch on $path: got $got_sha want $want_sha" >&2; exit 1; }
}

verify_codesign() {
  local bin="$1"
  /usr/bin/codesign --verify --strict "$bin"
  local cs_out
  cs_out="$(/usr/bin/codesign -dvvv "$bin" 2>&1)"
  /usr/bin/grep -Fqx "Identifier=${CODESIGN_ID}" <<< "$cs_out" || {
    echo "codesign identifier mismatch on $bin" >&2; exit 1
  }
}

# Verify protected ancestors before any privileged action.
verify_trusted_dir "/" 0
verify_trusted_dir "/Library" 0
verify_trusted_dir "/Library/PrivilegedHelperTools" 1
verify_trusted_dir "/Library/LaunchDaemons" 0
verify_trusted_dir "/private" 0
verify_trusted_dir "/private/var" 0
verify_trusted_dir "/private/var/log" 0
if [[ -e "$HELPER_PARENT" || -L "$HELPER_PARENT" ]]; then verify_trusted_dir "$HELPER_PARENT" 0; fi
if [[ -e "$HELPER_DIR" || -L "$HELPER_DIR" ]]; then verify_trusted_dir "$HELPER_DIR" 0; fi

/bin/launchctl bootout "system/${LABEL}" 2>/dev/null || true

if [[ "$RESTORE_BAK" == "1" ]]; then
  BAK_BIN="${HELPER_BIN}.pre-dir187.bak"
  BAK_PLIST="${PLIST_DEST}.pre-dir187.bak"
  [[ ! -L "$HELPER_BIN" ]] || { echo "refusing symlink at $HELPER_BIN" >&2; exit 1; }
  [[ ! -L "$PLIST_DEST" ]] || { echo "refusing symlink at $PLIST_DEST" >&2; exit 1; }
  # Full parity checks on backup binary + backup plist BEFORE restoring & bootstrapping!
  verify_trusted_file "$BAK_BIN" "755" "$EXPECTED_BAK_BIN_SHA"
  verify_codesign "$BAK_BIN"
  verify_trusted_file "$BAK_PLIST" "644" "$EXPECTED_BAK_PLIST_SHA"
  /usr/bin/plutil -lint "$BAK_PLIST" >/dev/null
  /bin/mv -f "$BAK_BIN" "$HELPER_BIN"
  /bin/mv -f "$BAK_PLIST" "$PLIST_DEST"
  verify_trusted_file "$HELPER_BIN" "755" "$EXPECTED_BAK_BIN_SHA"
  verify_codesign "$HELPER_BIN"
  verify_trusted_file "$PLIST_DEST" "644" "$EXPECTED_BAK_PLIST_SHA"
  /usr/bin/plutil -lint "$PLIST_DEST" >/dev/null
  /sbin/ifconfig pflog0 create 2>/dev/null || true
  /sbin/ifconfig pflog0 up
  /bin/launchctl bootstrap system "$PLIST_DEST"
  echo "ROLLBACK_RESTORE_OK: ${LABEL} restored (bin=${EXPECTED_BAK_BIN_SHA})"
else
  [[ ! -L "$PLIST_DEST" ]] || { echo "refusing symlink at $PLIST_DEST" >&2; exit 1; }
  [[ ! -L "$HELPER_BIN" ]] || { echo "refusing symlink at $HELPER_BIN" >&2; exit 1; }
  /bin/rm -f "$PLIST_DEST" "$HELPER_BIN"
  /bin/rmdir "$HELPER_DIR" 2>/dev/null || true
  echo "ROLLBACK_REMOVE_OK: ${LABEL} unloaded and removed (PF rules and existing logs untouched)"
fi
