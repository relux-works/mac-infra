#!/bin/bash
# Attended root rollback script for works.relux.mac-infra.pflog-watch.
# Never run unattended and NEVER execute directly from /tmp or an unverified
# user working tree. Elevate ONLY through the SIP-protected macOS pre-elevation
# verifier below, which binds the destination to the canonical protected path,
# checks all ancestors, installs a root-owned 0700 stage copy, verifies custody,
# 0 ACLs, and SHA-256 AS ROOT before installing and exec'ing the protected
# script in the same root process:
#
#   sudo /bin/bash -euo pipefail -c '
#     export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
#     SRC="$1"; DST="$2"; WANT_SHA="$3"; shift 3
#     case "$DST" in
#       /Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch/pflog-watch-cutover.sh|\
#       /Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch/pflog-watch-rollback.sh) ;;
#       *) exit 1 ;;
#     esac
#     for d in / /Library /Library/LaunchDaemons /private /private/var /private/var/log; do
#       [[ -d "$d" && ! -L "$d" ]] || exit 1
#       [[ "$(/usr/bin/stat -f "%u:%g" "$d")" == "0:0" ]] || exit 1
#       (( (8#$(/usr/bin/stat -f "%Lp" "$d") & 07022) == 0 )) || exit 1
#       [[ "$(/bin/ls -lde "$d" | /usr/bin/wc -l | /usr/bin/tr -d " ")" == "1" ]] || exit 1
#     done
#     [[ -d /Library/PrivilegedHelperTools && ! -L /Library/PrivilegedHelperTools ]] || exit 1
#     [[ "$(/usr/bin/stat -f "%u:%g" /Library/PrivilegedHelperTools)" == "0:0" ]] || exit 1
#     (( (8#$(/usr/bin/stat -f "%Lp" /Library/PrivilegedHelperTools) & 06022) == 0 )) || exit 1
#     [[ "$(/bin/ls -lde /Library/PrivilegedHelperTools | /usr/bin/wc -l | /usr/bin/tr -d " ")" == "1" ]] || exit 1
#     for d in /Library/PrivilegedHelperTools/works.relux.mac-infra /Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch; do
#       if [[ ! -e "$d" && ! -L "$d" ]]; then /usr/bin/install -d -o root -g wheel -m 0755 "$d"; fi
#       [[ -d "$d" && ! -L "$d" ]] || exit 1
#       [[ "$(/usr/bin/stat -f "%u:%g" "$d")" == "0:0" ]] || exit 1
#       (( (8#$(/usr/bin/stat -f "%Lp" "$d") & 07022) == 0 )) || exit 1
#       [[ "$(/bin/ls -lde "$d" | /usr/bin/wc -l | /usr/bin/tr -d " ")" == "1" ]] || exit 1
#     done
#     [[ -f "$SRC" && ! -L "$SRC" && ! -L "$DST" ]] || exit 1
#     TMP="$(/usr/bin/mktemp "${DST}.stage.XXXXXX")"
#     cleanup_stage() { local rc=$?; /bin/rm -f "$TMP"; exit "$rc"; }
#     trap cleanup_stage EXIT
#     /bin/cp "$SRC" "$TMP"
#     /usr/sbin/chown root:wheel "$TMP"
#     /bin/chmod 0700 "$TMP"
#     [[ "$(/usr/bin/stat -f "%u:%g:%Lp:%l" "$TMP")" == "0:0:700:1" ]] || exit 1
#     [[ "$(/bin/ls -le "$TMP" | /usr/bin/wc -l | /usr/bin/tr -d " ")" == "1" ]] || exit 1
#     [[ "$(/usr/bin/shasum -a 256 "$TMP" | /usr/bin/awk "{print \$1}")" == "$WANT_SHA" ]] || exit 1
#     /bin/mv -f "$TMP" "$DST"
#     trap - EXIT
#     [[ -f "$DST" && ! -L "$DST" && "$(/usr/bin/stat -f "%u:%g:%Lp:%l" "$DST")" == "0:0:700:1" ]] || exit 1
#     [[ "$(/bin/ls -le "$DST" | /usr/bin/wc -l | /usr/bin/tr -d " ")" == "1" ]] || exit 1
#     [[ "$(/usr/bin/shasum -a 256 "$DST" | /usr/bin/awk "{print \$1}")" == "$WANT_SHA" ]] || exit 1
#     exec "$DST" --expected-script-sha256 "$WANT_SHA" "$@"
#   ' _ /ABS/REPO/scripts/pflog-watch-rollback.sh \
#       /Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch/pflog-watch-rollback.sh \
#       <SCRIPT_SHA256> [--restore-bak --expected-bak-sha256 <HEX64> --expected-bak-plist-sha256 <HEX64>]
#
# Applies full ancestor, ACL, ownership, digest, codesign, and pflog0 UP parity
# checks BEFORE unloading or mutating the running service. Never mutates PF rules.
set -euo pipefail
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

readonly LABEL="works.relux.mac-infra.pflog-watch"
readonly HELPER_PARENT="/Library/PrivilegedHelperTools/works.relux.mac-infra"
readonly HELPER_DIR="/Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch"
readonly CANONICAL_SCRIPT="${HELPER_DIR}/pflog-watch-rollback.sh"
readonly HELPER_BIN="${HELPER_DIR}/mac-pflog-watch"
readonly PLIST_DEST="/Library/LaunchDaemons/${LABEL}.plist"
readonly CODESIGN_ID="works.relux.mac-pflog-watch"

EXPECTED_SCRIPT_SHA=""
RESTORE_BAK=0
EXPECTED_BAK_BIN_SHA=""
EXPECTED_BAK_PLIST_SHA=""

usage() {
  cat >&2 <<EOF
Elevate ONLY via the SIP-protected root pre-elevation verifier documented in the header of this script,
forwarding required flags:
  Remove:  --expected-script-sha256 HEX64
  Restore: --expected-script-sha256 HEX64 --restore-bak --expected-bak-sha256 HEX64 --expected-bak-plist-sha256 HEX64
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --expected-script-sha256) EXPECTED_SCRIPT_SHA="${2:-}"; shift 2 ;;
    --restore-bak) RESTORE_BAK=1; shift ;;
    --expected-bak-sha256) EXPECTED_BAK_BIN_SHA="${2:-}"; shift 2 ;;
    --expected-bak-plist-sha256) EXPECTED_BAK_PLIST_SHA="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[[ "$EXPECTED_SCRIPT_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "missing/invalid --expected-script-sha256" >&2; exit 2; }
if [[ "$RESTORE_BAK" == "1" ]]; then
  [[ "$EXPECTED_BAK_BIN_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "missing/invalid --expected-bak-sha256" >&2; exit 2; }
  [[ "$EXPECTED_BAK_PLIST_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "missing/invalid --expected-bak-plist-sha256" >&2; exit 2; }
fi

# Refuse relative, repeated-slash, traversed, or mutable /tmp script paths BEFORE any privileged work.
SELF_PATH="$0"
[[ "$SELF_PATH" == /* && "$SELF_PATH" != *"//"* && "$SELF_PATH" != *"/../"* && "$SELF_PATH" != *"/./"* && "$SELF_PATH" != *"/.." && "$SELF_PATH" != *"/." ]] || {
  echo "refusing non-canonical script path: $SELF_PATH" >&2
  exit 2
}
case "$SELF_PATH" in
  /tmp/*|/private/tmp/*|/var/tmp/*|/private/var/tmp/*)
    echo "refusing mutable temporary script path: $SELF_PATH" >&2
    exit 2
    ;;
esac
[[ -f "$SELF_PATH" && ! -L "$SELF_PATH" ]] || { echo "script path is not a regular non-symlink file: $SELF_PATH" >&2; exit 1; }
SELF_SHA="$(/usr/bin/shasum -a 256 "$SELF_PATH" | /usr/bin/awk '{print $1}')"
[[ "$SELF_SHA" == "$EXPECTED_SCRIPT_SHA" ]] || {
  echo "script SHA-256 mismatch on $SELF_PATH: got $SELF_SHA want $EXPECTED_SCRIPT_SHA" >&2
  exit 1
}

[[ "$(/usr/bin/id -u)" -eq 0 ]] || { echo "must run as root under attended sudo" >&2; exit 1; }
[[ "$SELF_PATH" == "$CANONICAL_SCRIPT" ]] || {
  echo "refusing elevated execution outside canonical protected path ($CANONICAL_SCRIPT): got $SELF_PATH" >&2
  exit 1
}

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

ensure_pflog0_up() {
  /sbin/ifconfig pflog0 create 2>/dev/null || true
  /sbin/ifconfig pflog0 up
  local pflog_state
  pflog_state="$(/sbin/ifconfig pflog0)"
  [[ "$pflog_state" == *"<UP,"* || "$pflog_state" == *",UP,"* || "$pflog_state" == *",UP>"* ]] || {
    echo "pflog0 failed to come UP" >&2
    exit 1
  }
}

# 1. Verify EVERY protected ancestor directory AND the elevated rollback script itself.
verify_trusted_dir "/" 0
verify_trusted_dir "/Library" 0
verify_trusted_dir "/Library/PrivilegedHelperTools" 1
verify_trusted_dir "/Library/LaunchDaemons" 0
verify_trusted_dir "/private" 0
verify_trusted_dir "/private/var" 0
verify_trusted_dir "/private/var/log" 0
verify_trusted_dir "$HELPER_PARENT" 0
verify_trusted_dir "$HELPER_DIR" 0
verify_trusted_file "$CANONICAL_SCRIPT" "700" "$EXPECTED_SCRIPT_SHA"

if [[ "$RESTORE_BAK" == "1" ]]; then
  BAK_BIN="${HELPER_BIN}.pre-dir187.bak"
  BAK_PLIST="${PLIST_DEST}.pre-dir187.bak"
  [[ ! -L "$HELPER_BIN" ]] || { echo "refusing symlink at $HELPER_BIN" >&2; exit 1; }
  [[ ! -L "$PLIST_DEST" ]] || { echo "refusing symlink at $PLIST_DEST" >&2; exit 1; }

  # Full parity checks on backup binary + backup plist STRICTLY BEFORE launchctl bootout!
  verify_trusted_file "$BAK_BIN" "755" "$EXPECTED_BAK_BIN_SHA"
  verify_codesign "$BAK_BIN"
  verify_trusted_file "$BAK_PLIST" "644" "$EXPECTED_BAK_PLIST_SHA"
  /usr/bin/plutil -lint "$BAK_PLIST" >/dev/null

  /bin/launchctl bootout "system/${LABEL}" 2>/dev/null || true
  /bin/mv -f "$BAK_BIN" "$HELPER_BIN"
  /bin/mv -f "$BAK_PLIST" "$PLIST_DEST"
  verify_trusted_file "$HELPER_BIN" "755" "$EXPECTED_BAK_BIN_SHA"
  verify_codesign "$HELPER_BIN"
  verify_trusted_file "$PLIST_DEST" "644" "$EXPECTED_BAK_PLIST_SHA"
  /usr/bin/plutil -lint "$PLIST_DEST" >/dev/null
  ensure_pflog0_up
  /bin/launchctl bootstrap system "$PLIST_DEST"
  /bin/launchctl print "system/${LABEL}" | /usr/bin/awk 'NR <= 20 { print }'
  echo "ROLLBACK_RESTORE_OK: ${LABEL} restored (bin=${EXPECTED_BAK_BIN_SHA})"
else
  [[ ! -L "$PLIST_DEST" ]] || { echo "refusing symlink at $PLIST_DEST" >&2; exit 1; }
  [[ ! -L "$HELPER_BIN" ]] || { echo "refusing symlink at $HELPER_BIN" >&2; exit 1; }
  /bin/launchctl bootout "system/${LABEL}" 2>/dev/null || true
  /bin/rm -f "$PLIST_DEST" "$HELPER_BIN"
  echo "ROLLBACK_REMOVE_OK: ${LABEL} unloaded and removed (PF rules and existing logs untouched)"
fi
