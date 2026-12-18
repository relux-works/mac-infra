#!/bin/bash
# Attended root cutover script for works.relux.mac-infra.pflog-watch.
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
#   ' _ /ABS/REPO/scripts/pflog-watch-cutover.sh \
#       /Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch/pflog-watch-cutover.sh \
#       <SCRIPT_SHA256> \
#       --binary /ABS/PATH/mac-pflog-watch --expected-sha256 <BIN_SHA256> \
#       --plist /ABS/PATH/works.relux.mac-infra.pflog-watch.plist --expected-plist-sha256 <PLIST_SHA256>
set -euo pipefail
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

readonly LABEL="works.relux.mac-infra.pflog-watch"
readonly HELPER_PARENT="/Library/PrivilegedHelperTools/works.relux.mac-infra"
readonly HELPER_DIR="/Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch"
readonly CANONICAL_SCRIPT="${HELPER_DIR}/pflog-watch-cutover.sh"
readonly HELPER_BIN="${HELPER_DIR}/mac-pflog-watch"
readonly PLIST_DEST="/Library/LaunchDaemons/${LABEL}.plist"
readonly LOG_DIR="/private/var/log"
readonly CODESIGN_ID="works.relux.mac-pflog-watch"

EXPECTED_SCRIPT_SHA=""
BINARY_SRC=""
EXPECTED_BIN_SHA=""
PLIST_SRC=""
EXPECTED_PLIST_SHA=""

usage() {
  cat >&2 <<EOF
Elevate ONLY via the SIP-protected root pre-elevation verifier documented in the header of this script,
forwarding required flags:
  --expected-script-sha256 HEX64 --binary PATH --expected-sha256 HEX64 --plist PATH --expected-plist-sha256 HEX64
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --expected-script-sha256) EXPECTED_SCRIPT_SHA="${2:-}"; shift 2 ;;
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --expected-sha256) EXPECTED_BIN_SHA="${2:-}"; shift 2 ;;
    --plist) PLIST_SRC="${2:-}"; shift 2 ;;
    --expected-plist-sha256) EXPECTED_PLIST_SHA="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$EXPECTED_SCRIPT_SHA" && -n "$BINARY_SRC" && -n "$EXPECTED_BIN_SHA" && -n "$PLIST_SRC" && -n "$EXPECTED_PLIST_SHA" ]] || usage
[[ "$EXPECTED_SCRIPT_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid --expected-script-sha256" >&2; exit 2; }
[[ "$EXPECTED_BIN_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid --expected-sha256" >&2; exit 2; }
[[ "$EXPECTED_PLIST_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid --expected-plist-sha256" >&2; exit 2; }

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
  local dir="$1"
  local allow_sticky="${2:-0}"
  [[ -d "$dir" && ! -L "$dir" ]] || { echo "untrusted or missing directory: $dir" >&2; exit 1; }
  local info uid gid mode
  info="$(/usr/bin/stat -f '%u %g %Lp' "$dir")"
  read -r uid gid mode <<< "$info"
  [[ "$uid" == "0" && "$gid" == "0" ]] || { echo "directory $dir not owned by root:wheel ($uid:$gid)" >&2; exit 1; }
  local oct=$((8#$mode))
  if (( (oct & 0022) != 0 || (oct & 06000) != 0 )); then
    echo "directory $dir has unsafe permissions: $mode" >&2
    exit 1
  fi
  if [[ "$allow_sticky" != "1" ]] && (( (oct & 01000) != 0 )); then
    echo "directory $dir unexpectedly has sticky bit: $mode" >&2
    exit 1
  fi
  local acl_lines
  acl_lines="$(/bin/ls -lde "$dir" | /usr/bin/wc -l | /usr/bin/tr -d ' ')"
  [[ "$acl_lines" == "1" ]] || { echo "directory $dir has extended ACL entries" >&2; exit 1; }
}

verify_trusted_file() {
  local path="$1" want_mode="$2" want_sha="${3:-}"
  [[ -f "$path" && ! -L "$path" ]] || { echo "not a regular file: $path" >&2; exit 1; }
  local info uid gid mode nlink
  info="$(/usr/bin/stat -f '%u %g %Lp %l' "$path")"
  read -r uid gid mode nlink <<< "$info"
  [[ "$uid" == "0" && "$gid" == "0" && "$nlink" == "1" && "$mode" == "$want_mode" ]] || {
    echo "custody mismatch on $path (uid=$uid gid=$gid mode=$mode nlink=$nlink, want 0:0 $want_mode nlink=1)" >&2
    exit 1
  }
  local acl_lines
  acl_lines="$(/bin/ls -le "$path" | /usr/bin/wc -l | /usr/bin/tr -d ' ')"
  [[ "$acl_lines" == "1" ]] || { echo "file $path has extended ACL entries" >&2; exit 1; }
  if [[ -n "$want_sha" ]]; then
    local got_sha
    got_sha="$(/usr/bin/shasum -a 256 "$path" | /usr/bin/awk '{print $1}')"
    [[ "$got_sha" == "$want_sha" ]] || { echo "SHA-256 mismatch on $path: got $got_sha want $want_sha" >&2; exit 1; }
  fi
}

verify_codesign() {
  local bin="$1"
  /usr/bin/codesign --verify --strict "$bin"
  local cs_out
  cs_out="$(/usr/bin/codesign -dvvv "$bin" 2>&1)"
  /usr/bin/grep -Fqx "Identifier=${CODESIGN_ID}" <<< "$cs_out" || {
    echo "codesign identifier mismatch on $bin (want Identifier=${CODESIGN_ID})" >&2
    exit 1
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

# 1. Verify EVERY protected ancestor directory AND the elevated script itself.
verify_trusted_dir "/" 0
verify_trusted_dir "/Library" 0
verify_trusted_dir "/Library/PrivilegedHelperTools" 1
verify_trusted_dir "/Library/LaunchDaemons" 0
verify_trusted_dir "/private" 0
verify_trusted_dir "/private/var" 0
verify_trusted_dir "$LOG_DIR" 0
verify_trusted_dir "$HELPER_PARENT" 0
verify_trusted_dir "$HELPER_DIR" 0
verify_trusted_file "$CANONICAL_SCRIPT" "700" "$EXPECTED_SCRIPT_SHA"

# 2. Copy binary & plist into root-only staging inside protected dirs and verify POST-COPY bytes.
[[ -f "$BINARY_SRC" && ! -L "$BINARY_SRC" ]] || { echo "invalid --binary source: $BINARY_SRC" >&2; exit 1; }
[[ -f "$PLIST_SRC" && ! -L "$PLIST_SRC" ]] || { echo "invalid --plist source: $PLIST_SRC" >&2; exit 1; }

BIN_TMP="$(/usr/bin/mktemp "${HELPER_DIR}/.mac-pflog-watch.stage.XXXXXX")"
PLIST_TMP="$(/usr/bin/mktemp "/Library/LaunchDaemons/.${LABEL}.plist.stage.XXXXXX")"
cleanup() {
  /bin/rm -f "$BIN_TMP" "$PLIST_TMP"
}
trap cleanup EXIT

/bin/cp "$BINARY_SRC" "$BIN_TMP"
/usr/sbin/chown root:wheel "$BIN_TMP"
/bin/chmod 0700 "$BIN_TMP"
verify_trusted_file "$BIN_TMP" "700" "$EXPECTED_BIN_SHA"
verify_codesign "$BIN_TMP"
/bin/chmod 0755 "$BIN_TMP"

/bin/cp "$PLIST_SRC" "$PLIST_TMP"
/usr/sbin/chown root:wheel "$PLIST_TMP"
/bin/chmod 0644 "$PLIST_TMP"
verify_trusted_file "$PLIST_TMP" "644" "$EXPECTED_PLIST_SHA"
/usr/bin/plutil -lint "$PLIST_TMP" >/dev/null

# 3. Refuse symlinks, require live binary/plist completeness INDEPENDENTLY of backups,
#    and preserve the original pre-dir187 rollback pair untouched on repeat runs.
BAK_BIN="${HELPER_BIN}.pre-dir187.bak"
BAK_PLIST="${PLIST_DEST}.pre-dir187.bak"
[[ ! -L "$HELPER_BIN" ]] || { echo "refusing symlink at $HELPER_BIN" >&2; exit 1; }
[[ ! -L "$PLIST_DEST" ]] || { echo "refusing symlink at $PLIST_DEST" >&2; exit 1; }
[[ ! -L "$BAK_BIN" ]] || { echo "refusing symlink at $BAK_BIN" >&2; exit 1; }
[[ ! -L "$BAK_PLIST" ]] || { echo "refusing symlink at $BAK_PLIST" >&2; exit 1; }

if [[ ( -e "$HELPER_BIN" && ! -e "$PLIST_DEST" ) || ( ! -e "$HELPER_BIN" && -e "$PLIST_DEST" ) ]]; then
  echo "incomplete pre-existing install (one of binary/plist present without the other); refusing cutover" >&2
  exit 1
fi

if [[ -e "$BAK_BIN" || -e "$BAK_PLIST" ]]; then
  # Require a complete, trusted pre-existing backup pair and NEVER overwrite it on repeat cutover.
  verify_trusted_file "$BAK_BIN" "755" ""
  verify_codesign "$BAK_BIN"
  verify_trusted_file "$BAK_PLIST" "644" ""
  /usr/bin/plutil -lint "$BAK_PLIST" >/dev/null
  echo "PRESERVING_EXISTING_PRE_DIR187_BACKUP"
elif [[ -f "$HELPER_BIN" && -f "$PLIST_DEST" ]]; then
  /bin/cp -p "$HELPER_BIN" "$BAK_BIN"
  /usr/sbin/chown root:wheel "$BAK_BIN"
  /bin/chmod 0755 "$BAK_BIN"
  /bin/cp -p "$PLIST_DEST" "$BAK_PLIST"
  /usr/sbin/chown root:wheel "$BAK_PLIST"
  /bin/chmod 0644 "$BAK_PLIST"
  verify_trusted_file "$BAK_BIN" "755" ""
  verify_trusted_file "$BAK_PLIST" "644" ""
fi

# 4. Atomically install binary + plist and re-verify installed bytes BEFORE launchctl bootstrap.
/bin/mv -f "$BIN_TMP" "$HELPER_BIN"
/bin/mv -f "$PLIST_TMP" "$PLIST_DEST"
verify_trusted_file "$HELPER_BIN" "755" "$EXPECTED_BIN_SHA"
verify_codesign "$HELPER_BIN"
verify_trusted_file "$PLIST_DEST" "644" "$EXPECTED_PLIST_SHA"
/usr/bin/plutil -lint "$PLIST_DEST" >/dev/null

# 5. Provision pflog0 idempotently and verify UP state (macOS does not auto-create pflog0).
ensure_pflog0_up

# 6. Bootstrap LaunchDaemon cleanly without SIGPIPE under pipefail.
/bin/launchctl bootout "system/${LABEL}" 2>/dev/null || true
/bin/launchctl bootstrap system "$PLIST_DEST"
/bin/launchctl print "system/${LABEL}" | /usr/bin/awk 'NR <= 20 { print }'

echo "CUTOVER_OK: ${LABEL} installed (bin=${EXPECTED_BIN_SHA} plist=${EXPECTED_PLIST_SHA})"
