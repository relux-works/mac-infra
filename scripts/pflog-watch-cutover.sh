#!/usr/bin/env bash
# Attended root cutover script for works.relux.mac-infra.pflog-watch.
# Never run unattended. Execute directly from a verified git checkout (never from
# mutable /tmp) under attended sudo with explicit reviewed SHA-256 digests:
#   sudo ./scripts/pflog-watch-cutover.sh \
#     --binary /ABS/PATH/mac-pflog-watch \
#     --expected-sha256 <64-hex> \
#     --plist /ABS/PATH/works.relux.mac-infra.pflog-watch.plist \
#     --expected-plist-sha256 <64-hex>
set -euo pipefail

readonly LABEL="works.relux.mac-infra.pflog-watch"
readonly HELPER_PARENT="/Library/PrivilegedHelperTools/works.relux.mac-infra"
readonly HELPER_DIR="/Library/PrivilegedHelperTools/works.relux.mac-infra/pflog-watch"
readonly HELPER_BIN="${HELPER_DIR}/mac-pflog-watch"
readonly PLIST_DEST="/Library/LaunchDaemons/${LABEL}.plist"
readonly LOG_DIR="/private/var/log"
readonly CODESIGN_ID="works.relux.mac-pflog-watch"

BINARY_SRC=""
EXPECTED_BIN_SHA=""
PLIST_SRC=""
EXPECTED_PLIST_SHA=""

usage() {
  cat >&2 <<EOF
Usage: sudo $0 --binary PATH --expected-sha256 HEX64 --plist PATH --expected-plist-sha256 HEX64
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --expected-sha256) EXPECTED_BIN_SHA="${2:-}"; shift 2 ;;
    --plist) PLIST_SRC="${2:-}"; shift 2 ;;
    --expected-plist-sha256) EXPECTED_PLIST_SHA="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$BINARY_SRC" && -n "$EXPECTED_BIN_SHA" && -n "$PLIST_SRC" && -n "$EXPECTED_PLIST_SHA" ]] || usage
[[ "$EXPECTED_BIN_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid --expected-sha256" >&2; exit 2; }
[[ "$EXPECTED_PLIST_SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid --expected-plist-sha256" >&2; exit 2; }
[[ "$(id -u)" -eq 0 ]] || { echo "must run as root under attended sudo" >&2; exit 1; }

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
  local path="$1" want_mode="$2" want_sha="$3"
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
    echo "codesign identifier mismatch on $bin (want Identifier=${CODESIGN_ID})" >&2
    exit 1
  }
}

# 1. Verify EVERY protected ancestor directory (including pre-existing product dirs).
verify_trusted_dir "/" 0
verify_trusted_dir "/Library" 0
verify_trusted_dir "/Library/PrivilegedHelperTools" 1
verify_trusted_dir "/Library/LaunchDaemons" 0
verify_trusted_dir "/private" 0
verify_trusted_dir "/private/var" 0
verify_trusted_dir "$LOG_DIR" 0

if [[ -e "$HELPER_PARENT" || -L "$HELPER_PARENT" ]]; then
  verify_trusted_dir "$HELPER_PARENT" 0
else
  /usr/bin/install -d -o root -g wheel -m 0755 "$HELPER_PARENT"
  verify_trusted_dir "$HELPER_PARENT" 0
fi

if [[ -e "$HELPER_DIR" || -L "$HELPER_DIR" ]]; then
  verify_trusted_dir "$HELPER_DIR" 0
else
  /usr/bin/install -d -o root -g wheel -m 0755 "$HELPER_DIR"
  verify_trusted_dir "$HELPER_DIR" 0
fi

# 2. Copy binary into root-only staging inside protected HELPER_DIR and verify POST-COPY bytes.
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

# 3. Refuse symlinks at target destinations and preserve verified backups if replacing existing files.
[[ ! -L "$HELPER_BIN" ]] || { echo "refusing symlink at $HELPER_BIN" >&2; exit 1; }
[[ ! -L "$PLIST_DEST" ]] || { echo "refusing symlink at $PLIST_DEST" >&2; exit 1; }
[[ ! -L "${HELPER_BIN}.pre-dir187.bak" ]] || { echo "refusing symlink at ${HELPER_BIN}.pre-dir187.bak" >&2; exit 1; }
[[ ! -L "${PLIST_DEST}.pre-dir187.bak" ]] || { echo "refusing symlink at ${PLIST_DEST}.pre-dir187.bak" >&2; exit 1; }

if [[ -f "$HELPER_BIN" ]]; then
  /bin/cp -p "$HELPER_BIN" "${HELPER_BIN}.pre-dir187.bak"
  /usr/sbin/chown root:wheel "${HELPER_BIN}.pre-dir187.bak"
  /bin/chmod 0755 "${HELPER_BIN}.pre-dir187.bak"
fi
if [[ -f "$PLIST_DEST" ]]; then
  /bin/cp -p "$PLIST_DEST" "${PLIST_DEST}.pre-dir187.bak"
  /usr/sbin/chown root:wheel "${PLIST_DEST}.pre-dir187.bak"
  /bin/chmod 0644 "${PLIST_DEST}.pre-dir187.bak"
fi

# 4. Atomically install binary + plist and re-verify installed bytes BEFORE launchctl bootstrap.
/bin/mv -f "$BIN_TMP" "$HELPER_BIN"
/bin/mv -f "$PLIST_TMP" "$PLIST_DEST"
verify_trusted_file "$HELPER_BIN" "755" "$EXPECTED_BIN_SHA"
verify_codesign "$HELPER_BIN"
verify_trusted_file "$PLIST_DEST" "644" "$EXPECTED_PLIST_SHA"
/usr/bin/plutil -lint "$PLIST_DEST" >/dev/null

# 5. Provision pflog0 idempotently (macOS does not auto-create pflog0).
/sbin/ifconfig pflog0 create 2>/dev/null || true
/sbin/ifconfig pflog0 up
pflog_state="$(/sbin/ifconfig pflog0)"
[[ "$pflog_state" == *"<UP,"* || "$pflog_state" == *",UP,"* || "$pflog_state" == *",UP>"* ]] || {
  echo "pflog0 failed to come UP" >&2
  exit 1
}

# 6. Bootstrap LaunchDaemon cleanly and print summary without SIGPIPE under pipefail.
/bin/launchctl bootout "system/${LABEL}" 2>/dev/null || true
/bin/launchctl bootstrap system "$PLIST_DEST"
/bin/launchctl print "system/${LABEL}" | /usr/bin/awk 'NR <= 20 { print }'

echo "CUTOVER_OK: ${LABEL} installed (bin=${EXPECTED_BIN_SHA} plist=${EXPECTED_PLIST_SHA})"
