#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer tests for ps3netsrv (upstream ships no test suite).
# Runs the ps3netsrv binary build.sh built with upstream's normal flags (mayhem/out/test):
#   * makeiso mode: a PS3 game folder -> virtual ISO (ISO9660 PVD, title id, file bytes present)
#   * makeiso mode: a DVD folder -> ISO9660 image named after the folder
#   * server mode: netiso STAT_FILE / OPEN_FILE / READ_FILE over TCP return the right size and bytes
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

BIN="$SRC/mayhem/out/test/ps3netsrv"
MAKEISO="$SRC/mayhem/out/test/makeiso"
if [ ! -x "$BIN" ] || [ ! -x "$MAKEISO" ]; then echo "FATAL: $BIN or $MAKEISO missing — run mayhem/build.sh" >&2; emit_ctrf ps3netsrv-kat 0 1; exit 1; fi

PASS=0 FAIL=0
check() { local name="$1"; shift; if "$@"; then echo "PASS: $name"; PASS=$((PASS+1)); else echo "FAIL: $name"; FAIL=$((FAIL+1)); fi; }

T="$(mktemp -d "${TMPDIR:-/tmp}/ps3netsrv-test.XXXXXX")"
SERVER_PID=
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

# ---- fixtures ------------------------------------------------------------------------------
mkdir -p "$T/GAME/PS3_GAME/USRDIR" "$T/MYDVD/VIDEO_TS" "$T/root/PS3ISO"
# PARAM.SFO: TITLE="KAT GAME", TITLE_ID="BLES12345"
{
  printf '\000PSF\001\001\000\000'          # magic, version
  printf '\064\000\000\000\104\000\000\000' # key table @0x34, data table @0x44
  printf '\002\000\000\000'                 # 2 entries
  printf '\000\000\004\002\012\000\000\000\020\000\000\000\000\000\000\000'  # TITLE
  printf '\006\000\004\002\012\000\000\000\020\000\000\000\020\000\000\000'  # TITLE_ID
  printf 'TITLE\000TITLE_ID\000\000'
  printf 'KAT GAME\000\000\000\000\000\000\000\000'
  printf 'BLES12345\000\000\000\000\000\000\000'
} > "$T/GAME/PS3_GAME/PARAM.SFO"
printf 'EBOOT-MARKER-8f3a1c-%04d\n' $(seq 1 200) > "$T/GAME/PS3_GAME/USRDIR/EBOOT.BIN"
printf 'IFO-MARKER-77d2e0\n' > "$T/MYDVD/VIDEO_TS/VIDEO_TS.IFO"
printf 'hello ps3netsrv\n' > "$T/root/readme.txt"

# ---- makeiso: PS3 game folder --------------------------------------------------------------
(cd "$T" && "$BIN" "$T/GAME" </dev/null >/dev/null 2>&1)
ISO="$T/GAME.iso"
check "ps3 viso written" test -s "$ISO"
check "ps3 viso size is whole sectors" test $(( $(stat -c %s "$ISO" 2>/dev/null || echo 1) % 2048 )) -eq 0
check "ps3 viso has ISO9660 PVD" test "$(dd if="$ISO" bs=1 skip=32769 count=5 2>/dev/null)" = "CD001"
check "ps3 viso PVD volume id" grep -q "PS3VOLUME" "$ISO"
check "ps3 viso disc header has title id" grep -q "BLES-12345\|BLES12345" "$ISO"
check "ps3 viso carries EBOOT.BIN bytes" cmp -s <(grep -ao 'EBOOT-MARKER-8f3a1c-[0-9]*' "$ISO") <(grep -ao 'EBOOT-MARKER-8f3a1c-[0-9]*' "$T/GAME/PS3_GAME/USRDIR/EBOOT.BIN")

# ---- makeiso CLI: DVD folder (no PARAM.SFO -> ISO mode) ---------------------------------------
(cd "$T" && "$MAKEISO" "$T/MYDVD" </dev/null >/dev/null 2>&1)
check "dvd viso has PVD" test "$(dd if="$T/MYDVD.iso" bs=1 skip=32769 count=5 2>/dev/null)" = "CD001"
check "dvd viso volume id from folder" grep -q "MYDVD" "$T/MYDVD.iso"
check "dvd viso carries file bytes" grep -q "IFO-MARKER-77d2e0" "$T/MYDVD.iso"

# ---- server: netiso over TCP ----------------------------------------------------------------
PORT=$(( 40000 + RANDOM % 20000 ))
"$BIN" "$T/root" "$PORT" </dev/null >/dev/null 2>&1 &
SERVER_PID=$!
up=0
for _ in $(seq 1 50); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then up=1; break; fi
  sleep 0.1
done
check "server accepts connections" test "$up" -eq 1
REPLY=""
if [ "$up" -eq 1 ]; then
  # STAT_FILE /readme.txt, OPEN_FILE /readme.txt, READ_FILE 16 bytes @0
  REPLY="$( {
    printf '\022\060\000\013\000\000\000\000\000\000\000\000\000\000\000\000/readme.txt'
    printf '\022\044\000\013\000\000\000\000\000\000\000\000\000\000\000\000/readme.txt'
    printf '\022\047\000\000\000\000\000\020\000\000\000\000\000\000\000\000'
    sleep 1
  } | timeout 10 bash -c "exec 4<&0 3<>/dev/tcp/127.0.0.1/$PORT; cat <&4 >&3 & head -c 69 <&3" | od -An -v -tx1 | tr -d ' \n')"
fi
# stat: size(8) mtime ctime atime (24) is_dir(1) ; open: size(8) mtime(8) ; read: bytes_read(4) data(16)
check "STAT_FILE size = 16" test "${REPLY:0:16}" = "0000000000000010"
check "STAT_FILE is a file" test "${REPLY:64:2}" = "00"
check "OPEN_FILE size = 16" test "${REPLY:66:16}" = "0000000000000010"
check "READ_FILE returns 16 bytes" test "${REPLY:98:8}" = "00000010"
check "READ_FILE content" test "${REPLY:106:32}" = "$(printf 'hello ps3netsrv\n' | od -An -v -tx1 | tr -d ' \n')"

emit_ctrf ps3netsrv-kat "$PASS" "$FAIL"
