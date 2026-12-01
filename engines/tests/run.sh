#!/bin/sh
# =============================================================================
# engines/tests/run.sh - acceptance tests for the engine package
# =============================================================================
# Runs everything that can be proven WITHOUT touching a production path:
#
#   1. artifact integrity      - committed bundles/patches match SHA256SUMS
#   2. module self-test        - engines/selftest.py (29 assertions)
#   3. installer sandbox       - full install/verify/rollback cycle in $SB
#   4. patch applicability     - both patches apply to a pristine upstream
#                                checkout, if git can reach the remote
#
# Nothing here installs into /usr/bin. Test 3 uses --dest-bin/--state-dir/
# --backup-dir overrides pointing into a temp tree, and its "stock gencore" is
# a throwaway text file, so no real binary is replaced or removed.
#
# Usage:
#   sh engines/tests/run.sh            # tests 1-3 (+4 when network allows)
#   SKIP_PATCH=1 sh engines/tests/run.sh
# =============================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd -P)
ENG=$(cd "$HERE/.." && pwd -P)
SB="${TMPDIR:-/tmp}/gen_engine_tests"
PY="$(command -v python3 2>/dev/null || command -v python 2>/dev/null || true)"
# Windows/MSYS ships python.exe under a name `command -v python` may not find
if [ -z "$PY" ] && [ -n "${PYTHON:-}" ] && [ -x "$PYTHON" ]; then PY="$PYTHON"; fi

pass=0; fail=0; skip=0
ok()   { pass=$((pass+1)); printf 'PASS %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf 'FAIL %s\n' "$*"; }
skip() { skip=$((skip+1)); printf 'SKIP %s\n' "$*"; }

# ---------------------------------------------------------------- 1. digests
printf '\n== 1. artifact integrity ==\n'
if ( cd "$ENG" && sha256sum -c SHA256SUMS >/dev/null 2>&1 ); then
  ok "SHA256SUMS verified"
else
  bad "SHA256SUMS mismatch"
  ( cd "$ENG" && sha256sum -c SHA256SUMS 2>&1 | grep -v ': OK$' ) | sed 's/^/     /'
fi

# ------------------------------------------------------------- 2. selftest
printf '\n== 2. gen_trace.py self-test ==\n'
if [ -z "$PY" ]; then
  skip "python3 not available"
elif "$PY" "$ENG/selftest.py" >"$SB.selftest.log" 2>&1; then
  ok "selftest.py ($(sed -n 's/^SUMMARY //p' "$SB.selftest.log" 2>/dev/null))"
else
  bad "selftest.py"
  tail -20 "$SB.selftest.log" 2>/dev/null | sed 's/^/     /'
fi

# ------------------------------------------------------------ 3. installe
printf '\n== 3. installer sandbox ==\n'
rm -rf "$SB"; mkdir -p "$SB/bin" "$SB/state" "$SB/backup"
printf 'STOCK-GENCORE-PLACEHOLDER\n' > "$SB/bin/gencore"; chmod 0755 "$SB/bin/gencore"
STOCK=$(sha256sum "$SB/bin/gencore" | awk '{print $1}')

runi() { sh "$ENG/install.sh" --dest-bin "$SB/bin" --glider-dir "$SB/glider" \
         --state-dir "$SB/state" --backup-dir "$SB/backup" "$@" 2>&1; }

runi --check >/dev/null 2>&1; [ "$?" = 3 ] && ok "check exit=3 before install" || bad "check exit!=3 before install"

out=$(runi); rc=$?
[ "$rc" = 0 ] && ok "install exit=0" || { bad "install exit=$rc"; echo "$out" | sed 's/^/     /'; }

[ "$(sha256sum "$SB/bin/gencore" | awk '{print $1}')" = "52c2e7ffe4fd7181ee147a424b61af45e931a9abf60cdc2818547a6ffbeb6a78" ] \
  && ok "gencore digest installed" || bad "gencore digest wrong"
[ "$(sha256sum "$SB/glider/glider-trace" | awk '{print $1}')" = "6324a699e5ad8c41f96fbd6e04cfd339c82e903b381c10e7b94b579849e63ed9" ] \
  && ok "glider digest installed" || bad "glider digest wrong"
# chmod is a no-op on filesystems without a POSIX permission model (NTFS via
# MSYS/mingw, /tmp mounted noexec, some CIFS/ntfs-3g mounts). Detect that by
# asking whether a freshly chmod-0755 file is executable at all; if it is not,
# the filesystem cannot express the bit and the assertion is vacuous here.
# On the router (ext4/overlayfs) the probe succeeds and the check runs.
_probe="$SB/.execprobe"; printf 'x' > "$_probe" 2>/dev/null
chmod 0755 "$_probe" 2>/dev/null
if [ -x "$_probe" ]; then HAS_EXECBIT=1; else HAS_EXECBIT=0; fi
rm -f "$_probe"

if [ "$HAS_EXECBIT" = "1" ]; then
  [ -x "$SB/bin/gencore" ] && [ -x "$SB/glider/glider-trace" ] \
    && ok "both binaries executable" || bad "installed binary not executable"
else
  skip "exec-bit assertion (filesystem cannot express POSIX exec bit)"
fi

bk=$(ls -1d "$SB/backup"/*/ 2>/dev/null | sort -r | head -n1)
[ -n "$bk" ] && [ "$(cat "${bk}gencore.orig.sha256" 2>/dev/null)" = "$STOCK" ] \
  && ok "original gencore backed up intact" || bad "backup missing or wrong"

out=$(runi); rc=$?
[ "$rc" = 0 ] && echo "$out" | grep -q 'RESULT up_to_date' \
  && ok "install is idempotent" || bad "reinstall not idempotent"

runi --check >/dev/null 2>&1; [ "$?" = 0 ] && ok "check exit=0 after install" || bad "check exit!=0 after install"

runi --rollback >/dev/null 2>&1; rc=$?
[ "$rc" = 0 ] && [ "$(sha256sum "$SB/bin/gencore" | awk '{print $1}')" = "$STOCK" ] \
  && ok "rollback restored the original" || bad "rollback failed (rc=$rc)"

rm -rf "$SB/backup"; mkdir -p "$SB/backup"
runi --rollback >/dev/null 2>&1; [ "$?" = 4 ] && ok "rollback without backup exit=4" || bad "rollback-without-backup exit wrong"

# tampered payload must be refused, target untouched
sh "$ENG/install.sh" --dest-bin "$SB/bin" --glider-dir "$SB/glider" \
   --state-dir "$SB/state" --backup-dir "$SB/backup" >/dev/null 2>&1
before=$(sha256sum "$SB/bin/gencore" | awk '{print $1}')
mkdir -p "$SB/eng"; cp -r "$ENG/." "$SB/eng/"
printf 'XX' >> "$SB/eng/bin/gencore-trace-linux-amd64.gz"
sh "$SB/eng/install.sh" --dest-bin "$SB/bin" --glider-dir "$SB/glider" \
   --state-dir "$SB/state" --backup-dir "$SB/backup" --force >/dev/null 2>&1
rc=$?
after=$(sha256sum "$SB/bin/gencore" | awk '{print $1}')
[ "$rc" = 5 ] && [ "$before" = "$after" ] \
  && ok "tampered bundle refused (exit 5), target unchanged" \
  || bad "tampered bundle not handled (rc=$rc changed=$([ "$before" = "$after" ] && echo no || echo yes))"

runi --nonsense >/dev/null 2>&1; [ "$?" = 8 ] && ok "bad argument exit=8" || bad "bad argument exit wrong"

# --------------------------------------------------------------- 4. patches
printf '\n== 4. patch applicability (pristine upstream) ==\n'
if [ "${SKIP_PATCH:-0}" = "1" ]; then
  skip "SKIP_PATCH=1"
elif ! command -v git >/dev/null 2>&1; then
  skip "git not available"
else
  P="$SB/pristine"; rm -rf "$P"; mkdir -p "$P"
  ptest() { # $1=repo $2=rev $3=patch
    d="$P/$(basename "$3" .patch)"
    if ! git -C "$P" clone -q --depth 1 --filter=blob:none --no-checkout "$1" "$d" 2>/dev/null; then
      return 2
    fi
    git -C "$d" fetch -q --depth 1 origin "$2" 2>/dev/null || true
    git -C "$d" checkout -q "$2" 2>/dev/null || return 2
    git -C "$d" apply --check "$3" 2>/dev/null
  }
  if ptest "https://github.com/SagerNet/sing-box.git" \
           "a530e424e9efcf03cd29eca95b7a4d4acf258903" \
           "$ENG/patches/sing-box-v1.11.6-gen-trace.patch"; then
    ok "sing-box patch applies to pristine a530e424"
  else
    [ "$?" = 2 ] && skip "sing-box: cannot reach github" || bad "sing-box patch does not apply"
  fi
  if ptest "https://github.com/nadoo/glider.git" \
           "0d75bbda7ec9a7480a5a92c85751b667fd7c6833" \
           "$ENG/patches/glider-v0.16.4-gen-trace.patch"; then
    ok "glider patch applies to pristine 0d75bbda"
  else
    [ "$?" = 2 ] && skip "glider: cannot reach github" || bad "glider patch does not apply"
  fi
fi

rm -rf "$SB" "$SB.selftest.log"
printf '\nSUMMARY pass=%d fail=%d skip=%d\n' "$pass" "$fail" "$skip"
[ "$fail" = 0 ] || exit 1
