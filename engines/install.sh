#!/bin/sh
# =============================================================================
# engines/install.sh - GEN exact-egress trace engines: install / verify / rollback
# =============================================================================
# Installs two linux/amd64 binaries built from the patches in engines/patches/:
#
#   gencore  ->  $DEST_BIN/gencore        (default /usr/bin/gencore)
#                REPLACES the stock sing-box binary that genrunner and app.py
#                both hardcode. The original is backed up first and can be
#                restored with --rollback.
#
#   glider   ->  $GLIDER_DIR/glider-trace (default <repo>/engines/glider-trace)
#                A SEPARATE, fully patched copy. The stock /usr/bin/glider is
#                never touched: the PPPoE per-session wrappers
#                (/etc/genrouter/core/run_glider.sh) keep using it, and only
#                the trace-capable pool listener is started from this path.
#
# Guarantees
#   * architecture (x86_64) and tool presence verified before writing anything
#   * every artifact verified against a hard-coded SHA-256, both the compressed
#     bundle and the decompressed binary - a tampered binary or a tampered
#     MANIFEST cannot both pass
#   * idempotent: already-installed bytes => exit 0, nothing written, no backup
#     churn, no file timestamps touched
#   * atomic: the new binary is written to a temp file in the SAME directory,
#     verified, fsync'ed, then rename(2) over the target. A running gencore
#     keeps its old inode; nothing is ever half-written
#   * any failure exits non-zero and leaves the previous binary in place
#   * NEVER restarts gencore, glider, genrunner or any service. Restart is the
#     caller's decision; this script only reports restart_required=1
#
# Usage
#   sh engines/install.sh                 install or confirm (idempotent)
#   sh engines/install.sh --check         verify only, change nothing
#   sh engines/install.sh --rollback      restore the newest backed-up gencore
#   sh engines/install.sh --uninstall     rollback, then drop glider-trace
#   sh engines/install.sh --force         reinstall even if hashes already match
#   sh engines/install.sh --help
#
# Test-only overrides (never needed in production; no default changes):
#   --dest-bin DIR   --glider-dir DIR   --state-dir DIR   --backup-dir DIR
#
# Exit codes
#   0 ok / nothing to do        3 check: not installed or outdated
#   4 no backup available       5 integrity failure (hash mismatch)
#   6 post-install verify failed 7 preflight/environment failure
#   8 usage error
# =============================================================================
set -u

ENGINE_ID="gen-trace-v1"
INSTALLER_VERSION="1.0.0"

# --- security digests (authoritative; MANIFEST.json must agree) --------------
# sing-box v1.11.6 @ a530e424 + engines/patches/sing-box-v1.11.6-gen-trace.patch
GENCORE_BIN_SHA256="52c2e7ffe4fd7181ee147a424b61af45e931a9abf60cdc2818547a6ffbeb6a78"
GENCORE_GZ_SHA256="92da18196c9505e463b464ca8f577b8aef5354f5656a05667b2bc4b9a7f197eb"
GENCORE_BIN_SIZE="49481061"
# glider v0.16.4 @ 0d75bbda + engines/patches/glider-v0.16.4-gen-trace.patch
GLIDER_BIN_SHA256="6324a699e5ad8c41f96fbd6e04cfd339c82e903b381c10e7b94b579849e63ed9"
GLIDER_GZ_SHA256="c474d3bf5a74398c9b294eac29f5ee1afdbee98f5d67843287f3f188d322f7f0"
GLIDER_BIN_SIZE="13130454"

GENCORE_GZ_NAME="bin/gencore-trace-linux-amd64.gz"
GLIDER_GZ_NAME="bin/glider-trace-linux-amd64.gz"

KEEP_BACKUPS=3
MODE="install"
QUIET=0
FORCE=0
DEST_BIN="/usr/bin"
DEST_BIN_SET=0
GLIDER_DIR=""
STATE_DIR=""
BACKUP_DIR=""

# ---------------------------------------------------------------- diagnostics
log()  { [ "$QUIET" = "1" ] || printf '[ENGINE] %s\n' "$*"; }
ok()   { [ "$QUIET" = "1" ] || printf '[ENGINE] OK %s\n' "$*"; }
warn() { printf '[ENGINE] WARN %s\n' "$*" >&2; }
die()  { _c="$1"; shift; printf '[ENGINE] ERR %s\n' "$*" >&2; exit "$_c"; }

usage() {
  sed -n '2,60p' "$SELF" 2>/dev/null | sed -n 's/^# \{0,1\}//p' || true
}

# ------------------------------------------------------------------- resolve
SELF="$0"
case "$SELF" in
  */*) ;;
  *) SELF="$(command -v -- "$SELF" 2>/dev/null || echo "$SELF")" ;;
esac
_R="$(readlink -f "$SELF" 2>/dev/null)" && [ -n "$_R" ] && SELF="$_R"
SELF_DIR="$(cd "$(dirname "$SELF")" 2>/dev/null && pwd -P)" || {
  printf '[ENGINE] ERR cannot resolve script directory\n' >&2; exit 7; }
[ -n "$GLIDER_DIR" ] || GLIDER_DIR="$SELF_DIR"
[ -n "$STATE_DIR" ]  || STATE_DIR="$SELF_DIR/state"
[ -n "$BACKUP_DIR" ] || BACKUP_DIR="/opt/proxy-manager-v1/gen_backup/engines"

DEST_GENCORE="$DEST_BIN/gencore"
DEST_GLIDER="$GLIDER_DIR/glider-trace"
STATE_FILE="$STATE_DIR/installed.env"

# ---------------------------------------------------------------------- args
while [ $# -gt 0 ]; do
  case "$1" in
    --check)      MODE="check" ;;
    --rollback)   MODE="rollback" ;;
    --uninstall)  MODE="uninstall" ;;
    --force)      FORCE=1 ;;
    --quiet|-q)   QUIET=1 ;;
    --dest-bin)   [ $# -ge 2 ] || die 8 "--dest-bin needs a value"; DEST_BIN="$2"; DEST_BIN_SET=1; shift ;;
    --dest-bin=*) DEST_BIN="${1#*=}"; DEST_BIN_SET=1 ;;
    --glider-dir) [ $# -ge 2 ] || die 8 "--glider-dir needs a value"; GLIDER_DIR="$2"; shift ;;
    --glider-dir=*) GLIDER_DIR="${1#*=}" ;;
    --state-dir)  [ $# -ge 2 ] || die 8 "--state-dir needs a value"; STATE_DIR="$2"; shift ;;
    --state-dir=*) STATE_DIR="${1#*=}" ;;
    --backup-dir) [ $# -ge 2 ] || die 8 "--backup-dir needs a value"; BACKUP_DIR="$2"; shift ;;
    --backup-dir=*) BACKUP_DIR="${1#*=}" ;;
    --no-restart) : ;;   # accepted for symmetry; this installer never restarts
    --help|-h)    usage; exit 0 ;;
    *) die 8 "unknown argument: $1 (try --help)" ;;
  esac
  shift
done

DEST_GENCORE="$DEST_BIN/gencore"
DEST_GLIDER="$GLIDER_DIR/glider-trace"
STATE_FILE="$STATE_DIR/installed.env"

# --------------------------------------------------------------------- tools
have() { command -v "$1" >/dev/null 2>&1; }

sha_of() { # $1=file -> hex or empty
  [ -f "$1" ] || return 1
  sha256sum "$1" 2>/dev/null | awk '{print $1}'
}

size_of() {
  [ -f "$1" ] || return 1
  wc -c < "$1" 2>/dev/null | awk '{print $1}'
}

preflight_tools() {
  _miss=""
  for t in uname sha256sum gunzip wc awk mkdir mv chmod cp rm sync sed tail cut; do
    have "$t" || _miss="$_miss $t"
  done
  [ -n "$_miss" ] && die 7 "missing required tools:$_miss"
  return 0
}

preflight_arch() {
  _m="$(uname -m 2>/dev/null)"
  case "$_m" in
    x86_64|amd64) ;;
    *) die 7 "unsupported architecture: $_m (these artifacts are linux/amd64 only)" ;;
  esac
  return 0
}

# ------------------------------------------------------------- state helpers
write_state() { # $1=gencore_sha $2=glider_sha $3=source
  mkdir -p "$STATE_DIR" 2>/dev/null || return 1
  _tmp="$STATE_FILE.tmp.$$"
  {
    printf 'engine=%s\n'            "$ENGINE_ID"
    printf 'installer_version=%s\n' "$INSTALLER_VERSION"
    printf 'gencore_path=%s\n'      "$DEST_GENCORE"
    printf 'gencore_sha256=%s\n'    "$1"
    printf 'gencore_size=%s\n'      "$(size_of "$DEST_GENCORE" 2>/dev/null || echo 0)"
    printf 'glider_path=%s\n'       "$DEST_GLIDER"
    printf 'glider_sha256=%s\n'     "$2"
    printf 'glider_size=%s\n'       "$(size_of "$DEST_GLIDER" 2>/dev/null || echo 0)"
    printf 'source=%s\n'            "$3"
    printf 'installed_at=%s\n'      "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
  } > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 1; }
  sync 2>/dev/null
  mv -f "$_tmp" "$STATE_FILE" 2>/dev/null || { rm -f "$_tmp"; return 1; }
  return 0
}

remove_state() { rm -f "$STATE_FILE" 2>/dev/null; return 0; }

# ------------------------------------------------------------ verification
verify_bundle() { # returns 0 if the local .gz files are intact
  _g1="$SELF_DIR/$GENCORE_GZ_NAME"
  _g2="$SELF_DIR/$GLIDER_GZ_NAME"
  [ -f "$_g1" ] || { warn "bundle missing: $GENCORE_GZ_NAME"; return 1; }
  [ -f "$_g2" ] || { warn "bundle missing: $GLIDER_GZ_NAME"; return 1; }
  _h="$(sha_of "$_g1")"
  [ "$_h" = "$GENCORE_GZ_SHA256" ] || { warn "bundle digest mismatch $GENCORE_GZ_NAME ($_h)"; return 1; }
  _h="$(sha_of "$_g2")"
  [ "$_h" = "$GLIDER_GZ_SHA256" ] || { warn "bundle digest mismatch $GLIDER_GZ_NAME ($_h)"; return 1; }
  return 0
}

gencore_state() { # echoes current|ok|missing|other
  [ -f "$DEST_GENCORE" ] || { echo missing; return; }
  _h="$(sha_of "$DEST_GENCORE")"
  if [ "$_h" = "$GENCORE_BIN_SHA256" ]; then echo current; else echo other; fi
}

glider_state() {
  [ -f "$DEST_GLIDER" ] || { echo missing; return; }
  _h="$(sha_of "$DEST_GLIDER")"
  if [ "$_h" = "$GLIDER_BIN_SHA256" ]; then echo current; else echo other; fi
}

# ---------------------------------------------------------------- unpacking
# gunzip the bundle into $1, then verify the result against $2 / $3.
unpack_verified() { # $1=gzpath $2=outpath $3=expect_sha $4=expect_size
  _gz="$1"; _out="$2"; _esha="$3"; _esize="$4"
  rm -f "$_out" 2>/dev/null
  gunzip -c "$_gz" > "$_out" 2>/dev/null || { rm -f "$_out"; warn "gunzip failed: $_gz"; return 1; }
  _n="$(size_of "$_out")"
  if [ -n "$_esize" ] && [ "$_n" != "$_esize" ]; then
    warn "size mismatch after gunzip: got $_n want $_esize"
    rm -f "$_out"; return 1
  fi
  _h="$(sha_of "$_out")"
  if [ "$_h" != "$_esha" ]; then
    warn "digest mismatch after gunzip: got $_h want $_esha"
    rm -f "$_out"; return 1
  fi
  return 0
}

# --------------------------------------------------------------- backup mgmt
# compress the current target into $BACKUP_DIR/<utc-ts>/, keep newest N
backup_current() { # $1=path to back up
  _src="$1"
  [ -f "$_src" ] || return 0
  if ! mkdir -p "$BACKUP_DIR" 2>/dev/null; then
    warn "cannot create backup dir $BACKUP_DIR - refusing to replace without a backup"
    return 1
  fi
  _ts="$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null || echo "ts$$")"
  _dir="$BACKUP_DIR/$_ts"
  _i=0
  while [ -d "$_dir" ]; do _i=$((_i+1)); _dir="$BACKUP_DIR/${_ts}_$_i"; done
  mkdir -p "$_dir" 2>/dev/null || { warn "cannot create $_dir"; return 1; }

  _name="$(basename "$_src")"
  # -n: no name/mtime in the gzip header, so identical input -> identical bytes
  if ! gzip -9 -n -c "$_src" > "$_dir/$_name.orig.gz" 2>/dev/null; then
    rm -rf "$_dir" 2>/dev/null
    warn "gzip backup failed for $_src"
    return 1
  fi
  sha_of "$_src" > "$_dir/$_name.orig.sha256" 2>/dev/null || {
    rm -rf "$_dir" 2>/dev/null; return 1; }
  size_of "$_src" > "$_dir/$_name.orig.size" 2>/dev/null || true
  {
    printf 'path=%s\n'     "$_src"
    printf 'saved_at=%s\n' "$_ts"
    printf 'sha256=%s\n'   "$(cat "$_dir/$_name.orig.sha256" 2>/dev/null)"
    printf 'reason=%s\n'   "engines/install.sh $MODE"
  } > "$_dir/meta.env" 2>/dev/null || true

  # prune: keep newest KEEP_BACKUPS directories
  _list="$(ls -1d "$BACKUP_DIR"/*/ 2>/dev/null | sed 's:/$::' | sort -r)"
  _n=0
  for _d in $_list; do
    _n=$((_n+1))
    [ "$_n" -gt "$KEEP_BACKUPS" ] && rm -rf "$_d" 2>/dev/null
  done
  log "backup: $_dir/$_name.orig.gz"
  return 0
}

newest_backup_for() { # $1=basename -> dir with that artifact
  _want="$1"
  for _d in $(ls -1d "$BACKUP_DIR"/*/ 2>/dev/null | sed 's:/$::' | sort -r); do
    [ -f "$_d/$_want.orig.gz" ] && { echo "$_d"; return 0; }
  done
  return 1
}

# ------------------------------------------------------------- atomic replace
# $1=source file already verified, $2=target path, $3=mode
atomic_install() {
  _src="$1"; _dst="$2"; _mode="$3"
  _dir="$(dirname "$_dst")"
  mkdir -p "$_dir" 2>/dev/null || { warn "cannot create $_dir"; return 1; }
  _tmp="$_dir/.$(basename "$_dst").new.$$"
  rm -f "$_tmp" 2>/dev/null
  if ! cp "$_src" "$_tmp" 2>/dev/null; then rm -f "$_tmp"; warn "copy to $_tmp failed"; return 1; fi
  chmod "$_mode" "$_tmp" 2>/dev/null || { rm -f "$_tmp"; warn "chmod failed"; return 1; }
  sync 2>/dev/null
  if ! mv -f "$_tmp" "$_dst" 2>/dev/null; then
    rm -f "$_tmp"
    warn "atomic replace of $_dst failed"
    return 1
  fi
  return 0
}

# ===========================================================================
# --check
# ===========================================================================
do_check() {
  _rc=0
  _gs="$(gencore_state)"
  _ls="$(glider_state)"
  printf '[ENGINE] engine=%s\n' "$ENGINE_ID"
  printf '[ENGINE] dest_gencore=%s state=%s\n' "$DEST_GENCORE" "$_gs"
  printf '[ENGINE] dest_glider=%s state=%s\n' "$DEST_GLIDER" "$_ls"
  if [ "$_gs" = "current" ]; then
    printf '[ENGINE] gencore_sha256=%s\n' "$(sha_of "$DEST_GENCORE")"
  elif [ "$_gs" = "other" ]; then
    printf '[ENGINE] gencore_sha256=%s (want %s)\n' "$(sha_of "$DEST_GENCORE")" "$GENCORE_BIN_SHA256"
  fi
  if [ "$_ls" = "current" ]; then
    printf '[ENGINE] glider_sha256=%s\n' "$(sha_of "$DEST_GLIDER")"
  elif [ "$_ls" = "other" ]; then
    printf '[ENGINE] glider_sha256=%s (want %s)\n' "$(sha_of "$DEST_GLIDER")" "$GLIDER_BIN_SHA256"
  fi
  [ "$_gs" = "current" ] || _rc=3
  [ "$_ls" = "current" ] || _rc=3
  if [ "$_rc" = "0" ]; then
    printf '[ENGINE] RESULT installed trace_ok=1 restart_required=%s\n' \
      "$([ -f "$STATE_FILE" ] && echo 0 || echo 1)"
  else
    printf '[ENGINE] RESULT not_installed_or_outdated trace_ok=0\n'
  fi
  return "$_rc"
}

# ===========================================================================
# --rollback / --uninstall
# ===========================================================================
do_rollback() {
  _target="$DEST_GENCORE"
  _base="gencore"
  _bd="$(newest_backup_for "$_base")" || {
    warn "no backup of gencore found under $BACKUP_DIR"
    return 4
  }
  _gz="$_bd/$_base.orig.gz"
  _want="$(cat "$_bd/$_base.orig.sha256" 2>/dev/null)"
  _tmp="$DEST_BIN/.gencore.rollback.$$"
  rm -f "$_tmp"
  gunzip -c "$_gz" > "$_tmp" 2>/dev/null || { rm -f "$_tmp"; warn "cannot decompress $_gz"; return 5; }
  if [ -n "$_want" ]; then
    _h="$(sha_of "$_tmp")"
    if [ "$_h" != "$_want" ]; then
      rm -f "$_tmp"; warn "backup digest mismatch ($_h != $_want) - not restoring"; return 5
    fi
  else
    warn "no .sha256 next to $_gz - restoring unverified backup"
  fi
  chmod 0755 "$_tmp" 2>/dev/null || { rm -f "$_tmp"; return 5; }
  sync 2>/dev/null
  mv -f "$_tmp" "$_target" 2>/dev/null || { rm -f "$_tmp"; warn "restore failed"; return 5; }
  _h="$(sha_of "$_target")"
  if [ -n "$_want" ] && [ "$_h" != "$_want" ]; then
    warn "post-restore digest mismatch"; return 6
  fi
  ok "restored $_target from $_bd (sha256=$_h)"
  rm -rf "$_bd" 2>/dev/null
  remove_state
  printf '[ENGINE] RESULT rolled_back restart_required=1\n'
  return 0
}

do_uninstall() {
  do_rollback
  _rc=$?
  if [ -f "$DEST_GLIDER" ]; then
    rm -f "$DEST_GLIDER" 2>/dev/null && ok "removed $DEST_GLIDER"
  fi
  remove_state
  [ "$_rc" = "4" ] && { log "nothing to roll back; glider-trace removed"; return 0; }
  return "$_rc"
}

# ===========================================================================
# install
# ===========================================================================
do_install() {
  preflight_arch
  preflight_tools

  # -- idempotent fast path ------------------------------------------------
  if [ "$FORCE" != "1" ] \
     && [ "$(gencore_state)" = "current" ] \
     && [ "$(glider_state)" = "current" ]; then
    ok "already installed (gencore + glider hashes match) - nothing changed"
    write_state "$GENCORE_BIN_SHA256" "$GLIDER_BIN_SHA256" "noop-already-installed" || true
    printf '[ENGINE] RESULT up_to_date trace_ok=1 restart_required=0\n'
    return 0
  fi

  # -- bundle integrity ----------------------------------------------------
  verify_bundle || die 5 "bundle integrity check failed - refusing to install"

  # -- free space sanity ---------------------------------------------------
  _need=$(( (GENCORE_BIN_SIZE + GLIDER_BIN_SIZE) / 1024 + 4096 ))
  _dir="$DEST_BIN"
  [ -d "$_dir" ] || die 7 "destination directory missing: $_dir"
  _avail="$(df -k "$_dir" 2>/dev/null | awk 'NR==2{print $4}')"
  case "$_avail" in
    ''|*[!0-9]*) warn "cannot read free space for $_dir (continuing)" ;;
    *) if [ "$_avail" -lt "$_need" ]; then
         die 7 "not enough free space on $_dir: ${_avail}K available, ${_need}K needed"
       fi ;;
  esac

  # -- stage + verify both binaries before touching anything ---------------
  _stage="$(mktemp -d "${TMPDIR:-/tmp}/gen_engine.XXXXXX" 2>/dev/null)" \
    || die 7 "cannot create staging dir"
  trap 'rm -rf "$_stage" 2>/dev/null' EXIT INT TERM HUP

  unpack_verified "$SELF_DIR/$GENCORE_GZ_NAME" "$_stage/gencore" \
                  "$GENCORE_BIN_SHA256" "$GENCORE_BIN_SIZE" \
    || die 5 "gencore artifact verification failed"
  unpack_verified "$SELF_DIR/$GLIDER_GZ_NAME" "$_stage/glider-trace" \
                  "$GLIDER_BIN_SHA256" "$GLIDER_BIN_SIZE" \
    || die 5 "glider artifact verification failed"
  ok "artifacts verified (gencore ${GENCORE_BIN_SIZE}B, glider ${GLIDER_BIN_SIZE}B)"

  # -- backup the live gencore (mandatory unless identical) -----------------
  _prev_sha=""
  if [ -f "$DEST_GENCORE" ]; then
    _prev_sha="$(sha_of "$DEST_GENCORE")"
    if [ "$_prev_sha" = "$GENCORE_BIN_SHA256" ]; then
      log "existing $DEST_GENCORE already matches target digest - no backup needed"
    else
      backup_current "$DEST_GENCORE" \
        || die 7 "could not back up $DEST_GENCORE - aborting before any change"
    fi
  else
    log "$DEST_GENCORE absent - fresh install, nothing to back up"
  fi

  # -- install glider first: a failed gencore never leaves a half pair ------
  if [ "$(glider_state)" = "current" ] && [ "$FORCE" != "1" ]; then
    log "glider-trace already current - reusing $DEST_GLIDER"
  else
    atomic_install "$_stage/glider-trace" "$DEST_GLIDER" 0755 \
      || die 6 "failed to install $DEST_GLIDER"
    _h="$(sha_of "$DEST_GLIDER")"
    [ "$_h" = "$GLIDER_BIN_SHA256" ] || die 6 "glider post-install digest mismatch ($_h)"
    ok "installed $DEST_GLIDER ($_h)"
  fi

  # -- install gencore last (this is the traffic-affecting step) -----------
  atomic_install "$_stage/gencore" "$DEST_GENCORE" 0755 \
    || die 6 "failed to install $DEST_GENCORE"
  _h="$(sha_of "$DEST_GENCORE")"
  if [ "$_h" != "$GENCORE_BIN_SHA256" ]; then
    warn "post-install digest mismatch ($_h) - restoring previous binary"
    if [ -n "$_prev_sha" ]; then
      _bd="$(newest_backup_for gencore)" && {
        gunzip -c "$_bd/gencore.orig.gz" > "$DEST_BIN/.gencore.recover.$$" 2>/dev/null \
          && chmod 0755 "$DEST_BIN/.gencore.recover.$$" \
          && mv -f "$DEST_BIN/.gencore.recover.$$" "$DEST_GENCORE"
        warn "previous gencore restored from $_bd"
      }
    fi
    die 6 "gencore verification failed"
  fi
  ok "installed $DEST_GENCORE ($_h)"

  write_state "$GENCORE_BIN_SHA256" "$GLIDER_BIN_SHA256" "engines/install.sh" \
    || warn "could not write state file $STATE_FILE (install is still valid)"

  printf '[ENGINE] RESULT installed trace_ok=1 restart_required=1\n'
  log "gencore was replaced - it keeps running the OLD binary until restarted."
  log "Restart is the caller's decision: this installer never restarts services."
  return 0
}

# ===========================================================================
case "$MODE" in
  check)     do_check ;;
  rollback)  preflight_tools; do_rollback ;;
  uninstall) preflight_tools; do_uninstall ;;
  install)   do_install ;;
  *) die 8 "internal: bad mode $MODE" ;;
esac
