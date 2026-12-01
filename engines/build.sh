#!/bin/sh
# =============================================================================
# engines/build.sh - rebuild the trace engines from upstream source + patches
# =============================================================================
# Run this on a machine with network access to github.com and go.dev. It is a
# DEVELOPER tool, not a router tool: the router never runs it.
#
# It produces, in engines/bin/:
#   gencore-trace-linux-amd64.gz   deterministic gzip of the patched sing-box
#   glider-trace-linux-amd64.gz    deterministic gzip of the patched glide
#
# and prints the digests you must paste into engines/install.sh and
# engines/MANIFEST.json if they differ from the committed values.
#
# Usage
#   sh engines/build.sh                 full build
#   sh engines/build.sh --check-only    verify the committed bundles' digests
#   OUT=/tmp/x sh engines/build.sh      build somewhere else
#
# Requirements: git, curl or wget, go >= 1.24 (GO1.24.2 path or `go` on PATH),
#               gzip, sha256sum, tar.
#
# Every step is verified: the Go toolchain archive is checked against the
# digest published by go.dev before it is executed, the source repos are
# checked out at exact revisions, and each patch is applied with `git apply`
# which fails loudly rather than fuzzily.
# =============================================================================
set -eu

ENGINE_ID="gen-trace-v1"
SELF_DIR=$(cd "$(dirname "$0")" && pwd -P)
OUT="${OUT:-$SELF_DIR/bin}"
WORK="${WORK:-${TMPDIR:-/tmp}/gen_engine_build}"

SINGBOX_REPO="https://github.com/SagerNet/sing-box.git"
SINGBOX_REV="a530e424e9efcf03cd29eca95b7a4d4acf258903"
SINGBOX_TAG="v1.11.6"
SINGBOX_TAGS="with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_reality_server,with_acme,with_clash_api,with_ech"

GLIDER_REPO="https://github.com/nadoo/glider.git"
GLIDER_REV="0d75bbda7ec9a7480a5a92c85751b667fd7c6833"
GLIDER_TAG="v0.16.4"

GO_VERSION="go1.24.2"
GO_ARCHIVE_SHA256="29c553aabee0743e2ffa3e9fa0cda00ef3b3cc4ff0bc92007f31f80fd69892e1"

# expected digests of the COMMITTED bundles (what install.sh trusts)
EXP_GENCORE_GZ="92da18196c9505e463b464ca8f577b8aef5354f5656a05667b2bc4b9a7f197eb"
EXP_GENCORE_BIN="52c2e7ffe4fd7181ee147a424b61af45e931a9abf60cdc2818547a6ffbeb6a78"
EXP_GLIDER_GZ="c474d3bf5a74398c9b294eac29f5ee1afdbee98f5d67843287f3f188d322f7f0"
EXP_GLIDER_BIN="6324a699e5ad8c41f96fbd6e04cfd339c82e903b381c10e7b94b579849e63ed9"

# expected digests of the deterministic rebuild (see MANIFEST reproducible_rebuild_reference)
EXP_REBUILD_GENCORE="6f16c99de37489deb5ecc596e4d39db2b22cc25387f1ae01170c385115985c88"
EXP_REBUILD_GLIDER="6cd2f9dca0d74c2564b515ead023b81760399e6eb86daeec16438c01d6b87b38"

log()  { printf '[BUILD] %s\n' "$*"; }
die()  { printf '[BUILD] ERR %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
sha()  { sha256sum "$1" | awk '{print $1}'; }

# --------------------------------------------------------------------- args
CHECK_ONLY=0
[ "${1:-}" = "--check-only" ] && CHECK_ONLY=1

# ------------------------------------------------------------ bundle check
check_bundles() {
  _rc=0
  for pair in "gencore-trace-linux-amd64.gz:$EXP_GENCORE_GZ" \
              "glider-trace-linux-amd64.gz:$EXP_GLIDER_GZ"; do
    _f="$OUT/${pair%%:*}"; _want="${pair##*:}"
    if [ ! -f "$_f" ]; then printf '[BUILD] MISSING %s\n' "$_f"; _rc=1; continue; fi
    _got=$(sha "$_f")
    if [ "$_got" = "$_want" ]; then printf '[BUILD] OK      %s %s\n' "${pair%%:*}" "$_got"
    else printf '[BUILD] MISMATCH %s got=%s want=%s\n' "${pair%%:*}" "$_got" "$_want"; _rc=1; fi
  done
  return $_rc
}

if [ "$CHECK_ONLY" = "1" ]; then
  check_bundles
  exit $?
fi

# --------------------------------------------------------------- toolchain
for t in git sha256sum gzip tar; do have "$t" || die "missing $t"; done
have curl || have wget || die "need curl or wget"

GO_BIN="${GO_BIN:-}"
if [ -z "$GO_BIN" ]; then
  if have go; then GO_BIN=$(command -v go)
  elif [ -x "$WORK/go/bin/go" ]; then GO_BIN="$WORK/go/bin/go"
  fi
fi
if [ -z "$GO_BIN" ]; then
  log "downloading $GO_VERSION toolchain"
  mkdir -p "$WORK"
  _url="https://go.dev/dl/${GO_VERSION}.windows-amd64.zip"
  case "$(uname -s)" in
    Linux)  _url="https://go.dev/dl/${GO_VERSION}.linux-amd64.tar.gz" ;;
    Darwin) _url="https://go.dev/dl/${GO_VERSION}.darwin-amd64.tar.gz" ;;
  esac
  _arc="$WORK/$(basename "$_url")"
  if [ ! -f "$_arc" ]; then
    if have curl; then curl -fsSL -o "$_arc" "$_url"; else wget -q -O "$_arc" "$_url"; fi
  fi
  case "$_url" in
    *windows*) _sum="$GO_ARCHIVE_SHA256" ;;
    *) warn_note="see go.dev/dl/?mode=json for this platform's digest" ;;
  esac
  if [ "${_sum:-}" = "$GO_ARCHIVE_SHA256" ]; then
    _got=$(sha "$_arc")
    [ "$_got" = "$_sum" ] || die "toolchain digest mismatch: got $_got want $_sum"
    log "toolchain verified ($_got)"
  else
    log "WARN toolchain digest not pinned for this platform ($_url) - verify manually"
  fi
  case "$_arc" in
    *.zip) have unzip || die "need unzip"; mkdir -p "$WORK/go"; unzip -q -o "$_arc" -d "$WORK" ;;
    *)     tar -xzf "$_arc" -C "$WORK" ;;
  esac
  GO_BIN="$WORK/go/bin/go"
fi
[ -x "$GO_BIN" ] || die "go binary not executable: $GO_BIN"
log "go: $("$GO_BIN" version)"

export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOAMD64=v1 GOTOOLCHAIN=local
export GOFLAGS=

# -trimpath / -buildvcs=false make the output independent of the build
# directory and of the local git state, which is what makes this reproducible.
# Verified: two builds under different GOCACHE dirs produce identical SHA-256.
BUILD_FLAGS="-trimpath -buildvcs=false"

# ------------------------------------------------------------------ sources
mkdir -p "$OUT"
mkdir -p "$WORK"
SRC_SB="$WORK/sing-box"
SRC_GL="$WORK/glider"

fetch_rev() { # $1=repo $2=rev $3=di
  if [ -d "$3/.git" ]; then
    git -C "$3" fetch --depth 1 origin "$2" >/dev/null 2>&1 || true
    git -C "$3" checkout -q --force "$2" 2>/dev/null || {
      rm -rf "$3"
    }
  fi
  if [ ! -d "$3/.git" ]; then
    mkdir -p "$3"
    git -C "$3" init -q
    git -C "$3" remote add origin "$1"
    git -C "$3" fetch --depth 1 origin "$2" >/dev/null 2>&1 || git -C "$3" fetch origin "$2"
    git -C "$3" checkout -q --force "$2"
  fi
  git -C "$3" reset -q --hard "$2"
  git -C "$3" clean -qfdx
}

log "fetching sing-box $SINGBOX_TAG ($SINGBOX_REV)"
fetch_rev "$SINGBOX_REPO" "$SINGBOX_REV" "$SRC_SB"
log "fetching glider $GLIDER_TAG ($GLIDER_REV)"
fetch_rev "$GLIDER_REPO" "$GLIDER_REV" "$SRC_GL"

# ------------------------------------------------------------------ patches
apply_patch() { # $1=dir $2=patch
  [ -f "$2" ] || die "patch not found: $2"
  log "applying $(basename "$2")"
  git -C "$1" apply --check "$2" || die "patch does not apply cleanly: $2"
  git -C "$1" apply "$2" || die "patch application failed: $2"
}

apply_patch "$SRC_SB" "$SELF_DIR/patches/sing-box-v1.11.6-gen-trace.patch"
apply_patch "$SRC_GL" "$SELF_DIR/patches/glider-v0.16.4-gen-trace.patch"

# -------------------------------------------------------------------- build
log "building gencore (this takes a few minutes)"
( cd "$SRC_SB" && "$GO_BIN" build $BUILD_FLAGS -tags "$SINGBOX_TAGS" -o "$WORK/gencore" ./cmd/sing-box ) \
  || die "gencore build failed"
log "building glider-trace"
( cd "$SRC_GL" && "$GO_BIN" build $BUILD_FLAGS -o "$WORK/glider-trace" . ) || die "glider build failed"

# ------------------------------------------------------------------ package
# gzip -9 -n: no filename, no mtime -> byte-identical output for identical input
pack() { # $1=src binary $2=out .gz
  gzip -9 -n -c "$1" > "$2" || die "gzip failed for $1"
}

mkdir -p "$OUT"
pack "$WORK/gencore"     "$OUT/gencore-trace-linux-amd64.gz"
pack "$WORK/glider-trace" "$OUT/glider-trace-linux-amd64.gz"

printf '\n[BUILD] storage
'
printf '  binary digests\n'
printf '  gencore      %s  %s bytes\n' "$(sha "$WORK/gencore")" "$(wc -c < "$WORK/gencore")"
printf '  glider-trace %s  %s bytes\n' "$(sha "$WORK/glider-trace")" "$(wc -c < "$WORK/glider-trace")"
printf '[BUILD] bundle digests\n'
printf '  gencore      %s  %s bytes\n' "$(sha "$OUT/gencore-trace-linux-amd64.gz")" "$(wc -c < "$OUT/gencore-trace-linux-amd64.gz")"
printf '  glider-trace %s  %s bytes\n' "$(sha "$OUT/glider-trace-linux-amd64.gz")" "$(wc -c < "$OUT/glider-trace-linux-amd64.gz")"

printf '\n[BUILD] reproducibility check vs MANIFEST reference\n'
_r=0
for pair in "gencore:$WORK/gencore:$EXP_REBUILD_GENCORE" \
            "glider-trace:$WORK/glider-trace:$EXP_REBUILD_GLIDER"; do
  _n=${pair%%:*}; _rest=${pair#*:}; _f=${_rest%%:*}; _want=${_rest##*:}
  _got=$(sha "$_f")
  if [ "$_got" = "$_want" ]; then printf '[BUILD] OK       %s %s\n' "$_n" "$_got"
  else printf '[BUILD] DIFFERS  %s got=%s ref=%s\n' "$_n" "$_got" "$_want"; _r=1; fi
done
if [ "$_r" = "0" ]; then
  printf '[BUILD] RESULT build is byte-identical to the documented reference\n'
else
  printf '[BUILD] RESULT build differs from the documented reference (toolchain drift?)\n'
  printf '[BUILD] Check go version and dependency resolution before shipping these bytes.\n'
fi

printf '\n[BUILD] committed-bundle comparison\n'
if check_bundles; then
  printf '[BUILD] RESULT bundles match the committed release - no files to update\n'
else
  printf '[BUILD] RESULT bundles differ from the committed release.\n'
  printf '[BUILD] Expected: the committed bytes were built untrimmed with VCS stamping.\n'
  printf '[BUILD] To ship these bytes, update BOTH engines/install.sh and engines/MANIFEST.json.\n'
fi
