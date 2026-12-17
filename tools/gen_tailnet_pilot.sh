#!/bin/sh
# Operator-run pilot on a single ImmortalWrt router. Never copy enrollment state.
set -eu
umask 077
[ "$(id -u)" = 0 ] || exit 1
command -v tailscale >/dev/null || { opkg update && opkg install tailscale; }
/etc/init.d/tailscale enable
/etc/init.d/tailscale start
# Allocate the local name once; confirm the actual MagicDNS label after enrollment.
state=/etc/gen-tailnet-name
if [ ! -s "$state" ]; then
  existing=$(tailscale ip -4 2>/dev/null || true)
  if [ -n "$existing" ]; then
    name=$(tailscale status --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["Self"]["DNSName"].split(".")[0])')
    case "$name" in ''|*[!a-zA-Z0-9-]*) exit 1;; esac
  else
  suffix=$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 5)
  [ "${#suffix}" = 5 ] || exit 1
  name=Gen$suffix
  fi
  printf '%s\n' "$name" > "$state"
fi
name=$(cat "$state")
case "$name" in ''|*[!a-zA-Z0-9-]*) exit 1;; esac
# Existing non-default preferences must not be silently reset: CLI refuses incompatible up.
printf 'Gen: %s\nNeu Gen chua dang nhap, mo link Tailscale hien ben duoi va giu cua so SSH nay.\n' "$name"
if ! tailscale status --json | python3 -c 'import sys,json; sys.exit(json.load(sys.stdin).get("BackendState") != "Running")'; then
  tailscale up --hostname="$name" --accept-dns=false --accept-routes=false
fi
# Never grant this fleet's key on another operator's network.
tailscale status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(d["Self"]["DNSName"].lower().rstrip(".").split(".",1)[-1] != "tail76391b.ts.net")' || { echo 'Different tailnet: no support access installed.' >&2; exit 1; }
actual=$(tailscale status --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["Self"]["DNSName"].split(".")[0].lower())')
expected=$(python3 -c 'import sys; print(sys.argv[1].lower())' "$name")
[ "$actual" = "$expected" ] || { printf 'Dung cai: ten da cap %s khac ten yeu cau %s; kiem tra trung ten.\n' "$actual" "$name" >&2; exit 1; }
# Native SSH is authorized by the operator's tailnet SSH policy, not the shared diagnostic key.
tailscale set --ssh || { echo 'Khong bat duoc Tailscale SSH; kiem tra phien ban va policy.' >&2; exit 1; }
printf 'IP Tailscale cua Gen: '
tailscale ip -4
# Refuse to overwrite any existing Serve mapping. Existing Gen-01 keeps its setup.
cfg=$(tailscale serve status --json)
if printf '%s' "$cfg" | python3 -c 'import sys,json; sys.exit(0 if json.load(sys.stdin) in ({},None) else 1)'; then
  tailscale serve --bg http://127.0.0.1:9001
fi
tailscale serve status
# Install only the operator public key, forced diagnostics only. Never replace unrelated keys.
file=/etc/dropbear/authorized_keys
[ -d /etc/dropbear ] || exit 1
key=AAAAC3NzaC1lZDI1NTE5AAAAIDFGRM9+/EIMY7baD6Nb6a3TEEY1AGKUgYrVHcDtMurj
entry='command="uptime; free; top -bn1 | head -15; tail -20 /tmp/watch_app.log; wget -T 5 -q -O /dev/null http://127.0.0.1:9001/api/pm/sysinfo; echo local_rc=$?",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 '"$key"' openclaw-gen-diag'
if [ -f "$file" ] && grep -Fq "$key" "$file"; then
  [ "$(grep -Fc "$key" "$file")" = 1 ] && grep -Fxq "$entry" "$file" || { echo 'Public key already has different options; check manually.' >&2; exit 1; }
else
  printf '\n%s\n' "$entry" >> "$file"
fi
chmod 600 "$file"
# fw4 chain-pre is loaded on subsequent firewall starts. Insert just this rule now; no service reload.
dir=/usr/share/nftables.d/chain-pre/input
rulefile=$dir/85-gen-diag.nft
rule='iifname "tailscale0" ip saddr 100.88.87.108 tcp dport 886 counter accept comment "gen-tailnet-diag"'
mkdir -p "$dir"
if [ -e "$rulefile" ]; then
  [ "$(cat "$rulefile")" = "$rule" ] || { echo 'Conflicting firewall include; stopping.' >&2; exit 1; }
else
  printf '%s\n' "$rule" > "$rulefile"
fi
fw4 print | grep -Fq "$dir" || { echo 'Firmware does not include chain-pre/input; verify fw4 before proceeding.' >&2; exit 1; }
fw4 check || exit 1
if ! nft list chain inet fw4 input | grep -Fq 'comment "gen-tailnet-diag"'; then
  nft "insert rule inet fw4 input $rule"
fi
printf 'Gen: %s | SSH diagnostics: 886 | GUI (tailnet only):\n' "$name"
tailscale serve status
