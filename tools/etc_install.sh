#!/bin/sh
# ============================================================
# etc_install.sh - trien khai cac file trong etc/ vao he thong
#
# Vi sao can: truoc Ver 2.44, install.sh CHI trien khai app dir
# (/opt/proxy-manager-v1) va tools/. Cac file duoi day nam NGOAI app dir
# nhung LA MOT PHAN cua he thong, va khong co script nao dat chung vao dung cho:
#
#   etc/genrouter_killswitch.sh   -> /etc/genrouter_killswitch.sh  + cron 1 phut
#   etc/genrouter/core/tproxy     -> /etc/genrouter/core/tproxy    + /etc/shm/tproxy
#   etc/crontabs/root (dong */5)  -> /etc/crontabs/root            (APPEND)
#   etc/config/dhcp.tpl           -> /etc/config/dhcp (CHI THEM section thieu:
#                                    dnsmasq + dhcp.lan + dhcp.wan)
#   tools/dnsmasq_local_dns.sh    -> dam bao dnsmasq nghe 127.0.0.1:5353 (Ver 2.71)
#   tools/disk_expand.sh --auto-bg -> tu mo rong root khi gan day (Ver 2.77, chay nen)
#
# => router moi pull source ve se KHONG co kill-switch, KHONG co ban tproxy da sua,
#    KHONG co watchdog data-plane. Day la khoang trong cua yeu cau "full final".
#
# Nguyen tac:
#   - IDEMPOTENT: chay bao nhieu lan cung ra mot ket qua.
#   - KHONG GHI DE ca file crontab: chi APPEND dong con thieu (vendor co dong rieng).
#   - Backup truoc khi thay file dang co noi dung khac.
#   - KHONG tu dong sua rc.local (duong boot) - viec do install.sh da lam rieng.
#
# Cach dung: sh etc_install.sh [duong-dan-thu-muc-etc]
#            mac dinh lay thu muc etc/ nam canh script nay hoac o repo root.
# ============================================================
set -u

SRC_ETC="${1:-}"
if [ -z "$SRC_ETC" ]; then
  D="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
  for c in "$D/etc" "$D/../etc" /opt/proxy-manager-v1/etc; do
    [ -d "$c" ] && { SRC_ETC="$c"; break; }
  done
fi
[ -n "$SRC_ETC" ] && [ -d "$SRC_ETC" ] || {
  echo "[ERR] khong thay thu muc etc/ (truyen duong dan lam tham so 1)"; exit 1; }

STAMP=$(date '+%Y%m%d_%H%M%S')
CRONF=/etc/crontabs/root
CHANGED=0

# copy giu quyen thuc thi, chi ghi khi noi dung KHAC, co backup
_put() {
  src="$1"; dst="$2"; mode="${3:-755}"
  [ -f "$src" ] || { echo "[--] khong co nguon: $src"; return 0; }
  if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
    echo "[=] $dst da dung ban moi nhat"
    return 0
  fi
  mkdir -p "$(dirname "$dst")" 2>/dev/null
  [ -f "$dst" ] && cp -p "$dst" "$dst.bak.$STAMP" 2>/dev/null
  cp "$src" "$dst" || { echo "[ERR] copy that bai: $dst"; return 1; }
  chmod "$mode" "$dst" 2>/dev/null
  CHANGED=$((CHANGED+1))
  if [ -f "$dst.bak.$STAMP" ]; then
    echo "[OK] cap nhat $dst (backup: $dst.bak.$STAMP)"
  else
    echo "[OK] cai moi $dst"
  fi
}

python3 "$(dirname "$0")/install_express_hosts.py" /data/vpn/express_hosts.txt || exit 1

if [ -d /usr/share/luci/menu.d ] && [ -d "$SRC_ETC/xv-export" ]; then
  xv_before=$CHANGED
  _put "$SRC_ETC/xv-export/acl.json" /usr/share/rpcd/acl.d/gen-xv-export.json 644 || exit 1
  _put "$SRC_ETC/xv-export/menu.json" /usr/share/luci/menu.d/gen-xv-export.json 644 || exit 1
  _put "$SRC_ETC/xv-export/view.js" /www/luci-static/resources/view/system/xv-export.js 644 || exit 1
  if [ "$CHANGED" != "$xv_before" ]; then
    rm -f /tmp/luci-indexcache*
    /etc/init.d/rpcd reload || exit 1
  fi
fi

echo "=== 1) kill-switch ==="
_put "$SRC_ETC/genrouter_killswitch.sh" /etc/genrouter_killswitch.sh 755

echo "=== 2) cron: APPEND cac dong con thieu (khong ghi de) ==="
mkdir -p /etc/crontabs 2>/dev/null
[ -f "$CRONF" ] || : > "$CRONF"
CRON_TOUCHED=0
_add_cron() {
  pattern="$1"; line="$2"
  if grep -q "$pattern" "$CRONF" 2>/dev/null; then
    echo "[=] crontab da co: $pattern"
  else
    [ "$CRON_TOUCHED" = 0 ] && cp "$CRONF" "$CRONF.bak.$STAMP" 2>/dev/null
    CRON_TOUCHED=1
    printf '%s\n' "$line" >> "$CRONF"
    echo "[OK] them cron: $line"
  fi
}
guard_dir=/opt/proxy-manager-v1/tools
if [ -f "$guard_dir/gen_scope_guard.py" ]; then
  _put "$guard_dir/gen_conn_vpn.sh" /data/vpn/gen_conn_vpn.sh 755 || exit 1
  _add_cron 'gen_scope_guard.py' '* * * * * python3 /opt/proxy-manager-v1/tools/gen_scope_guard.py >/dev/null 2>&1'
fi
_add_cron 'genrouter_killswitch' '* * * * * /etc/genrouter_killswitch.sh >/dev/null 2>&1'
if [ -f /opt/proxy-manager-v1/tools/dataplane_guard.py ]; then
  _add_cron 'dataplane_guard' '*/5 * * * * /usr/bin/python3 /opt/proxy-manager-v1/tools/dataplane_guard.py >/dev/null 2>&1'
else
  echo "[--] chua co tools/dataplane_guard.py, bo qua cron watchdog"
fi
if [ "$CRON_TOUCHED" = 1 ]; then
  /etc/init.d/cron reload >/dev/null 2>&1 || /etc/init.d/cron restart >/dev/null 2>&1 || true
  echo "[OK] reload cron (backup: $CRONF.bak.$STAMP)"
fi

echo "=== 2b) client-isolate (tach client L2, giu router) ==="
# [Ver 2.75] tick "Chan local" tren GUI 9001: /data/vpn/isolate.mode = two-way|off.
# Lan dau len 2.75: ghi DUNG trang thai dang chay (bang nft co => two-way, khong => off)
# de update khong tu doi hanh vi mang. Router moi chua co client-isolate => two-way (mac dinh 2.50).
ISO_MODEF=/data/vpn/isolate.mode
ISO_MARK=/data/vpn/isolate.mode.v275
mkdir -p /data/vpn 2>/dev/null
if [ ! -f "$ISO_MARK" ]; then
  if nft list table bridge client_isolate >/dev/null 2>&1 || [ ! -f /etc/init.d/client-isolate ]; then
    echo two-way > "$ISO_MODEF"
  else
    echo off > "$ISO_MODEF"
  fi
  touch "$ISO_MARK"
  echo "[OK] isolate.mode khoi tao = $(cat "$ISO_MODEF") (theo trang thai dang chay)"
fi
_put "$SRC_ETC/init.d/client-isolate" /etc/init.d/client-isolate 755
_put "$SRC_ETC/client-isolate.nft.tpl" /etc/client-isolate.nft.tpl 644
if [ -x /etc/init.d/client-isolate ]; then
  /etc/init.d/client-isolate enable 2>/dev/null || ln -sf /etc/init.d/client-isolate /etc/rc.d/S99client-isolate 2>/dev/null
  _add_cron 'client-isolate' '* * * * * nft list table bridge client_isolate >/dev/null 2>&1 || /etc/init.d/client-isolate start >/dev/null 2>&1'
  # guard ep trang thai theo isolate.mode (ban 2.53 grep sai pattern => cron bi nhan ban hang chuc dong)
  ISO_GUARD='* * * * * /opt/proxy-manager-v1/tools/vpn_mgr.sh isolate guard >/dev/null 2>&1'
  ISO_N=$(grep -c 'vpn_mgr.sh isolate guard' "$CRONF" 2>/dev/null); ISO_N=${ISO_N:-0}
  if [ "$ISO_N" != 1 ]; then
    [ "$CRON_TOUCHED" = 0 ] && cp "$CRONF" "$CRONF.bak.$STAMP" 2>/dev/null
    grep -v 'vpn_mgr.sh isolate guard' "$CRONF" > "$CRONF.tmp" 2>/dev/null; cat "$CRONF.tmp" > "$CRONF"; rm -f "$CRONF.tmp"
    printf '%s\n' "$ISO_GUARD" >> "$CRONF"
    /etc/init.d/cron reload >/dev/null 2>&1 || /etc/init.d/cron restart >/dev/null 2>&1 || true
    echo "[OK] cron isolate guard: $ISO_N dong -> 1"
  fi
  /etc/init.d/client-isolate start 2>/dev/null || true
else
  echo "[--] thieu client-isolate, bo qua"
fi

echo "=== 2c) DHCP server LAN (dnsmasq) - dam bao Gen nao cung co ==="
# Gen17 tung mat: /etc/config/dhcp rong 0 byte -> client cam LAN khong duoc cap IP.
# Template: $SRC_ETC/config/dhcp.tpl (__LAN_IP__ -> IP lan hien tai).
# Nguyen tac: chi them section THIEU (dnsmasq/lan/wan), KHONG ghi de cau hinh san co.
DHCP_TPL="$SRC_ETC/config/dhcp.tpl"
if [ -f "$DHCP_TPL" ]; then
  LAN_IP="$(uci get network.lan.ipaddr 2>/dev/null || echo 192.17.0.1)"
  [ -n "$LAN_IP" ] || LAN_IP="192.17.0.1"
  # backup file goc neu co noi dung
  if [ -f /etc/config/dhcp ] && [ -s /etc/config/dhcp ]; then
    cp -p /etc/config/dhcp "/etc/config/dhcp.bak.$STAMP" 2>/dev/null
  fi
  # them section dnsmasq neu thieu
  if ! uci show dhcp.@dnsmasq[0] >/dev/null 2>&1; then
    # [Ver 2.71] BO 'port=0' + 'noresolv=1': port=0 tat DNS cua dnsmasq => gencore
    # khong resolve duoc as.lumiproxy.io qua 127.0.0.1:5353 => lumi + VPN chet
    # (Gen17 2026-10-21). Port 5353 dat o /etc/dnsmasq.conf nhu Gen15 - xem
    # tools/dnsmasq_local_dns.sh (goi o cuoi muc 2c).
    echo "[OK] them section dnsmasq (nghe br-lan, DNS o 5353 qua /etc/dnsmasq.conf)"
    uci add dhcp dnsmasq >/dev/null 2>&1
    for kv in "domainneeded=1" "boguspriv=1" "filterwin2k=0" "localise_queries=1" \
      "rebind_protection=1" "rebind_localhost=1" "local=/lan/" "expandhosts=1" \
      "authoritative=1" "readethers=1" "leasefile=/tmp/dhcp.leases" \
      "localservice=1" "cachesize=8000" "min_cache_ttl=3600"; do
      k="${kv%%=*}"; v="${kv#*=}"
      uci set "dhcp.@dnsmasq[0].$k=$v" 2>/dev/null
    done
    uci add_list dhcp.@dnsmasq[0].interface='br-lan' 2>/dev/null
    uci add_list dhcp.@dnsmasq[0].notinterface='eth0' 2>/dev/null
    uci add_list dhcp.@dnsmasq[0].notinterface='tun*' 2>/dev/null
    uci add_list dhcp.@dnsmasq[0].notinterface='wg*' 2>/dev/null
  else
    echo "[=] da co section dnsmasq"
  fi
  # them/sua section lan neu thieu
  if ! uci show dhcp.lan >/dev/null 2>&1; then
    echo "[OK] them section dhcp.lan (start=10 limit=1000 lease=30d)"
    uci set dhcp.lan=dhcp 2>/dev/null
    uci set dhcp.lan.interface='lan' 2>/dev/null
    uci set dhcp.lan.start='10' 2>/dev/null
    uci set dhcp.lan.limit='1000' 2>/dev/null
    uci set dhcp.lan.leasetime='30d' 2>/dev/null
    uci set dhcp.lan.dhcpv4='server' 2>/dev/null
    uci set dhcp.lan.dhcpv6='disabled' 2>/dev/null
    uci set dhcp.lan.ra='disabled' 2>/dev/null
    uci add_list dhcp.lan.dhcp_option="6,$LAN_IP" 2>/dev/null
  else
    echo "[=] da co section dhcp.lan"
  fi
  # wan ignore
  if ! uci show dhcp.wan >/dev/null 2>&1; then
    uci set dhcp.wan=dhcp 2>/dev/null
    uci set dhcp.wan.interface='wan' 2>/dev/null
    uci set dhcp.wan.ignore='1' 2>/dev/null
    echo "[OK] them section dhcp.wan (ignore)"
  fi
  uci commit dhcp 2>/dev/null
  /etc/init.d/dnsmasq enable 2>/dev/null
  /etc/init.d/dnsmasq restart 2>/dev/null || true
  sleep 3
  if ps | grep -v grep | grep -q '[d]nsmasq -C'; then
    echo "[OK] dnsmasq dang chay (DHCP dải tu $LAN_IP.10)"
  else
    echo "[WARN] dnsmasq chua chay - kiem tra: logread | grep dnsmasq"
  fi
else
  echo "[--] khong co $DHCP_TPL, bo qua"
fi
# [Ver 2.71] Chua ca router CU da bi 'port=0' tu ban 2.52: update chi thay code,
# giu /etc/config/dhcp => neu khong chua o day thi loi nam lai mai mai.
# Chay ca khi update lan khi app khoi dong (ensure_etc_installed). Idempotent:
# dung roi thi chi in [=], KHONG restart dnsmasq.
DNS5353="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/dnsmasq_local_dns.sh"
[ -f "$DNS5353" ] || DNS5353=/opt/proxy-manager-v1/tools/dnsmasq_local_dns.sh
if [ -f "$DNS5353" ]; then
  sh "$DNS5353" 2>&1 | sed 's/^/  /'
else
  echo "[WARN] thieu dnsmasq_local_dns.sh - khong kiem duoc DNS 5353"
fi
# [Ver 2.77] Tu mo rong root p3 khi gan day (>=70% hoac <100MB trong): chay NEN sau 90s,
# cho update xong, khong chan etc_install. Router da du rong (Gen15/17) => SKIP.
# Chi chay 1 lan (logs/disk_expand.done); bi chan => logs/disk_expand.blocked.
DXP="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/disk_expand.sh"
[ -f "$DXP" ] || DXP=/opt/proxy-manager-v1/tools/disk_expand.sh
if [ -f "$DXP" ]; then
  sh "$DXP" --auto-bg 2>&1 | sed 's/^/  /'
fi

echo "=== 3) tproxy da sua (vendor script) ==="
# QUAN TRONG: /etc/shm/ov.sh chay MOI PHUT va copy /etc/shm/<file> ->
# /etc/genrouter/core/<file> khi mtime cua target != 2025-05-05.
# => phai ghi CA HAI cho, va giu mtime 2025-05-05, neu khong ban da sua se bi
#    ghi de trong vong 60 giay.
TP_SRC="$SRC_ETC/genrouter/core/tproxy"
if [ -f "$TP_SRC" ]; then
  for dst in /etc/shm/tproxy /etc/genrouter/core/tproxy; do
    [ -d "$(dirname "$dst")" ] || { echo "[--] khong co $(dirname "$dst"), bo qua $dst"; continue; }
    if [ -f "$dst" ] && cmp -s "$TP_SRC" "$dst"; then
      echo "[=] $dst da dung ban moi nhat"
    else
      [ -f "$dst" ] && cp -p "$dst" "$dst.bak.$STAMP" 2>/dev/null
      cp "$TP_SRC" "$dst" && chmod 755 "$dst" && CHANGED=$((CHANGED+1)) \
        && echo "[OK] cap nhat $dst"
    fi
    # moc thoi gian ma ov.sh coi la "ban chuan" -> khong bi phuc hoi ve ban vendor
    touch -t 202505051200 "$dst" 2>/dev/null
  done
  echo "[i] da dat mtime 2025-05-05 12:00 cho tproxy (khop EXPECTED_DATE cua /etc/shm/ov.sh)"
else
  echo "[--] khong co $TP_SRC, bo qua"
fi

echo ""
echo "=== KIEM TRA LAI ==="
for f in /etc/genrouter_killswitch.sh /etc/genrouter/core/tproxy /etc/shm/tproxy; do
  if [ -f "$f" ]; then
    echo "  $(md5sum "$f" | cut -d' ' -f1)  mtime=$(date -r "$f" '+%F')  $f"
  else
    echo "  THIEU: $f"
  fi
done
echo "  cron:"
grep -n 'killswitch\|dataplane_guard\|gen_vpn_guard\|ov.sh' "$CRONF" 2>/dev/null | sed 's/^/    /'
echo ""
echo "[OK] etc_install.sh xong ($CHANGED file thay doi)"
echo "[i] KHONG tu chay kill-switch: no thay doi routing/iptables. Chay tay khi san sang:"
echo "    /etc/genrouter_killswitch.sh   (hoac doi cron 1 phut)"
