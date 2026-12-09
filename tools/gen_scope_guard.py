import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0, '/opt/proxy-manager-v1')
import app

table = 'gen_scope_guard'
state = Path('/tmp/gen_scope_guard.json')

def read_state():
    try:
        return json.loads(state.read_text())
    except (OSError, ValueError):
        return {}

def sync():
    config = app.get_route_tables()['block']
    old = read_state()
    exists = subprocess.run(['nft','list','table','inet',table], stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode == 0
    if not config.get('on'):
        if exists:
            subprocess.run(['nft','delete','table','inet',table],check=True)
        state.unlink(missing_ok=True)
        return
    all_hosts, numbers = app.parse_machine_spec(config.get('machines') or 'all')
    clients = sorted(str(ipaddress.IPv4Address(ip)) for ip,n in app.vpn_machine_map().items()
                     if all_hosts or int(n) in numbers)
    if not clients:
        raise ValueError('No matching machines')
    static = {}
    for line in subprocess.check_output(['uci','show','dhcp'],text=True).splitlines():
        match = re.fullmatch(r"(.+)\.(ip|mac)='([^']+)'",line)
        if match:
            static.setdefault(match[1],{})[match[2]] = match[3]
    macs = sorted({m for host in static.values() if host.get('ip') in clients
                   for m in host.get('mac','').split() if re.fullmatch(r'(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}',m)})
    now = time.time()
    dest = set()
    history = {}
    for item in config.get('items',[]):
        try:
            dest.add(ipaddress.ip_network(item,strict=False))
            continue
        except ValueError:
            pass
        name = item.removeprefix('*.')
        if not re.fullmatch(r'[a-zA-Z0-9.-]+',name):
            continue
        recent = {ip:t for ip,t in old.get('history',{}).get(name,{}).items() if now-t<3600}
        try:
            for _,_,_,_,addr in socket.getaddrinfo(name,443,type=socket.SOCK_STREAM):
                recent[str(ipaddress.ip_address(addr[0]))]=now
        except socket.gaierror:
            pass
        try:
            out = subprocess.run(['nslookup',name,'127.0.0.1'],capture_output=True,text=True,timeout=4).stdout
            answers = out.partition('Name:')[2]
            for value in re.findall(r'^Address(?: [0-9]+)?:\s+(\S+)',answers,re.M):
                try:
                    recent[str(ipaddress.ip_address(value))] = now
                except ValueError:
                    continue
        except subprocess.TimeoutExpired:
            pass
        history[name]=recent
        dest.update(ipaddress.ip_network(ip) for ip in recent)
    parts = ['table inet '+table+' {']
    def nft_set(name,typ,items,flags=''):
        elements = 'elements = { '+', '.join(items)+' };' if items else ''
        parts.append('set '+name+' { type '+typ+'; '+flags+elements+' }')
    nft_set('clients','ipv4_addr',clients)
    nft_set('macs','ether_addr',macs)
    for ver in (4,6):
        nets=ipaddress.collapse_addresses(d for d in dest if d.version==ver)
        nft_set('dst'+str(ver),'ipv4_addr' if ver==4 else 'ipv6_addr',map(str,nets) if any(d.version==ver for d in dest) else [],'flags interval; ')
    parts.extend(['chain ingress_guard { type filter hook prerouting priority -310; policy accept;',
                  'iifname "br-lan" ip saddr @clients ip daddr @dst4 counter drop',
                  'iifname "br-lan" ether saddr @macs ip6 daddr @dst6 counter drop','}','}'])
    spec='\n'.join(parts)+'\n'
    if not exists or spec!=old.get('spec'):
        txn=('delete table inet '+table+'\n' if exists else '')+spec
        for args in (['-c','-f','-'],['-f','-']):
            subprocess.run(['nft']+args,input=txn,text=True,check=True)
    tmp=state.with_suffix('.new')
    tmp.write_text(json.dumps(dict(history=history,spec=spec)))
    os.replace(tmp,state)

with open('/tmp/gen_scope_guard.lock','w') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX)
    sync()
