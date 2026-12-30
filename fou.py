"""Paired adaptation of Raraman010070/personal-fou-tunnel, MIT.
FOU transports IPIP over UDP. The public user services are TCP.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import socket
import subprocess as sp
import sys

ROOT=Path('/etc/bestvpn-fou')
UNIT=Path('/etc/systemd/system/bestvpn-fou.service')
STATE=Path('/run/bestvpn-fou.json')
DEV='bvpfou0'
UNIT_TEXT="""[Unit]
Description=BestVPN Personal FOU + IPIP
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0
[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=/usr/bin/python3 -I /etc/bestvpn-fou/fou.py up
ExecStop=/usr/bin/python3 -I /etc/bestvpn-fou/fou.py down
Restart=on-failure
RestartSec=15
[Install]
WantedBy=multi-user.target
"""

def run(*args):
    sp.run(list(map(str,args)),check=True,stdout=sys.stderr)

def port(n):
    n=int(n)
    if not 1<=n<=65535:
        raise ValueError('Port must be 1..65535')
    return n

def validate(c):
    for k in ('ir','de'):
        a=ipaddress.IPv4Address(c[k])
        if a.is_multicast or a.is_loopback or a.is_unspecified:
            raise ValueError('Expected a unicast IPv4')
    if c['ir']==c['de'] or not 1280<=c['mtu']<=1472:
        raise ValueError('Check IP addresses or MTU (1280..1472)')
    ports=[port(n) for n in c['ports']]
    port(c['link'])
    if not ports or len(ports)!=len(set(ports)) or port(c['ssh']) in ports or 22 in ports:
        raise ValueError('Use distinct TCP ports and exclude SSH')
    block=ipaddress.ip_network(c['net'])
    if block.version!=4 or block.prefixlen!=30 or not block.is_private or block.is_loopback or block.is_link_local:
        raise ValueError('Use a private IPv4 /30')
    if not re.fullmatch('[0-9a-f]{24}',c['id']):
        raise ValueError('Invalid pair id')

def endpoints(c):
    a,b=map(str,ipaddress.ip_network(c['net']).hosts())
    if c['side']=='entry':
        return c.get('local_ir',c['ir']),c['de'],a,b
    return c['de'],c['ir'],b,a

def rules(c):
    ip,peer,local,far=endpoints(c)
    link=str(c['link'])
    # Insert at the head, so the peer exception precedes the default drop.
    outer=f'-d {ip} -p udp --dport {link}'
    yield 'filter','INPUT',outer+' -j DROP'
    yield 'filter','INPUT',outer+f' -s {peer} -j ACCEPT'
    yield 'filter','INPUT',f'-i {DEV} -j DROP'
    yield 'filter','FORWARD',f'-i {DEV} -j DROP'
    yield 'filter','FORWARD',f'-o {DEV} -j DROP'
    yield 'filter','INPUT',f'-i {DEV} -s {far} -d {local} -p icmp -j ACCEPT'
    yield 'filter','INPUT',f'-i {DEV} -s {far} -d {local} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
    if c['side']=='entry':
        yield 'filter','FORWARD',f'-i {DEV} -s {far} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
        for direction in ('-i','-o'):
            yield 'mangle','FORWARD',f'{direction} {DEV} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu'
    for p in c['ports']:
        if c['side']=='entry':
            yield 'nat','PREROUTING',f'! -i {DEV} -d {ip} -p tcp --dport {p} -j DNAT --to-destination {far}:{p}'
            yield 'nat','POSTROUTING',f'-o {DEV} -d {far} -p tcp --dport {p} -j SNAT --to-source {local}'
            yield 'filter','FORWARD',f'! -i {DEV} -o {DEV} -d {far} -p tcp --dport {p} -m conntrack --ctstate DNAT -j ACCEPT'
        else:
            yield 'filter','INPUT',f'-i {DEV} -s {far} -d {local} -p tcp --dport {p} -j ACCEPT'

def firewall(c,rule,op):
    table,chain,spec=rule
    return ['iptables','-w','-t',table,op,chain,'-m','comment','--comment','bvpfou-'+c['id'],*spec.split()]

def preflight(c,boot=False):
    validate(c)
    for name in ('modprobe','ip','iptables','systemctl','sysctl'):
        if not shutil.which(name):
            raise RuntimeError('Missing '+name)
    run('modprobe','fou')
    run('modprobe','ipip')
    if Path('/sys/class/net',DEV).exists() or STATE.exists():
        raise RuntimeError('FOU device or state already exists')
    routes=json.loads(sp.check_output(['ip','-j','-4','route']))
    if any(ipaddress.ip_network(c['net']).overlaps(ipaddress.ip_network(r['dst'],strict=False))
           for r in routes if r.get('dst','default')!='default'):
        raise RuntimeError('Overlapping tunnel subnet')
    if re.search(r'\bport '+str(c['link'])+r'\b',sp.check_output(['ip','fou','show'],text=True)):
        raise RuntimeError('FOU port already registered')
    ip=endpoints(c)[0]
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((ip,c["link"]))
    if boot and c["side"]=="exit":
        return
    for p in c['ports']:
        if c['side']=='entry':
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                sock.bind((ip,p))
                sock.listen()
        else:
            with socket.create_connection((ip,p),timeout=3):
                pass

def down(c):
    if not STATE.exists():
        return
    state=json.loads(STATE.read_text())
    if state['id']!=c['id']:
        raise RuntimeError('FOU ownership mismatch')
    if state['dev'] and Path('/sys/class/net',DEV).exists():
        if Path('/sys/class/net',DEV,'ifalias').read_text().strip()!=c['id']:
            raise RuntimeError('Device changed')
        run('ip','link','del',DEV)
    if state['port'] and re.search(r'\bport '+str(c['link'])+r'\b',sp.check_output(['ip','fou','show'],text=True)):
        run('ip','fou','del','port',c['link'])
    for rule in reversed(list(rules(c))):
        check=sp.run(firewall(c,rule,'-C'),stderr=sp.DEVNULL)
        if check.returncode==0:
            run(*firewall(c,rule,'-D'))
        elif check.returncode!=1:
            raise RuntimeError('Cannot verify firewall cleanup')
    STATE.unlink()

def up(c):
    down(c)
    # Xray may start later in boot. Only installation checks TCP backends.
    preflight(c,boot=True)
    ip,peer,local,far=endpoints(c)
    value=str(c['link'])
    state=dict(id=c['id'],dev=False,port=False)
    def save():
        STATE.write_text(json.dumps(state))
    save()
    try:
        if c['side']=='entry':
            run('sysctl','-w','net.ipv4.ip_forward=1')
        for rule in rules(c):
            run(*firewall(c,rule,'-I'))
        run('ip','fou','add','port',value,'ipproto','4')
        state['port']=True
        save()
        run('ip','link','add',DEV,'type','ipip','local',ip,'remote',peer,
            'encap','fou','encap-sport',value,'encap-dport',value,'encap-csum')
        try:
            run('ip','link','set',DEV,'alias',c['id'])
        except BaseException:
            run('ip','link','del',DEV)
            raise
        state['dev']=True
        save()
        run('ip','addr','add',local+'/30','dev',DEV)
        run('ip','link','set',DEV,'mtu',c['mtu'],'up')
    except BaseException:
        down(c)
        raise

def record():
    return json.loads((ROOT/'pair.json').read_text())

def owned(c):
    return not ROOT.is_symlink() and (ROOT/'pair.json').is_file() and record()==c

def action(c,op,source=None):
    if op=='install':
        if ROOT.exists() or UNIT.exists() or UNIT.is_symlink():
            raise RuntimeError('Existing FOU installation')
        preflight(c)
        ROOT.mkdir(mode=0o700)
        try:
            (ROOT/'pair.json').write_text(json.dumps(c))
            (ROOT/'fou.py').write_text(source)
            with UNIT.open('x') as f:
                f.write(UNIT_TEXT)
            run('systemctl','daemon-reload')
            run('systemctl','enable','--now',UNIT.name)
            run('systemctl','is-active','--quiet',UNIT.name)
        except BaseException:
            if UNIT.is_file() and UNIT.read_text()==UNIT_TEXT:
                action(c,'remove')
            elif owned(c):
                shutil.rmtree(ROOT)
            raise
        return
    if op=='remove' and not ROOT.exists() and not UNIT.exists():
        return
    if not owned(c) or UNIT.is_symlink() or UNIT.read_text()!=UNIT_TEXT:
        raise RuntimeError('FOU pair or service mismatch')
    if op=='remove':
        run('systemctl','disable','--now',UNIT.name)
        down(c)
        UNIT.unlink()
        shutil.rmtree(ROOT)
        run('systemctl','daemon-reload')
    elif op in ('restart','start','stop'):
        run('systemctl',op,UNIT.name)
    else:
        raise ValueError(op)

def remote(c,op):
    source=Path(__file__).read_text()
    loader="import json,sys; source,c,op=json.load(sys.stdin); ns={'__name__':'peer'}; exec(source,ns); ns['action'](c,op,source)"
    sp.run(['ssh','-4','-T','-p',str(c['ssh']),'-o','ConnectTimeout=12','-o','StrictHostKeyChecking=ask',
            '-o','ClearAllForwardings=yes','-o','ForwardAgent=no','root@'+c['de'],
            'umask 077; python3 -I -c '+shlex.quote(loader)],
           input=json.dumps([source,dict(c,side='exit'),op]).encode(),check=True,timeout=180)

def probe(c):
    _,_,local,far=endpoints(c)
    for p in c['ports']:
        with socket.create_connection((far,p),timeout=4,source_address=(local,0)):
            print('FOU TCP backend OK',p)

def menu(entry):
    print('FOU/IPIP needs UDP between servers. No built-in encryption or authentication.')
    print('Use encrypted applications. Restrict the UDP link to the peer in both provider firewalls.')
    while True:
        k=input('1 Install  2 Status  3 Restart  4 Stop  5 Start  6 Logs  7 Remove  0 Back > ').strip()
        if k=='0':
            return False
        if k=='1':
            if ROOT.exists() or UNIT.exists():
                raise RuntimeError('Existing installation')
            c=dict(side='entry',ir=str(ipaddress.IPv4Address(entry())),
                de=str(ipaddress.IPv4Address(input('Exit IPv4 > ').strip())),
                ports=[port(x.strip()) for x in input('User TCP port(s) > ').replace('،',',').split(',')],
                link=port(input('FOU UDP port [5555] > ') or 5555),
                net=input('Tunnel IPv4 subnet [10.80.0.0/30] > ').strip() or '10.80.0.0/30',
                mtu=int(input('MTU [1400] > ') or 1400),
                ssh=port(input('Exit SSH port [22] > ') or 22),id=secrets.token_hex(12))
            if hasattr(entry,'resolve'):entry.resolve(c)
            validate(c)
            print('Iran enables IPv4 forwarding. FOU carries TCP user ports over UDP.')
            if input('Type INSTALL to proceed > ')!='INSTALL':
                continue
            preflight(c)
            remote(c,'install')
            try:
                action(c,'install',Path(__file__).read_text())
            except BaseException:
                remote(c,'remove')
                raise
            try:
                probe(c)
            except OSError:
                print('Installed but backend unreachable. Check UDP path and Xray. Use Status or Remove.')
                continue
            return True
        if k=='6':
            run('journalctl','-u',UNIT.name,'-n','25','--no-pager')
            continue
        c=record()
        if c['side']!='entry':
            raise RuntimeError('Run from Iran')
        if k=='2':
            print(c['de'],c['ports'],'UDP',c['link'])
            run('ip','-br','addr','show',DEV)
            probe(c)
        elif k=='7' and input('Type REMOVE to delete Iran first > ')=='REMOVE':
            action(c,'remove')
            print('Iran removed.')
            if input('Also remove matching exit at '+c['de']+'? [y/N] > ').strip().lower() in ('y','yes'):
                try:
                    remote(c,'remove')
                    print('Exit cleanup completed.')
                except (sp.SubprocessError,OSError):
                    print('Iran removed. Exit cleanup unconfirmed.')
            return False
        elif k in ('3','4','5'):
            op={'3':'restart','4':'stop','5':'start'}[k]
            remote(c,op)
            action(c,op)

if __name__=='__main__':
    os.umask(0o077)
    {'up':up,'down':down}[sys.argv[1]](record())
