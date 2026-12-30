"""Steady-Tun 1.5.0 mTLS pair, 16 ready TLS sessions per port."""
import base64
import os, platform, hashlib, subprocess as sp, socket, ssl, secrets, json, shutil
import ipaddress, re, sys, tempfile, time, tarfile, shlex
from pathlib import Path
ROOT=Path('/etc/bvpn-steady')
UNIT=Path('/etc/systemd/system/bvpn-steady.service')
FILTER=UNIT.with_name('bvpn-steady-filter.service')
BBR=Path('/etc/sysctl.d/99-bvpn-steady.conf')
ARCH=Path('/usr/local/lib/bestvpn.tunnels/archives')
SHA='d5ce15e003aa22612ff1222976e5ab3644a18a5ce70213aa5b43b91f06278a3c'
DEBS={'haproxy_2.8.30-0ubuntu0.24.04.2_amd64.deb':'d433060cb3aa92cb719c93e6aba0f83185403f67923e61a583c0b2f642f1600b',
'liblua5.4-0_5.4.6-3build2_amd64.deb':'6a520259e5b06e86191a25af6d448387cdd2b3d291a0aa956ce272e84d071260'}
NAME='exit.steady.internal'
def check(b,msg):
    if not b: raise ValueError(msg)
def run(*a,**kw):
    sp.run(a,check=True,stdout=sys.stderr,**kw)
def ctl(*a):run('systemctl',*a)
def links(c):return range(c['link'],c['link']+len(c['ports']))
def validate(c):
    for k in ('ir','de'):
        addr=ipaddress.IPv4Address(c[k])
        check(str(addr)==c[k] and not (addr.is_multicast or addr.is_unspecified or addr.is_loopback),'Invalid IPv4')
    check(c['ir']!=c['de'] and re.fullmatch('[a-f0-9]{32}',c['id']),'Invalid pair')
    p=c['ports']
    check(type(p)==list and 1<=len(p)<=128 and len(set(p))==len(p),'Use 1-128 unique user ports')
    check(all(type(i)==int and 1<=i<=65535 for i in [*p,c['link'],c['ssh']]) and 1024<=c['link'] and links(c).stop<=65536,'Invalid port range')
    check(not (set(p)&set(links(c)) or (set(p)|set(links(c)))&{22,c['ssh']}),'Overlapping ports')
def cfg(c):
    s="""global
    maxconn 10000
defaults
    mode tcp
    timeout connect 6s
    timeout client 1h
    timeout server 1h
    option tcpka
"""
    for p,l in zip(c['ports'],links(c)):
        s+=f"""listen steady_{p}
    bind {c['de']}:{l} ssl crt /run/credentials/bvpn-steady.service/server.pem ca-file {ROOT}/client.crt verify required ssl-min-ver TLSv1.2
    tcp-request inspect-delay 150s
    tcp-request content accept if {{ req.len gt 0 }}
    tcp-request content reject
    server local 127.0.0.1:{p}
"""
    return s
def worker(c):
    args=[]
    for p,l in zip(c['ports'],links(c)):
        args.append([str(ROOT/'steady'),'-bind-address',c.get('local_ir',c['ir']),'-bind-port',str(p),'-dsthost',c['de'],'-dstport',str(l),'-cafile',str(ROOT/'server.crt'),'-tls-servername',NAME,'-verify-servername',NAME,'-pool-size','16','-dialers','8','-ttl','90s','-timeout','8s','-backoff','2s','-verbosity','30'])
    return """import os,time,subprocess
d=os.environ['CREDENTIALS_DIRECTORY']
procs=[]
for a in %r:
    procs.append(subprocess.Popen(a+['-cert',d+'/client.crt','-key',d+'/client.key']))
while all(p.poll() is None for p in procs):time.sleep(1)
raise SystemExit(1)
"""%args
def filter_text(c):
    rule=f"INPUT -p tcp -d {c['de']} --dport {c['link']}:{links(c).stop-1} ! -s {c['ir']} -m comment --comment bvpn-steady -j DROP"
    return f"""[Unit]
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/iptables -w -I INPUT 1 {rule[6:]}
ExecStop=/usr/sbin/iptables -w -D {rule}
"""
def unit(exit_side):
    head='[Unit]\nDescription=BestVPN Steady-Tun TLS '+('exit' if exit_side else 'entry')+'\nAfter=network-online.target\nWants=network-online.target\n'
    if exit_side: head+='Requires=bvpn-steady-filter.service\nAfter=bvpn-steady-filter.service\n'
    head+='[Service]\nDynamicUser=yes\n'
    if exit_side:
        head+=f'LoadCredential=server.pem:{ROOT}/server.pem\n'
        h=ROOT/'runtime/usr/sbin/haproxy'
        head+=f'Environment=LD_LIBRARY_PATH={ROOT}/runtime/usr/lib/x86_64-linux-gnu\nExecStartPre={h} -c -f {ROOT}/proxy.cfg\nExecStart={h} -db -f {ROOT}/proxy.cfg\n'
    else:
        for f in ('client.crt','client.key'):head+=f'LoadCredential={f}:{ROOT}/{f}\n'
        head+=f'ExecStart=/usr/bin/python3 -I {ROOT}/worker.py\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n'
    return head+"""Restart=always
RestartSec=3
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
LimitNOFILE=65536
UMask=0077
[Install]
WantedBy=multi-user.target
"""
def write(p,data,mode=0o600):
    with p.open('x') as out:out.write(data)
    p.chmod(mode)
def preflight(c,ex):
    validate(c)
    check(platform.machine()=='x86_64','Ubuntu amd64 required')
    for f in (ROOT,UNIT,FILTER,BBR):
        check(not os.path.lexists(f),'Existing path, no change: '+str(f))
    for p in (links(c) if ex else c['ports']):
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            try:
                sock.bind(((c['de'] if ex else c.get('local_ir',c['ir'])),p))
                sock.listen(1)
            except OSError as err: raise ValueError(f'Cannot bind TCP {p}: {err}')
    if ex:
        for p in c['ports']:
            try:socket.create_connection(('127.0.0.1',p),3).close()
            except OSError as err:raise ValueError(f'Exit Xray 127.0.0.1:{p} failed: {err}')
    else:
        routes=json.loads(sp.check_output(['ip','-j','route','get',c['de']]))
        check(routes[0].get('prefsrc')==c.get('local_ir',c['ir']),'Select the routed Iran source IP for Steady-Tun')
        for name,digest in DEBS.items():
            check(hashlib.sha256((ARCH/name).read_bytes()).hexdigest()==digest,'Invalid archive '+name)
def certificate(d,ex):
    n='server' if ex else 'client'
    cn=NAME if ex else 'entry.steady.internal'
    run('openssl','req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','730','-subj','/CN='+cn,'-addext','subjectAltName=DNS:'+cn,'-addext','extendedKeyUsage='+n+'Auth','-keyout',d/(n+'.key'),'-out',d/(n+'.crt'))
    return (d/(n+'.crt')).read_text()
def prepare(c,ex,ca):
    if ex:
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            for name,digest in DEBS.items():
                data=base64.b64decode(ca['debs'][name],validate=True)
                check(hashlib.sha256(data).hexdigest()==digest,'Package checksum failed')
                (d/name).write_bytes(data)
                run('dpkg-deb','-x',d/name,ROOT/'runtime')
            write(ROOT/'client.crt',ca['crt'],0o644)
            server=certificate(d,True)
            write(ROOT/'server.pem',server+(d/'server.key').read_text())
        for d in ['runtime','runtime/usr','runtime/usr/sbin','runtime/usr/lib','runtime/usr/lib/x86_64-linux-gnu']:
            (ROOT/d).chmod(0o755)
        (ROOT/'runtime/usr/sbin/haproxy').chmod(0o755)
        for lib in (ROOT/'runtime/usr/lib/x86_64-linux-gnu').glob('liblua*.so*'):
            if not lib.is_symlink():lib.chmod(0o644)
        write(ROOT/'proxy.cfg',cfg(c),0o644)
        return server
    data=(ARCH/'steady.bin').read_bytes()
    check(hashlib.sha256(data).hexdigest()==SHA,'Steady checksum failed')
    (ROOT/'steady').write_bytes(data)
    (ROOT/'steady').chmod(0o755)
    write(ROOT/'client.key',ca['key'])
    write(ROOT/'client.crt',ca['crt'])
    write(ROOT/'server.crt',ca['server'],0o644)
    write(ROOT/'worker.py',worker(c),0o644)
def record(c,ex):return dict(c,side='exit' if ex else 'entry')
def verify(c,ex):
    validate(c)
    for f in [ROOT,ROOT/'pair.json',UNIT]+([FILTER] if ex else []):
        check(not f.is_symlink() and f.stat().st_uid==os.geteuid(),'Unexpected ownership '+str(f))
    check(json.loads((ROOT/'pair.json').read_text())==record(c,ex) and UNIT.read_text()==unit(ex),'Pair or service changed')
    if ex:check(FILTER.read_text()==filter_text(c),'Unexpected firewall unit')
def uninstall(ex):
    if UNIT.exists():ctl('disable','--now',UNIT.name)
    if ex and FILTER.exists():ctl('stop',FILTER.name)
    UNIT.unlink(missing_ok=True)
    if ex:FILTER.unlink(missing_ok=True)
    if BBR.is_symlink() and BBR.readlink()==ROOT/'bbr.conf':BBR.unlink()
    ctl('daemon-reload')
    shutil.rmtree(ROOT)
def install(c,ex,ca=None):
    preflight(c,ex)
    ROOT.mkdir(mode=0o700)
    try:
        write(ROOT/'pair.json',json.dumps(record(c,ex)))
        ca=prepare(c,ex,ca)
        if sp.check_output(['sysctl','-n','net.ipv4.tcp_congestion_control'],text=True).strip()!='bbr':
            run('modprobe','tcp_bbr')
            run('sysctl','-w','net.ipv4.tcp_congestion_control=bbr')
        write(ROOT/'bbr.conf','net.ipv4.tcp_congestion_control = bbr\n',0o644)
        BBR.symlink_to(ROOT/'bbr.conf')
        ROOT.chmod(0o755)
        if ex:write(FILTER,filter_text(c),0o644)
        write(UNIT,unit(ex),0o644)
        ctl('daemon-reload')
        ctl('enable','--now',UNIT.name)
        time.sleep(.6)
        ctl('is-active','--quiet',UNIT.name)
        pid=sp.check_output(['systemctl','show','-p','MainPID','--value',UNIT.name],text=True).strip()
        check(int(pid)>0,'No service PID')
        pids={pid}
        if not ex:
            for _ in range(40):
                pids=set(Path('/proc/'+pid+'/task/'+pid+'/children').read_text().split())
                if len(pids)==len(c['ports']):break
                time.sleep(.2)
        status=sp.check_output(['ss','-Hlntp'],text=True)
        for p in (links(c) if ex else c['ports']):
            addr=(c['de'] if ex else c.get('local_ir',c['ir']))+':'+str(p)
            check(any(line.split()[3]==addr and any('pid='+x+',' in line for x in pids) for line in status.splitlines()),'Listener missing '+addr)
        return ca
    except BaseException:
        uninstall(ex)
        raise
def act(c,ex,op):
    verify(c,ex)
    if op=='remove':uninstall(ex)
    elif op in ('stop','start','restart'):ctl(op,UNIT.name)
    elif op=='status':ctl('show',UNIT.name,'-p','ActiveState,NRestarts,MemoryCurrent')
    elif op=='logs':run('journalctl','-u',UNIT.name,'-n','20','--no-pager')
    else:raise ValueError(op)
def remote(c,op,files=None):
    validate(c)
    loader="import sys,json; s,c,op,files=json.load(sys.stdin); ns={'__name__':'peer'};exec(s,ns);ns['peer'](c,op,files)"
    proc=sp.run(['ssh','-4','-T','-b',c.get('local_ir',c['ir']),'-p',str(c['ssh']),'-o','ConnectTimeout=12','-o','ServerAliveInterval=12','-o','ServerAliveCountMax=3','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','StrictHostKeyChecking=ask','root@'+c['de'],'python3 -I -c '+shlex.quote(loader)],input=json.dumps([Path(__file__).read_text(),c,op,files]),text=True,stdout=sp.PIPE,timeout=300)
    check(proc.returncode==0,'SSH or exit action failed. Check exit status.')
    return proc.stdout
def peer(c,op,files):
    os.umask(0o077)
    if op=='install':print(install(c,True,files),end='')
    else:act(c,True,op)
def probe(c,ca,d=ROOT):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_cert_chain(d/"client.crt",d/"client.key")
    ctx.load_verify_locations(cadata=ca)
    for p,l in zip(c['ports'],links(c)):
        with socket.create_connection((c['de'],l),6,source_address=(c.get('local_ir',c['ir']),0)) as conn:
            with ctx.wrap_socket(conn,server_hostname=NAME) as secure:print(p,'TLS verified',secure.version())
def setup(entry):
    c=dict(ir=entry(),de=input('Exit IPv4 > ').strip(),ports=[int(x.strip()) for x in input('User TCP port(s), comma separated > ').replace('،',',').split(',')],link=int(input('First exit TCP port [27463] > ') or 27463),ssh=int(input('Exit SSH port [22] > ') or 22),id=secrets.token_hex(16))
    if hasattr(entry,'resolve'):entry.resolve(c)
    preflight(c,False)
    print(c['ir'],'->',c['de'],'user ports',c['ports'],'exit TCP',c['link'],'through',links(c).stop-1)
    print('Offline Steady-Tun 1.5.0. Enable BBR on both. 16 ready mTLS sessions per port.')
    if input('Type INSTALL to proceed > ')!='INSTALL':return False
    check(hashlib.sha256((ARCH/'steady.bin').read_bytes()).hexdigest()==SHA,'Invalid steady.bin')
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        crt=certificate(d,False)
        key=(d/'client.key').read_text()
        ca=remote(c,'install',dict(crt=crt,debs={n:base64.b64encode((ARCH/n).read_bytes()).decode() for n in DEBS}))
    try:
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            write(d/'client.crt',crt)
            write(d/'client.key',key)
            probe(c,ca,d)
        install(c,False,dict(crt=crt,key=key,server=ca))
    except BaseException:
        print('Entry failed. Removing matching new exit. SSH may ask for a password.')
        remote(c,'remove')
        raise
    return True
def menu(entry):
    while True:
        print('Steady-Tun + TLS | TCP | 1 Install  2 Status  3 Restart  4 Stop  5 Start  6 Logs  7 Remove  0 Back')
        k=input('Choice > ').strip()
        if k=='0':return False
        try:
            if k=='1':
                if setup(entry):return True
                continue
            c=json.loads((ROOT/'pair.json').read_text())
            check(c.pop('side')=='entry','Run on Iran')
            op={'2':'status','3':'restart','4':'stop','5':'start','6':'logs','7':'remove'}[k]
            print(c['de'],c['ports'])
            if op=='remove':
                if input('Type REMOVE to delete Iran first > ')!='REMOVE':continue
                act(c,False,op)
                print('Iran removed. Exit cleanup optional.')
                if input('Remove matching exit too? [y/N] > ').lower()=='y':remote(c,op)
                return False
            if op in ('start','restart'):
                remote(c,op)
                act(c,False,op)
            else:
                act(c,False,op)
                if op=='stop':remote(c,op)
                if op=='status':probe(c,(ROOT/'server.crt').read_text())
        except (ValueError,KeyError,OSError,sp.SubprocessError) as e:print('Steady-Tun operation failed:',e)
