"""Realm 2.9.6 TLS pair. One on-demand TLS connection per accepted TCP connection."""
import os, platform, hashlib, subprocess as sp, socket, ssl, secrets, json, shutil
import ipaddress, re, sys, tempfile, time, tarfile, shlex
from pathlib import Path
ROOT=Path('/etc/bvpn-realm')
UNIT=Path('/etc/systemd/system/bvpn-realm.service')
FILTER=UNIT.with_name('bvpn-realm-filter.service')
BBR=Path('/etc/sysctl.d/99-bvpn-realm.conf')
ARCH=Path('/usr/local/lib/bestvpn.tunnels/archives')
URL='https://github.com/zhboner/realm/releases/download/v2.9.6/realm-x86_64-unknown-linux-musl.tar.gz'
SHA='b1cc335547bea8bb2a88178bef12ec7f2363e36200e7ea1d4e1e67627929bf65'
DEBS={'haproxy_2.8.30-0ubuntu0.24.04.2_amd64.deb':'d433060cb3aa92cb719c93e6aba0f83185403f67923e61a583c0b2f642f1600b',
'liblua5.4-0_5.4.6-3build2_amd64.deb':'6a520259e5b06e86191a25af6d448387cdd2b3d291a0aa956ce272e84d071260'}
NAME='exit.realm.internal'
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
def cfg(c,exit_side):
    if exit_side:
        s='[log]\nlevel = "warn"\n[network]\nno_tcp = false\nuse_udp = false\ntcp_keepalive = 15\ntcp_keepalive_probe = 3\n'
        for p,l in zip(c['ports'],links(c)):
            s+=f"""[[endpoints]]
listen = "{c['de']}:{l}"
remote = "127.0.0.1:{p}"
listen_transport = "tls;cert=server.crt;key=server.key"
"""
        return s
    s="""global
    maxconn 10000
defaults
    mode tcp
    timeout connect 8s
    timeout client 1h
    timeout server 1h
    timeout tunnel 1h
    option tcpka
"""
    for p,l in zip(c['ports'],links(c)):
        s+=f"""listen user_{p}
    bind {c.get('local_ir',c['ir'])}:{p}
    server exit_{p} {c['de']}:{l} source {c.get('local_ir',c['ir'])} ssl verify required ca-file {ROOT}/ca.crt verifyhost {NAME} sni str({NAME})
"""
    return s
def filter_text(c):
    rule=f"INPUT -p tcp -d {c['de']} --dport {c['link']}:{links(c).stop-1} ! -s {c['ir']} -m comment --comment bvpn-realm -j DROP"
    return f"""[Unit]
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/iptables -w -I INPUT 1 {rule[6:]}
ExecStop=/usr/sbin/iptables -w -D {rule}
"""
def unit(exit_side):
    head='[Unit]\nDescription=BestVPN Realm TLS '+('exit' if exit_side else 'entry')+'\nAfter=network-online.target\nWants=network-online.target\n'
    if exit_side: head+='Requires=bvpn-realm-filter.service\nAfter=bvpn-realm-filter.service\n'
    head+='[Service]\nDynamicUser=yes\n'
    if exit_side:
        for f in ('server.crt','server.key','realm.toml'):head+=f'LoadCredential={f}:{ROOT}/{f}\n'
        head+=f'WorkingDirectory=/run/credentials/bvpn-realm.service\nExecStart={ROOT}/realm -c %d/realm.toml\n'
    else:
        h=ROOT/'runtime/usr/sbin/haproxy'
        head+=f'Environment=LD_LIBRARY_PATH={ROOT}/runtime/usr/lib/x86_64-linux-gnu\nExecStartPre={h} -c -f {ROOT}/entry.cfg\nExecStart={h} -db -f {ROOT}/entry.cfg\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n'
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
        for name,digest in DEBS.items():
            check(hashlib.sha256((ARCH/name).read_bytes()).hexdigest()==digest,'Invalid archive '+name)
def cert(c,d):
    for n in ('ca','server'):
        a=['openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-keyout',d/(n+'.key')]
        if n=='ca':run(*a,'-x509','-days','1825','-out',d/'ca.crt','-subj','/CN=BestVPN-Realm-'+c['id'],'-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
        else:run(*a,'-subj','/CN='+NAME,'-out',d/'server.csr')
    write(d/'ext',f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:{c['de']},DNS:{NAME}\n")
    run('openssl','x509','-req','-in',d/'server.csr','-CA',d/'ca.crt','-CAkey',d/'ca.key','-CAcreateserial','-out',ROOT/'server.crt','-days','730','-extfile',d/'ext')
    run('openssl','verify','-CAfile',d/'ca.crt','-purpose','sslserver','-verify_hostname',NAME,ROOT/'server.crt')
    write(ROOT/'server.key',(d/'server.key').read_text())
    return (d/'ca.crt').read_text()
def prepare(c,ex,ca):
    if ex:
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            run('curl','-4fsSL','--retry','2','--max-time','60',URL,'-o',d/'r.tgz')
            check(hashlib.sha256((d/'r.tgz').read_bytes()).hexdigest()==SHA,'Realm checksum failed')
            with tarfile.open(d/'r.tgz') as arc:
                f=arc.getmember('realm')
                check(f.isfile(),'Invalid executable')
                (ROOT/'realm').write_bytes(arc.extractfile(f).read())
            (ROOT/'realm').chmod(0o755)
            ca=cert(c,d)
        write(ROOT/'realm.toml',cfg(c,True))
    else:
        for deb in DEBS:run('dpkg-deb','-x',ARCH/deb,ROOT/'runtime')
        for d in ['runtime','runtime/usr','runtime/usr/sbin','runtime/usr/lib','runtime/usr/lib/x86_64-linux-gnu']:
            (ROOT/d).chmod(0o755)
        (ROOT/'runtime/usr/sbin/haproxy').chmod(0o755)
        for lib in (ROOT/'runtime/usr/lib/x86_64-linux-gnu').glob('liblua*.so*'):
            if not lib.is_symlink():lib.chmod(0o644)
        write(ROOT/'ca.crt',ca,0o644)
        write(ROOT/'entry.cfg',cfg(c,False),0o644)
        run(ROOT/'runtime/usr/sbin/haproxy','-c','-f',ROOT/'entry.cfg',env=dict(os.environ,LD_LIBRARY_PATH=str(ROOT/'runtime/usr/lib/x86_64-linux-gnu')))
    return ca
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
        status=sp.check_output(['ss','-Hlntp'],text=True)
        for p in (links(c) if ex else c['ports']):
            addr=(c['de'] if ex else c.get('local_ir',c['ir']))+':'+str(p)
            check(any(line.split()[3]==addr and 'pid='+pid+',' in line for line in status.splitlines()),'Listener missing '+addr)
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
def remote(c,op):
    validate(c)
    loader="import sys,json; s,c,op=json.load(sys.stdin); ns={'__name__':'peer'};exec(s,ns);ns['peer'](c,op)"
    proc=sp.run(['ssh','-4','-T','-p',str(c['ssh']),'-o','ConnectTimeout=12','-o','ServerAliveInterval=12','-o','ServerAliveCountMax=3','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','StrictHostKeyChecking=ask','root@'+c['de'],'python3 -I -c '+shlex.quote(loader)],input=json.dumps([Path(__file__).read_text(),c,op]),text=True,stdout=sp.PIPE,timeout=300)
    check(proc.returncode==0,'SSH or exit action failed. Check exit status.')
    return proc.stdout
def peer(c,op):
    os.umask(0o077)
    if op=='install':print(install(c,True),end='')
    else:act(c,True,op)
def probe(c,ca):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ca)
    for p,l in zip(c['ports'],links(c)):
        with socket.create_connection((c['de'],l),6,source_address=(c.get('local_ir',c['ir']),0)) as conn:
            with ctx.wrap_socket(conn,server_hostname=NAME) as secure:print(p,'TLS verified',secure.version())
def setup(entry):
    c=dict(ir=entry(),de=input('Exit IPv4 > ').strip(),ports=[int(x.strip()) for x in input('User TCP port(s), comma separated > ').replace('،',',').split(',')],link=int(input('First exit TCP port [27462] > ') or 27462),ssh=int(input('Exit SSH port [22] > ') or 22),id=secrets.token_hex(16))
    if hasattr(entry,'resolve'):entry.resolve(c)
    preflight(c,False)
    print(c['ir'],'->',c['de'],'user ports',c['ports'],'exit TCP',c['link'],'through',links(c).stop-1)
    print('Exit downloads verified Realm 2.9.6. Enable BBR on both. One TLS connection per user TCP connection.')
    if input('Type INSTALL to proceed > ')!='INSTALL':return False
    ca=remote(c,'install')
    try:
        probe(c,ca)
        install(c,False,ca)
    except BaseException:
        print('Entry failed. Removing matching new exit. SSH may ask for a password.')
        remote(c,'remove')
        raise
    return True
def menu(entry):
    while True:
        print('Realm + TLS | TCP | 1 Install  2 Status  3 Restart  4 Stop  5 Start  6 Logs  7 Remove  0 Back')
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
                if op=='status':probe(c,(ROOT/'ca.crt').read_text())
        except (ValueError,KeyError,OSError,sp.SubprocessError) as e:print('Realm operation failed:',e)
