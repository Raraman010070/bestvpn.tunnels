"""NPS Enhanced 0.35.8 reverse TCP"""
import uuid,io,zipfile
import base64
import os, platform, hashlib, subprocess as sp, socket, ssl, secrets, json, shutil
import ipaddress, re, sys, tempfile, time, tarfile, shlex
from pathlib import Path
ROOT=Path('/etc/bvpn-nps')
UNIT=Path('/etc/systemd/system/bvpn-nps.service')
FILTER=UNIT.with_name('bvpn-nps-filter.service')
BBR=Path('/etc/sysctl.d/99-bvpn-nps.conf')
ARCH=Path('/usr/local/lib/bestvpn.tunnels/archives')
SHA='8b04460cf6e6b706b1a23a6b301ce260b20be7428741926fae8bfa0005b356ef'
NAME='link.bestvpn.internal'
def check(b,msg):
    if not b: raise ValueError(msg)
def run(*a,**kw):
    sp.run(a,check=True,stdout=sys.stderr,**kw)
def ctl(*a):run('systemctl',*a)
def links(c):return range(c['link'],c['link']+1)
def validate(c):
    for k in ('ir','de'):
        addr=ipaddress.IPv4Address(c[k])
        check(str(addr)==c[k] and not (addr.is_multicast or addr.is_unspecified or addr.is_loopback),'Invalid IPv4')
    check(c['ir']!=c['de'] and re.fullmatch('[a-f0-9]{32}',c['id']),'Invalid pair')
    p=c['ports']
    check(type(p)==list and 1<=len(p)<=128 and len(set(p))==len(p),'Use 1-128 unique user ports')
    check(all(type(i)==int and 1<=i<=65535 for i in [*p,c['link'],c['ssh']]) and 1024<=c['link'] and links(c).stop<=65536,'Invalid port range')
    check(not (set(p)&set(links(c)) or (set(p)|set(links(c)))&{22,c['ssh']}),'Overlapping ports')
def filter_text(c):
    rule=f"-p tcp -d {c.get('local_ir',c['ir'])} --dport {c['link']} ! -s {c['de']} -m comment --comment bvpn-nps -j DROP"
    return f"""[Unit]
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/iptables -w -I INPUT 1 {rule}
ExecStop=/usr/sbin/iptables -w -D INPUT {rule}
"""
def unit(ex):
    n='npc' if ex else 'nps'
    a='[Unit]\nAfter=network-online.target\nWants=network-online.target\n'
    if not ex:a+='Requires=bvpn-nps-filter.service\nAfter=bvpn-nps-filter.service\n'
    arg='-config' if ex else '-conf_path'
    return a+f"""[Service]
User=bvpn-nps
WorkingDirectory={ROOT}
ExecStart={ROOT}/{n} {arg}={ROOT}/conf/{n}.conf
ReadWritePaths={ROOT}/conf
SocketBindDeny=udp
Restart=always
RestartSec=3
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
LimitNOFILE=262144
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
    for p in ([] if ex else [*links(c),*c['ports']]):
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
        check(routes[0].get('prefsrc')==c.get('local_ir',c['ir']),'Select the routed Iran source IP for NPS Enhanced')
        check(hashlib.sha256((ARCH/'nps.bin').read_bytes()).hexdigest()==SHA,'Invalid NPS Enhanced archive')
def generate():return {'token':secrets.token_hex(32)}
def config(c,ex,token):
    validate(c)
    check(re.fullmatch('[a-f0-9]{64}',token),'Invalid token')
    if ex:
        text=f"""[common]
server_addr={c['ir']}:{c['link']}
conn_type=tls
vkey={token}
auto_reconnection=true
"""
        for p in c['ports']:
            text+=f"""
[port{p}]
mode=tcp
server_ip={c.get('local_ir',c['ir'])}
server_port={p}
target_addr=127.0.0.1:{p}
"""
        return text
    return f"""secure_mode=true
mix_port=0
bridge_ip={c.get('local_ir',c['ir'])}
bridge_tls_port={c['link']}
public_vkey={token}
allow_ports={','.join(map(str,c['ports']))}
p2p_port=0
web_port=0
web_ip=127.0.0.1
web_username=admin
web_password={secrets.token_hex(24)}
http_proxy_port=0
https_proxy_port=0
log=stdout
log_level=info
"""
def prepare(c,ex,payload):
    import pwd
    raw=base64.b64decode(payload['archive']) if ex else (ARCH/'nps.bin').read_bytes()
    check(hashlib.sha256(raw).hexdigest()==SHA,'Invalid NPS package')
    n='npc' if ex else 'nps'
    with zipfile.ZipFile(io.BytesIO(raw)) as z:(ROOT/n).write_bytes(z.read(n))
    (ROOT/n).chmod(0o755)
    try:user=pwd.getpwnam('bvpn-nps')
    except KeyError:
        run('useradd','-r','-M','-s','/usr/sbin/nologin','bvpn-nps')
        user=pwd.getpwnam('bvpn-nps')
    check(0<user.pw_uid<1000 and user.pw_shell=='/usr/sbin/nologin','Unexpected service account')
    folder=ROOT/'conf'
    folder.mkdir(mode=0o700)
    file=folder/(n+'.conf')
    write(file,config(c,ex,payload['token']))
    for path in (file,folder):os.chown(path,user.pw_uid,user.pw_gid)
def record(c,ex):return dict(c,side='exit' if ex else 'entry')
def verify(c,ex):
    validate(c)
    for f in [ROOT,ROOT/'pair.json',UNIT]+([FILTER] if not ex else []):
        check(not f.is_symlink() and f.stat().st_uid==os.geteuid(),'Unexpected ownership '+str(f))
    check(json.loads((ROOT/'pair.json').read_text())==record(c,ex) and UNIT.read_text()==unit(ex),'Pair or service changed')
    if not ex:check(FILTER.read_text()==filter_text(c),'Unexpected firewall unit')
def uninstall(ex):
    if UNIT.exists():ctl('disable','--now',UNIT.name)
    if not ex and FILTER.exists():ctl('stop',FILTER.name)
    UNIT.unlink(missing_ok=True)
    if not ex:FILTER.unlink(missing_ok=True)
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
        if not ex:write(FILTER,filter_text(c),0o644)
        write(UNIT,unit(ex),0o644)
        ctl('daemon-reload')
        ctl('enable','--now',UNIT.name)
        time.sleep(.6)
        ctl('is-active','--quiet',UNIT.name)
        pid=sp.check_output(['systemctl','show','-p','MainPID','--value',UNIT.name],text=True).strip()
        check(int(pid)>0,'No service PID')
        if not ex:probe(c,True)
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
    if op=='install':print(json.dumps(install(c,True,files)),end='')
    else:act(c,True,op)
def probe(c,early=False):
    ports=links(c) if early else c['ports']
    for _ in range(60):
        pid=sp.check_output(['systemctl','show','-p','MainPID','--value',UNIT.name],text=True).strip()
        addrs={l.split()[3] for l in sp.check_output(['ss','-Hlntp'],text=True).splitlines() if 'pid='+pid+',' in l}
        if all(c.get('local_ir',c['ir'])+':'+str(p) in addrs for p in ports):print('NPS Enhanced TCP listeners ready');return
        time.sleep(.4)
    raise ValueError('Missing NPS Enhanced listener. Check logs, firewall and exit status.')
def setup(entry):
    c=dict(ir=entry(),de=input('Exit IPv4 > ').strip(),ports=[int(x.strip()) for x in input('User TCP port(s), comma separated > ').replace('،',',').split(',')],link=int(input('Iran TCP link [27467] > ') or 27467),ssh=int(input('Exit SSH port [22] > ') or 22),id=secrets.token_hex(16))
    if hasattr(entry,'resolve'):entry.resolve(c)
    preflight(c,False)
    print(c['ir'],'->',c['de'],'user ports',c['ports'],'link',c['link'],'BBR on both')
    if input('Type INSTALL to proceed > ')!='INSTALL':return False
    data=generate()
    install(c,False,data)
    try:
        payload=dict(data)
        payload['archive']=base64.b64encode((ARCH/'nps.bin').read_bytes()).decode()
        remote(c,'install',payload)
        probe(c)
    except BaseException:
        print('Installation incomplete. Use Status or Remove for local-first cleanup.')
        raise
    return True
def menu(entry):
    while True:
        print('NPS Enhanced (China) | TCP | 1 Install  2 Status  3 Restart  4 Stop  5 Start  6 Logs  7 Remove  0 Back')
        k=input('Choice > ').strip()
        if k=='0':return False
        try:
            if k=='1':
                if setup(entry):
                    print('All requested NPS TCP ports are listening. Test Xray now.')
                    return True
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
                act(c,False,op)
                remote(c,op)
                probe(c)
            else:
                act(c,False,op)
                if op=='stop':remote(c,op)
                if op=='status':probe(c)
        except (ValueError,KeyError,OSError,sp.SubprocessError) as e:print('NPS Enhanced operation failed:',e)
