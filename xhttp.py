"""XHTTP REALITY with isolated Xray 26.4.25"""
import uuid,io,zipfile
import base64
import os, platform, hashlib, subprocess as sp, socket, ssl, secrets, json, shutil
import ipaddress, re, sys, tempfile, time, tarfile, shlex
from pathlib import Path
ROOT=Path('/etc/bvpn-xhttp')
UNIT=Path('/etc/systemd/system/bvpn-xhttp.service')
FILTER=UNIT.with_name('bvpn-xhttp-filter.service')
BBR=Path('/etc/sysctl.d/99-bvpn-xhttp.conf')
ARCH=Path('/usr/local/lib/bestvpn.tunnels/archives')
SHA='332abe2c1bc0dabdc982aca61924b194bd7ee3c3f025b1a9b6d934cdf48adf15'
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
def configs(c,private,public,target):
    sid=secrets.token_hex(8)
    uid=str(uuid.uuid4())
    path='/'+secrets.token_hex(14)
    def stream(settings):
        return dict(network='xhttp',security='reality',realitySettings=settings,xhttpSettings=dict(path=path,mode='auto'))
    server=dict(listen=c['de'],port=c['link'],protocol='vless',settings=dict(clients=[dict(id=uid)],decryption='none'),streamSettings=stream(dict(target='127.0.0.1:'+str(target),serverNames=[NAME],privateKey=private,shortIds=[sid])))
    client=dict(protocol='vless',settings=dict(vnext=[dict(address=c['de'],port=c['link'],users=[dict(id=uid,encryption='none')])]),streamSettings=stream(dict(serverName=NAME,shortId=sid,password=public,fingerprint='chrome')))
    log=dict(loglevel='warning',access='none')
    ins=[dict(listen=c.get('local_ir',c['ir']),port=p,tag='p'+str(p),protocol='dokodemo-door',settings=dict(address='127.0.0.1',port=p,network='tcp')) for p in c['ports']]
    deny=[str(x) for x in ipaddress.ip_network('0.0.0.0/0').address_exclude(ipaddress.ip_network('127.0.0.1/32'))]+['::/0']
    routes=[dict(type='field',network='tcp',ip=['127.0.0.1/32'],port=str(p),outboundTag='p'+str(p)) for p in c['ports']]
    outs=[dict(protocol='blackhole',tag='deny')]+[dict(protocol='freedom',tag='p'+str(p),settings=dict(redirect='127.0.0.1:'+str(p),ipsBlocked=deny)) for p in c['ports']]
    return dict(log=log,inbounds=[server],outbounds=outs,routing=dict(rules=routes)),dict(log=log,inbounds=ins,outbounds=[client])
def filter_text(c):
    rule=f"INPUT -p tcp -d {c['de']} --dport {c['link']}:{links(c).stop-1} ! -s {c['ir']} -m comment --comment bvpn-xhttp -j DROP"
    return f"""[Unit]
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/iptables -w -I INPUT 1 {rule[6:]}
ExecStop=/usr/sbin/iptables -w -D {rule}
"""
def unit(exit_side):
    head='[Unit]\nDescription=BestVPN XHTTP TLS '+('exit' if exit_side else 'entry')+'\nAfter=network-online.target\nWants=network-online.target\n'
    if exit_side: head+='Requires=bvpn-xhttp-filter.service\nAfter=bvpn-xhttp-filter.service\n'
    head+='[Service]\nDynamicUser=yes\n'
    if exit_side:
        for f in ('local.key','local.crt'):head+=f'LoadCredential={f}:{ROOT}/{f}\n'
    head+=f'LoadCredential=link.json:{ROOT}/link.json\nExecStart=/usr/bin/python3 -I {ROOT}/worker.py\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n'
    return head+"""Restart=always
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
        check(routes[0].get('prefsrc')==c.get('local_ir',c['ir']),'Select the routed Iran source IP for XHTTP')
        check(hashlib.sha256((ARCH/'xhttp.bin').read_bytes()).hexdigest()==SHA,'Invalid Xray archive')
def prepare(c,ex,payload):
    data=base64.b64decode(payload,validate=True) if ex else (ARCH/'xhttp.bin').read_bytes()
    check(hashlib.sha256(data).hexdigest()==SHA,'Invalid Xray archive')
    binary=ROOT/'xray'
    with zipfile.ZipFile(io.BytesIO(data)) as z:binary.write_bytes(z.read('xray'))
    binary.chmod(0o755)
    target=0
    entry=None
    if ex:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            target=sock.getsockname()[1]
        run('openssl','req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','730','-subj','/CN='+NAME,'-addext','subjectAltName=DNS:'+NAME,'-keyout',ROOT/'local.key','-out',ROOT/'local.crt')
        key,pub=[l.split(': ')[1] for l in sp.check_output([binary,'x25519'],text=True).splitlines()[:2]]
        config,entry=configs(c,key,pub,target)
    else:config=payload
    write(ROOT/'link.json',json.dumps(config))
    run(binary,'run','-test','-c',ROOT/'link.json')
    write(ROOT/'worker.py',"""import os,subprocess,time
d=os.environ['CREDENTIALS_DIRECTORY']
procs=[]
if %d:
    procs.append(subprocess.Popen(['/usr/bin/openssl','s_server','-accept','127.0.0.1:%d','-cert',d+'/local.crt','-key',d+'/local.key','-tls1_3','-alpn','h2','-quiet','-www']))
procs.append(subprocess.Popen([%r,'run','-c',d+'/link.json']))
while all(p.poll() is None for p in procs):time.sleep(1)
raise SystemExit(1)
"""%(target,target,str(binary)),0o644)
    return entry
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
        for _ in range(50):
            pids=set(Path('/proc/'+pid+'/task/'+pid+'/children').read_text().split())
            status=sp.check_output(['ss','-Hlntp'],text=True)
            addresses={line.split()[3] for line in status.splitlines() if any('pid='+x+',' in line for x in pids)}
            if all((c['de'] if ex else c.get('local_ir',c['ir']))+':'+str(p) in addresses for p in (links(c) if ex else c['ports'])):break
            time.sleep(.2)
        else:raise ValueError('Xray listener missing')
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
def probe(c):
    with socket.create_connection((c['de'],c['link']),6,source_address=(c.get('local_ir',c['ir']),0)):pass
    print('Exit TCP reachable. Test your Xray profile for end-to-end verification.')
def setup(entry):
    c=dict(ir=entry(),de=input('Exit IPv4 > ').strip(),ports=[int(x.strip()) for x in input('User TCP port(s), comma separated > ').replace('،',',').split(',')],link=int(input('Exit TCP link [27464] > ') or 27464),ssh=int(input('Exit SSH port [22] > ') or 22),id=secrets.token_hex(16))
    if hasattr(entry,'resolve'):entry.resolve(c)
    preflight(c,False)
    print(c['ir'],'->',c['de'],'user ports',c['ports'],'link',c['link'],'BBR on both')
    if input('Type INSTALL to proceed > ')!='INSTALL':return False
    payload=remote(c,'install',base64.b64encode((ARCH/'xhttp.bin').read_bytes()).decode())
    try:
        probe(c)
        install(c,False,json.loads(payload))
    except BaseException:
        print('Entry failed. Removing matching new exit over SSH.')
        remote(c,'remove')
        raise
    return True
def menu(entry):
    while True:
        print('XHTTP + REALITY | TCP | 1 Install  2 Status  3 Restart  4 Stop  5 Start  6 Logs  7 Remove  0 Back')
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
                if op=='status':probe(c)
        except (ValueError,KeyError,OSError,sp.SubprocessError) as e:print('XHTTP operation failed:',e)
