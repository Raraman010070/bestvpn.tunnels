"""Managed SSTP pair for Ubuntu Noble amd64. SSH carries the installation data."""
import base64, concurrent.futures, ipaddress, json, os, platform, secrets, shlex
import shutil, socket, subprocess as sp, sys, tempfile, time
from pathlib import Path

ROOT=Path('/etc/bvpn-sstp')
BIN=Path('/opt/bvpn-sstp')
SYSTEM=Path('/etc/systemd/system')
PAIR=ROOT/'pair.json'
LINKS=range(1,9)
UNITS=[f'bvpn-sstp@{i}.service' for i in LINKS]
ROUTER='bvpn-sstp-router.service'
FILTER='bvpn-sstp-filter.service'
TEMPLATE='bvpn-sstp@.service'
REV='d80cdc61e82f7beb578f6c8232644f508ec95bb5'
CLIENT=['ppp','sstp-client','libsstp-api-0','libevent-core-2.1-7t64','libevent-2.1-7t64']
PROXY=['haproxy','liblua5.4-0']

def run(*a,**kw):
    sp.run(a,check=True,stdout=sys.stderr,**kw)

def ctl(*a):
    run('systemctl',*a)

def validate(c):
    for k in ('ir','de'):
        ip=ipaddress.IPv4Address(c[k])
        if str(ip)!=c[k] or ip.is_unspecified or ip.is_loopback or ip.is_multicast:
            raise ValueError('Invalid IPv4')
    ports=c['ports']
    if (c['ir']==c['de'] or not ports or not 1024<=c['link']<=65528 or
        not 1<=c['ssh']<=65535 or len(ports)!=len(set(ports)) or
        not all(type(p)==int and 1<=p<=65535 for p in ports) or
        set(ports)&{22,c['ssh']} or
        set(range(c['link'],c['link']+8))&set([*ports,c['ssh']])):
        raise ValueError('Check IPs, SSH, user ports and the eight consecutive link ports')

def router(c):
    text="""global
    maxconn 20000
    user nobody
    group nogroup
    stats socket /run/bvpn-sstp-router/stats mode 600 level user
defaults
    mode tcp
    timeout connect 4s
    timeout client 30m
    timeout server 30m
    timeout check 3s
    retries 2
    option redispatch
"""
    for p in c['ports']:
        text+=f"""listen users_{p}
    bind {c.get('local_ir',c['ir'])}:{p}
    balance roundrobin
    default-server check inter 10s fastinter 2s downinter 3s rise 2 fall 2
"""
        for i in LINKS:
            text+=f'    server link{i} 10.97.{i}.2:{p} source 10.97.{i}.1\n'
    return text

def config(c,i,server,password):
    ip=c['de']
    port=c['link']+i-1
    if not server:
        return f"""pty "/usr/sbin/sstpc --nolaunchpppd --log-stderr --ipparam bv{i} --ca-cert {ROOT}/host.crt {ip}:{port}"
ipparam bv{i}
plugin sstp-pppd-plugin.so
sstp-sock /var/run/sstpc/sstpc-bv{i}
name bv{i}
password {password}
noauth
refuse-eap
refuse-pap
refuse-chap
refuse-mschap
noipdefault
nodefaultroute
noipv6
noccp
nobsdcomp
nodeflate
mtu 1400
mru 1400
lcp-echo-interval 10
lcp-echo-failure 3
ifname bvsstp{i}
nodetach
"""
    return f"""[modules]
log_syslog
sstp
auth_mschap_v2
chap-secrets
[core]
thread-count=2
[common]
single-session=replace
[ppp]
mtu=1400
mru=1400
ipv4=require
ipv6=deny
lcp-echo-interval=10
lcp-echo-failure=3
[sstp]
bind={ip}
port={port}
accept=ssl
ssl-protocol=tls1.2,tls1.3
ssl-pemfile={ROOT}/host.crt
ssl-keyfile={ROOT}/host.key
cert-hash-proto=sha256
hello-interval=15
[chap-secrets]
gw-ip-address=10.97.{i}.2
chap-secrets={ROOT}/chap{i}
[log]
level=3
syslog=bvpn-sstp{i},daemon
[client-ip-range]
{c['ir']}/32
"""

def units(c,server):
    opts='Wants=network-online.target\nAfter=network-online.target\n'
    exe=f'/usr/sbin/pppd file {ROOT}/%i.conf'
    if server:
        opts+=f'Requires={FILTER}\nAfter={FILTER}\n'
        exe=f'{BIN}/sbin/accel-pppd -c {ROOT}/%i.conf'
    service='[Service]\nRestart=always\nRestartSec=4\nUMask=0077\n'
    tail='[Install]\nWantedBy=multi-user.target\n'
    result={TEMPLATE:'[Unit]\n'+opts+service+'ExecStart='+exe+'\n'+tail}
    if server:
        rule=f"INPUT -d {c['de']} -p tcp --dport {c['link']}:{c['link']+7} ! -s {c['ir']} -m comment --comment bvpn-sstp-{c['id']} -j DROP"
        result[FILTER]=f"""[Unit]
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/iptables -w -I {rule}
ExecStop=/usr/sbin/iptables -w -D {rule}
"""
    else:
        result[ROUTER]='[Unit]\n'+opts+'Wants='+' '.join(UNITS)+'\n'+service+f"""RuntimeDirectory=bvpn-sstp-router
Environment=LD_LIBRARY_PATH={BIN}/usr/lib/x86_64-linux-gnu
ExecStart={BIN}/usr/sbin/haproxy -db -f {ROOT}/haproxy.cfg
ProtectHome=true
ProtectSystem=full
NoNewPrivileges=true
LimitNOFILE=65536
"""+tail
    return result

def preflight(c,server):
    validate(c)
    if platform.machine()!='x86_64' or platform.freedesktop_os_release().get('VERSION_CODENAME')!='noble':
        raise RuntimeError('SSTP requires Ubuntu 24.04 amd64 on both hosts')
    for path in [ROOT,BIN,*[SYSTEM/n for n in (ROUTER,FILTER,TEMPLATE)]]:
        if os.path.lexists(path):
            raise RuntimeError(f'Existing SSTP files at {path}. No replacement attempted.')
    run('modprobe','ppp_generic')
    if not server and any(Path('/sys/class/net/bvsstp'+str(i)).exists() for i in LINKS):
        raise RuntimeError('SSTP interface already exists')
    if not Path('/dev/ppp').exists():
        raise RuntimeError('Missing /dev/ppp')
    routes=json.loads(sp.check_output(['ip','-j','-4','route','show','table','all']))
    for row in routes:
        if row.get('dst','default')=='default':
            continue
        net=ipaddress.ip_network(row['dst'],strict=False)
        if any(net.overlaps(ipaddress.ip_network(f'10.97.{i}.0/30')) for i in LINKS):
            raise RuntimeError(f'PPP address conflict with {net}')
    for p in range(c['link'],c['link']+8) if server else c['ports']:
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            s.bind(((c['de'] if server else c.get('local_ir',c['ir'])),p))
    if server:
        for p in c['ports']:
            socket.create_connection((c['de'],p),3).close()

def client_packages():
    missing={pkg for pkg in CLIENT if sp.run(
        ['dpkg-query','-W','-f=${Status}',pkg],capture_output=True,text=True
    ).stdout!='install ok installed'}
    # An installed core may be older than the exact version the new library needs.
    for pair in (CLIENT[1:3],CLIENT[3:5]):
        if missing.intersection(pair):
            missing.update(pair)
    return [pkg for pkg in CLIENT if pkg in missing]

def check_local_packages(debs):
    # Simulate against only local archives and installed packages. No APT downloads.
    with tempfile.TemporaryDirectory() as lists:
        Path(lists,'partial').mkdir()
        cmd=['apt-get','-s','--no-remove','--no-install-recommends',
             '-o','Dir::State::lists='+lists+'/', '-o','Dir::Cache::pkgcache=',
             '-o','Dir::Cache::srcpkgcache=','install',*debs]
        plan=sp.run(cmd,env=dict(os.environ,LC_ALL='C'),text=True,
                    stdout=sp.PIPE,stderr=sp.STDOUT)
        allowed={f.stem for f in debs}
        extra={line.split()[1].split(':')[0] for line in plan.stdout.splitlines()
               if line.startswith(('Inst ','Conf '))}-allowed
        if plan.returncode or extra or 'DOWNGRADED' in plan.stdout:
            raise RuntimeError('SSTP offline package check failed before dpkg. '+plan.stdout)

def prepare_exit(need):
    env=dict(os.environ,DEBIAN_FRONTEND='noninteractive',NEEDRESTART_MODE='l')
    run('apt-get','update',env=env)
    run('apt-get','install','-y','--no-remove','--no-install-recommends','git','ca-certificates',
        'cmake','build-essential','libssl-dev','libpcre2-dev',
        'iptables',env=env)
    with tempfile.TemporaryDirectory() as d:
        src=Path(d)/'src'
        run('git','clone','--depth=1','--branch','1.15.0','https://github.com/accel-ppp/accel-ppp.git',src)
        if sp.check_output(['git','-C',src,'rev-parse','HEAD'],text=True).strip()!=REV:
            raise RuntimeError('Unexpected accel-ppp release')
        run('cmake','-S',src,'-B',src/'build','-DCMAKE_INSTALL_PREFIX='+str(BIN),
            '-DCMAKE_BUILD_TYPE=Release','-DRADIUS=FALSE','-DSHAPER=FALSE','-DNETSNMP=FALSE','-DLUA=FALSE')
        run('cmake','--build',src/'build','-j2')
        run('cmake','--install',src/'build')
        files={}
        for pkg in PROXY+need:
            if pkg not in PROXY+CLIENT:
                raise ValueError('Unexpected package')
            run('apt-get','download',pkg,cwd=d)
            f=next(Path(d).glob(pkg+'_*.deb'))
            files[pkg]=base64.b64encode(f.read_bytes()).decode()
        return files

def prepare_entry(bundle):
    with tempfile.TemporaryDirectory() as d:
        debs=[]
        for name,data in bundle['files'].items():
            if name not in CLIENT+PROXY:
                raise ValueError('Unexpected package')
            f=Path(d)/(name+'.deb')
            f.write_bytes(base64.b64decode(data,validate=True))
            if name in PROXY:
                run('dpkg-deb','-x',f,BIN)
            else:
                debs.append(f)
        if debs:
            check_local_packages(debs)
            run('dpkg','-i',*debs,env=dict(os.environ,DEBIAN_FRONTEND='noninteractive'))
    (ROOT/'host.crt').write_text(bundle['crt'])
    (ROOT/'haproxy.cfg').write_text(router(bundle['pair']))
    run(BIN/'usr/sbin/haproxy','-c','-f',ROOT/'haproxy.cfg',
        env=dict(os.environ,LD_LIBRARY_PATH=str(BIN/'usr/lib/x86_64-linux-gnu')))

def manage(c,server,op):
    if json.loads(PAIR.read_text())!={'pair':c,'server':server}:
        raise RuntimeError('SSTP ownership mismatch')
    services=UNITS+([] if server else [ROUTER])
    if op in ('start','stop','restart'):
        ctl(op,*services)
        return
    if op!='remove':
        raise ValueError('Unknown action')
    for name in reversed(services):
        if (SYSTEM/name).exists() or (name in UNITS and (SYSTEM/TEMPLATE).exists()):
            ctl('disable','--now',name)
    if server and (SYSTEM/FILTER).exists():
        ctl('stop',FILTER)
    for name in units(c,server):
        (SYSTEM/name).unlink(missing_ok=True)
    ctl('daemon-reload')
    if BIN.exists():
        shutil.rmtree(BIN)
    shutil.rmtree(ROOT)

def deploy(c,server,keys,need,bundle=None):
    preflight(c,server)
    ROOT.mkdir(mode=0o700)
    PAIR.write_text(json.dumps(dict(pair=c,server=server)))
    try:
        BIN.mkdir(mode=0o755)
        if server:
            files=prepare_exit(need)
            run('openssl','req','-new','-newkey','rsa:3072','-nodes','-x509','-days','1825',
                '-subj','/CN='+c['de'],'-addext','subjectAltName=IP:'+c['de'],
                '-keyout',ROOT/'host.key','-out',ROOT/'host.crt')
        else:
            prepare_entry(bundle)
        for i,key in zip(LINKS,keys,strict=True):
            if server:
                (ROOT/f'chap{i}').write_text(f'bv{i} * {key} 10.97.{i}.1\n')
            (ROOT/f'{i}.conf').write_text(config(c,i,server,key))
        for name,data in units(c,server).items():
            (SYSTEM/name).write_text(data)
            (SYSTEM/name).chmod(0o644)
        ctl('daemon-reload')
        ctl('enable','--now',*UNITS)
        if server:
            return dict(crt=(ROOT/'host.crt').read_text(),files=files,pair=c)
        ctl('enable','--now',ROUTER)
    except BaseException:
        manage(c,server,'remove')
        raise

def peer():
    os.umask(0o077)
    req=json.load(sys.stdin)
    c=req['pair']
    validate(c)
    if req['op']=='install':
        print(json.dumps(deploy(c,True,req['keys'],req['need'])))
    else:
        manage(c,True,req['op'])

def remote(c,op,**kw):
    code=Path(__file__).read_text()+'\npeer()\n'
    result=sp.check_output(['ssh','-4','-T','-o','ConnectTimeout=12','-o','ClearAllForwardings=yes',
        '-o','ForwardAgent=no','-o','StrictHostKeyChecking=ask','-p',str(c['ssh']),'root@'+c['de'],
        'python3 -I -c '+shlex.quote(code)],input=json.dumps(dict(pair=c,op=op,**kw)).encode(),timeout=1800)
    if op=='install':
        return json.loads(result)

def ready(c):
    def probe(pair):
        i,p=pair
        try:
            with socket.create_connection((f'10.97.{i}.2',p),2,(f'10.97.{i}.1',0)):
                return True
        except OSError:
            return False
    if sp.call(['systemctl','is-active','--quiet',ROUTER]):
        return False
    for p in c['ports']:
        try:
            socket.create_connection((c.get('local_ir',c['ir']),p),2).close()
        except OSError:
            return False
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        return all(pool.map(probe,[(i,p) for p in c['ports'] for i in LINKS]))

def install(entry):
    c=dict(ir=str(ipaddress.IPv4Address(entry())),
           de=str(ipaddress.IPv4Address(input('Exit IPv4 > ').strip())),
           ports=[int(p) for p in input('User TCP port(s) > ').replace('،',',').split(',')],
           link=int(input('First of 8 exit TCP ports [27441] > ') or 27441),
           ssh=int(input('SSH port [22] > ') or 22),id=secrets.token_hex(12))
    validate(c)
    print('Ubuntu 24.04 amd64. Exit downloads build dependencies and client packages for Iran.')
    print('Allow TCP',c['link'],'through',c['link']+7,'from Iran to exit. Use wildcard Xray listeners.')
    if input('Type INSTALL to proceed > ')!='INSTALL':
        return False
    if hasattr(entry,'resolve'):entry.resolve(c)
    preflight(c,False)
    need=client_packages()
    keys=[secrets.token_hex(24) for i in LINKS]
    bundle=remote(c,'install',keys=keys,need=need)
    try:
        if set(bundle['files'])!=set(PROXY+need):
            raise RuntimeError('Incomplete SSTP package bundle')
        if bundle['pair']!=c:
            raise RuntimeError('Unexpected exit pair')
        deploy(c,False,keys,need,bundle)
    except BaseException:
        remote(c,'remove')
        raise
    print('Checking eight SSTP paths to Xray...')
    for _ in range(20):
        if ready(c):
            return True
        time.sleep(2)
    print('Installed but some paths are unavailable. Check Status and Logs.')
    return False

def menu(entry):
    print('SSTP | 8 TCP links | 20,000 total HAProxy connections')
    while True:
        k=input('1 Install  2 Status  3 Restart  4 Stop  5 Start  6 Logs  7 Remove  0 Back > ').strip()
        if k=='0':
            return False
        if k=='1':
            if install(entry):
                return True
            continue
        if not PAIR.is_file():
            print('No managed SSTP pair here. Existing manual services are left alone.')
            continue
        record=json.loads(PAIR.read_text())
        if record['server']:
            raise RuntimeError('Run from Iran')
        c=record['pair']
        validate(c)
        if k=='2':
            print(c['de'],c['ports'],'All 8 paths OK' if ready(c) else 'Not ready')
        elif k=='6':
            run('journalctl','-u',ROUTER,'-u','bvpn-sstp@*.service','-n','30','--no-pager')
        elif k=='7' and input('Type REMOVE to delete Iran first > ')=='REMOVE':
            manage(c,False,'remove')
            print('Iran removed.')
            if input('Also remove matching exit at '+c['de']+'? [y/N] > ').lower().strip() in ('y','yes'):
                try:
                    remote(c,'remove')
                    print('Exit removed.')
                except (sp.SubprocessError,OSError):
                    print('Iran removed. Exit cleanup unconfirmed.')
            return False
        elif k in ('3','4','5'):
            op={'3':'restart','4':'stop','5':'start'}[k]
            remote(c,op)
            manage(c,False,op)
