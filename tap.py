"""Independent point-to-point OpenVPN TAP or TUN links with per-port health checks."""
import base64, concurrent.futures, hashlib, ipaddress, json, os, platform, secrets
import shlex, shutil, socket, subprocess as sp, sys, tempfile, time, urllib.request
from pathlib import Path

PACKAGES = {
    "pool/main/h/haproxy/haproxy_2.8.30-0ubuntu0.24.04.2_amd64.deb": "d433060cb3aa92cb719c93e6aba0f83185403f67923e61a583c0b2f642f1600b",
    "pool/main/o/openvpn/openvpn_2.6.19-0ubuntu0.24.04.5_amd64.deb": "c8b4ef6ea618971ee679b360cccae1109487ca98d6d6b8032030480fb564e290",
    "pool/main/p/pkcs11-helper/libpkcs11-helper1t64_1.29.0-2.1build2_amd64.deb": "c487f784e2e013a15fa39d689c9db3d9d26debf14b62761842abaf277d080519",
    "pool/main/l/lua5.4/liblua5.4-0_5.4.6-3build2_amd64.deb": "6a520259e5b06e86191a25af6d448387cdd2b3d291a0aa956ce272e84d071260",
    "pool/main/libc/libcap-ng/libcap-ng0_0.8.4-2build2_amd64.deb": "cf1e9437ac7ddf6539dbe87b68858cbdef84d78c6aac243ab3b6e564a52ed930",
    "pool/main/l/lzo2/liblzo2-2_2.10-2build4_amd64.deb": "e0d13be155013138b8db4cfe68212b866080af661c78302c2eab0d2f9d0d454e",
    "pool/main/libn/libnl3/libnl-3-200_3.7.0-0.3build1.1_amd64.deb": "15b3f61db753dc3db6f62f4259f8b822299343e500886776486612a13a2ed247",
    "pool/main/libn/libnl3/libnl-genl-3-200_3.7.0-0.3build1.1_amd64.deb": "9ca0cb63f295d00e6346b9924278c07cfc61311cbd288b805b06e25aa08c9fd8"
}
# Each menu invocation loads an isolated module. Pass the same mode to the SSH peer.
TUN = globals().get("TUN_MODE",False)
MODE = 'tun' if TUN else 'tap'
PREFIX = 'bvpn-'+MODE
ROOT = Path('/etc')/PREFIX
BBR = Path('/etc/sysctl.d')/('99-'+PREFIX+'.conf')
SYSTEM = Path('/etc/systemd/system')
COUNT = 16 if TUN else 8
LINKS = range(1,COUNT+1)
UNITS = [f'{PREFIX}@{i}.service' for i in LINKS]
FILTER = 'bvpn-tun-filter.service' if TUN else 'bvpn-link-filter.service'
ROUTER = 'bvpn-tun-router.service' if TUN else 'bvpn-router.service'
RUNTIME = ROUTER.removesuffix('.service')
TEMPLATE = PREFIX+'@.service'
FIRST = 27541 if TUN else 27001
ARCHIVES = Path('/usr/local/lib/bestvpn.tunnels/archives')

def links_for(c):
    # Records created before 4.5 always had eight links.
    count=c.get('links',8)
    if type(count) is not int or count not in (8,COUNT):
        raise ValueError('Unexpected saved link count')
    return range(1,count+1)

def packages(folder, online=False):
    for path, digest in PACKAGES.items():
        name = Path(path).name
        if (folder/name).is_file():
            data = (folder/name).read_bytes()
        elif online:
            with urllib.request.urlopen('https://archive.ubuntu.com/ubuntu/'+path, timeout=60) as f:
                data = f.read()
        else:
            raise RuntimeError('Missing offline package '+name)
        if hashlib.sha256(data).hexdigest()!=digest:
            raise ValueError('Bad SHA256 for '+name)
        yield name,data

def ports(raw):
    values = [int(x.strip()) for x in raw.replace('،',',').split(',')]
    if len(set(values))!=len(values) or not all(1<=n<=65535 for n in values):
        raise ValueError('Enter distinct TCP ports from 1 to 65535')
    return values

def address(i,side):
    if TUN:
        return f'10.98.{i}.{side}'
    return f'10.96.{50+i}.{side}'

def config(c,i,server,fp):
    p = c['link']+i-1
    target = c['de']
    source = c.get('local_ir',c['ir'])
    mode = (f'proto tcp4-server\nlocal {target}\nport {p}\ntls-server\ndh none'
            if server else f'proto tcp4-client\nremote {target} {p}\nlocal {source}\nlport 0\ntls-client\nconnect-retry 2 10\nconnect-timeout 8')
    dst = address(i,1 if server else 2) if TUN else '255.255.255.252'
    options = 'topology p2p\ndisable-dco\n' if TUN else ''
    return f"""dev {MODE}bv{i}
dev-type {MODE}
{options}{mode}
cert host.crt
key host.key
peer-fingerprint {fp}
tls-version-min 1.2
data-ciphers AES-256-GCM
ifconfig {address(i,2 if server else 1)} {dst}
tun-mtu 1400
socket-flags TCP_NODELAY
ping 5
ping-restart 25
persist-key
persist-tun
verb 3
"""

def router(c):
    result = f"""global
    maxconn {20000 if TUN else 12000}
    user nobody
    group nogroup
    stats socket /run/{RUNTIME}/stats mode 600 level user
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
        result += f"""listen users_{p}
    bind {c.get('local_ir',c['ir'])}:{p}
    balance roundrobin
    default-server check inter 10s fastinter 2s downinter 3s rise 2 fall 2
"""
        for i in links_for(c):
            result += f'    server link{i} {address(i,2)}:{p} source {address(i,1)}\n'
    return result

def run(*args,**kw):
    return sp.run(args,check=True,**kw)

def ctl(*args):
    run('systemctl',*args,stdout=sys.stderr)

def checks(c,server):
    if BBR.is_symlink() or BBR.exists() or os.path.lexists(ROOT) or any(os.path.lexists(SYSTEM/u) for u in (ROUTER,FILTER,TEMPLATE)):
        raise RuntimeError(f'Existing {MODE.upper()} installation. No overwrite.')
    if platform.machine()!='x86_64' or platform.freedesktop_os_release().get('VERSION_ID')!='24.04':
        raise RuntimeError(f'{MODE.upper()} bundle requires Ubuntu 24.04 amd64')
    for exe in ['ip','dpkg-deb','openssl','systemctl','sysctl']+(['iptables'] if server else []):
        if not shutil.which(exe):
            raise RuntimeError('Missing '+exe)
    if not Path('/dev/net/tun').exists():
        raise RuntimeError('TUN/TAP unavailable')
    routes = json.loads(sp.check_output(['ip','-j','-4','route']))
    for i in links_for(c):
        block = ipaddress.ip_network(address(i,0)+'/30')
        if Path(f'/sys/class/net/{MODE}bv{i}').exists() or any(
            block.overlaps(ipaddress.ip_network(r['dst'],strict=False))
            for r in routes if r.get('dst','default')!='default'):
            raise RuntimeError(f'{MODE.upper()} interface or route in use for {block}')
    for p in (range(c['link'],c['link']+len(links_for(c))) if server else c['ports']):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            try:
                s.bind(((c['de'] if server else c.get('local_ir',c['ir'])),p))
                s.listen()
            except OSError as e:
                raise RuntimeError(f'TCP port {p}: {e}') from e
    if server:
        for p in c['ports']:
            with socket.create_connection((c['de'],p),3):
                pass

def identity(d):
    run('openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
        '-nodes','-x509','-days','825','-subj','/CN=bvpn-'+secrets.token_hex(8),
        '-keyout',d/'host.key','-out',d/'host.crt',stderr=sp.DEVNULL)
    return sp.check_output(['openssl','x509','-in',d/'host.crt','-noout','-fingerprint','-sha256'],text=True).strip().split('=')[1]

def unpack(d,files):
    with tempfile.TemporaryDirectory() as tmp:
        for path,h in PACKAGES.items():
            f=Path(tmp)/Path(path).name
            data=base64.b64decode(files[f.name],validate=True)
            if hashlib.sha256(data).hexdigest()!=h:
                raise ValueError(f.name)
            f.write_bytes(data)
            run('dpkg-deb','-x',f,d/'runtime')

def libs(d):
    return ':'.join(str(d/'runtime'/p/'x86_64-linux-gnu') for p in ['usr/lib','lib'])

def service(exe,extra='',options=''):
    return f"""[Unit]
After=network-online.target
Wants=network-online.target
{extra}
[Service]
WorkingDirectory={ROOT}
Environment=LD_LIBRARY_PATH={libs(ROOT)}
ExecStart={ROOT}/runtime/usr/sbin/{exe}
Restart=always
RestartSec=3
ProtectHome=yes
ProtectSystem=full
NoNewPrivileges=yes
PrivateTmp=yes
{options}
[Install]
WantedBy=multi-user.target
"""

def deploy(c,server,fp,files):
    if len(links_for(c))!=COUNT:
        raise ValueError('Unexpected link count for new install')
    checks(c,server)
    ROOT.mkdir(mode=0o700)
    (ROOT/'pair.json').write_text(json.dumps(c))
    unpack(ROOT,files)
    mine=identity(ROOT)
    if not server:
        return mine
    configure(c,server,fp)
    return mine

def configure(c,server,fp):
    import re
    if not re.fullmatch(r'(?:[A-F0-9]{2}:){31}[A-F0-9]{2}',fp):
        raise ValueError('Invalid peer fingerprint')
    for i in links_for(c):
        (ROOT/f'{i}.conf').write_text(config(c,i,server,fp))
    if server:
        match=f"-d {c['de']} -p tcp --dport {c['link']}:{c['link']+len(links_for(c))-1} ! -s {c['ir']} -m comment --comment {PREFIX} -j DROP"
        (SYSTEM/FILTER).write_text(f"""[Unit]
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/iptables -w -I INPUT 1 {match}
ExecStop=/usr/sbin/iptables -w -D INPUT {match}
[Install]
WantedBy=multi-user.target
""")
    else:
        (ROOT/'haproxy.cfg').write_text(router(c))
        run(ROOT/'runtime/usr/sbin/haproxy','-c','-f',ROOT/'haproxy.cfg',
            env=dict(os.environ,LD_LIBRARY_PATH=libs(ROOT)),stdout=sys.stderr)
        (SYSTEM/ROUTER).write_text(service('haproxy -db -f haproxy.cfg','Wants='+' '.join(UNITS),
                                           f'RuntimeDirectory={RUNTIME}\nLimitNOFILE=65536'))
    extra=f'Requires={FILTER}\nAfter={FILTER}' if server else ''
    (SYSTEM/TEMPLATE).write_text(service('openvpn --config %i.conf',extra))
    ctl('daemon-reload')
    if sp.check_output(['sysctl','-n','net.ipv4.tcp_congestion_control'],text=True).strip()!='bbr':
        run('modprobe','tcp_bbr')
        run('sysctl','-w','net.ipv4.tcp_congestion_control=bbr',stdout=sys.stderr)
    (ROOT/'bbr.conf').write_text('net.ipv4.tcp_congestion_control = bbr\n')
    BBR.symlink_to(ROOT/'bbr.conf')
    ctl('enable','--now',*UNITS)

def owned(c):
    f=ROOT/'pair.json'
    return f.is_file() and json.loads(f.read_text())==c

def manage(c,server,op):
    units=UNITS[:len(links_for(c))]
    if op=='remove' and not ROOT.exists():
        return
    if not owned(c):
        raise RuntimeError('Pair record missing or mismatched')
    if op=='remove':
        for group in ([units,[FILTER]] if server else [[ROUTER],units]):
            if (SYSTEM/(TEMPLATE if group==units else group[0])).exists():
                ctl('disable','--now',*group)
        for unit in (TEMPLATE,FILTER if server else ROUTER):
            (SYSTEM/unit).unlink(missing_ok=True)
        f=BBR
        if f.is_symlink() and f.readlink()==ROOT/'bbr.conf':
            f.unlink()
        ctl('daemon-reload')
        shutil.rmtree(ROOT)
    elif op in ('start','stop','restart'):
        if not server and op!='start':
            ctl('stop',ROUTER)
        ctl(op,*units)
        if not server and op!='stop':
            ready(c)
            ctl('enable','--now',ROUTER)
    else:
        raise ValueError(op)

def peer():
    os.umask(0o077)
    print('SSH authenticated. Receiving request on exit...',file=sys.stderr,flush=True)
    req=json.load(sys.stdin)
    c,op=req['pair'],req['op']
    if op=='install':
        print('Transfer complete. Checking exit and Xray ports...',file=sys.stderr,flush=True)
        print(deploy(c,True,req['fp'],req['files']))
    elif op=='rollback':
        if owned(c):
            manage(c,True,'remove')
    else:
        manage(c,True,op)

def remote(c,op,**kw):
    code=f'TUN_MODE={TUN!r}\n'+Path(__file__).read_text()+'\npeer()\n'
    try:
        return sp.check_output(['ssh','-4','-o','ConnectTimeout=12','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3','-o','ClearAllForwardings=yes',
        '-o','ForwardAgent=no','-o','StrictHostKeyChecking=ask','-p',str(c['ssh']),'root@'+c['de'],
        'python3 -I -c '+shlex.quote(code)],input=json.dumps(dict(pair=c,op=op,**kw)).encode(),
        timeout=360).decode().strip()
    except sp.TimeoutExpired:
        raise RuntimeError(f'SSH {op} timed out after 360s. Check exit state.') from None
    except sp.CalledProcessError as e:
        raise RuntimeError(f'SSH {op} failed (exit code {e.returncode}). See details above.') from None

def ready(c):
    def probe(pair):
        i,p=pair
        try:
            with socket.create_connection((address(i,2),p),2,source_address=(address(i,1),0)):
                return None
        except OSError:
            return pair
    pairs=[(i,p) for p in c['ports'] for i in links_for(c)]
    until=time.monotonic()+60
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        while True:
            failed=list(filter(None,pool.map(probe,pairs)))
            if not failed:
                print(f"{len(links_for(c))}/{len(links_for(c))} links OK on all {len(c['ports'])} ports")
                return
            if time.monotonic()>=until:
                raise RuntimeError(f'Unreachable (link,port): {failed[:12]}')
            time.sleep(2)

def listener(addr,port):
    try:
        with socket.create_connection((addr,port),1):
            return True
    except OSError:
        return False

def verify(c):
    ready(c)
    for p in c['ports']:
        with socket.create_connection((c.get('local_ir',c['ir']),p),3):
            print('Entry TCP OK',p)

def install(entry):
    ir=str(ipaddress.IPv4Address(entry()))
    de=str(ipaddress.IPv4Address(input('Exit IPv4 > ').strip()))
    public=ports(input('User TCP ports [41680,42760,...] > '))
    start=int(input(f'First of {COUNT} link TCP ports [{FIRST}] > ').strip() or FIRST)
    ssh=int(input('Exit SSH port [22] > ').strip() or 22)
    if ir==de or set(public)&{22,ssh} or not 1<=start<=65536-COUNT or not 1<=ssh<=65535 or set(range(start,start+COUNT)) & set(public+[ssh]):
        raise ValueError('Check IP addresses and overlapping ports')
    c=dict(links=COUNT,number=12 if TUN else 9,ir=ir,de=de,ports=public,link=start,ssh=ssh,pair=secrets.token_hex(16))
    if hasattr(entry,'resolve'):entry.resolve(c)
    checks(c,False)
    print(f'{ir} -> {de} via TCP {start}-{start+COUNT-1}, user ports {public}. Enable BBR on both.')
    if input('Type INSTALL to proceed > ').strip()!='INSTALL':
        return False
    files={n:base64.b64encode(b).decode() for n,b in packages(ARCHIVES,True)}
    attempted=False
    try:
        print('Preparing entry and generating certificate...')
        fp=deploy(c,False,None,files)
        print('Installing exit over SSH and checking exit listeners...')
        attempted=True
        other=remote(c,'install',files=files,fp=fp)
        print(f"Starting {COUNT} OpenVPN links from {ir} to {de}...",flush=True)
        configure(c,False,other)
        ready(c)
        ctl('enable','--now',ROUTER)
        for _ in range(30):
            if all(listener(c.get('local_ir',c['ir']),p) for p in public):
                break
            time.sleep(0.2)
        verify(c)
        return True
    except BaseException:
        if attempted:
            try:
                remote(c,'rollback')
            except BaseException:
                print('Remote rollback unconfirmed. Check exit or retry Remove.')
                raise
        if owned(c):
            manage(c,False,'remove')
        raise

def menu(entry):
    while True:
        print(f'{MODE.upper()} {COUNT}-Link TCP (new installs) | 1 Install pair  2 Status  3 Restart  4 Stop  5 Start  6 Logs  7 Remove pair  0 Back')
        choice=input('Choice > ').strip()
        if choice=='0':
            return False
        if choice=='1':
            if install(entry):
                return True
            continue
        if choice not in '234567' or len(choice)!=1:
            continue
        if not (ROOT/'pair.json').is_file():
            print('No managed pair. Standalone trial installations are left unchanged.')
            continue
        c=json.loads((ROOT/'pair.json').read_text())
        print('Installed links:',len(links_for(c)))
        if choice=='2':
            print(c['de'],c['ports'])
            verify(c)
        elif choice=='6':
            run('journalctl','-u',PREFIX+'@*','-u',ROUTER,'-n','30','--no-pager')
        else:
            op={'3':'restart','4':'stop','5':'start','7':'remove'}[choice]
            if op=='remove' and input('Type REMOVE > ')!='REMOVE':
                continue
            if op=='remove':
                manage(c,False,op)
                print('Iran removed.')
                if input('Also remove matching exit at '+c['de']+'? [y/N] > ').strip().lower() in ('y','yes'):
                    try:
                        remote(c,op)
                        print('Exit cleanup completed.')
                    except (OSError,sp.SubprocessError,RuntimeError):
                        print('Iran removed. Exit cleanup unconfirmed.')
                return False
            remote(c,op)
            manage(c,False,op)
            print('Completed',op)
