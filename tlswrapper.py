#!/usr/bin/python3 -I
"""bestvpn.tunnels • TLSWrapper 4.1.1, one independent TCP relay per port."""
import concurrent.futures, contextlib, fcntl, ipaddress, re, shlex, signal, zipfile
import base64, hashlib, json, os, platform, secrets, shutil, socket, ssl
import subprocess, sys, threading, time, zlib
from pathlib import Path


PACKAGE_HASH = '4e2886c6a30530a958290d00b13f18abf8fc8af977a65d3a341bae79a56ae7fc'
MAX_PORTS = 512

def ipv4(text):
    ip=ipaddress.IPv4Address(text)
    if ip.is_loopback or ip.is_unspecified or ip.is_reserved or ip.is_multicast:
        raise ValueError('Expected unicast IPv4')
    return str(ip)

def number(value):
    s = str(value).strip()
    if not s.isdecimal() or not 1 <= int(s) <= 65535:
        raise ValueError(f'Invalid TCP port: {s!r} (expected 1..65535)')
    return int(s)


def ports_from_text(text):
    """One integer per user port. A range expands to individual integers."""
    result = set()
    text = text.strip().replace('،', ',')
    if not text or re.search(r'(?:^|,)\s*(?:,|$)', text):
        raise ValueError('Specify user ports, e.g. 18001,18002,18003-18005')
    for item in re.split(r'[,\s]+', text):
        if not re.fullmatch(r'\d+(?:-\d+)?', item):
            raise ValueError('Only same-number ports are allowed, e.g. 18001,18002')
        bounds = item.split('-')
        start, end = number(bounds[0]), number(bounds[-1])
        if start > end or end - start >= MAX_PORTS:
            raise ValueError(f'Invalid or excessive port range: {item}')
        for port in range(start, end+1):
            if port in result:
                raise ValueError(f'Duplicate port {port}')
            result.add(port)
            if len(result) > MAX_PORTS:
                raise ValueError(f'Maximum {MAX_PORTS} user ports per pair')
    return sorted(result)



def select(record):
    # This process handles one port at a time, with its own local/remote lock.
    global IR, DE, USER_PORT, LINK, SSH_PORT, SERVER_NAME, SERVICE, ROOT, UNIT
    ir,de,port,link,ssh_port = record
    IR,DE,USER_PORT,LINK,SSH_PORT = ipv4(ir),ipv4(de),number(port),number(link),number(ssh_port)
    require(IR != DE and LINK >= 1024 and LINK != SSH_PORT and USER_PORT not in (LINK,SSH_PORT),
            'Conflicting addresses or ports')
    SERVER_NAME = f'exit-{USER_PORT}.test'
    SERVICE = f'tw-trial-{USER_PORT}.service'
    ROOT = Path('/opt') / f'tw-trial-{USER_PORT}'
    UNIT = Path('/etc/systemd/system') / SERVICE


HASHES = {
    'x86_64': '5e89fcde7a2276dd3d810e04475d6716afa2738d666f61d9e8c7e9f6f1b770c9',
    'aarch64': 'ece62d3b582e4b8d9a64ab04d9fd2057d646ced4ab7686378eb5074ad5087bf4',
}
LO = '127.0.0.1'

def require(cond, msg):
    if not cond:
        raise RuntimeError(msg)

def run(*args, check=True, timeout=25):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, errors='replace', timeout=timeout)
    if check and p.returncode:
        raise RuntimeError('%s failed. %s' % (args[0], (p.stderr or p.stdout)[-500:].strip()))
    return p.stdout.strip()

def save(path, data, mode=0o600):
    if isinstance(data, str):
        data = data.encode()
    tmp = path.with_name('.' + path.name + '-' + secrets.token_hex(5))
    try:
        with tmp.open('xb') as f:
            f.write(data)
            os.fchmod(f.fileno(), mode)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()

def cert_pair(role):
    key = run('openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:prime256v1') + '\n'
    name = role + '-' + str(USER_PORT)
    usage = 'serverAuth' if role == 'exit' else 'clientAuth'
    cmd = ['openssl','req','-new','-x509','-batch','-key','/dev/stdin','-sha256',
           '-days','365','-subj','/CN='+name+'.test',
           '-addext','subjectAltName=DNS:'+name+'.test,URI:tlswrapper:'+name,
           '-addext','basicConstraints=critical,CA:FALSE',
           '-addext','keyUsage=critical,digitalSignature',
           '-addext','extendedKeyUsage='+usage]
    r = subprocess.run(cmd, text=True, input=key, capture_output=True, timeout=10)
    require(r.returncode == 0 and 'BEGIN CERTIFICATE' in r.stdout, 'OpenSSL certificate creation failed: '+r.stderr[-240:])
    return key, r.stdout

def config(role, key, pem, peer, budget, target):
    require(peer.count('BEGIN CERTIFICATE') == 1 and len(peer) <= 4096, 'Peer certificate invalid')
    ssl.PEM_cert_to_DER_cert(peer)
    c = dict(mux_protocol='h2mux', api_listen='', log='stdout',
             no_redial=False, max_sessions=8, max_startups='4:40:16',
             tls=dict(cert=pem,key=key,authcerts=[peer],system_trust=False,sni=SERVER_NAME),
             identity={'claim':role+'-'+str(USER_PORT), 'verify':True},
             tcp=dict(nodelay=True,keepalive=True,backlog=1024),
             mux=dict(max_streams=budget,max_halfopen=budget+8,keepalive=25,timeout=15,
                      send_timeout=25,connect_timeout=15,lossymux={'enabled':False}))
    if role == 'entry':
        c.update(listen=target, mux_connect=f'{DE}:{LINK}')
    else:
        c.update(mux_listen=f'{DE}:{LINK}', connect=target)
    return c

def unit_text(role, root, mem):
    # The optional kernel IP filter is defense in depth. mTLS remains mandatory.
    filt = f'IPAddressDeny=any\nIPAddressAllow=127.0.0.1/32 {IR}/32\n' if role=='exit' else ''
    caps='CAP_NET_BIND_SERVICE' if role=='entry' and USER_PORT<1024 else ''
    return f"""[Unit]
Description=TLSWrapper 4.1.1 trial ({role}, TCP {USER_PORT})
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=6

[Service]
Type=simple
DynamicUser=yes
LoadCredential=link.json:{root}/private/config.json
ExecStart={root}/tlswrapper -c %d/link.json
Environment=GOMEMLIMIT={mem}MiB
Restart=on-failure
RestartSec=4
TimeoutStopSec=10
LimitNOFILE=32768
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
CapabilityBoundingSet={caps}
AmbientCapabilities={caps}
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
{filt}StandardOutput=journal
StandardError=journal
LogRateLimitIntervalSec=30s
LogRateLimitBurst=120

[Install]
WantedBy=multi-user.target
"""

def endpoint(host,port):
    return f'{host}:{port}'

def check_free(ip, port):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        try:
            s.bind((ip,port))
            s.listen(1)
        except OSError as e:
            raise RuntimeError(f'Cannot bind {ip}:{port}. Check IP and port conflict. {e}') from None

def check_backend():
    rows = (line.split(None,5) for line in run('ss','-H','-ltnp',f'sport = :{USER_PORT}').splitlines())
    require(any(len(row)==6 and 'xray' in row[5].lower() and row[3].rsplit(':',1)[0] in
                ('0.0.0.0','*','127.0.0.1','[::]','[::ffff:127.0.0.1]') for row in rows),
            f'Enable the Xray inbound on TCP {USER_PORT} with loopback access first.')
    try:
        with socket.create_connection((LO,USER_PORT),3):
            pass
    except OSError as e:
        raise RuntimeError(f'Check Xray TCP on Germany {LO}:{USER_PORT}. {e}') from None

def recv_exact(sock, n):
    b = bytearray()
    while len(b)<n:
        v=sock.recv(n-len(b))
        if not v:
            raise EOFError('Early EOF in data test')
        b.extend(v)
    return bytes(b)

def start_test_target():
    # Short-lived, bounded, loopback-only target. Never uses the Xray port.
    ls = socket.socket()
    ls.bind((LO,0))
    ls.listen(16)
    port = ls.getsockname()[1]
    ls.settimeout(1)
    token=secrets.token_bytes(32)
    stop=threading.Event()
    def echo(s):
        with s:
            try:
                s.settimeout(8)
                if secrets.compare_digest(recv_exact(s,32),token):
                    s.sendall(recv_exact(s,65536))
            except (OSError, EOFError):
                return
    def accept():
        until=time.monotonic()+80
        with ls:
            n=0
            while not stop.is_set() and time.monotonic()<until and n<20:
                try:
                    c,_=ls.accept()
                except socket.timeout:
                    continue
                n+=1
                threading.Thread(target=echo,args=(c,),daemon=True).start()
    threading.Thread(target=accept,daemon=True).start()
    return port, token.hex(), stop

def digest(data):
    return hashlib.sha256(data).hexdigest()

def avail():
    return next(int(l.split()[1])//1024 for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:'))

class Host:
    def __init__(self,role):
        self.role=role
        self.is_entry=role=='entry'
        self.ip=IR if self.is_entry else DE
        self.root=ROOT
        self.unit=UNIT
        self.dir=self.root/'private'
        self.marker='tlswrapper-trial-v1 '+role+' '+IR+' '+DE+' '+str(USER_PORT)+' '+str(LINK)
        self.unit_written=False
        self.created=False
        self.test_stop=None

    def sysunit(self,*args,check=True):
        return run('systemctl','--no-pager',*args,SERVICE,check=check)

    def verify_host(self):
        require(os.geteuid()==0,'Run as root')
        require(Path('/run/systemd/system').is_dir(),'Requires Linux with systemd')
        for tool in ('ip','ss','systemctl','openssl'):
            require(shutil.which(tool), 'Missing '+tool)
        require(int(run('systemctl','--version').split()[1])>=247,'Use systemd 247 or newer')
        addresses=[v['local'] for a in json.loads(run('ip','-j','-4','address','show')) for v in a.get('addr_info',[])]
        require(self.ip in addresses, f'Wrong host. Expected {self.ip} as a local IPv4')
        arch=platform.machine()
        require(arch in HASHES, 'Unsupported Linux architecture: '+arch)
        return arch

    def preflight(self):
        arch=self.verify_host()
        require(not os.path.lexists(self.root) and not os.path.lexists(self.unit)
                and self.sysunit('show','-p','LoadState','--value',check=False)=='not-found',
                f'{self.role}: existing trial or unit found. Run status. Nothing overwritten.')
        require(not self.sysunit('show','-p','DropInPaths','--value',check=False),'Conflicting systemd overrides')
        require(not os.path.lexists(str(self.unit)+'.d'),'Existing unit overrides detected')
        check_free(self.ip,USER_PORT if self.is_entry else LINK)
        if not self.is_entry:
            check_backend()
        mem=avail()
        require(mem>=192, 'Insufficient available RAM for this trial')
        return dict(arch=arch,ram=mem,cpu=len(os.sched_getaffinity(0)),time=int(time.time()),
                    cc=Path('/proc/sys/net/ipv4/tcp_congestion_control').read_text().strip())

    def stage(self,binary,cap,mem):
        require(not self.created,'Trial already staged')
        self.preflight()
        require(digest(binary)==HASHES[platform.machine()],'Wrong executable checksum')
        self.cap=cap
        self.key,self.pem=cert_pair(self.role)
        if not self.root.parent.exists():
            self.root.parent.mkdir(mode=0o755)
            self.root.parent.chmod(0o755)
        self.root.mkdir(mode=0o700)
        self.created=True
        self.dir.mkdir(mode=0o700)
        save(self.dir/'owner',self.marker)
        save(self.dir/'ssh',str(SSH_PORT))
        save(self.root/'tlswrapper',binary,0o755)
        self.root.chmod(0o755)
        content=unit_text(self.role,self.root,mem)
        save(self.dir/'unit.sha',digest(content.encode()))
        with self.unit.open('x') as f:
            self.unit_written=True
            f.write(content)
            os.fchmod(f.fileno(),0o644)
        run('systemctl','daemon-reload')
        return self.pem

    def pid(self):
        return int(self.sysunit('show','-p','MainPID','--value',check=False) or 0)

    def count(self,key,port,listen=False):
        pid=self.pid()
        if pid<=0:
            return 0
        args=['ss','-Hlnpt'] if listen else ['ss','-Hntp','state','established']
        out=run(*args,f'{key} = :{port}')
        return sum(f'pid={pid},' in l for l in out.splitlines())

    def launch(self,peer,trial):
        require(self.created,'No staged trial')
        if self.is_entry:
            if trial:
                with socket.socket() as s:
                    s.bind((LO,0))
                    port=s.getsockname()[1]
            else:
                port=USER_PORT
            addr=endpoint(LO if trial else IR,port)
            obj=dict(port=port)
        else:
            if trial:
                test_port,token,self.test_stop=start_test_target()
                obj=dict(token=token)
            else:
                check_backend()
                test_port=USER_PORT
                obj={}
            addr=endpoint(LO,test_port)
            port=LINK
        data=config(self.role,self.key,self.pem,peer,self.cap,addr)
        save(self.dir/'config.json',json.dumps(data,indent=2))
        self.sysunit('start')
        for _ in range(25):
            if self.count('sport',port,True):
                return obj
            time.sleep(.2)
        raise RuntimeError(f'{self.role} listener failed: {self.logs()}')

    def endtest(self):
        if self.test_stop is not None:
            self.test_stop.set()
        if self.created:
            self.sysunit('stop')

    def observed(self):
        for _ in range(12):
            if self.count('dport',USER_PORT):
                return True
            time.sleep(.12)
        return False

    def logs(self):
        return run('journalctl','--no-pager','-o','cat','-u',SERVICE,'-n','6',check=False)[-1024:]

    def owned(self):
        require(not self.root.is_symlink() and not self.dir.is_symlink()
                and (self.dir/'owner').is_file() and (self.dir/'owner').read_text()==self.marker,
                'No managed trial found here')
        require(not self.unit.is_symlink() and self.unit.is_file()
                and (self.dir/'unit.sha').read_text()==digest(self.unit.read_bytes()),
                'Unit changed. Manual review required')
        require(not self.sysunit('show','-p','DropInPaths','--value',check=False),'Review unit overrides first')
        require(not (self.root/'tlswrapper').is_symlink() and
                digest((self.root/'tlswrapper').read_bytes())==HASHES[platform.machine()],
                'Unexpected binary. Check the installation manually.')
        return True

    def status(self):
        self.verify_host()
        if not os.path.lexists(self.root) and not os.path.lexists(self.unit):
            return {'state':'absent'}
        self.owned()
        info=self.sysunit('show','-p','ActiveState,MainPID,NRestarts,MemoryCurrent,UnitFileState')
        state=dict(l.split('=',1) for l in info.splitlines() if '=' in l)
        state['link_tcp']=self.count('dport' if self.is_entry else 'sport',LINK)
        state['user_tcp']=self.count('sport' if self.is_entry else 'dport',USER_PORT)
        state['available_MiB']=avail()
        cfg=json.loads((self.dir/'config.json').read_text())
        state['stream_limit']=cfg['mux']['max_streams']
        state['default_cc']=Path('/proc/sys/net/ipv4/tcp_congestion_control').read_text().strip()
        state['last_lines']=self.logs()
        return state

    def action(self,action):
        self.verify_host()
        self.owned()
        require(action in ('start','stop','enable','disable','restart'),'Invalid operation')
        self.sysunit(action)
        return True

    def commit(self):
        self.owned()
        require(self.created and self.pid()>0,'No running trial')
        self.created=False
        return True

    def remove(self):
        self.verify_host()
        if not os.path.lexists(self.root) and not os.path.lexists(self.unit):
            return 'absent'
        self.owned()
        self.sysunit('stop')
        self.sysunit('disable')
        self.unit.unlink()
        run('systemctl','daemon-reload')
        self.clean_files()
        self.created=False
        return 'removed'

    def clean_files(self):
        for name in ('config.json','unit.sha','ssh','owner'):
            (self.dir/name).unlink(missing_ok=True)
        (self.root/'tlswrapper').unlink(missing_ok=True)
        for folder in (self.dir,self.root):
            with contextlib.suppress(OSError):
                folder.rmdir()

    def rollback(self):
        if self.test_stop is not None:
            self.test_stop.set()
        if self.created:
            if self.unit_written and os.path.lexists(self.unit):
                self.remove()
            elif self.root.is_dir() and not self.root.is_symlink():
                self.clean_files()
            self.created=False

def say(*args):
    print(*args,flush=True)

def encode(data):
    return base64.b64encode(zlib.compress(data,6)).decode('ascii')


def binary(arch):
    path = Path(__file__).resolve().with_name(PACKAGE_HASH+'.bundle')
    if not path.exists():
        path = path.with_name('tlswrapper-v4.1.1.bundle')
    require(not path.is_symlink() and digest(path.read_bytes())==PACKAGE_HASH,'Check TLSWrapper bundle')
    with zipfile.ZipFile(path) as z:
        data=z.read('bin/'+arch+'/tlswrapper')
    require(digest(data)==HASHES[arch],'Package checksum mismatch')
    return data


@contextlib.contextmanager
def locked():
    fd=os.open('/run/bestvpn-tlswrapper.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def rpc():
    def interrupted(*args):
        raise SystemExit(1)
    signal.signal(signal.SIGHUP,interrupted)
    signal.signal(signal.SIGTERM,interrupted)
    os.umask(0o077)
    allowed={'preflight','launch','endtest','observed','status','action','commit','remove','logs','owned'}
    host=None
    data=None
    try:
        print('TW-EXIT-1',flush=True)
        for line in sys.stdin.buffer:
            try:
                name,args=json.loads(line)
                if name=='select':
                    require(not host or not host.created,'Another port is pending')
                    select(args)
                    host=Host('exit')
                    host.verify_host()
                    result=True
                elif name=='stage':
                    packet,cap,mem=args
                    if packet:
                        data=zlib.decompress(base64.b64decode(packet,validate=True))
                    require(data is not None,'Missing build')
                    result=host.stage(data,cap,mem)
                else:
                    require(host and name in allowed,'Wrong operation')
                    result=getattr(host,name)(*args)
                answer={'ok':result}
            except Exception as e:
                answer={'error':str(e)}
            print(json.dumps(answer),flush=True)
    finally:
        if host:
            host.rollback()


class Remote:
    def __init__(self):
        code=encode(Path(__file__).read_bytes())
        self.uploaded=False
        loader="import base64,zlib;exec(zlib.decompress(base64.b64decode('%s')),{'__name__':'__peer__'})"%code
        argv=['ssh','-T','-F','/dev/null','-p',str(SSH_PORT),'-o','StrictHostKeyChecking=ask',
              '-o','ConnectTimeout=12','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3',
              '-o','ClearAllForwardings=yes','-o','ForwardAgent=no','-o','ForwardX11=no',
              'root@'+DE,'python3 -I -u -c '+shlex.quote(loader)]
        say(f'One SSH login to root@{DE}. Match a new fingerprint to the provider console before accepting.')
        self.p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        try:
            for _ in range(30):
                line=self.p.stdout.readline(8192)
                if line.strip()==b'TW-EXIT-1':
                    return
                if not line:
                    break
            raise RuntimeError('No SSH response. Verify exit SSH, host key, login and python3.')
        except BaseException:
            self.close()
            raise

    def request(self,name,*args):
        self.p.stdin.write((json.dumps([name,args])+'\n').encode())
        self.p.stdin.flush()
        line=self.p.stdout.readline(32768)
        require(line,'SSH disconnected. Run status to check both hosts.')
        res=json.loads(line)
        if 'error' in res:
            raise RuntimeError('Exit: '+res['error'])
        return res['ok']

    def close(self):
        with contextlib.suppress(OSError):
            self.p.stdin.close()
        try:
            result=self.p.wait(timeout=35)
            if result:
                say('SSH ended abnormally. Check status before retrying.')
        except subprocess.TimeoutExpired:
            self.p.terminate()
            say('SSH exit timed out. Verify the German trial with status.')
        self.p.stdout.close()

def choose_limit(ram):
    # A cautious trial ceiling, not a capacity guarantee.
    return 4096 if ram>=2400 else 2048 if ram>=1200 else 1024 if ram>=650 else 512 if ram>=350 else 256

def trial_checks(port,token):
    def one(j):
        data=secrets.token_bytes(65536)
        with socket.create_connection((LO,port),2) as s:
            s.settimeout(10)
            s.sendall(bytes.fromhex(token)+data)
            require(recv_exact(s,len(data))==data,'Payload mismatch')
    deadline=time.monotonic()+24
    while True:
        try:
            one(0)
            break
        except (OSError, EOFError) as err:
            if time.monotonic()>deadline:
                raise RuntimeError(f'No echo via {DE}:{LINK}. Check outbound TCP on Iran, firewall/ACL on Germany from {IR} and logs. {err}') from None
            time.sleep(.8)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(one,range(4)))

def prove_backend(local,other):
    end=time.monotonic()+22
    while time.monotonic()<end:
        if local.count('dport',LINK):
            time.sleep(.4)
            try:
                with socket.create_connection((IR,USER_PORT),2):
                    if other.request('observed'):
                        return
            except (ConnectionRefusedError,ConnectionResetError):
                if not local.pid():
                    break
        time.sleep(.5)
    raise RuntimeError('Final TCP connection to the German user port was not observed')

def diagnostics(local,other):
    for name,get in [('Iran',local.logs),('Germany',lambda: other.request('logs'))]:
        with contextlib.suppress(Exception):
            say(name,get())


def inventory():
    records={}
    for folder in sorted(Path('/opt').glob('tw-trial-*')):
        if not re.fullmatch(r'tw-trial-[0-9]+',folder.name):
            continue
        owner=folder/'private'/'owner'
        require(not any(p.is_symlink() for p in (folder,owner.parent,owner)), 'Unexpected symlink in '+str(folder))
        if not owner.is_file():
            continue
        parts=owner.read_text().split()
        if parts[:2] != ['tlswrapper-trial-v1','entry']:
            continue
        require(len(parts)==6,'Invalid owner marker at '+str(folder))
        ssh=owner.with_name('ssh')
        rec=(parts[2],parts[3],number(parts[4]),number(parts[5]),number(ssh.read_text()) if ssh.exists() else 22)
        select(rec)
        require(folder==ROOT,'Inconsistent service directory '+str(folder))
        records[USER_PORT]=rec
    require(len({(r[0],r[1],r[4]) for r in records.values()})<=1,'Multiple exit pairs found. Review the existing installations.')
    return records


def plan(ir,de,ports,first,ssh,existing):
    require(len(existing)+len(ports)<=MAX_PORTS,'Too many user ports')
    require(not set(ports).intersection(existing),'A port is already managed')
    links={r[3] for r in existing.values()}
    require(not links.intersection(ports),'User port is already used by a link')
    avoid=set(ports)|set(existing)|links|{ssh}
    result=[]
    link=first
    for port in sorted(ports):
        while link in avoid:
            link+=1
        rec=(ir,de,port,link,ssh)
        select(rec)
        result.append(rec)
        link+=1
    return result


def deploy(local,other,a,b,services):
    share=max(128,min(a['ram'],b['ram'])//services)
    cap=choose_limit(share)
    mem=max(96,min(2048,share//2))
    say(f'TCP {USER_PORT} | link {LINK} | stream setting {cap} | Go memory target {mem} MiB')
    try:
        peer=local.stage(binary(a['arch']),cap,mem)
        packet=None if other.uploaded else encode(binary(b['arch']))
        server=other.request('stage',packet,cap,mem)
        other.uploaded=True
        token=other.request('launch',peer,True)['token']
        test=local.launch(server,True)
        trial_checks(test['port'],token)
        say('PASS 4 concurrent echo streams x 64 KiB with mutual TLS and h2mux')
        local.endtest()
        other.request('endtest')
        other.request('launch',peer,False)
        local.launch(server,False)
        prove_backend(local,other)
        other.request('action','enable')
        local.action('enable')
        require(local.pid()>0,'Entry stopped')
        other.request('commit')
        local.created=False
    except BaseException:
        say('Rolling back this port. Earlier READY ports are kept.')
        if local.created:
            diagnostics(local,other)
        local.rollback()
        raise
    say(f'READY {IR}:{USER_PORT} -> {DE}:{LINK} -> 127.0.0.1:{USER_PORT} | boot enabled')


def execute(action,records):
    require(records,'No selected ports')
    require(len({(r[0],r[1],r[4]) for r in records})==1,'Use one SSH destination at a time')
    with locked():
        select(records[0])
        Host('entry').verify_host()
        active=inventory()
        services=len(active)+len(records)
        if action!='install':
            require(all(active.get(r[2])==r for r in records),'Port list changed. Reload the menu.')
        elif active:
            require((IR,DE,SSH_PORT) in {(r[0],r[1],r[4]) for r in active.values()},'Different exit pair')
        with contextlib.closing(Remote()) as other:
            # Check every selected instance before changing the first one.
            for record in records:
                select(record)
                other.request('select',*record)
                local=Host('entry')
                if action=='install':
                    local.preflight()
                    b=other.request('preflight')
                    require(abs(b['time']-time.time())<90,'Synchronize both clocks before installation.')
                elif action=='status':
                    for label,info in [('Entry',local.status()),('Exit',other.request('status'))]:
                        say(USER_PORT,label,json.dumps(info,ensure_ascii=False,indent=2))
                elif action=='remove':
                    local.status()
                    other.request('status')
                else:
                    local.owned()
                    other.request('owned')
            if action=='status':
                return
            for record in records:
                select(record)
                other.request('select',*record)
                local=Host('entry')
                if action=='install':
                    deploy(local,other,local.preflight(),other.request('preflight'),services)
                    continue
                if action=='remove':
                    other.request('remove')
                    local.remove()
                elif action=='stop':
                    local.action('stop')
                    other.request('action','stop')
                elif action in ('start','restart','enable'):
                    cmd='restart' if action=='restart' else 'start'
                    other.request('action',cmd)
                    local.action(cmd)
                    prove_backend(local,other)
                    if action=='enable':
                        other.request('action','enable')
                        local.action('enable')
                else:
                    raise ValueError('Unknown action')
                say('OK',action,USER_PORT,'on both hosts')


if __name__=='__peer__':
    with locked():
        rpc()
elif __name__=='__main__':
    if sys.argv[1:]==['verify']:
        for arch in HASHES:
            say(arch,digest(binary(arch)))
    else:
        sys.exit('Run bestvpn.tunnels and select 2.')
