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
    plan=budget if isinstance(budget,dict) else None
    if plan:
        budget=256 if role=='entry' else plan['limit']
    c = dict(mux_protocol='h2mux', api_listen='', log='stdout',
             no_redial=False, max_sessions=80, max_startups='12:30:32',
             tls=dict(cert=pem,key=key,authcerts=[peer],system_trust=False,sni=SERVER_NAME),
             identity={'claim':role+'-'+str(USER_PORT), 'verify':True},
             tcp=dict(nodelay=True,keepalive=True,backlog=1024),
             mux=dict(max_streams=budget,max_halfopen=budget+8,keepalive=25,timeout=15,
                      send_timeout=25,connect_timeout=15,lossymux={'enabled':False}))
    if role == 'entry':
        if plan:
            c['pool_v1']=plan
        c.update(listen=target, mux_connect=f'{DE}:{LINK}')
    else:
        c.update(mux_listen=f'{DE}:{LINK}', connect=target)
    return c

def unit_text(role, root, mem, pooled=True):
    runtime=''
    command=f'{root}/tlswrapper -c %d/link.json'
    if role=='entry' and pooled:
        runtime=f'RuntimeDirectory={root.name}\nRuntimeDirectoryMode=0700\nTasksMax=1536\n'
        command=f'/usr/bin/python3 -I -B -u {root}/pool.py _pool %d/link.json {root}/tlswrapper /run/{root.name}'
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
{runtime}ExecStart={command}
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

# Multi-link entry. The pinned upstream executable is unmodified. Its stdout
# reports a completed mux handshake, which is required before dispatch.
import asyncio as aio
from collections import Counter, deque
import math, random, resource

def resources():
    cpu=len(os.sched_getaffinity(0))
    ram=avail()
    root=Path('/sys/fs/cgroup')
    with contextlib.suppress(OSError, StopIteration):
        rel=next(x[3:] for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::'))
        if '..' not in Path(rel).parts:
            group=root/rel.lstrip('/')
            while True:
                with contextlib.suppress(OSError,ValueError,ZeroDivisionError):
                    quota,period=(group/'cpu.max').read_text().split()
                    cpu=min(cpu,max(1,int(quota)//int(period)))
                with contextlib.suppress(OSError,ValueError):
                    remain=int((group/'memory.max').read_text())-int((group/'memory.current').read_text())
                    ram=min(ram,max(0,remain//1048576))
                if group==root:
                    break
                group=group.parent
    return cpu,ram

def pool_plan(share,cpu):
    # Per user port. CPU and RAM thresholds are admission heuristics.
    by_ram=next(n for threshold,n in [(2800,8192),(2000,6144),(1350,4608),(900,3072),
                  (650,2048),(400,1024),(250,512),(0,256)] if share>=threshold)
    maximum=min(by_ram,2048 if cpu<=1 else 6144 if cpu==2 else 8192)
    return dict(limit=maximum,min_links=2 if maximum<2048 else 4,
                max_links=max(2,math.ceil(maximum/128)),per_link=224,
                reserve_mib=96 if share<650 else 192 if share<1600 else 384)

class End(aio.Protocol):
    def __init__(self,flow,side):
        self.flow=flow
        self.side=side

    def connection_made(self,transport):
        f=self.flow
        if f.closed:
            transport.close()
            return
        f.sides[self.side]=transport
        transport.set_write_buffer_limits(high=65536,low=16384)
        transport.get_extra_info('socket').setsockopt(socket.SOL_SOCKET,socket.SO_KEEPALIVE,1)
        if self.side==0:
            transport.pause_reading()
            f.pool.admit(f)
        else:
            f.pool.metrics['opened']+=1
            f.sides[0].resume_reading()

    def data_received(self,data):
        f=self.flow
        if f.closed:
            return
        other=f.sides[1-self.side]
        if not other or other.is_closing():
            f.close()
            return
        f.last=time.monotonic()
        f.pool.bytes[self.side]+=len(data)
        other.write(data)

    def pause_writing(self):
        peer=self.flow.sides[1-self.side]
        if peer and not peer.is_closing():
            peer.pause_reading()

    def resume_writing(self):
        peer=self.flow.sides[1-self.side]
        if peer and not peer.is_closing():
            peer.resume_reading()

    def eof_received(self):
        f=self.flow
        if f.closed:
            return False
        f.half+=1
        other=f.sides[1-self.side]
        if other and not other.is_closing():
            other.write_eof()
        if f.half>=2:
            f.close(clean=True)
        return True

    def connection_lost(self,exc):
        self.flow.close(clean=exc is None)

class Flow:
    def __init__(self,pool):
        self.pool=pool
        self.sides=[None,None]
        self.closed=False
        self.half=0
        self.link=None
        self.last=time.monotonic()

    def close(self,clean=False):
        if self.closed:
            return
        self.closed=True
        if self.link:
            self.link.flows.discard(self)
        self.pool.active.discard(self)
        for t in self.sides:
            if t:
                if clean:
                    t.close()
                else:
                    t.abort()

    async def attach(self):
        try:
            # There is no replay. Retry another local endpoint only before
            # any client bytes can be read by the front transport.
            while self.link and not self.closed:
                link=self.link
                try:
                    await aio.wait_for(aio.get_running_loop().create_connection(
                        lambda:End(self,1),LO,link.port,family=socket.AF_INET),3)
                    return
                except (OSError,aio.TimeoutError):
                    self.pool.metrics['local_connect_failures']+=1
                    if self.sides[1] or self.closed:
                        break
                    link.flows.discard(self)
                    self.link=None
                    link.fail()
                    if self.pool.assign(self):
                        continue
                    break
        except Exception:
            self.pool.metrics['attach_errors']+=1
        self.close()

class Lane:
    def __init__(self,pool,serial):
        self.pool=pool
        self.serial=serial
        self.flows=set()
        self.ready=self.draining=self.retired=False
        self.proc=None
        self.port=None
        self.born=time.monotonic()
        self.task=aio.create_task(self.run())

    def fail(self):
        self.ready=False
        if self.proc and self.proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                self.proc.terminate()

    def retire(self):
        if not self.flows:
            self.retired=True
            self.fail()

    async def run(self):
        p=self.pool
        memfd=None
        try:
            with socket.socket() as sock:
                sock.bind((LO,0))
                self.port=sock.getsockname()[1]
            conf=dict(p.template,listen=endpoint(LO,self.port),no_redial=False)
            # Never write TLS keys to temporary files or command arguments.
            memfd=os.memfd_create('tw-config',os.MFD_CLOEXEC)
            with os.fdopen(os.dup(memfd),'wb') as out:
                out.write(json.dumps(conf).encode())
            os.lseek(memfd,0,os.SEEK_SET)
            self.proc=await aio.create_subprocess_exec(str(p.exe),'-c',f'/proc/self/fd/{memfd}',
                    pass_fds=(memfd,),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,env={**os.environ,'GOMAXPROCS':'1','GOMEMLIMIT':'64MiB'})
            os.close(memfd)
            memfd=None
            while not self.retired and not p.stopping:
                if not self.ready:
                    line=await aio.wait_for(self.proc.stdout.readline(),max(.2,23-(time.monotonic()-self.born)))
                else:
                    line=await self.proc.stdout.readline()
                if not line or b': session closed' in line:
                    break
                if b': session established (' in line and not self.ready:
                    # Only use a listener held by this child, on loopback.
                    for _ in range(10):
                        listing=await aio.to_thread(run,'ss','-Hlnpt',f'sport = :{self.port}',timeout=4)
                        if any(f'pid={self.proc.pid},' in l and f' {LO}:{self.port} ' in l for l in listing.splitlines()):
                            break
                        await aio.sleep(.1)
                    else:
                        raise RuntimeError('No verified listener')
                    if self.proc.returncode is not None or self.retired or p.stopping:
                        break
                    self.ready=True
                    p.metrics['links_established']+=1
                    p.failures=0
                    p.dispatch()
        except Exception as e:
            p.metrics['start_or_read_errors']+=1
            if time.monotonic()-p.last_error>10:
                print('TLSWrapper link error',type(e).__name__,flush=True)
                p.last_error=time.monotonic()
        finally:
            if memfd is not None:
                os.close(memfd)
            self.fail()
            p.links.discard(self)
            if not self.retired and not p.stopping:
                p.metrics['link_failures']+=1
                p.metrics['lost_on_link_failure']+=len(self.flows)
                p.failures=min(6,p.failures+1)
                p.retry_at=time.monotonic()+min(10,.2*2**p.failures)+random.random()*.25
            for f in tuple(self.flows):
                f.close()
            if self.proc:
                try:
                    await aio.wait_for(self.proc.communicate(),2)
                except aio.TimeoutError:
                    with contextlib.suppress(ProcessLookupError):
                        self.proc.kill()
                    await self.proc.communicate()

class LinkPool:
    def __init__(self,conf,exe,runtime):
        self.plan=conf.pop('pool_v1')
        self.template=conf
        self.exe,self.runtime=exe,runtime
        self.listen_ip,port=conf['listen'].rsplit(':',1)
        self.port=number(port)
        self.limit=self.plan['limit']
        require(0<self.limit<=8192 and 2<=self.plan['min_links']<=self.plan['max_links']<=64
                and 0<self.plan['per_link']<conf['mux']['max_streams']<=256,'Invalid pool')
        require(conf['mux_protocol']=='h2mux' and not conf.get('api_listen') and
                conf['identity']['verify'] and conf['tls']['authcerts'],'Invalid entry config')
        self.active=set()
        self.queue=deque()
        self.links=set()
        self.tasks=set()
        self.metrics=Counter(opened=0,busy=0,link_failures=0,lost_on_link_failure=0,queue_timeout=0)
        self.bytes=[0,0]
        self.stopping=False
        self.stop=aio.Event()
        self.peak=self.serial=self.failures=0
        self.started=time.monotonic()
        self.last_error=self.retry_at=self.last_scale_down=0
        self.next_spawn=0
        self.ceiling=0
        self.reason='starting'
        self.desired=self.plan['min_links']
        self.update_budget()

    def update_budget(self):
        cpu,self.ram=resources()
        left=max(0,self.ram-self.plan['reserve_mib'])
        # Reserve two sockets for each active flow and headroom for service FDs.
        fds=max(0,(resource.getrlimit(resource.RLIMIT_NOFILE)[0]-512)//2)
        limits=[(self.limit,'plan'),(len(self.active)+left*2,'ram'),(fds,'files'),
                (2048 if cpu==1 else 6144 if cpu==2 else 8192,'cpu')]
        self.ceiling,self.reason=min(limits)

    def admit(self,flow):
        if len(self.active)>=self.ceiling or self.stopping:
            self.metrics['busy']+=1
            flow.close()
            return
        self.active.add(flow)
        self.peak=max(self.peak,len(self.active))
        if self.assign(flow):
            aio.create_task(flow.attach())
        elif len(self.queue)<1024:
            self.queue.append(flow)
        else:
            self.metrics['busy']+=1
            flow.close()

    def assign(self,flow):
        candidate=min((l for l in self.links if l.ready and not l.draining
                      and len(l.flows)<self.plan['per_link']),
                      key=lambda l:(len(l.flows),l.serial),default=None)
        if not candidate:
            return False
        candidate.flows.add(flow)
        flow.link=candidate
        return True

    def dispatch(self):
        while self.queue:
            flow=self.queue[0]
            if flow.closed:
                self.queue.popleft()
            elif time.monotonic()-flow.last>8:
                self.queue.popleft()
                self.metrics['queue_timeout']+=1
                flow.close()
            elif not self.assign(flow):
                break
            else:
                self.queue.popleft()
                aio.create_task(flow.attach())

    def balance(self,now):
        target=min(self.plan['max_links'],self.plan['min_links']+math.ceil(len(self.active)/128))
        self.desired=target
        links=[l for l in self.links if not l.retired]
        usable=[l for l in links if not l.draining]
        if len(usable)<target or self.queue:
            self.last_scale_down=now
            for l in links:
                if l.draining and len(usable)<target:
                    l.draining=False
                    usable.append(l)
            pending=sum(not l.ready for l in links)
            if (len(usable)<target and pending<4 and now>=max(self.retry_at,self.next_spawn)
                    and (self.ram>self.plan['reserve_mib'] or len(links)<self.plan['min_links'])):
                self.serial+=1
                l=Lane(self,self.serial)
                self.links.add(l)
                self.tasks.add(l.task)
                l.task.add_done_callback(self.tasks.discard)
                self.next_spawn=now+.06
        elif len(usable)<=target:
            self.last_scale_down=now
        elif now-self.last_scale_down>60 and not self.queue:
            extra=len(usable)-target
            for l in sorted(usable,key=lambda l:len(l.flows))[:extra]:
                l.draining=True
        for l in links:
            if l.draining and not l.flows:
                l.retire()
        self.dispatch()

    def report(self):
        links=sorted(self.links,key=lambda l:l.serial)
        summary=dict(mode='multi',active=len(self.active),peak=self.peak,waiting=len(self.queue),
            max_active=self.limit,admission_limit=self.ceiling,limit_reason=self.reason,available_mib=self.ram,
            ready_links=sum(l.ready and not l.draining for l in links),desired_links=self.desired,
            max_links=self.plan['max_links'],max_per_link=self.plan['per_link'],
            bytes_in=self.bytes[0],bytes_out=self.bytes[1],pid=os.getpid(),uptime=int(time.monotonic()-self.started),
            links=[dict(pid=l.proc.pid if l.proc else 0,active=len(l.flows),ready=l.ready,draining=l.draining)
                   for l in links],**self.metrics)
        save(self.runtime/'pool.json',json.dumps(summary,indent=2))

    async def run(self):
        loop=aio.get_running_loop()
        for sig in (signal.SIGTERM,signal.SIGINT):
            loop.add_signal_handler(sig,self.stop.set)
        srv=await loop.create_server(lambda:End(Flow(self),0),self.listen_ip,self.port,
                family=socket.AF_INET,backlog=2048,reuse_address=True)
        next_check=next_idle=0
        try:
            while not self.stop.is_set():
                now=time.monotonic()
                if now>=next_check:
                    self.update_budget()
                    self.report()
                    next_check=now+1
                if now>=next_idle:
                    for f in tuple(self.active):
                        if now-f.last>(60 if f.half else 900):
                            self.metrics['idle_closes']+=1
                            f.close()
                    next_idle=now+10
                self.balance(now)
                await aio.sleep(.075)
        finally:
            self.stopping=True
            srv.close()
            await srv.wait_closed()
            for f in tuple(self.active):
                f.close()
            for l in tuple(self.links):
                l.retire()
            if self.tasks:
                await aio.gather(*tuple(self.tasks),return_exceptions=True)

def run_pool(configuration,exe,run_dir):
    os.umask(0o077)
    pool=LinkPool(json.loads(Path(configuration).read_text()),Path(exe),Path(run_dir))
    aio.run(pool.run())


def local_entry(public,exit_ip):
    """Keep the advertised address separate from the local socket address."""
    import ipaddress, json, subprocess
    public=str(ipaddress.IPv4Address(public))
    exit_ip=str(ipaddress.IPv4Address(exit_ip))
    def query(*args):
        return json.loads(subprocess.check_output(['ip','-j','-4',*args],timeout=4,text=True))
    ips={a.get('local') for d in query('addr','show','up') for a in d.get('addr_info',[])}
    if public in ips:
        return public
    rows=query('route','get',exit_ip)
    src=(rows[0].get('prefsrc') or rows[0].get('src')) if rows else None
    private=('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10')
    if not src or src not in ips or not any(ipaddress.IPv4Address(src) in ipaddress.ip_network(net) for net in private) or not ipaddress.IPv4Address(public).is_global:
        raise ValueError(f'{public} is not a local IPv4. Check the Iran address and route to {exit_ip}.')
    return src

class Host:
    def __init__(self,role):
        self.role=role
        self.is_entry=role=='entry'
        self.ip=local_entry(IR,DE) if self.is_entry else DE
        self.root=ROOT
        self.unit=UNIT
        self.dir=self.root/'private'
        self.marker='tlswrapper-trial-v1 '+role+' '+IR+' '+DE+' '+str(USER_PORT)+' '+str(LINK)
        self.unit_written=False
        self.created=False
        self.test_stop=None
        self.before=None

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
        cpu,mem=resources()
        require(mem>=192,'Insufficient memory for TLSWrapper')
        return dict(arch=arch,ram=mem,cpu=cpu,time=int(time.time()),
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
        self.helper(cap)
        content=unit_text(self.role,self.root,mem,isinstance(cap,dict))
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
        if self.is_entry and not listen and key=='dport' and port==LINK and (self.dir/'pool.sha').exists():
            return self.pool_state().get('ready_links',0)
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
            addr=endpoint(LO if trial else self.ip,port)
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
        if self.is_entry:
            helper=self.root/'pool.py'
            sig=self.dir/'pool.sha'
            require(not helper.is_symlink() and not sig.is_symlink() and
                    ((not helper.exists() and not sig.exists() and b'pool.py' not in self.unit.read_bytes()) or
                     (helper.is_file() and sig.is_file() and digest(helper.read_bytes())==sig.read_text()
                      and b'pool.py' in self.unit.read_bytes())),'Unexpected pool files')
        return True

    def migration_info(self):
        arch=self.verify_host()
        self.owned()
        if not self.is_entry:
            check_backend()
        cfg=json.loads((self.dir/'config.json').read_text())
        if self.is_entry:
            require(cfg['listen']==endpoint(self.ip,USER_PORT) and cfg['mux_connect']==endpoint(DE,LINK),
                    'Entry endpoint changed. No update.')
        else:
            require(cfg['mux_listen']==endpoint(DE,LINK) and cfg['connect']==endpoint(LO,USER_PORT),
                    'Exit endpoint changed. No update.')
        require(cfg['mux_protocol']=='h2mux' and cfg['identity']['verify'] and
                len(cfg['tls']['authcerts'])==1 and not cfg.get('api_listen'),'Unsupported configuration.')
        cpu,ram=resources()
        return dict(arch=arch,ram=ram,cpu=cpu)

    def convert(self,plan,mem):
        self.migration_info()
        require(self.before is None and not self.created,'Already in progress')
        old=json.loads((self.dir/'config.json').read_text())
        sslpart=old['tls']
        address=endpoint(self.ip if self.is_entry else LO,USER_PORT)
        obj=config(self.role,sslpart['key'],sslpart['cert'],sslpart['authcerts'][0],plan,address)
        targets=[self.unit,self.dir/'unit.sha',self.dir/'config.json']
        if self.is_entry:
            targets.extend([self.root/'pool.py',self.dir/'pool.sha'])
        self.before=({p:(p.read_bytes() if p.exists() else None) for p in targets},self.pid()>0)
        try:
            self.sysunit('stop')
            self.helper(plan)
            save(self.dir/'config.json',json.dumps(obj,indent=2))
            content=unit_text(self.role,self.root,mem,isinstance(plan,dict))
            save(self.unit,content,0o644)
            save(self.dir/'unit.sha',digest(content.encode()))
            run('systemctl','daemon-reload')
            self.sysunit('start')
            port=USER_PORT if self.is_entry else LINK
            for _ in range(32):
                if self.count('sport',port,True):
                    return True
                time.sleep(.25)
            raise RuntimeError('No listener after mode switch')
        except BaseException:
            self.restore()
            raise

    def helper(self,plan):
        if not self.is_entry:
            return
        script=self.root/'pool.py'
        checksum=self.dir/'pool.sha'
        if isinstance(plan,dict):
            content=Path(__file__).read_bytes()
            save(script,content,0o644)
            save(checksum,digest(content))
        else:
            script.unlink(missing_ok=True)
            checksum.unlink(missing_ok=True)

    def restore(self):
        if self.before is not None:
            files,was_running=self.before
            self.sysunit('stop',check=False)
            for path,data in files.items():
                if data is None:
                    path.unlink(missing_ok=True)
                else:
                    save(path,data,0o644 if path.parent!=self.dir else 0o600)
            run('systemctl','daemon-reload')
            if was_running:
                self.sysunit('start')
            self.before=None
        return True

    def finish_mode(self):
        require(self.pid()>0 and self.before is not None,'No pending update')
        self.before=None
        return True

    def pool_state(self):
        if not self.is_entry or not (self.dir/'pool.sha').exists():
            return {}
        try:
            path=Path('/run')/SERVICE.removesuffix('.service')/'pool.json'
            if path.is_symlink() or not path.is_file() or path.stat().st_size>32768 or time.time()-path.stat().st_mtime>10:
                return {}
            state=json.loads(path.read_text())
            if state['pid']==self.pid():
                return state
        except (OSError,ValueError,KeyError):
            pass
        return {}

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
        if self.is_entry:
            state['mode']='multi' if 'pool_v1' in cfg else 'single'
            if 'pool_v1' in cfg:
                s=self.pool_state()
                state['plan']=cfg['pool_v1']
                state['pool']={k:v for k,v in s.items() if k!='links'}
                state['per_link_load']=[l['active'] for l in s.get('links',[])]
                state['user_tcp']=s.get('active','unavailable')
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
        if self.is_entry:
            (self.root/'pool.py').unlink(missing_ok=True)
        for name in ('config.json','unit.sha','ssh','owner','pool.sha'):
            (self.dir/name).unlink(missing_ok=True)
        (self.root/'tlswrapper').unlink(missing_ok=True)
        for folder in (self.dir,self.root):
            with contextlib.suppress(OSError):
                folder.rmdir()

    def rollback(self):
        self.restore()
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
    allowed={'convert','migration_info','restore','finish_mode','preflight','launch','endtest','observed','status','action','commit','remove','logs','owned'}
    host=None
    data=None
    try:
        print('TW-EXIT-1',flush=True)
        for line in sys.stdin.buffer:
            try:
                name,args=json.loads(line)
                if name=='select':
                    require(not host or (not host.created and host.before is None),'Another port is pending')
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
                with socket.create_connection((local.ip,USER_PORT),2):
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


def allocate_profile(a,b,services,multi=True):
    share=min(a['ram'],b['ram'])//max(1,services)
    require(share>=160, 'Low RAM per port. Review existing services.')
    cap=pool_plan(share,min(a['cpu'],b['cpu'])) if multi else choose_limit(share)
    mem=max(96,min(2048,share//2))
    if multi:
        say(f"TCP {USER_PORT} | link {LINK} | auto {cap['min_links']}-{cap['max_links']} TLS links | ceiling {cap['limit']} | {cap['per_link']} per link")
    else:
        say(f'TCP {USER_PORT} | single TLS link | stream limit {cap}')
    return cap,mem

def migrate(local,other,services,multi):
    a=local.migration_info()
    b=other.request('migration_info')
    cap,mem=allocate_profile(a,b,services,multi)
    try:
        other.request('convert',cap,mem)
        local.convert(cap,mem)
        prove_backend(local,other)
        require(local.pid()>0,'Entry stopped')
        other.request('finish_mode')
        local.finish_mode()
    except BaseException:
        say('Mode change failed. Trying to restore both sides. Verify status before retrying.')
        try:
            other.request('restore')
        finally:
            local.restore()
        raise
    say('READY',USER_PORT,'multi' if multi else 'single')

def deploy(local,other,a,b,services):
    cap,mem=allocate_profile(a,b,services)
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
                if action in ('multi','single'):
                    migrate(local,other,len(active),action=='multi')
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
    if len(sys.argv)==5 and sys.argv[1]=='_pool':
        run_pool(*sys.argv[2:])
    elif sys.argv[1:]==['verify']:
        for arch in HASHES:
            say(arch,digest(binary(arch)))
    else:
        sys.exit('Run bestvpn.tunnels and select 2.')
