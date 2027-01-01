"""BestVPN reverse TCP managers. SSH is used only for administration."""
import errno, base64, gzip, hashlib, io, ipaddress, json, os, platform, re, secrets
import shutil, socket, subprocess as sp, sys, tarfile, tempfile, time, urllib.request
from pathlib import Path

RELEASES={
    4:('NIyueeE/molehill','v1.0.0','molehill-v1.0.0-x86_64-unknown-linux-musl.tar.gz','molehill','molehill'),
    5:('fatedier/frp','v0.72.1','frp_0.72.1_linux_amd64.tar.gz','frps','frpc'),
    6:('jpillora/chisel','v1.13.1','chisel_1.13.1_linux_amd64.gz','chisel','chisel'),
    7:('go-gost/gost','v3.3.3','gost_3.3.3_linux_amd64.tar.gz','gost','gost')}
def sha(b):
    return hashlib.sha256(b).hexdigest()
def download(n):
    repo,tag,name,*_=RELEASES[n]
    url=f'https://api.github.com/repos/{repo}/releases/tags/{tag}'
    with urllib.request.urlopen(url,timeout=45) as r:
        release=json.load(r)
    asset=next((x for x in release['assets'] if x['name']==name),None)
    if not asset:
        raise RuntimeError('Missing upstream release: '+name)
    digest=asset.get('digest')
    if n==4:
        digest='sha256:811ca6a06ce8fea91388e055d91e5bf08027c123753ff38a9ac45efdd8984130'
    with urllib.request.urlopen(asset['browser_download_url'],timeout=150) as r:
        data=r.read()
    if 'sha256:'+sha(data)!=digest:
        raise RuntimeError('Missing or incorrect release digest: '+name)
    binaries(n,data)
    return name,data

def binaries(n,data):
    if n==6:
        b=gzip.decompress(data)
        pair=[b,b]
    else:
        with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as t:
            files={Path(x.name).name:x for x in t if x.isfile()}
            pair=[t.extractfile(files[k]).read() for k in RELEASES[n][3:]]
    if any(b[:4]!=b'\x7fELF' or b[18:20]!=b'\x3e\x00' for b in pair):
        raise ValueError('Expected Linux amd64 ELF')
    return pair

ROOT=Path('/etc')
UNITS=Path('/etc/systemd/system')
ARCHIVES=Path('/usr/local/lib/bestvpn.tunnels/archives')
LABELS={4:'Molehill',5:'FRP',6:'Chisel',7:'GOST'}
def names(n,side):
    unit='bestvpn-'+LABELS[n].lower()+'-'+side
    return ROOT/unit,UNITS/(unit+'.service'),unit

def keypair(exe):
    output=sp.check_output([exe,'--genkey'],text=True,stderr=sp.STDOUT)
    return [re.search(label+r' Key:\s*([A-Za-z0-9+/]{43}=)',output,re.I)[1]
            for label in ('Private','Public')]

def certificates(d,ip):
    sp.run(['openssl','req','-x509','-newkey','rsa:3072','-nodes','-sha256','-days','825',
            '-subj','/CN='+ip,'-addext','subjectAltName=IP:'+ip,
            '-keyout',d/'server.key','-out',d/'server.crt'],check=True,stderr=sp.DEVNULL)

GOST_LINKS=64

def user_ports(c):
    return c.get('ports',[c['port']])

def parse_gost_ports(raw):
    return parse_ports(raw,GOST_LINKS)

def parse_ports(raw,limit=64):
    parts=[field.strip() for field in raw.replace('،',',').split(',')]
    if len(parts)>limit or any(not re.fullmatch('[0-9]{1,5}',x) for x in parts):
        raise ValueError(f'Enter 1-{limit} comma-separated TCP ports, e.g. 41680,42760.')
    ports=list(map(int,parts))
    if any(not 1024<=x<=65535 for x in ports):
        raise ValueError('Use ports 1024-65535')
    if len(set(ports))!=len(ports):
        raise ValueError('Duplicate TCP port.')
    return ports

def gost_ports(public,link):
    """Select private ports below the usual ephemeral range, only on entry."""
    reserved=set([public] if isinstance(public,int) else public) | {link}
    ports=[]
    for port in range(31001,32001):
        if port in reserved:
            continue
        try:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',port))
        except OSError:
            continue
        ports.append(port)
        if len(ports)==GOST_LINKS:
            return ports
    raise RuntimeError('Need 64 free loopback ports in 31001-32000 on Iran.')

def configs(n,c,d):
    ir,link,p=c['ir'],c['link'],c['port']
    token=secrets.token_hex(32)
    server,client={},{}
    if n==4:
        public=user_ports(c)
        sk,pk=keypair(d/'engine')
        ck,cp=keypair(d/'engine')
        server['server.toml']=f"""[server]
default_token = "{token}"
allow_ports = {json.dumps(list(map(str,public)))}
[server.control]
bind_addr = "0.0.0.0:{link}"
[server.noise]
private_key = "{sk}"
public_key = "{cp}"
"""
        client['client.toml']=f"""[client]
default_token = "{token}"
[client.control]
default_addr = "{ir}:{link}"
retry_backoff_max = 5
[client.data]
tunnels = 8
[client.noise]
private_key = "{ck}"
public_key = "{pk}"
"""
        for port in public:
            service='xray' if len(public)==1 else f'xray_{port}'
            client['client.toml']+=f"""[client.services.{service}]
local_addr = "127.0.0.1:{port}"
remote_bind_addr = "0.0.0.0:{port}"
"""
        a,b='--server server.toml','--client client.toml'
    elif n==5:
        certificates(d,ir)
        server['server.toml']=f"""bindAddr = "0.0.0.0"
bindPort = {link}
allowPorts = [{{ single = {p} }}]
auth.method = "token"
auth.token = "{token}"
transport.tls.force = true
transport.tls.certFile = "server.crt"
transport.tls.keyFile = "server.key"
"""
        client['server.crt']=(d/'server.crt').read_text()
        client['client.toml']=f"""serverAddr = "{ir}"
serverPort = {link}
auth.method = "token"
auth.token = "{token}"
transport.protocol = "tcp"
transport.tls.enable = true
transport.tls.trustedCaFile = "server.crt"
transport.tls.serverName = "{ir}"
transport.poolCount = 5
[[proxies]]
name = "bestvpn-{p}"
type = "tcp"
localIP = "127.0.0.1"
localPort = {p}
remotePort = {p}
"""
        a,b='-c server.toml','-c client.toml'
    elif n==6:
        sp.run([d/'engine','server','--keygen','server.key'],cwd=d,check=True,stdout=sp.DEVNULL)
        server['users.json']=json.dumps({'bestvpn:'+token:[f'^R:0[.]0[.]0[.]0:{p}$']})
        client['auth.env']='AUTH=bestvpn:'+token+'\n'
        a=f'server --port {link} --reverse --keyfile server.key --authfile users.json --keepalive 15s'
        b=f'client --fingerprint FINGERPRINT --keepalive 15s --max-retry-interval 10s http://{ir}:{link} R:0.0.0.0:{p}:127.0.0.1:{p}'
    else:
        certificates(d,ir)
        client['server.crt']=(d/'server.crt').read_text()
        auth={'username':'bestvpn','password':token}
        relay={'name':'relay','addr':f'0.0.0.0:{link}',
               'handler':{'type':'relay','auth':auth,'metadata':{'bind':True}},
               'listener':{'type':'tls','tls':{'certFile':'server.crt','keyFile':'server.key'}}}
        node={'name':'entry','addr':f'{ir}:{link}','connector':{'type':'relay','auth':auth},
              'dialer':{'type':'tls','tls':{'secure':True,'serverName':ir,'caFile':'server.crt'}}}
        public=user_ports(c)
        targets={port:[] for port in public}
        services=[]
        for i,port in enumerate(c['gost_ports'],1):
            addr=f'127.0.0.1:{port}'
            name=f'reverse-{i:02d}'
            destination=public[(i-1)%len(public)]
            targets[destination].append({'name':name,'addr':addr})
            services.append({'name':name,'addr':addr,'handler':{'type':'rtcp'},
                'listener':{'type':'rtcp','chain':'link'},
                'forwarder':{'nodes':[{'name':'xray','addr':f'127.0.0.1:{destination}'}]}})
        fronts=[{'name':f'users-{port}','addr':f'0.0.0.0:{port}','listener':{'type':'tcp'},
               'handler':{'type':'tcp'},'forwarder':{'nodes':group,
               'selector':{'strategy':'round','maxFails':1,'failTimeout':'5s'}}}
               for port,group in targets.items()]
        server['server.json']=json.dumps({'services':[relay,*fronts]})
        client['client.json']=json.dumps({'services':services,'chains':[{'name':'link',
            'hops':[{'name':'hop','nodes':[node]}]}]})
        a,b='-C server.json','-C client.json'
    return server,client,a,b

def unit_text(d,unit,args,env):
    auth=f'EnvironmentFile={d}/auth.env' if env else ''
    return f"""# Managed by bestvpn.tunnels v4
[Unit]
Description=BestVPN {unit}
Wants=network-online.target
After=network-online.target
[Service]
User={unit}
Group={unit}
WorkingDirectory={d}
{auth}
ExecStart={d}/engine {args}
Restart=always
RestartSec=4
LimitNOFILE=262144
UMask=0077
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes
StateDirectory={unit}
Environment=HOME=/var/lib/{unit}
CapabilityBoundingSet=
[Install]
WantedBy=multi-user.target
"""

def ctl(action,unit):
    sp.run(['systemctl',action,unit],check=True)
def require_free(n,side):
    d,path,u=names(n,side)
    if any(x.exists() or x.is_symlink() for x in (d,path)) or sp.run(
           ['systemctl','cat',u],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode==0:
        raise RuntimeError('Existing installation: '+u)
    if platform.machine() not in ('x86_64','amd64'):
        raise RuntimeError('Options 4-7 require Linux amd64')

def remove_pair(n,c):
    service(n,'entry',c,'remove')
    print('Iran removed. No SSH connection has been attempted.')
    if input('Also remove matching exit at '+c['de']+'? [y/N] > ').strip().lower() in ('y','yes'):
        try:
            call(c,'remove')
            print('Exit cleanup completed.')
        except (OSError,sp.SubprocessError,RuntimeError):
            print('Iran removed. Exit cleanup unconfirmed. Verify the exit separately.')


def service(n,side,c,op):
    d,path,u=names(n,side)
    if side=='exit' and op in ('status','remove') and not d.exists() and not path.exists():
        print('Exit is not installed',file=sys.stderr)
        return
    if d.is_symlink() or path.is_symlink() or not path.read_text().startswith('# Managed by bestvpn.tunnels v4\n') or json.loads((d/'pair.json').read_text())!=c:
        raise RuntimeError('Unrecognized pair or unit: '+u)
    if op=='remove':
        sp.run(['systemctl','disable','--now',u],check=True)
        path.unlink()
        shutil.rmtree(d)
        sp.run(['systemctl','daemon-reload'],check=True)
    elif op=='status':
        sp.run(['systemctl','show',u,'-p','ActiveState,SubState,NRestarts,MainPID'],stdout=sys.stderr)
    elif op=='logs':
        sp.run(['journalctl','-u',u,'-n','15','--no-pager'],stdout=sys.stderr)
    elif op in ('restart','stop','start'):
        ctl(op,u)
    else:
        raise ValueError(op)

def deploy(n,side,c,binary,files=None,args=None):
    require_free(n,side)
    d,path,u=names(n,side)
    import pwd, grp
    try:
        account=pwd.getpwnam(u)
    except KeyError:
        sp.run(['useradd','--system','--user-group','--no-create-home','--shell','/usr/sbin/nologin',u],check=True)
        account=pwd.getpwnam(u)
    if account.pw_uid==0 or account.pw_shell!='/usr/sbin/nologin' or grp.getgrgid(account.pw_gid).gr_name!=u:
        raise RuntimeError('Unexpected service account '+u)
    d.mkdir(mode=0o700)
    created=False
    try:
        (d/'engine').write_bytes(binary)
        (d/'engine').chmod(0o700)
        if side=='entry':
            files,other,args,remote_args=configs(n,c,d)
        (d/'pair.json').write_text(json.dumps(c))
        for filename,content in files.items():
            (d/filename).write_text(content)
        if n==5:
            sp.run([d/'engine','verify',*args.split()],cwd=d,check=True,stdout=sys.stderr)
        # Keep root ownership and grant only the service's group read access.
        for f in d.iterdir():
            if f.name!='pair.json':
                os.chown(f,0,account.pw_gid)
                f.chmod(0o750 if f.name=='engine' else 0o640)
        os.chown(d,0,account.pw_gid)
        d.chmod(0o750)
        with path.open('x') as out:
            created=True
            out.write(unit_text(d,u,args,'auth.env' in files))
        sp.run(['systemctl','daemon-reload'],check=True)
        sp.run(['systemctl','enable','--now',u],check=True,stdout=sys.stderr)
        time.sleep(1)
        sp.run(['systemctl','is-active','--quiet',u],check=True)
        if side=='entry':
            if n==6:
                inv=sp.check_output(['systemctl','show',u,'-p','InvocationID','--value'],text=True).strip()
                log=sp.check_output(['journalctl','_SYSTEMD_INVOCATION_ID='+inv,'-o','cat','--no-pager'],text=True)
                fp=re.search(r'Fingerprint\s+([A-Za-z0-9+/]{43}=)',log)
                if not fp:
                    raise RuntimeError('Could not verify Chisel fingerprint')
                remote_args=remote_args.replace('FINGERPRINT',fp[1])
            return other,remote_args
    except BaseException:
        if created:
            sp.run(['systemctl','disable','--now',u])
            path.unlink(missing_ok=True)
            sp.run(['systemctl','daemon-reload'])
        shutil.rmtree(d)
        raise

def preflight(n,c):
    require_free(n,'exit')
    for port in user_ports(c):
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=4):
                pass
        except OSError as exc:
            raise RuntimeError(f'Exit TCP 127.0.0.1:{port} unavailable: {exc}') from exc

def peer():
    os.umask(0o077)
    req=json.load(sys.stdin)
    c,op=req['pair'],req['op']
    n=c['number']
    if op=='check':
        preflight(n,c)
    elif op=='download':
        sys.stdout.buffer.write(download(n)[1])
    elif op=='install':
        preflight(n,c)
        deploy(n,'exit',c,base64.b64decode(req['binary'],validate=True),req['files'],req['args'])
    else:
        service(n,'exit',c,op)

def call(c,op,**kwargs):
    # SSH handles host-key validation and credential prompts via the terminal.
    import shlex
    source=Path(__file__).read_bytes()+b'\npeer()\n'
    cmd=['ssh','-o','ConnectTimeout=12','-o','ClearAllForwardings=yes','-o','ForwardAgent=no',
         '-o','StrictHostKeyChecking=ask','-p',str(c['ssh']),'root@'+c['de'],
         'python3 -I -c '+shlex.quote(source.decode())]
    return sp.check_output(cmd,input=json.dumps(dict(pair=c,op=op,**kwargs)).encode(),timeout=420)

def get_port(question,default=None):
    value=int(input(question+' > ').strip() or str(default))
    if not 1024<=value<=65535:
        raise ValueError('Use ports 1024-65535')
    return value

def molehill_ready(c):
    wanted=set(user_ports(c))
    unit=names(4,'entry')[2]
    print('[6/6] Checking Molehill TCP registration for up to 120s...',flush=True)
    start=time.monotonic()
    report=0
    last=None
    retried=False
    while True:
        pid=sp.check_output(['systemctl','show',unit,'-p','MainPID','--value'],text=True).strip()
        owned=set()
        if pid.isdigit() and pid!='0':
            output=sp.check_output(['ss','-Hlnpt'],text=True)
            for line in output.splitlines():
                fields=line.split()
                if len(fields)>=5 and 'pid='+pid+',' in line:
                    port=fields[3].rsplit(':',1)[-1]
                    if port.isdecimal():
                        owned.add(int(port))
        missing=sorted(wanted-owned)
        control=c['link'] in owned
        elapsed=int(time.monotonic()-start)
        if elapsed>=report or last!=(control,missing):
            print(f"{elapsed}s | control listening={control} | ready {len(wanted)-len(missing)}/{len(wanted)} | pending {missing}",flush=True)
            report=elapsed+10
            last=(control,missing)
        if control and not missing:
            print('SUCCESS: Molehill owns all requested TCP ports. Test your profiles now.')
            return True
        if elapsed>=120:
            raise RuntimeError(f'Molehill timeout. Control listening={control}, pending TCP ports {missing}. Check both service journals.')
        if elapsed>=55 and not retried and control and not (wanted & owned):
            print('No registrations yet. Restarting only the new Molehill exit once...',flush=True)
            retried=True
            call(c,'restart')
        time.sleep(1)

def listener(c):
    _,_,unit=names(c['number'],'entry')
    pid=sp.check_output(['systemctl','show',unit,'-p','MainPID','--value'],text=True).strip()
    if not pid or pid=='0':
        return False
    out=sp.check_output(['ss','-Hlnpt'],text=True)
    owned={line.split()[3].rsplit(':',1)[-1] for line in out.splitlines()
           if 'pid='+pid+',' in line and len(line.split())>=5}
    return all(str(port) in owned for port in user_ports(c))

def gost_ready(c,pid=None):
    unit=names(7,'entry')[2]
    if pid is None:
        pid=sp.check_output(['systemctl','show',unit,'-p','MainPID','--value'],text=True).strip()
    if not pid or pid=='0':
        return 0
    expected={f'127.0.0.1:{p}' for p in c['gost_ports']}
    sockets=sp.check_output(['ss','-Hlnpt'],text=True)
    owned={line.split()[3] for line in sockets.splitlines()
           if 'pid='+pid+',' in line and len(line.split())>=5}
    return len(expected & owned)

def check_entry(ir,ports,link):
    try:
        with socket.socket() as sock:
            sock.bind((ir,0))
    except OSError as exc:
        print(f'WARNING: {ir} is not locally bindable ({exc}). Check entry IP or NAT before confirming.')
    for role,port in [('user',p) for p in ports]+[('link',link)]:
        # Match Go TCP listeners on Linux. Never share a live listening port.
        try:
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                sock.bind(('0.0.0.0',port))
        except OSError as exc:
            detail=''
            if exc.errno==errno.EADDRINUSE and shutil.which('ss'):
                result=sp.run(['ss','-Hantp','sport = :'+str(port)],capture_output=True,text=True)
                rows=result.stdout.splitlines()
                listeners=[row for row in rows if row.startswith('LISTEN')]
                for row in (listeners or rows)[:5]:
                    print(row)
                if result.returncode==0 and not listeners:
                    detail=' No TCP listener detected. Retry after the local sockets close.'
            raise RuntimeError(f'Iran {role} TCP port {port}: {exc}.{detail} No SSH connection attempted.') from exc
        print(f'  Iran {role} TCP port {port} available',flush=True)

def install(n,entry_prompt=None):
    require_free(n,'entry')
    ir=str(ipaddress.IPv4Address(entry_prompt() if entry_prompt else input('Iran IPv4 > ').strip()))
    de=str(ipaddress.IPv4Address(input('Exit IPv4 > ').strip()))
    if ir==de:
        raise ValueError('Hosts must differ')
    ports=(parse_ports(input('User TCP port(s) [e.g. 41680,42760] > '))
           if n in (4,7) else [get_port('User TCP port')])
    p=ports[0]
    link=get_port(f'Link TCP port [{45171 if n==4 else 7001 if n==7 else 7000}]',
                  45171 if n==4 else 7001 if n==7 else 7000)
    if link in ports:
        raise ValueError(f'User and link ports are both {link}. Choose another link port.')
    print('[1/6] Checking Iran IPv4 and local ports...',flush=True)
    bind={'ir':ir,'de':de}
    if hasattr(entry_prompt,'resolve'):entry_prompt.resolve(bind)
    check_entry(bind.get('local_ir',ir),ports,link)
    raw=input('Exit SSH port [22] > ').strip() or '22'
    if not raw.isdecimal() or not 1<=int(raw)<=65535:
        raise ValueError('Exit SSH port must be 1-65535.')
    ssh=int(raw)
    c=dict(number=n,port=p,link=link,ir=ir,de=de,ssh=ssh,pair=secrets.token_hex(16))
    name=RELEASES[n][2]
    if n in (4,7):
        c['ports']=ports
    if n==7:
        c['gost_ports']=gost_ports(ports,link)
        print('GOST: 64 reverse TLS links, round robin. Keep loopback ports private.')
    cache=ARCHIVES/name
    for i,port in enumerate(ports):
        info=f" ({len(c['gost_ports'][i::len(ports)])} links)" if n==7 else ''
        print(f'{LABELS[n]}: public {ir}:{port} -> exit {de} loopback:{port}. Link TCP {link}.'+info)
    print('Restrict the link port to the exit IP at the firewall. Verify SSH host keys.')
    print('Using local offline archive.' if cache.exists() else 'Trusted exit will download and verify '+name+' from GitHub.')
    if input('Type INSTALL to proceed > ').strip()!='INSTALL':
        print('CANCELLED: INSTALL was not entered. No changes.')
        return
    print('[2/6] Checking SSH and exit loopback TCP port...',flush=True)
    call(c,'check')
    print('[3/6] Verifying local archive...' if cache.exists() else '[3/6] Downloading and verifying release on exit...',flush=True)
    if cache.exists():
        data=cache.read_bytes()
        if sha(data)+'  '+name not in (ARCHIVES/'SHA256SUMS').read_text().splitlines():
            raise ValueError('Cached archive checksum mismatch')
    else:
        data=call(c,'download')
    server,client=binaries(n,data)
    print('[4/6] Configuring entry service...',flush=True)
    files,args=deploy(n,'entry',c,server)
    try:
        print('[5/6] Configuring exit service over SSH...',flush=True)
        call(c,'install',binary=base64.b64encode(client).decode(),files=files,args=args)
    except BaseException:
        print('Exit setup interrupted. Check both hosts with Status before retrying.')
        raise
    if n==7:
        print('[6/6] Waiting for all GOST reverse binds...',flush=True)
        for _ in range(60):
            ready=gost_ready(c)
            if ready==GOST_LINKS and listener(c):
                print('SUCCESS: All user ports and 64/64 GOST reverse binds ready. Test Xray now.')
                return True
            time.sleep(1)
        raise RuntimeError(f'GOST not ready ({ready}/64 binds). Check Status and Logs on both hosts.')
    if n==4:
        return molehill_ready(c)
    print('[6/6] Waiting for entry listener...',flush=True)
    for _ in range(25):
        if listener(c):
            print('SUCCESS: Entry engine owns all requested user ports. Test the actual Xray profile now.')
            return True
        time.sleep(1)
    raise RuntimeError('User listener not confirmed. Inspect logs on both hosts and link firewall.')

def menu(n,entry_prompt=None):
    os.umask(0o077)
    while True:
        d,path,u=names(n,'entry')
        print('\n'+LABELS[n]+(' Multi-Port' if n==4 else '')+' | Reverse TCP | Run on Iran')
        print('1 Install pair   2 Status   3 Restart   4 Stop   5 Start   6 Logs   7 Remove pair   0 Back')
        choice=input('Choice > ').strip()
        if choice=='0':
            return
        if choice=='1':
            try:
                if install(n,entry_prompt):
                    return True
            except (EOFError,KeyboardInterrupt):
                raise
            except (sp.CalledProcessError,sp.TimeoutExpired) as exc:
                # The SSH command contains embedded Python. Never dump argv.
                print('FAILED:', 'command timed out' if isinstance(exc,sp.TimeoutExpired)
                      else f'command exited with code {exc.returncode}. See details above.')
            except Exception as exc:
                print('FAILED:',exc)
            input('Press Enter to return to this tunnel menu > ')
            continue
        op={'2':'status','3':'restart','4':'stop','5':'start','6':'logs','7':'remove'}.get(choice)
        if not op:
            continue
        if not (d/'pair.json').is_file():
            print('No v4 pair installed for this engine.')
            continue
        c=json.loads((d/'pair.json').read_text())
        if c['number']!=n:
            raise ValueError('Inconsistent local pair')
        print(c['ir'],'->',c['de'],'user',','.join(map(str,user_ports(c))),'link',c['link'])
        if op=='remove' and input('Type REMOVE to delete Iran first (exit optional) > ')!='REMOVE':
            continue
        if op=='remove':
            remove_pair(n,c)
            return
        if op=='stop':
            call(c,op)
            service(n,'entry',c,op)
        else:
            print('Entry:',flush=True)
            service(n,'entry',c,op)
            if op=='status':
                print('All user ports owned by entry:',listener(c))
                if n==7:
                    if 'gost_ports' in c:
                        print(f"GOST loopback binds ready: {gost_ready(c)}/{len(c['gost_ports'])}")
                    else:
                        print('Legacy single-link GOST pair')
            print('Exit:',flush=True)
            call(c,op)
