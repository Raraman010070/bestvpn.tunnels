#!/usr/bin/python3 -I
# BestVPN Exit Manager
import os,sys,subprocess as sp,ipaddress,json,re,hashlib,tempfile,shutil,fcntl
from pathlib import Path
from dataclasses import dataclass

ROOT=Path('/')
def path(name): return ROOT/name.lstrip('/')
def unit(n): return path('/etc/systemd/system/'+n+'.service')
def require(test,why):
    if not test: raise RuntimeError(why)
def safe(f):
    for p in (f,*f.parents):
        if p==ROOT: break
        require(not p.is_symlink(),'Unexpected symlink '+str(p))
        if p.exists():
            st=p.stat()
            require(st.st_uid==os.geteuid() and not st.st_mode & 0o022,'Unsafe ownership or mode '+str(p))
def read(p):
    safe(p)
    require(p.is_file() and p.stat().st_size<2097152,'Missing or invalid '+str(p))
    return p.read_text()
def port(x):
    v=int(x)
    require(0<v<65536,'Bad port')
    return v
def ip(x):return str(ipaddress.IPv4Address(x))
def run(*a,check=True):
    return sp.run(a,check=check,capture_output=True,text=True,timeout=100)
def ctl(*a,**kw):return run('systemctl',*a,**kw)
def units(n):return [n+'.service']
@dataclass
class Item:
    name:str
    base:Path
    peer:str
    ports:tuple
    link:int
    count:int
    filt:str
    sig:str
    missing:bool
    @property
    def services(self):
        return [self.name+'@'+str(i+1)+'.service' for i in range(self.count)] if self.filt else units(self.name)
    @property
    def file(self):return unit(self.name+('@' if self.filt else ''))

REVERSE=['molehill','frp','chisel','gost']
VPN={'bvpn-sstp':'bvpn-sstp-filter','bvpn-tap':'bvpn-link-filter','bvpn-tun':'bvpn-tun-filter'}
def specs():
    yield 'bvpn-steady','pair.json'
    yield 'bvpn-xhttp','pair.json'
    yield 'bvpn-nps','pair.json'
    yield 'bvpn-orbien','pair.json'
    yield 'bvpn-realm','pair.json'
    yield 'atlax-multi','config.json'
    yield 'tcp-pilot','settings.json'
    yield 'bestvpn-fou','pair.json'
    for k in REVERSE:yield 'bestvpn-'+k+'-exit','pair.json'
    for k in VPN:yield k,'pair.json'
    names={f.name for f in path('/opt').glob('tw-trial-*')}
    names.update(f.stem for f in path('/etc/systemd/system').glob('tw-trial-*.service'))
    for n in sorted(names):
        if re.fullmatch('tw-trial-[0-9]{1,5}',n):yield n,'private/owner'

def identify(n,record):
    tw=n.startswith('tw-trial-')
    base=path(('/opt/' if tw else '/etc/')+n)
    filt=VPN.get(n,'')
    f=unit(n+('@' if filt else ''))
    if not (base.exists() or f.exists() or (filt and unit(filt).exists())):return
    raw=read(base/record)
    text=read(f) if f.exists() else ''
    safe(f)
    count=1
    extra=''
    if tw:
        marker,role,ir,de,p,link=raw.split()
        require(marker=='tlswrapper-trial-v1' and role=='exit' and n=='tw-trial-'+p,'Not a TLSWrapper exit')
        c=dict(ir=ir,de=de,ports=[p],link=link)
        token='ExecStart=/opt/'+n+'/tlswrapper '
    else:
        c=json.loads(raw)
        if n=='atlax-multi':
            require(c['role']=='agent','Not an Atlax exit')
            c.update(ir=c['iran'],de=c['germany'])
            token='ExecStart=/usr/local/lib/atlax-multi/atlax-multi '
        elif n=='tcp-pilot':
            require(c['role']=='exit' and read(base/'owner').strip()=='tcp-pilot-v2','Not a Pilot exit')
            token='/etc/tcp-pilot/relay.py'
        elif n=='bestvpn-fou':
            require(c['side']=='exit','Not a FOU exit')
            token='/etc/bestvpn-fou/fou.py up'
        elif n=='bvpn-realm':
            require(c['side']=='exit' and re.fullmatch('[a-f0-9]{32}',c['id']),'Not a managed Realm exit')
            extra=read(unit('bvpn-realm-filter'))
            require('--comment bvpn-realm -j DROP' in extra and ' ! -s '+ip(c['ir'])+' ' in extra and
                    ' -d '+ip(c['de'])+' ' in extra and 'ExecStop=/usr/sbin/iptables' in extra,'Exit filter mismatch')
            token='ExecStart=/etc/bvpn-realm/realm -c '
        elif n=='bvpn-steady':
            require(c['side']=='exit' and re.fullmatch('[a-f0-9]{32}',c['id']),'Not a managed Steady exit')
            extra=read(unit('bvpn-steady-filter'))
            require('--comment bvpn-steady -j DROP' in extra and ' ! -s '+ip(c['ir'])+' ' in extra and
                    ' -d '+ip(c['de'])+' ' in extra and 'ExecStop=/usr/sbin/iptables' in extra,'Exit filter mismatch')
            token='ExecStart=/etc/bvpn-steady/runtime/usr/sbin/haproxy -db '
        elif n=='bvpn-xhttp':
            require(c['side']=='exit' and re.fullmatch('[a-f0-9]{32}',c['id']),'Not a managed XHTTP exit')
            extra=read(unit('bvpn-xhttp-filter'))
            require('--comment bvpn-xhttp -j DROP' in extra and ' ! -s '+ip(c['ir'])+' ' in extra and
                    ' -d '+ip(c['de'])+' ' in extra and 'ExecStop=/usr/sbin/iptables' in extra,'Exit filter mismatch')
            token='ExecStart=/usr/bin/python3 -I /etc/bvpn-xhttp/worker.py'
        elif n=='bvpn-orbien':
            require(c['side']=='exit' and re.fullmatch('[a-f0-9]{32}',c['id']),'Not an Orbien exit')
            token='ExecStart=/etc/bvpn-orbien/client -c '
        elif n=='bvpn-nps':
            require(c['side']=='exit' and re.fullmatch('[a-f0-9]{32}',c['id']),'Not an NPS exit')
            token='ExecStart=/etc/bvpn-nps/npc -config=/etc/bvpn-nps/conf/npc.conf'
        elif filt:
            if n=='bvpn-sstp':
                require(c['server'] is True,'Not an SSTP exit')
                c=c['pair']
                token='/opt/bvpn-sstp/sbin/accel-pppd -c /etc/bvpn-sstp/'
            else:
                require(c['number']==(12 if n=='bvpn-tun' else 9),'Wrong OpenVPN type')
                token='/etc/'+n+'/runtime/usr/sbin/openvpn '
            count=c.get('links',8)
            require(count==8 or (count==16 and n=='bvpn-tun'),'Invalid link count')
            require(not (base/'haproxy.cfg').exists(),'Entry config detected')
            extra=read(unit(filt))
            require('--comment '+n in extra and ' ! -s '+ip(c['ir'])+' ' in extra and
                    ' -d '+ip(c['de'])+' ' in extra and 'ExecStop=/usr/sbin/iptables' in extra,'Exit filter mismatch')
        else:
            require(n=='bestvpn-'+REVERSE[c['number']-4]+'-exit' and 4<=c['number']<=7,'Incorrect reverse ID')
            token='ExecStart=/etc/'+n+'/engine '
            require(not text or text.startswith('# Managed by bestvpn.tunnels v4'),'Foreign service')
    require(not f.exists() or token in text,'Unit mismatch')
    ip(c['de'])
    ports=tuple(port(p) for p in c.get('ports',[c.get('port')]))
    require(ports,'Missing ports')
    return Item(n,base,ip(c['ir']),ports,port(c['link']),count,filt,
                hashlib.sha256((raw+text+extra).encode()).hexdigest(),not f.exists())

def scan():
    items=[];warnings=[]
    for n,r in specs():
        try:
            obj=identify(n,r)
            if obj:items.append(obj)
        except Exception as e:warnings.append(n+' | skipped: '+str(e))
    return items,warnings

def status(x):
    if x.missing:return 'PARTIAL / missing unit'
    active=ctl('show','-p','ActiveState','--value',*x.services,check=False)
    if active.returncode:return 'UNKNOWN'
    a=active.stdout.split().count('active')
    if not a:return 'FAILED' if 'failed' in active.stdout else 'INACTIVE'
    if x.name=='bestvpn-fou':
        return 'ACTIVE / interface '+('present' if path('/sys/class/net/bvpfou0').exists() else 'missing')
    pidout=ctl('show','-p','MainPID','--value',*x.services,check=False).stdout
    pids={v for v in pidout.split() if v.isdigit() and int(v)}
    sockets=run('ss','-Hntp','state','established',check=False)
    if sockets.returncode:return 'ACTIVE / sockets unknown'
    hits=0
    for line in sockets.stdout.splitlines():
        if not pids.intersection(re.findall(r'pid=(\d+),',line)):continue
        if re.search(r'(?<![0-9.])'+re.escape(x.peer)+r'\]?:\d+\s',line):hits+=1
    return f'ACTIVE {a}/{x.count} | peer TCP sockets {hits}' if hits else f'ACTIVE {a}/{x.count} | no matching peer socket'

def current(x):
    require(x in scan()[0],'Installation changed. Rescan.')
def remove(x):
    current(x)
    n=x.name
    dirs=[x.base]
    files=[x.file]
    if n=='atlax-multi':
        dirs.append(path('/usr/local/lib/atlax-multi'))
        cli=path('/usr/local/bin/atlax-multi')
        if cli.exists() and 'systemctl' in read(cli) and 'atlax-multi' in read(cli):files.append(cli)
    if n=='bvpn-sstp':dirs.append(path('/opt/bvpn-sstp'))
    if n=='tcp-pilot':
        drop=path('/etc/systemd/system/tcp-pilot.service.d/55-pilot-workers.conf')
        if drop.exists() and '/etc/tcp-pilot/pilot-workers.py' in read(drop):files.append(drop)
    flt=n+'-filter' if n in ('bvpn-realm','bvpn-steady','bvpn-xhttp') else x.filt
    if flt:files.append(unit(flt))
    for f in files+dirs:
        safe(f)
        require(not f.is_mount(),'Refusing mount point '+str(f))
    wants=path('/etc/systemd/system/multi-user.target.wants')
    for d in dirs:
        if d.exists():
            require(d.is_dir(),'Unexpected file '+str(d))
            for parent,folders,_ in os.walk(d):
                for folder in folders:
                    child=Path(parent)/folder
                    require(child.is_symlink() or not child.is_mount(),'Nested mount '+str(child))
    if not x.missing:
        ctl('disable','--now',*x.services)
    for u in x.services:
        state=ctl('show','-p','ActiveState','--value',u,check=False)
        require(state.stdout.strip() in ('inactive','failed'),'Check service '+u)
    if n=='bvpn-orbien':
        b=path('/etc/sysctl.d/99-bvpn-orbien.conf')
        if b.is_symlink() and b.readlink()==Path('/etc/bvpn-orbien/bbr.conf'):b.unlink()
    if n=='bvpn-nps':
        b=path('/etc/sysctl.d/99-bvpn-nps.conf')
        if b.is_symlink() and b.readlink()==Path('/etc/bvpn-nps/bbr.conf'):b.unlink()
    if flt:
        ctl('stop',flt+'.service')
        require(ctl('show','-p','ActiveState','--value',flt+'.service').stdout.strip()=='inactive','Filter cleanup failed. Files retained.')

        if '[Install]' in read(unit(flt)):ctl('disable',flt+'.service')
        bbr=path('/etc/sysctl.d/99-'+n+'.conf')
        if bbr.is_symlink() and bbr.readlink()==Path('/etc')/n/'bbr.conf':
            bbr.unlink()
    if n=='bestvpn-fou' and path('/run/bestvpn-fou.json').exists():
        require('/etc/bestvpn-fou/fou.py down' in read(x.file),'FOU cleanup unavailable')
        run('/usr/bin/python3','-I',str(x.base/'fou.py'),'down')
    for u in x.services:
        w=wants/u
        if w.is_symlink() and w.resolve()==x.file:w.unlink()
    for f in files:f.unlink(missing_ok=True)
    ctl('daemon-reload')
    for d in reversed(dirs):
        if d.exists():shutil.rmtree(d)
    require(not x.file.exists() and not x.base.exists(),'Check remaining files')
    print(n,'removed locally.')

def action(x,op):
    current(x)
    if op=='remove':return remove(x)
    require(not x.missing,'Missing unit')
    if op=='status':
        print(status(x))
        print(ctl('show','-p','Id,ActiveState,SubState,NRestarts,MainPID',*x.services,check=False).stdout)
    elif op=='logs':
        print('Press Ctrl+C to return. Logs may contain client IP addresses.',flush=True)
        try:sp.run(['journalctl','--no-pager','-n','40','-f']+sum((['-u',u] for u in x.services),[]))
        except KeyboardInterrupt:pass
    elif op in ('start','stop','restart'):
        ctl(op,*x.services)
        print(x.name,op,status(x))

def menu():
    while True:
        items,warnings=scan()
        print('\nBestVPN Exit Manager 1.5 | Telegram ID : https://t.me/raman_cv')
        print('Local exit only | Service state and TCP sockets are not an end-to-end test.')
        print(run('ip','-br','-4','addr','show','scope','global',check=False).stdout.strip())
        for i,x in enumerate(items,1):
            label='NPS Enhanced (China)' if x.name=='bvpn-nps' else 'Orbien (China)' if x.name=='bvpn-orbien' else x.name
            if label.endswith('(China)') and sys.stdout.isatty() and 'NO_COLOR' not in os.environ:label='\033[1;38;5;208m'+label+'\033[0m'
            print(f'{i}. {label} | {status(x)}\n   Iran {x.peer} | Link {x.link} | Users',','.join(map(str,x.ports)))
        if not items:print('No verified exit installations.')
        for w in warnings:print(''.join(c if c.isprintable() else '?' for c in w))
        print('R Restart all   D Remove all verified   S Scan   M Resources   0 Exit')
        k=input('Choice > ').strip().upper()
        if k=='0':return
        if k=='M':
            for args in [('uptime',),('free','-h'),('df','-h','/'),('ss','-s')]:
                sp.run(args)
            continue
        if not items:continue
        if k in ('R','D'):
            word='REMOVE ALL' if k=='D' else 'RESTART ALL'
            if input('Type '+word+' > ').strip()!=word:continue
            targets=items
            op='remove' if k=='D' else 'restart'
        elif k.isdecimal() and 1<=int(k)<=len(items):
            x=items[int(k)-1]
            print(x.name,' | 1 Status  2 Restart  3 Stop  4 Start  5 Live logs (Ctrl+C)  6 Remove  0 Back')
            op={'1':'status','2':'restart','3':'stop','4':'start','5':'logs','6':'remove'}.get(input('Choice > ').strip())
            if not op:continue
            if op=='remove' and input('Type REMOVE to delete '+x.name+' locally > ').strip()!='REMOVE':continue
            targets=[x]
        else:continue
        if op=='remove':print('Local deletion only. Iran settings stay unchanged.')
        for x in targets:
            try:action(x,op)
            except Exception as e:print('FAILED',x.name,str(e),getattr(e,'stderr','') or '')

def install(data):
    dest=path('/usr/local/bin/bestvpn.exit')
    dest.parent.mkdir(parents=True,exist_ok=True)
    safe(dest)
    if dest.exists():require(read(dest).startswith('#!/usr/bin/python3 -I\n# BestVPN Exit Manager\n'),'Unrelated command exists')
    with tempfile.NamedTemporaryFile(dir=dest.parent,delete=False) as t:
        t.write(data)
    tmp=Path(t.name)
    try:
        tmp.chmod(0o700)
        os.replace(tmp,dest)
    finally:tmp.unlink(missing_ok=True)
    print('Installed bestvpn.exit')

if __name__=='__main__':
    os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
    os.umask(0o077)
    if os.geteuid()!=0:sys.exit('Run as root')
    if globals().get('PAYLOAD') is not None:install(PAYLOAD)
    else:
        try:
            with open('/run/bestvpn-exit.lock','a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                menu()
        except (KeyboardInterrupt,EOFError):print()
        except BlockingIOError:sys.exit('Another manager is running')
