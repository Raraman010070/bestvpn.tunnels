#!/usr/bin/env python3
"""TCP Pilot | One client-first TCP service over dedicated TLS 1.3 connections.

Install on the entry server. Supply the two IPv4 addresses and the Xray
port as flags or let the installer ask. The exit server is configured over SSH.
Use --enable for startup after reboot. Use --tester to limit client access.
Only the link between servers is protected by this relay.
"""
import argparse
import asyncio as a
import collections
import ipaddress
import json
import math
import os
from pathlib import Path
import random
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess as sp
import sys
import time

NAME = 'tcp-pilot'
BASE = Path('/etc') / NAME
UNIT = Path('/etc/systemd/system') / (NAME + '.service')
RUN = Path('/run') / NAME
MARK = 'tcp-pilot-v1'
DNS = 'relay.tcp-pilot.internal'
CHUNK, MAX_ACTIVE = 32768, 160
clock = time.monotonic
wait = a.wait_for

def log(msg):
    print(msg, flush=True)

def tls_context(server, folder):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_cert_chain(folder / 'self.pem', folder / 'self.key')
    ctx.load_verify_locations(cafile=str(folder / 'peer.pem'))
    if server:
        ctx.num_tickets = 0
    return ctx

def tune(w, link=False):
    sock = w.get_extra_info('socket')
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    for k, v in ((socket.TCP_KEEPIDLE, 30), (socket.TCP_KEEPINTVL, 10),
                 (socket.TCP_KEEPCNT, 4)):
        sock.setsockopt(socket.IPPROTO_TCP, k, v)
    if link:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b'bbr')
        except OSError:
            pass  # The host may not permit this algorithm. Report the actual one.
    return sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 32).split(b'\0')[0].decode('ascii')

async def drop(w):
    if w is None:
        return
    try:
        w.close()
        await wait(w.wait_closed(), 2)
    except (TimeoutError, a.TimeoutError, OSError, RuntimeError):
        w.transport.abort()

async def relay(plain, tls, stats, durations=None, started=None):
    """Bounded length framing provides directional EOF inside a TLS stream.
    No logical-channel multiplexing. Never re-send user bytes on another link.
    """
    pr, pw = plain
    tr, tw = tls
    last = clock()
    first = True
    half = False
    async def send():
        nonlocal last, half
        while True:
            buf = await pr.read(CHUNK)
            tw.write(struct.pack('!H', len(buf)) + buf)
            await tw.drain()
            last = clock()
            stats['to_tls'] += len(buf)
            if not buf:
                half = True
                return
    async def recv():
        nonlocal last, first, half
        while True:
            n, = struct.unpack('!H', await tr.readexactly(2))
            if n > CHUNK:
                raise ValueError('frame size')
            if not n:
                pw.write_eof()
                half = True
                return
            data = await tr.readexactly(n)
            if first and durations is not None:
                durations.append(round(1000 * (clock() - started)))
            first = False
            pw.write(data)
            await pw.drain()
            last = clock()
            stats['from_tls'] += n
    tasks = {a.create_task(send()), a.create_task(recv())}
    try:
        pending = tasks
        while pending:
            done, pending = await a.wait(pending, timeout=10, return_when=a.FIRST_COMPLETED)
            for t in done:
                t.result()
            if pending and clock() - last > (60 if half else 900):
                raise TimeoutError('idle')
    finally:
        if first and durations is not None:
            stats['no_return_data'] += 1
        for t in tasks:
            t.cancel()
        await a.gather(*tasks, return_exceptions=True)

class Pilot:
    def __init__(self, cfg, creds, status=None):
        self.cfg, self.status = cfg, status
        self.server = cfg['role'] == 'exit'
        self.ctx = tls_context(self.server, creds)
        self.peer = ssl.PEM_cert_to_DER_cert((creds / 'peer.pem').read_text())
        self.pool = {}
        self.jobs = set()
        self.stats = collections.Counter()
        self.samples = collections.deque(maxlen=200)
        self.active = 0
        self.cc, self.far_cc = '-', '-'
        self.errtime = {}
        self.since = clock()
        self.dial_slots = a.Semaphore(16)

    def error(self, stage, exc):
        self.stats[stage] += 1
        if clock() - self.errtime.get(stage, -999) > 15:
            self.errtime[stage] = clock()
            log(f'{stage} {type(exc).__name__}')

    def check_peer(self, w):
        if w.get_extra_info('ssl_object').getpeercert(binary_form=True) != self.peer:
            raise ssl.SSLError('unexpected certificate pin')
        self.cc = tune(w, True)

    async def connect(self):
        r, w = await a.open_connection(self.cfg['de'], self.cfg['link'],
                                       ssl=self.ctx, server_hostname=DNS, ssl_handshake_timeout=5)
        try:
            self.check_peer(w)
            greeting = await r.readexactly(17)
            if greeting[:1] != b'R':
                raise ValueError('missing peer greeting')
            self.far_cc = greeting[1:].rstrip(b'\0').decode('ascii')
            self.stats['connected'] += 1
            return r, w
        except BaseException:
            w.transport.abort()
            raise

    async def dial(self):
        async with self.dial_slots:
            return await wait(self.connect(), 9)

    async def reserve(self):
        delay = 1
        await a.sleep(random.uniform(0, .3))
        while True:
            w = None
            event = a.Event()
            try:
                r, w = await self.dial()
                born = clock()
                while clock() - born < 240:
                    self.pool[w] = (r, clock(), event)
                    try:
                        await wait(event.wait(), random.uniform(6, 9))
                    except a.TimeoutError:
                        pass
                    if event.is_set():
                        delay = 1
                        break
                    self.pool.pop(w, None)
                    w.write(b'P')
                    await w.drain()
                    if await wait(r.readexactly(1), 4) != b'P':
                        raise ConnectionError('heartbeat')
                    delay = 1
            except Exception as exc:
                self.error('reserve_errors', exc)
            finally:
                self.pool.pop(w, None)
                if not event.is_set():
                    await drop(w)
            if not event.is_set():
                await a.sleep(random.uniform(.5, 1) * delay)
                delay = min(delay * 2, 20)

    async def take(self):
        while self.pool:
            w = next(iter(self.pool))
            r, checked, event = self.pool.pop(w)
            event.set()
            if w.is_closing() or r.at_eof() or r.exception() or clock() - checked > 11:
                self.stats['expired'] += 1
                w.transport.abort()
                continue
            self.stats['warm'] += 1
            return r, w
        self.stats['cold'] += 1
        return await wait(self.dial(), 11)

    async def entry_conn(self, r, w):
        if self.cfg['tester'] and w.get_extra_info('peername')[0] != self.cfg['tester']:
            self.stats['acl_denied'] += 1
            return
        tune(w)
        try:
            first = await wait(r.read(CHUNK), 10)
        except a.TimeoutError:
            return
        if not first:
            return
        t0 = clock()
        tr, tw = await self.take()
        try:
            # First bytes go with the open command. No extra round trip for READY.
            tw.write(b'O' + struct.pack('!H', len(first)) + first)
            await tw.drain()
            self.stats['to_tls'] += len(first)
            if await wait(tr.readexactly(1), 8) != b'Y':
                raise ConnectionError('exit cannot reach the local Xray inbound')
            self.stats['opened'] += 1
            await relay((r, w), (tr, tw), self.stats, self.samples, t0)
        finally:
            await drop(tw)

    async def exit_conn(self, r, w):
        if w.get_extra_info('peername')[0] != self.cfg['ir']:
            self.stats['acl_denied'] += 1
            return
        self.check_peer(w)
        w.write(b'R' + self.cc.encode('ascii')[:16].ljust(16, b'\0'))
        await w.drain()
        while True:
            cmd = await wait(r.read(1), 35)
            if not cmd:
                return
            if cmd == b'P':
                w.write(b'P')
                await w.drain()
                continue
            if cmd not in (b'O', b'T'):
                return
            break
        try:
            pr, pw = await wait(a.open_connection('127.0.0.1', self.cfg['backend']), 3)
        except OSError as exc:
            self.error('backend_errors', exc)
            w.write(b'N')
            await w.drain()
            return
        try:
            tune(pw)
            w.write(b'Y')
            await w.drain()
            if cmd == b'O':
                self.stats['opened'] += 1
                await relay((pr, pw), (r, w), self.stats)
        finally:
            await drop(pw)

    async def accept(self, r, w):
        if self.active >= MAX_ACTIVE + (32 if self.server else 0):
            self.stats['busy'] += 1
            w.transport.abort()
            return
        task = a.current_task()
        self.jobs.add(task)
        self.active += 1
        try:
            await (self.exit_conn if self.server else self.entry_conn)(r, w)
        except Exception as exc:
            self.error('session_errors', exc)
        finally:
            self.active -= 1
            self.jobs.discard(task)
            await drop(w)

    def snapshot(self):
        times = sorted(self.samples)
        def pct(q):
            return times[math.ceil(q * len(times)) - 1] if times else None
        return dict(role=self.cfg['role'], uptime_s=int(clock()-self.since),
                    ready=len(self.pool), open_sockets=self.active, local_link_cc=self.cc,
                    peer_link_cc=self.far_cc, reply_samples=len(times),
                    first_reply_p50_ms=pct(.5), first_reply_p95_ms=pct(.95), **self.stats)

    async def report(self):
        while True:
            if self.status:
                tmp = self.status.with_suffix('.tmp')
                tmp.write_text(json.dumps(self.snapshot(), indent=2) + '\n')
                tmp.replace(self.status)
            await a.sleep(3)

    async def start(self):
        kw = dict(ssl=self.ctx, ssl_handshake_timeout=5) if self.server else {}
        port = self.cfg['link' if self.server else 'entry']
        self.listener = await a.start_server(self.accept, '0.0.0.0', port, backlog=256, **kw)
        self.workers = [a.create_task(self.report())]
        if not self.server:
            self.workers += [a.create_task(self.reserve()) for _ in range(self.cfg['pool'])]
        log(f"{self.cfg['role']} ready on TCP {port}")

    async def stop(self):
        self.listener.close()
        jobs = self.workers + list(self.jobs)
        for t in jobs:
            t.cancel()
        await a.gather(*jobs, return_exceptions=True)
        await self.listener.wait_closed()

async def run():
    creds = Path(os.environ['CREDENTIALS_DIRECTORY'])
    cfg = json.loads((creds / "settings.json").read_text())
    relay_service = Pilot(cfg, creds, RUN / 'stats.json')
    stop = a.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        a.get_running_loop().add_signal_handler(sig, stop.set)
    await relay_service.start()
    await stop.wait()
    await relay_service.stop()

async def probe(cfg, creds):
    pilot = Pilot(cfg, creds)
    r, w = await pilot.dial()
    try:
        w.write(b'T')
        await w.drain()
        if await wait(r.readexactly(1), 5) != b'Y':
            raise ConnectionError('Local Xray port refused the TCP check')
        log(f'mTLS and backend TCP OK. Link CC entry={pilot.cc} exit={pilot.far_cc}')
    finally:
        await drop(w)

# Management. The remote half runs once over the operator's SSH session.
def service_text():
    return f"""# {MARK}
[Unit]
Description=Isolated TCP pilot for one Xray inbound
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=8

[Service]
Type=simple
DynamicUser=yes
LoadCredential=self.key:{BASE}/self.key
LoadCredential=self.pem:{BASE}/self.pem
LoadCredential=peer.pem:{BASE}/peer.pem
LoadCredential=settings.json:{BASE}/settings.json
LoadCredential=relay.py:{BASE}/relay.py
ExecStart=/usr/bin/python3 -I -B -u %d/relay.py run
Restart=on-failure
RestartSec=4
TimeoutStopSec=10
RuntimeDirectory={NAME}
RuntimeDirectoryMode=0700
UMask=0077
LimitNOFILE=4096
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_UNIX
RestrictSUIDSGID=yes
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
"""

def say(line):
    print(line, file=sys.stderr, flush=True)

def ctl(*args):
    sp.run(['systemctl', '--no-pager', *args], stdout=sys.stderr, check=True, timeout=30)

def cert(folder, server):
    cn = DNS if server else 'entry.tcp-pilot.internal'
    purpose = 'serverAuth' if server else 'clientAuth'
    sp.run(['openssl', 'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt',
            'ec_paramgen_curve:prime256v1', '-nodes', '-days', '365', '-sha256',
            '-subj', '/CN=' + cn, '-addext', 'subjectAltName=DNS:' + cn,
            '-addext', 'extendedKeyUsage=' + purpose,
            '-addext', 'keyUsage=critical,digitalSignature',
            '-addext', 'basicConstraints=critical,CA:FALSE',
            '-keyout', str(folder / 'self.key'), '-out', str(folder / 'self.pem')],
            check=True, stdout=sp.DEVNULL, stderr=sp.PIPE, timeout=15)
    (folder / 'self.key').chmod(0o600)
    return (folder / 'self.pem').read_text()

def trust(folder, pem):
    if len(pem) > 4096 or pem.count('BEGIN') != 1:
        raise ValueError('invalid peer certificate')
    der = ssl.PEM_cert_to_DER_cert(pem)
    (folder / 'peer.pem').write_text(ssl.DER_cert_to_PEM_cert(der))

def check_host(address):
    if os.geteuid() != 0:
        raise RuntimeError('Run as root')
    if sys.version_info < (3, 10) or not ssl.HAS_TLSv1_3:
        raise RuntimeError('Need Python 3.10+ and TLS 1.3')
    if not Path('/run/systemd/system').is_dir():
        raise RuntimeError('Need a systemd host')
    data = json.loads(sp.check_output(['ip','-j','-4','addr','show']))
    if not any(item.get('local') == address for i in data for item in i.get('addr_info', [])):
        raise RuntimeError(f'This command belongs on {address}, which is not a local IPv4 address')

def preflight(cfg):
    remote = cfg['role'] == 'exit'
    check_host(cfg['de'] if remote else cfg['ir'])
    if any(p.exists() or p.is_symlink() for p in (UNIT, BASE)):
        raise RuntimeError('Existing tcp-pilot files found. Use status or remove before reinstalling.')
    for tool in ('openssl','systemctl','ss' if remote else 'ssh'):
        if not shutil.which(tool):
            raise RuntimeError(f'Missing command: {tool}')
    if sp.run(['systemctl','cat',NAME], stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0:
        raise RuntimeError('A service with this name exists, refusing to replace it')
    if remote:
        p = cfg['backend']
        listeners = sp.check_output(['ss','-H','-ltnp',f'sport = :{p}'], text=True)
        if 'xray' not in listeners.lower():
            raise RuntimeError(f'No Xray TCP listener on {p}. Verify the Sanaei inbound. No port changed.')
        with socket.create_connection(('127.0.0.1', p), timeout=3):
            pass
    with socket.socket() as test:
        test.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        test.bind(('0.0.0.0',cfg['link' if remote else 'entry']))
        test.listen(1)

def setup(cfg, source):
    BASE.mkdir(mode=0o700)
    try:
        (BASE / 'owner').write_text(MARK)
        (BASE / 'settings.json').write_text(json.dumps(cfg, indent=2))
        (BASE / 'relay.py').write_bytes(source)
        return cert(BASE, cfg['role']=='exit')
    except BaseException:
        shutil.rmtree(BASE)
        raise

def launch(cfg):
    tls_context(cfg['role']=='exit', BASE)
    with UNIT.open('x') as out:
        out.write(service_text())
    UNIT.chmod(0o644)
    ctl('daemon-reload')
    ctl('start', NAME)
    for _ in range(40):
        try:
            stats = json.loads((RUN / 'stats.json').read_text())
            if stats['role'] == cfg['role'] and (cfg['role']=='exit' or stats['ready'] > 0):
                break
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        time.sleep(.4)
    else:
        raise RuntimeError('Service not ready. Inspect journalctl -u tcp-pilot -n 10 --no-pager')
    if cfg['enable']:
        ctl('enable',NAME)
    return stats

def installed():
    if BASE.is_symlink() or UNIT.is_symlink():
        raise RuntimeError('Unexpected symlink in the pilot paths')
    if not BASE.exists() and not UNIT.exists():
        return None
    if (BASE / 'owner').read_text() != MARK:
        raise RuntimeError('Unrecognized pilot directory')
    return json.loads((BASE / 'settings.json').read_text())

def cleanup():
    if installed() is None:
        return
    if UNIT.exists():
        if UNIT.read_text() != service_text():
            raise RuntimeError('Pilot service file changed, leaving it untouched')
        ctl('disable','--now', NAME)
        UNIT.unlink()
        ctl('daemon-reload')
    shutil.rmtree(BASE)

def send_record(pipe, obj):
    pipe.write((json.dumps(obj, separators=(',',':')) + '\n').encode())
    pipe.flush()

def consume(pipe):
    line = pipe.readline(16384)
    if not line:
        raise ConnectionError('SSH channel closed before setup completed')
    return json.loads(line)

def receive_source(source):
    # The only data returned to the entry host is the public certificate.
    cfg = consume(sys.stdin.buffer)
    cfg['role'] = 'exit'
    if cfg['action']=='remove':
        check_host(cfg['de'])
        old = installed()
        if old is not None and (old['role'] != 'exit' or old['pair'] != cfg['pair']):
            raise RuntimeError('The remote installation belongs to a different pair')
        cleanup()
        send_record(sys.stdout.buffer, {'removed':True})
        return
    preflight(cfg)
    public = cfg.pop('public')
    pem = setup(cfg, source)
    try:
        trust(BASE, public)
        launch(cfg)
        send_record(sys.stdout.buffer, {'public': pem})
        if consume(sys.stdin.buffer).get('commit') != cfg['pair']:
            raise RuntimeError('No commit, rolling back')
    except BaseException:
        cleanup()
        raise
    send_record(sys.stdout.buffer, {'ok':True})

def remote(cfg, source):
    # ssh reads its password/key prompt from /dev/tty, never from this file.
    loader = ("import sys; s=sys.stdin.buffer.read(%d); "
              "exec(compile(s,'tcp-pilot.py','exec'),{'__name__':'__peer__','SOURCE':s})") % len(source)
    cmd = ['ssh','-T','-p',str(cfg['ssh_port']),'-o','ConnectTimeout=12',
           '-o','ServerAliveInterval=10','-o','ServerAliveCountMax=3',
           '-o','StrictHostKeyChecking=ask','-o','ForwardAgent=no',
           '-o','ClearAllForwardings=yes','root@'+cfg['de'],
           '/usr/bin/python3 -I -B -c ' + shlex.quote(loader)]
    proc = sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE)
    try:
        proc.stdin.write(source)
        send_record(proc.stdin, cfg)
        return proc
    except BaseException:
        finish(proc)
        raise

def finish(proc):
    try:
        proc.stdin.close()
    except OSError:
        pass
    try:
        code = proc.wait(timeout=45)
    except sp.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    finally:
        proc.stdout.close()
    return code

def install(cfg, source):
    preflight(cfg)
    cfg['pair'] = os.urandom(16).hex()
    public = setup(cfg, source)
    committed = False
    try:
        say(f"SSH to {cfg['de']}. Verify any new host fingerprint before accepting it.")
        proc = remote(dict(cfg, public=public), source)
        try:
            trust(BASE, consume(proc.stdout)['public'])
            try:
                a.run(probe(cfg, BASE))
            except Exception:
                say(f"Check TCP {cfg['link']} on {cfg['de']} from {cfg['ir']} and both clocks.")
                raise
            stats = launch(cfg)
            send_record(proc.stdin, {'commit':cfg['pair']})
            committed = True
            if not consume(proc.stdout).get('ok'):
                raise ConnectionError('No final acknowledgement. Run status.')
        finally:
            finish(proc)
    except BaseException:
        if not committed:
            cleanup()
        else:
            say('The final SSH response was interrupted. Check status and probe before proceeding.')
        raise
    log(f"READY  {cfg['ir']}:{cfg['entry']} -> {cfg['de']}:{cfg['link']} -> 127.0.0.1:{cfg['backend']}")
    log(f"Ready TLS sockets: {stats['ready']}. Use a copy of the account with the new entry port.")
    log("This verifies TCP / mTLS only. Test app playback on the phone.")

def number(value):
    p = int(value)
    if not 1 <= p <= 65535:
        raise ValueError('invalid port')
    return p

def ipv4(s):
    address = ipaddress.IPv4Address(s)
    if address.is_unspecified or address.is_multicast or address.is_reserved:
        raise ValueError('Expected a unicast IPv4 address')
    return str(address)

def install_options(args):
    """Keep the original flags. Ask for missing addresses and port on a terminal."""
    for key, title, convert in (
        ('ir', 'Entry IPv4 (this server)', ipv4),
        ('de', 'Exit IPv4 (Xray server)', ipv4),
        ('backend', 'Xray user TCP port on exit', number),
    ):
        if getattr(args, key) is not None:
            continue
        if not sys.stdin.isatty():
            raise ValueError(f'Provide --{key} for a non-interactive install')
        setattr(args, key, convert(input(title + ': ').strip()))
    if args.entry is None:
        args.entry = args.backend
    args.ssh_port = args.ssh_port or 22
    if args.ir == args.de:
        raise ValueError('Use distinct entry and exit IPv4 addresses')
    if min(args.entry, args.link) < 1024:
        raise ValueError('Entry and link ports must be in the range 1024-65535')
    if args.link in (args.backend, args.ssh_port):
        raise ValueError('Use a link port different from the Xray and exit SSH ports')
    return dict(vars(args), role='entry')

def main():
    if sys.argv[1:] == ['run']:
        a.run(run())
        return
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument('action', choices=['install','status','remove','remove-local','probe'])
    cli.add_argument('--ir', type=ipv4, help='Entry IPv4 address')
    cli.add_argument('--de', type=ipv4, help='Exit IPv4 address')
    cli.add_argument('--backend', type=number, help='Exit Xray TCP port')
    cli.add_argument('--entry', type=number, help='Entry TCP port (defaults to backend)')
    cli.add_argument('--link', type=number, default=24682, help='Inter-server TCP port (default 24682)')
    cli.add_argument('--ssh-port', type=number)
    cli.add_argument('--pool', type=int, default=8, choices=range(1,17))
    cli.add_argument('--tester', type=ipv4, help='Permit this phone source IPv4 only')
    cli.add_argument('--enable', action='store_true', help='Also start on future boots')
    args = cli.parse_args()
    os.umask(0o077)
    if os.geteuid() != 0:
        raise RuntimeError('Run as root')
    if args.action=='install':
        cfg = install_options(args)
        say(f"Entry {args.ir}:{args.entry} -> exit {args.de}:{args.link} -> 127.0.0.1:{args.backend}")
        say('Restrict the entry port with a firewall or --tester if needed.')
        install(cfg, Path(__file__).read_bytes())
        return
    cfg = installed()
    if not cfg:
        log('No pilot installation here.')
        return
    if args.action=='remove-local':
        cleanup()
        log('Removed this host only.')
    elif args.action=='status':
        sp.run(['systemctl','is-active',NAME])
        path = RUN / 'stats.json'
        if path.exists():
            log(path.read_text().strip())
        else:
            sp.run(['journalctl','-u',NAME,'-n','8','--no-pager'])
    elif cfg['role']!='entry':
        raise RuntimeError('Run on the entry host')
    elif args.action=='probe':
        a.run(probe(cfg, BASE))
    else:
        cfg.update(action='remove',ssh_port=args.ssh_port or cfg['ssh_port'])
        proc = remote(cfg, Path(__file__).read_bytes())
        try:
            if not consume(proc.stdout).get('removed'):
                raise RuntimeError('Remote removal failed')
        finally:
            finish(proc)
        cleanup()
        log('Removed both pilots. Other services unchanged.')

if __name__ in ('__main__','__peer__'):
    try:
        if __name__ == '__peer__':
            os.umask(0o077)
            receive_source(SOURCE)
        else:
            main()
    except Exception as e:
        say(f'ERROR {type(e).__name__} {e}')
        sys.exit(1)
