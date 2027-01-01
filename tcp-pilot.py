#!/usr/bin/env python3
"""TCP Pilot 2.3-beta | Multiplexed or dedicated mutually authenticated TLS links.

Run install on the entry host. Supply addresses and --ports or answer the
prompts. Use a list like 18001,18002,18003,20000-20004. Each user TCP
port has the same number on both hosts. There is no port translation.

Use list, add, remove-ports, status, probe, capacity, streams, upgrade or remove on the entry host.
Only the inter-server link has added TLS. See README.md for requirements.
"""

import argparse
import asyncio as a
import collections
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import random
import re
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess as sp
import sys
import tempfile
import time

NAME = 'tcp-pilot'
BASE = Path('/etc') / NAME
UNIT = Path('/etc/systemd/system') / (NAME + '.service')
RUN = Path('/run') / NAME
MARK = 'tcp-pilot-v2'
MAX_PORTS = 512
MAX_RECORD = 65536
CONTROL = 'control.sock'
DNS = 'relay.tcp-pilot.internal'
CHUNK = 32768
VERSION = '2.3-beta'
ORIGINAL_23 = '301fb426ea185e00260f0c65708c22636a4ed823b3ca6b341957d81e04004256'
ORIGINAL_22 = '86f17ff28777978d57b8054808254f9fa21938dc8de815d888b70cecce88af18'
ORIGINAL_21 = 'cf330458ba348f05ad334bfb8bc0d30d3985556ff7e5d3dfbfd6369bb28df4e5'
HELPER_HASH = '4a07317da56370e889d375d8f15c67c16814f2f527545ac66b1167262be42ba5'
DROP = UNIT.parent / 'tcp-pilot.service.d/55-pilot-workers.conf'
BIN = BASE / 'pilot-workers.py'
ORIGINAL_V2 = '9d255fa713899ea3ed1ad824c1c1bb9559877a2d0351fd08d7244f6d538c7209'
clock = time.monotonic
wait = a.wait_for

def log(msg):
    print(msg, flush=True)

def number(value):
    s = str(value).strip()
    if not s.isdecimal() or not 1 <= int(s) <= 65535:
        raise ValueError(f'Invalid TCP port: {s!r} (expected 1..65535)')
    return int(s)


def capacity(value):
    s = str(value).strip()
    if not s.isdecimal() or int(s) < 160:
        raise ValueError('Choose a total limit of at least 160')
    n = int(s)
    return n


def resources(with_total=False):
    """Use CPU affinity, host RAM and visible cgroup v2 ceilings."""
    cpu = len(os.sched_getaffinity(0))
    ram = next((int(line.split()[1]) // 1024 for line in Path('/proc/meminfo').read_text().splitlines()
                if line.startswith('MemAvailable:')), 0)
    total = next((int(l.split()[1])//1024 for l in Path('/proc/meminfo').read_text().splitlines()
                  if l.startswith('MemTotal:')),1024)
    root = Path('/sys/fs/cgroup')
    with contextlib.suppress(OSError, StopIteration):
        rel = next(x[3:] for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::'))
        if '..' not in Path(rel).parts:
            group = root / rel.lstrip('/')
            while True:
                with contextlib.suppress(OSError, ValueError):
                    quota, period = (group/'cpu.max').read_text().split()
                    cpu = min(cpu, max(1, int(quota)//int(period)))
                with contextlib.suppress(OSError, ValueError):
                    limit = int((group/'memory.max').read_text())
                    total = min(total, limit//1048576)
                    free = limit - int((group/'memory.current').read_text())
                    ram = min(ram, max(0, free//1048576))
                if group == root:
                    break
                group = group.parent
    return (cpu, ram, total) if with_total else (cpu, ram)


def worker_count(pool):
    cpu, ram = resources()
    if ram < 512 or cpu < 2 or not hasattr(socket,'send_fds') or not hasattr(socket,'recv_fds'):
        return 1
    return min(pool, 2 if cpu <= 4 else 3 if cpu <= 6 else 4, max(2, ram//384))


def suggested_limit():
    # Scale with visible resources; live admission still reserves memory.
    cpu, _, total = resources(with_total=True)
    return max(160, min(cpu * 2048, total * 2 // 3))


def select_limit(request):
    if request.get('max_active') is not None:
        return capacity(request['max_active'])
    return max(capacity(request.get('floor',160)), min(capacity(request['suggested']), suggested_limit()))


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


def validated(ports, link):
    if not isinstance(ports, list) or not 1 <= len(ports) <= MAX_PORTS:
        raise ValueError(f'Choose 1 to {MAX_PORTS} user ports')
    for p in ports:
        if type(p) is not int or number(p) == link:
            raise ValueError(f'Invalid user port or collision with link TCP {link}')
    if len(ports) != len(set(ports)):
        raise ValueError('Duplicate user port')
    return sorted(ports)


def describe(cfg):
    if cfg.get('role')=='entry':
        log(f"Streams per TLS: {cfg.get('streams_per_tls',1)} | Auto capacity: {cfg.get('auto_capacity',False)}")
    log(f"Link {cfg['ir']} -> {cfg['de']}:{cfg['link']} | shared pool {cfg['pool']}")
    log("User ports (same on both hosts): "+','.join(map(str, cfg['ports'])))
    if cfg.get('max_active') is not None:
        log(f"Connection ceiling: {cfg['max_active']}")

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

class Admission:
    """One local budget shared by the entry workers or exit backends.

    No advance slot allocation. Recompute the room for *new* connections
    every second. Never evict existing users when this number decreases.
    """
    def __init__(self, cfg):
        self.automatic = cfg.get('auto_capacity',True)
        self.available = 0
        self.lag_ms = 0
        self.slow_ticks = 0
        self.last = clock()
        self.limit = 0
        self.reason = ''
        self.tick(0,capacity(cfg.get('max_active') or suggested_limit()))

    def tick(self, used, ceiling):
        now = clock()
        late = max(0,now-self.last-1)
        self.lag_ms = round(late*1000)
        self.slow_ticks = min(3,self.slow_ticks+1) if late>.35 else 0
        self.last = now
        self.limit = ceiling
        self.reason = 'ceiling' if self.automatic else 'manual'
        if not self.automatic:
            return
        cpu,self.available,total = resources(with_total=True)
        # Leave RAM for the OS, panel and other services. Treat each
        # additional connection as a 1.5 MiB allowance, then sample again.
        reserve = min(512,max(96,total//8))
        extra = max(0,(self.available-reserve)*2//3)
        bounds = [(cpu*2048,'cpu_budget'),(used+extra,'memory')]
        # A single pause (for example cyclic GC) should not shed a whole
        # burst of clients. Throttle only on consecutive slow samples.
        if self.slow_ticks>=2:
            bounds.append((used+128,'event_loop'))
        for value,reason in bounds:
            if value<self.limit:
                self.limit,self.reason = value,reason

    def info(self):
        return dict(auto_capacity=self.automatic,admission_limit=self.limit,
                    budget_reason=self.reason,available_mib=self.available if self.automatic else None,
                    event_loop_lag_ms=self.lag_ms)


# Multiplexing lives inside a mutually authenticated TLS connection.
# The port in OPEN is derived from the accepted socket at entry and must
# match the exit allow-list. A stream ID is never recycled on a link.
FRAME = struct.Struct('!cIH')
CREDIT = struct.Struct('!I')
WINDOW = 512 * 1024
MAX_SID = 0xfffffffe


def width(value):
    n = number(value)
    if n > 5:
        raise ValueError('Choose 1 (dedicated) or 2..5 streams per TLS connection')
    return n


class MuxStream:
    """Independent receive credit, backpressure, half-close and idle time."""
    def __init__(self, link, sid):
        self.link, self.sid = link, sid
        self.owner = link.owner
        self.incoming = a.StreamReader(limit=WINDOW)
        self.available = WINDOW
        self.credit = WINDOW
        self.space = a.Event()
        self.accepted = a.Event()
        self.ended = self.sent_fin = False
        self.half = False
        self.dead = False
        self.task = None
        self.first = True
        self.started = self.last = clock()

    def emit(self, kind, payload=b''):
        self.link.emit(kind, self.sid, payload)

    def recv(self, kind, buf):
        if kind == b'R' and not buf:
            self.owner.stats['stream_resets_received'] += 1
            self.abort()
        elif kind == b'B' and not buf and not self.owner.server and not self.accepted.is_set():
            self.owner.stats['exit_busy'] += 1
            self.abort()
        elif kind == b'Y' and not buf and not self.owner.server and not self.accepted.is_set():
            self.owner.stats['opened'] += 1
            self.accepted.set()
        elif kind == b'D' and not self.ended and 0 < len(buf) <= min(CHUNK,self.available):
            self.available -= len(buf)
            self.incoming.feed_data(buf)
        elif kind == b'W' and len(buf)==4:
            n, = CREDIT.unpack(buf)
            if not 0 < n <= WINDOW-self.credit:
                raise ValueError('bad window')
            self.credit += n
            self.space.set()
        elif kind == b'F' and not buf and not self.ended:
            self.ended = True
            self.incoming.feed_eof()
            if self.owner.server and self.sent_fin:
                self.link.release(self)
        else:
            raise ValueError('bad stream frame')

    def abort(self):
        if self.dead:
            return
        self.dead = True
        self.link.release(self)
        if self.task and not self.task.done():
            self.task.cancel()

    def finish(self, ok):
        if self.dead:
            return
        self.dead = True
        self.link.release(self)
        if not ok and self.link.w and not self.link.closed:
            with contextlib.suppress(OSError,RuntimeError):
                self.emit(b'R')

    async def pump(self, reader, writer):
        owner = self.owner
        async def send():
            while True:
                while not self.credit:
                    self.space.clear()
                    await self.space.wait()
                buf = await reader.read(min(CHUNK,self.credit))
                if not buf:
                    self.emit(b'F')
                    self.sent_fin = self.half = True
                    # Both FINs crossed. The peer may reuse the wire slot at once.
                    # Local draining still counts against backend admission.
                    if self.owner.server and self.ended:
                        self.link.release(self)
                    await self.link.w.drain()
                    return
                self.credit -= len(buf)
                self.emit(b'D',buf)
                self.last = clock()
                owner.stats['to_tls'] += len(buf)
                await self.link.w.drain()

        async def receive():
            flushed = 0
            while True:
                buf = await self.incoming.read(CHUNK)
                if not buf:
                    writer.write_eof()
                    self.half = True
                    return
                if self.first and not owner.server:
                    owner.samples.append(round(1000*(clock()-self.started)))
                self.first = False
                writer.write(buf)
                await writer.drain()
                self.last = clock()
                owner.stats['from_tls'] += len(buf)
                flushed += len(buf)
                if flushed >= WINDOW//4:
                    self.available += flushed
                    self.emit(b'W',CREDIT.pack(flushed))
                    flushed = 0
                    await self.link.w.drain()

        tasks = [a.create_task(send()), a.create_task(receive())]
        try:
            pending = tasks
            while pending:
                done,pending = await a.wait(pending,timeout=10,return_when=a.FIRST_COMPLETED)
                for task in done:
                    task.result()
                if pending and clock()-self.last > (60 if self.half else 900):
                    raise TimeoutError('idle stream')
        finally:
            for task in tasks:
                task.cancel()
            await a.gather(*tasks,return_exceptions=True)

    async def backend(self, port):
        writer = None
        ok = False
        try:
            reader,writer = await wait(a.open_connection('127.0.0.1',port),3)
            tune(writer)
            self.emit(b'Y')
            self.owner.stats['opened'] += 1
            await self.pump(reader,writer)
            ok = True
        except Exception as exc:
            self.owner.error('session_errors' if writer else 'backend_errors',exc)
        finally:
            self.finish(ok)
            await drop(writer)

    async def frontend(self, reader, writer):
        self.task = a.current_task()
        ok = False
        try:
            await wait(self.accepted.wait(),20)
            await self.pump(reader,writer)
            ok = True
        finally:
            if self.first:
                self.owner.stats['no_return_data'] += 1
            self.finish(ok)


class MuxLink:
    def __init__(self, owner, size):
        self.owner = owner
        self.size = width(size)
        self.streams = {}
        self.jobs = set()
        self.pending = {}
        self.last_id = 0
        self.w = None
        self.closed = False
        self.empty_since = self.rx = self.tx = clock()
        owner.links.add(self)

    def emit(self, kind, sid=0, buf=b''):
        if self.closed:
            raise ConnectionError('closed TLS link')
        self.w.write(FRAME.pack(kind,sid,len(buf))+buf)
        self.tx = clock()

    def reserve(self, port, first):
        self.last_id += 1
        sid = self.last_id
        stream = self.streams[sid] = MuxStream(self,sid)
        if len(self.streams)>=self.size or sid>=MAX_SID:
            self.owner.room[self.size].pop(self,None)
        else:
            self.owner.room[self.size][self] = None
        stream.credit -= len(first)
        self.owner.stats['to_tls'] += len(first)
        packet = struct.pack('!H',port)+first
        if self.w is None:
            self.pending[sid] = packet
        else:
            try:
                self.emit(b'O',sid,packet)
            except BaseException:
                stream.finish(False)
                raise
        return stream

    def release(self, stream):
        if self.streams.pop(stream.sid,None) is None:
            return
        self.pending.pop(stream.sid,None)
        if not self.streams:
            self.empty_since = clock()
        if not self.owner.server and not self.closed and self.last_id<MAX_SID:
            self.owner.room[self.size][self] = None

    def open_backend(self,sid,buf):
        if not self.owner.server or sid<=self.last_id or not 2<len(buf)<=CHUNK+2:
            raise ValueError('bad OPEN')
        self.last_id = sid
        port, = struct.unpack_from('!H',buf)
        if port not in self.owner.ports:
            self.owner.stats['port_denied'] += 1
            self.emit(b'R',sid)
            return
        if len(self.streams)>=self.size or self.owner.backend_count>=self.owner.budget.limit:
            self.owner.stats['stream_busy'] += 1
            cause = 'width' if len(self.streams)>=self.size else self.owner.budget.reason
            self.owner.stats['denied_'+cause] += 1
            self.emit(b'B',sid)
            return
        self.owner.backend_count += 1
        stream = self.streams[sid] = MuxStream(self,sid)
        stream.recv(b'D',buf[2:])
        stream.task = a.create_task(stream.backend(port))
        self.jobs.add(stream.task)
        stream.task.add_done_callback(self.backend_done)

    def backend_done(self, task):
        self.jobs.discard(task)
        self.owner.backend_count -= 1

    async def watch(self):
        while not self.closed:
            await a.sleep(5)
            now = clock()
            if now-self.rx>45 or (not self.owner.server and not self.streams
                                  and now-self.empty_since>25):
                self.close()
                self.w.transport.abort()
                return
            if now-self.tx>=10:
                self.emit(b'P')

    async def serve(self, reader, writer):
        self.w = writer
        self.rx = self.tx = clock()
        if not self.owner.server:
            writer.write(b'M'+bytes([self.size]))
            for sid,packet in self.pending.items():
                self.emit(b'O',sid,packet)
            self.pending.clear()
        watch = a.create_task(self.watch())
        try:
            while True:
                head = await reader.readexactly(FRAME.size)
                kind,sid,n = FRAME.unpack(head)
                if n>CHUNK+2:
                    raise ValueError('bad frame length')
                data = await reader.readexactly(n) if n else b''
                self.rx = clock()
                if not sid:
                    if kind==b'P' and not n:
                        self.emit(b'K')
                    elif kind!=b'K' or n:
                        raise ValueError('bad heartbeat')
                elif kind==b'O':
                    self.open_backend(sid,data)
                elif sid in self.streams:
                    self.streams[sid].recv(kind,data)
                elif sid>self.last_id:
                    raise ValueError('unknown stream')
                # A reset can race with data already in flight for a retired ID.
                if writer.transport.get_write_buffer_size()>65536:
                    await writer.drain()
        except (a.IncompleteReadError, OSError) as exc:
            if self.streams:
                self.owner.error('mux_link_errors',exc)
        finally:
            watch.cancel()
            self.close()
            await a.gather(watch,*self.jobs,return_exceptions=True)

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.owner.links.discard(self)
        self.owner.room[self.size].pop(self,None)
        if self.streams:
            self.owner.stats['mux_lost_streams'] += len(self.streams)
        for s in list(self.streams.values()):
            s.abort()

    async def connect(self):
        writer = None
        try:
            reader,writer = await self.owner.take()
            await self.serve(reader,writer)
        except Exception as exc:
            self.owner.error('mux_link_errors',exc)
        finally:
            self.close()
            await drop(writer)


def mux_stats(p):
    return dict(mux_links=sum(1 for l in p.links if l.w),
                mux_streams=sum(len(l.streams) for l in p.links),
                mux_dialing=sum(1 for l in p.links if not l.w))


class Pilot:
    def __init__(self, cfg, creds, status=None):
        self.cfg, self.status = cfg, status
        self.server = cfg['role'] == 'exit'
        self.ports = validated(cfg['ports'], cfg['link'])
        self.listeners = {}
        self.control = None
        self.change_lock = a.Lock()
        self.ctx = tls_context(self.server, creds)
        self.peer = ssl.PEM_cert_to_DER_cert((creds / 'peer.pem').read_text())
        self.pool = {}
        self.jobs = set()
        self.stats = collections.Counter()
        self.samples = collections.deque(maxlen=200)
        self.active = 0
        self.peak = 0
        self.max_active = capacity(cfg.get('max_active', 160))
        self.stats['busy'] = 0
        self.cc, self.far_cc = '-', '-'
        self.errtime = {}
        self.since = clock()
        self.dial_slots = a.Semaphore(16)
        self.links = set()
        self.room = collections.defaultdict(dict)
        self.link_jobs = set()
        self.backend_count = 0
        self.size = width(cfg.get('streams_per_tls',5))
        self.budget = Admission(cfg)

    async def monitor(self):
        while True:
            await a.sleep(1)
            self.budget.tick(self.backend_count if self.server else self.active, self.max_active)

    def allocate(self, size, port, first):
        partial = self.room[size]
        while partial:
            link = next(iter(partial))
            if link.w is None or not link.w.is_closing():
                self.stats['mux_reused'] += 1
                break
            link.close()
        else:
            link = MuxLink(self,size)
            job = a.create_task(link.connect())
            self.link_jobs.add(job)
            job.add_done_callback(self.link_jobs.discard)
        return link.reserve(port,first)

    async def close_links(self):
        tasks = list(self.link_jobs)
        for t in tasks:
            t.cancel()
        await a.gather(*tasks,return_exceptions=True)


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
                                       local_addr=(self.cfg.get('local_ir',self.cfg['ir']), 0),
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

    async def entry_conn(self, r, w, size):
        if self.cfg['tester'] and w.get_extra_info('peername')[0] != self.cfg['tester']:
            self.stats['acl_denied'] += 1
            return
        front = w.get_extra_info('sockname')[1]
        if front not in self.ports:
            return
        tune(w)
        try:
            first = await wait(r.read(CHUNK), 10)
        except a.TimeoutError:
            return
        if not first:
            return

        if size>1:
            stream = self.allocate(size,front,first)
            await stream.frontend(r,w)
            return
        t0 = clock()
        tr, tw = await self.take()
        try:
            # The port comes from the kernel's local socket address, not client bytes.
            tw.write(struct.pack('!cHH', b'F', front, len(first)) + first)

            await tw.drain()
            self.stats['to_tls'] += len(first)
            if await wait(tr.readexactly(1), 8) != b'Y':
                raise ConnectionError('exit rejected port or backend unavailable')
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
            if cmd == b'M':
                size = width((await wait(r.readexactly(1),5))[0])
                link = MuxLink(self,size)
                await link.serve(r,w)
                return
            if cmd not in (b'F', b'Q'):
                return
            break
        port, = struct.unpack('!H', await wait(r.readexactly(2), 5))
        # Never connect to a destination outside the exit's configured port list.
        if port not in self.ports:
            self.stats['port_denied'] += 1
            w.write(b'N')
            await w.drain()
            return
        if cmd==b'F' and self.backend_count>=self.budget.limit:
            self.stats['stream_busy'] += 1
            w.write(b'N')
            await w.drain()
            return
        self.backend_count += 1
        try:
            await self.dedicated(cmd,port,r,w)
        finally:
            self.backend_count -= 1

    async def dedicated(self,cmd,port,r,w):
        try:
            pr, pw = await wait(a.open_connection('127.0.0.1', port), 3)
        except OSError as exc:
            self.error('backend_errors', exc)
            w.write(b'N')
            await w.drain()
            return
        try:
            tune(pw)
            w.write(b'Y')
            await w.drain()
            if cmd == b'F':
                self.stats['opened'] += 1
                await relay((pr, pw), (r, w), self.stats)
        finally:
            await drop(pw)

    async def accept(self, r, w, size=None):
        # Parent enforces the shared budget before dispatching to any child.
        limit = self.max_active+32 if self.server else (self.budget.limit if size is None else None)
        if limit is not None and self.active >= limit:
            self.stats['busy'] += 1
            w.transport.abort()
            return
        task = a.current_task()
        self.jobs.add(task)
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            if self.server:
                await self.exit_conn(r,w)
            else:
                await self.entry_conn(r,w,size or self.size)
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
        return dict(role=self.cfg['role'], version=VERSION, mode='single', workers=[], uptime_s=int(clock()-self.since),
                    max_active=self.max_active, peak_sockets=self.peak,
                    port_count=len(self.ports), ready=len(self.pool), open_sockets=self.active, local_link_cc=self.cc,
                    peer_link_cc=self.far_cc, reply_samples=len(times),
                    first_reply_p50_ms=pct(.5), first_reply_p95_ms=pct(.95),
                    streams_per_tls=None if self.server else self.size,
                    backend_count=self.backend_count,**self.budget.info(),**mux_stats(self),**self.stats)

    async def report(self):
        while True:
            if self.status:
                tmp = self.status.with_suffix('.tmp')
                tmp.write_text(json.dumps(self.snapshot(), indent=2) + '\n')
                tmp.replace(self.status)
            await a.sleep(3)

    async def reconfigure(self, ports):
        """Bind all new listeners first. Keep accepted sessions alive."""
        async with self.change_lock:
            ports = validated(ports, self.cfg['link'])
            desired = {self.cfg['link']} if self.server else set(ports)
            new = {}
            kw = dict(ssl=self.ctx, ssl_handshake_timeout=5) if self.server else {}
            try:
                for p in sorted(desired - self.listeners.keys()):
                    new[p] = await a.start_server(
                        self.accept, (self.cfg['de'] if self.server else self.cfg.get('local_ir',self.cfg['ir'])), p, backlog=256,
                        start_serving=False, **kw)
                for listener in new.values():
                    await listener.start_serving()
            except BaseException:
                for listener in new.values():
                    listener.close()
                raise
            self.ports = ports
            self.listeners.update(new)
            for p in self.listeners.keys() - desired:
                self.listeners.pop(p).close()

    def load(self):
        return self.backend_count if self.server else self.active

    async def control_call(self, r, w):
        """Local management only. No shell, public control port or key exchange."""
        try:
            sock = w.get_extra_info('socket')
            _, uid, _ = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != 0:
                return
            try:
                change = json.loads(await wait(r.readline(), 4))
                if change.get('pair') != self.cfg['pair']:
                    raise ValueError('Mismatched installation')
                n = capacity(change.get('max_active', self.max_active))
                width_new=width(change.get('streams_per_tls',self.size))
                await self.reconfigure(change['ports'])
                self.size = width_new
                self.budget.automatic = bool(change.get('auto_capacity',self.budget.automatic))
                self.budget.tick(self.load(),n)
                self.max_active = n
                response = {'ok': True, 'max_active': n, 'streams_per_tls':self.size,'auto_capacity':self.budget.automatic}
            except Exception as e:
                response = {'error': str(e)[:200]}
            w.write((json.dumps(response)+'\n').encode())
            await w.drain()
        finally:
            await drop(w)

    async def start(self):
        await self.reconfigure(self.ports)
        if self.status:
            path = self.status.parent / CONTROL
            path.unlink(missing_ok=True)
            self.control = await a.start_unix_server(self.control_call, str(path))
            path.chmod(0o600)
        self.workers = [a.create_task(self.report()),a.create_task(self.monitor())]
        if not self.server:
            self.workers += [a.create_task(self.reserve()) for _ in range(self.cfg['pool'])]
        log(f"{self.cfg['role']} ready for {len(self.ports)} user ports, user session limit {self.max_active}")

    async def stop(self):
        if self.control:
            self.control.close()
        for listener in self.listeners.values():
            listener.close()
        jobs = self.workers + list(self.jobs)
        for t in jobs:
            t.cancel()
        await a.gather(*jobs, return_exceptions=True)
        await self.close_links()
        for listener in self.listeners.values():
            await listener.wait_closed()


CLOCK = clock
MAXMSG = MAX_RECORD

class Replies(collections.deque):
    def append(self,value):
        super().append((time.monotonic_ns(), value))

class Child:
    """Only receives descriptors from its private parent socketpair."""
    def __init__(self,channel,core,cfg,creds,pool):
        self.channel=channel
        self.pilot=core['Pilot'](cfg,creds)
        self.pilot.samples=Replies(maxlen=200)
        self.pilot.ports=set(cfg['ports'])
        self.pool=pool
        self.jobs=set()
        self.closed=0
        self.finish=a.Event()

    def post(self,record):
        try:
            self.channel.send(json.dumps(record,separators=(',',':')).encode())
            return True
        except BlockingIOError:
            return False
        except OSError:
            self.finish.set()
            return False

    def summary(self):
        p=self.pilot
        return dict(mux=mux_stats(p),counters=dict(p.stats),ready=len(p.pool),samples=list(p.samples),
                    local_link_cc=p.cc,peer_link_cc=p.far_cc,closed=self.closed)

    async def stream(self,s,size):
        try:
            # Owned by the parent until dispatch. The real local port is read
            # from the accepted descriptor. Bytes can never select a target.
            ip,port=s.getsockname()
            if ip!=self.pilot.cfg.get('local_ir',self.pilot.cfg['ir']) or port==self.pilot.cfg['link']:
                raise ValueError('bad descriptor')
            self.pilot.ports.add(port)
            s.setblocking(False)
            r,w=await a.open_connection(sock=s)
            s=None
            await self.pilot.accept(r,w,size)
        except Exception as exc:
            self.pilot.error('worker_io_errors',exc)
        finally:
            if s is not None:
                s.close()
            self.closed+=1
            self.post({'closed':self.closed})

    def receive(self):
        for _ in range(32):
            try:
                msg, fds, flags, _=socket.recv_fds(self.channel, 8, 1)
            except BlockingIOError:
                return
            except OSError:
                self.finish.set()
                return
            if len(msg)!=2 or msg[:1]!=b'C' or not 1<=msg[1]<=5 or len(fds)!=1 or flags & socket.MSG_CTRUNC:
                for fd in fds:
                    os.close(fd)
                self.finish.set()
                return
            sock=socket.socket(fileno=fds[0])
            os.set_inheritable(sock.fileno(),False)
            task=a.create_task(self.stream(sock,msg[1]))
            self.jobs.add(task)
            task.add_done_callback(self.jobs.discard)

    async def run(self):
        loop=a.get_running_loop()
        self.channel.setblocking(False)
        loop.add_reader(self.channel,self.receive)
        for sig in (signal.SIGTERM,signal.SIGINT):
            loop.add_signal_handler(sig,self.finish.set)
        reserve=[a.create_task(self.pilot.reserve()) for _ in range(self.pool)]
        try:
            while not self.finish.is_set():
                self.post(self.summary())
                try:
                    await a.wait_for(self.finish.wait(),1)
                except a.TimeoutError:
                    pass
        finally:
            loop.remove_reader(self.channel)
            self.channel.close()
            jobs=reserve+list(self.jobs)
            for task in jobs:
                task.cancel()
            await a.gather(*jobs,return_exceptions=True)
            await self.pilot.close_links()

class Slot:
    def __init__(self,index,n):
        self.index=index
        self.n=n
        self.out=None
        self.proc=None
        self.attempts=collections.deque()
        self.boot()

    def boot(self):
        self.attempts.append(CLOCK())
        self.born=CLOCK()
        self.last=0
        self.since=0
        self.count=0
        self.closed=0
        self.report={}
        self.out,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        self.out.setblocking(False)
        with child:
            self.proc=sp.Popen([sys.executable,'-I','-B','-u',str(Path(__file__).resolve()),'_child',
                                str(child.fileno()),str(self.n)],pass_fds=(child.fileno(),),
                               stdin=sp.DEVNULL)
    def stop(self):
        if self.out is not None:
            self.out.close()
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()

class Parent:
    """A single global limit. Each accepted socket is handed to one worker."""
    def __init__(self,core,cfg,n):
        self.core=core
        self.cfg=cfg
        self.n=n
        self.control=None
        self.slots=[]
        self.listeners={}
        self.change_lock=a.Lock()
        self.finish=a.Event()
        self.since=CLOCK()
        self.ports=core['validated'](cfg['ports'],cfg['link'])
        self.max_active=core['capacity'](cfg['max_active'])
        self.size=width(cfg.get('streams_per_tls',5))
        self.budget=Admission(cfg)
        self.peak=0
        self.counts=collections.Counter(busy=0,worker_restarts=0,dispatch_errors=0)
        self.seq=0
        self.error=None

    def load(self):
        return sum(s.count for s in self.slots)

    def available(self):
        return [s for s in self.slots if s.last and CLOCK()-s.last<8 and s.out.fileno()>=0]

    def accept(self,listener):
        for _ in range(32):
            try:
                conn,addr=listener.accept()
            except BlockingIOError:
                break
            except (ConnectionAbortedError,InterruptedError):
                continue
            except OSError:
                self.counts['accept_errors']+=1
                return
            with conn:
                if self.cfg['tester'] and addr[0]!=self.cfg['tester']:
                    self.counts['acl_denied']+=1
                    continue
                total=sum(s.count for s in self.slots)
                if total>=self.budget.limit:
                    self.counts['busy']+=1
                    continue
                self.seq+=1
                order=sorted(self.available(),key=lambda s:(s.count,(s.index-self.seq)%self.n))
                for slot in order:
                    try:
                        socket.send_fds(slot.out,[b'C'+bytes([self.size])],[conn.fileno()])
                    except OSError:
                        continue
                    slot.count+=1
                    self.peak=max(self.peak,total+1)
                    break
                else:
                    self.counts['dispatch_errors']+=1

    def message(self,s):
        for _ in range(64):
            try:
                raw=s.out.recv(MAXMSG)
            except BlockingIOError:
                return
            except OSError:
                raw=None
            if not raw:
                self.down(s)
                return
            msg=json.loads(raw)
            done=msg['closed']-s.closed
            if done<0 or done>s.count:
                self.error='worker accounting mismatch'
                self.finish.set()
                return
            s.count-=done
            s.closed=msg['closed']
            if 'counters' in msg:
                s.report=msg
                s.last=CLOCK()

    def down(self,s):
        if s.out.fileno()<0:
            return
        a.get_running_loop().remove_reader(s.out)
        s.stop()
        self.counts.update(s.report.get('counters',{}))
        self.counts['lost_on_worker_exit']+=s.count
        s.report={}
        s.count=s.last=0
        s.since=CLOCK()

    def supervise(self):
        loop=a.get_running_loop()
        for s in self.slots:
            if s.out.fileno()>=0 and CLOCK()-(s.last or s.born)>25:
                self.down(s)
            if s.out.fileno()>=0:
                continue
            if s.proc.poll() is None:
                if CLOCK()-s.since>4:
                    s.proc.kill()
                continue
            if CLOCK()-s.since<.5:
                continue
            while s.attempts and CLOCK()-s.attempts[0]>60:
                s.attempts.popleft()
            if len(s.attempts)>=4:
                raise RuntimeError('Repeated worker startup failure')
            s.boot()
            self.counts['worker_restarts']+=1
            loop.add_reader(s.out,self.message,s)

    def close_port(self,sock):
        a.get_running_loop().remove_reader(sock)
        sock.close()

    async def reconfigure(self,ports):
        async with self.change_lock:
            ports=self.core['validated'](ports,self.cfg['link'])
            new={}
            try:
                for port in set(ports)-self.listeners.keys():
                    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                    new[port]=sock
                    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                    sock.setblocking(False)
                    sock.bind((self.cfg.get('local_ir',self.cfg['ir']),port))
                    sock.listen(512)
                    if self.slots:
                        a.get_running_loop().add_reader(sock,self.accept,sock)
            except BaseException:
                for sock in new.values():
                    self.close_port(sock)
                raise
            self.listeners.update(new)
            for port in self.listeners.keys()-set(ports):
                self.close_port(self.listeners.pop(port))
            self.ports=ports

    def snapshot(self):
        counters=self.counts.copy()
        ready=0
        replies=[]
        workers=[]
        cc=other='-'
        for s in self.slots:
            report=s.report
            counters.update(report.get('counters',{}))
            counters.update(report.get('mux',{}))
            ready+=report.get('ready',0)
            replies.extend(report.get('samples',[]))
            if report.get('local_link_cc','-')!='-':
                cc=report['local_link_cc']
            if report.get('peer_link_cc','-')!='-':
                other=report['peer_link_cc']
            workers.append(dict(pid=s.proc.pid,open=s.count,ready=report.get('ready',0),
                                 age_s=round(CLOCK()-s.last,1) if s.last else None))
        selected=sorted(v for _,v in sorted(replies)[-200:])
        def pct(k):
            return selected[math.ceil(k*len(selected))-1] if selected else None
        return dict(role='entry',version=self.core['VERSION'],mode='parallel',workers=workers,
                    uptime_s=int(CLOCK()-self.since),max_active=self.max_active,
                    open_sockets=sum(s.count for s in self.slots),peak_sockets=self.peak,
                    port_count=len(self.ports),ready=ready,local_link_cc=cc,peer_link_cc=other,
                    reply_samples=len(selected),first_reply_p50_ms=pct(.5),first_reply_p95_ms=pct(.95),
                    streams_per_tls=self.size,**self.budget.info(),**counters)

    async def run(self):
        loop=a.get_running_loop()
        for sig in (signal.SIGTERM,signal.SIGINT):
            loop.add_signal_handler(sig,self.finish.set)
        try:
            # Bind before workers open any outbound sockets on ephemeral ports.
            await self.reconfigure(self.ports)
            share,extra=divmod(self.cfg['pool'],self.n)
            for i in range(self.n):
                s=Slot(i,share+int(i<extra))
                self.slots.append(s)
                loop.add_reader(s.out,self.message,s)
            while len(self.available())<self.n:
                if self.finish.is_set():
                    return
                if CLOCK()-self.since>10:
                    raise RuntimeError('Workers did not start')
                await a.sleep(.05)
            for listener in self.listeners.values():
                loop.add_reader(listener,self.accept,listener)
            path=RUN/self.core['CONTROL']
            path.unlink(missing_ok=True)
            async def handle(r,w):
                await self.core['Pilot'].control_call(self,r,w)
            self.control=await a.start_unix_server(handle,str(path))
            path.chmod(0o600)
            print('TCP Pilot 2.3-beta parallel entry ready. Workers:',self.n,flush=True)
            tick=0
            while not self.finish.is_set():
                self.supervise()
                if CLOCK()-self.budget.last>=1:
                    self.budget.tick(self.load(),self.max_active)
                if CLOCK()>=tick:
                    tmp=RUN/'stats.tmp'
                    tmp.write_text(json.dumps(self.snapshot(),indent=2)+'\n')
                    tmp.replace(RUN/'stats.json')
                    tick=CLOCK()+2
                try:
                    await a.wait_for(self.finish.wait(),.25)
                except a.TimeoutError:
                    pass
            if self.error:
                raise RuntimeError(self.error)
        finally:
            if self.control:
                self.control.close()
            for sock in self.listeners.values():
                self.close_port(sock)
            for s in self.slots:
                if s.out.fileno()>=0:
                    loop.remove_reader(s.out)
                s.stop()
            until=CLOCK()+3
            while any(s.proc.poll() is None for s in self.slots) and CLOCK()<until:
                await a.sleep(.05)
            for s in self.slots:
                if s.proc.poll() is None:
                    s.proc.kill()
                s.proc.wait(timeout=1)


async def run():
    creds = Path(os.environ['CREDENTIALS_DIRECTORY'])
    cfg = json.loads((creds / "settings.json").read_text())
    if cfg['role'] == 'entry':
        n = worker_count(cfg['pool'])
        if n > 1:
            await Parent(globals(), cfg, n).run()
            return
    relay_service = Pilot(cfg, creds, RUN / 'stats.json')
    stop = a.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        a.get_running_loop().add_signal_handler(sig, stop.set)
    await relay_service.start()
    await stop.wait()
    await relay_service.stop()

async def probe(cfg, creds, selected=None):
    pilot = Pilot(cfg, creds)
    limit = a.Semaphore(8)

    async def one(port):
        async with limit:
            w = None
            try:
                r, w = await pilot.dial()
                w.write(struct.pack('!cH', b'Q', port))
                await w.drain()
                if await wait(r.readexactly(1), 5) != b'Y':
                    raise ConnectionError('port refused or backend unreachable')
                return None
            except Exception as exc:
                return f'{port}: {type(exc).__name__} {exc}'
            finally:
                await drop(w)
    items = selected if selected is not None else cfg['ports']
    results = await a.gather(*(one(p) for p in items))
    failed = [r for r in results if r]
    if failed:
        raise ConnectionError(f'{len(failed)} port check(s) failed: '+ ', '.join(failed[:10]))
    if cfg.get('streams_per_tls',5)>1:
        r,w = await pilot.dial()
        try:
            w.write(b'M'+bytes([width(cfg.get('streams_per_tls',5))])+FRAME.pack(b'P',0,0))
            await w.drain()
            if await wait(r.readexactly(FRAME.size),6)!=FRAME.pack(b'K',0,0):
                raise ConnectionError('Mux capability check failed')
        finally:
            await drop(w)
    log(f'mTLS and {len(items)} backend TCP check(s) OK. Link CC entry={pilot.cc} exit={pilot.far_cc}')


# Management runs locally and once over the operator's SSH session.
def service_text(cfg):
    # The entry can gain low-numbered listeners later without a service restart.
    caps = 'CAP_NET_BIND_SERVICE' if cfg['role']=='entry' or cfg['link']<1024 else ''
    return f"""# {MARK}
[Unit]
Description=TCP Pilot multi-port relay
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
LimitNOFILE=262144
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
CapabilityBoundingSet={caps}
AmbientCapabilities={caps}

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

def check_bind(host, ports):
    for p in ports:
        try:
            with socket.socket() as test:
                test.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                test.bind((host, p))
                test.listen(1)
        except OSError as exc:
            raise RuntimeError(f'Cannot listen on TCP {p}: {exc}') from exc


def check_targets(ports):
    if not ports:
        return
    listing = sp.check_output(['ss','-H','-ltnp'], text=True, timeout=15)
    seen = set()
    for row in listing.splitlines():
        fields = row.split(None, 5)
        if len(fields) == 6 and 'xray' in fields[5].lower():
            ip,tail = fields[3].rsplit(':',1)
            if ip in ('0.0.0.0','*','127.0.0.1','[::]','[::ffff:127.0.0.1]') and tail.isdecimal():
                seen.add(int(tail))
    missing = sorted(set(ports) - seen)
    if missing:
        raise RuntimeError('No Xray TCP listener on: '+','.join(map(str, missing))+
                           '. Enable those inbounds in the panel first.')


def preflight(cfg):
    remote = cfg['role'] == 'exit'
    check_host(cfg['de'] if remote else cfg.get('local_ir',cfg['ir']))
    validated(cfg['ports'], cfg['link'])
    if any(p.exists() or p.is_symlink() for p in (UNIT, BASE)):
        raise RuntimeError('Existing TCP Pilot found. Use the installed relay to manage it.')
    for tool in ('openssl','systemctl','ss' if remote else 'ssh'):
        if not shutil.which(tool):
            raise RuntimeError(f'Missing command: {tool}')
    if sp.run(['systemctl','cat',NAME], stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0:
        raise RuntimeError('A service with this name exists, refusing to replace it')
    if remote:
        check_targets(cfg['ports'])
    check_bind(cfg['de'] if remote else cfg.get('local_ir',cfg['ir']), [cfg['link']] if remote else cfg['ports'])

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
        out.write(service_text(cfg))
    UNIT.chmod(0o644)
    ctl('daemon-reload')
    ctl('start', NAME)
    stats = wait_ready(cfg)
    if cfg['enable']:
        ctl('enable',NAME)
    return stats


def wait_ready(cfg):
    for _ in range(40):
        try:
            stats = json.loads((RUN / 'stats.json').read_text())
            if (stats.get('version') == VERSION and stats.get('max_active') == cfg['max_active']
                    and stats['role'] == cfg['role']
                    and (cfg['role']=='exit' or stats.get('connected',0) > 0)):
                return stats
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        time.sleep(.4)
    else:
        raise RuntimeError('Service not ready. Inspect journalctl -u tcp-pilot -n 10 --no-pager')

def installed():
    if BASE.is_symlink() or UNIT.is_symlink():
        raise RuntimeError('Unexpected symlink in the pilot paths')
    if not BASE.exists() and not UNIT.exists():
        return None
    if (BASE / 'owner').read_text() != MARK:
        raise RuntimeError('Not a TCP Pilot 2 installation. No changes. Use its original relay.py.')
    return json.loads((BASE / 'settings.json').read_text())

def cleanup():
    cfg = installed()
    if cfg is None:
        return
    if UNIT.exists():
        if UNIT.read_text() != service_text(cfg):
            raise RuntimeError('Pilot service file changed, leaving it untouched')
        ctl('disable','--now', NAME)
        UNIT.unlink()
        ctl('daemon-reload')
    for file in ('settings.json', 'self.pem', 'self.key', 'peer.pem', 'relay.py', 'owner','relay-v2.0.py.bak','relay-v2.1.py.bak','relay-v2.2.py.bak','unit-v2.2.bak',
                 'pilot-workers.py.bak','55-pilot-workers.conf.bak','old-unit.bak'):
        (BASE / file).unlink(missing_ok=True)
    try:
        BASE.rmdir()
    except OSError:
        say('Unexpected extra files in the installation directory were preserved.')

def send_record(pipe, obj):
    pipe.write((json.dumps(obj, separators=(',',':')) + '\n').encode())
    pipe.flush()

def consume(pipe):
    line = pipe.readline(MAX_RECORD)
    if not line:
        raise ConnectionError('Management channel closed before confirmation')
    return json.loads(line)

def atomic_settings(cfg):
    with tempfile.NamedTemporaryFile('w', dir=BASE, delete=False) as f:
        path = Path(f.name)
        try:
            json.dump(cfg, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
            path.replace(BASE/'settings.json')
        finally:
            path.unlink(missing_ok=True)


def apply_running(cfg):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(15)
        s.connect(str(RUN/CONTROL))
        with s.makefile('rwb') as pipe:
            send_record(pipe, {'pair':cfg['pair'],'ports':cfg['ports'],'max_active':cfg['max_active'],
                               'auto_capacity':cfg['auto_capacity'],'streams_per_tls':cfg['streams_per_tls']})
            response = consume(pipe)
        if (response.get('ok') is not True or response.get('max_active') != cfg['max_active']
                or response.get('auto_capacity')!=cfg['auto_capacity']
                or response.get('streams_per_tls')!=cfg['streams_per_tls']):
            raise RuntimeError('Port update refused: '+response.get('error','unknown error'))


def update_ports(old, ports):
    """Persist first so a concurrent service restart sees the new list."""
    new = dict(old, ports=validated(ports, old['link']))
    if UNIT.is_symlink() or UNIT.read_text() != service_text(old):
        raise RuntimeError('Unexpected unit, no changes')
    atomic_settings(new)
    try:
        apply_running(new)
    except BaseException:
        atomic_settings(old)
        try:
            apply_running(old)
        except Exception:
            say('Original settings restored. Check the local service and use sync.')
        raise
    return new


def override(n):
    return ('# bestvpn.tunnels optional parallel entry, TCP Pilot 2.1\n'
            f'[Service]\nLoadCredential=pilot-workers.py:{BIN}\nExecStart=\n'
            f'ExecStart=/usr/bin/python3 -I -B -u %d/pilot-workers.py _run {n}\n').encode()

def old_files(cfg, previous):
    digest = hashlib.sha256(previous).hexdigest()
    files = {UNIT: service_text(cfg).replace('LimitNOFILE=262144','LimitNOFILE=8192').encode()}
    if digest in (ORIGINAL_22, ORIGINAL_23):
        files[UNIT]=service_text(cfg).replace('LimitNOFILE=262144','LimitNOFILE=32768').encode()
    if BIN.exists() or BIN.is_symlink():
        if BIN.is_symlink() or digest != ORIGINAL_21 or cfg['role'] != 'entry':
            raise RuntimeError('Unexpected helper file.')
        files[BIN] = BIN.read_bytes()
        if hashlib.sha256(files[BIN]).hexdigest() != HELPER_HASH:
            raise RuntimeError('Modified worker add-on. Check the original file.')
    if DROP.exists() or DROP.is_symlink():
        if DROP.is_symlink() or DROP.parent.is_symlink() or BIN not in files:
            raise RuntimeError('Unexpected worker override.')
        files[DROP] = DROP.read_bytes()
        if files[DROP] not in [override(n) for n in (2,3,4)]:
            raise RuntimeError('Unknown worker override. No changes.')
    return files


def backups(files, previous):
    ver = '2.0' if hashlib.sha256(previous).hexdigest()==ORIGINAL_V2 else '2.1'
    if hashlib.sha256(previous).hexdigest()==ORIGINAL_22:
        ver='2.2'
    save = {BASE/f'relay-v{ver}.py.bak': previous}
    for path, data in files.items():
        save[BASE/(('unit-v2.2.bak' if ver=='2.2' else 'old-unit.bak') if path == UNIT else path.name+'.bak')] = data
    for target, data in save.items():
        if target.is_symlink() or (target.exists() and target.read_bytes() != data):
            raise RuntimeError('Unexpected backup: '+str(target))
    return save


def check_upgrade(old, source, action):
    if (UNIT.is_symlink() or (BASE/'relay.py').is_symlink()):
        raise RuntimeError('Unexpected installation. No changes.')
    previous = (BASE/'relay.py').read_bytes()
    if previous != source:
        if action != 'upgrade' or hashlib.sha256(previous).hexdigest() not in (ORIGINAL_V2,ORIGINAL_21,ORIGINAL_22,ORIGINAL_23):
            raise RuntimeError('Expected TCP Pilot 2.0, 2.1, 2.2, original 2.3 or this exact release.')
        files = old_files(old, previous)
        if UNIT.read_bytes() != files[UNIT]:
            raise RuntimeError('Modified original service. No changes.')
        extras = sp.check_output(['systemctl','show',NAME,'-p','DropInPaths','--value'],text=True,timeout=10)
        if any(Path(x) not in files for x in extras.split()):
            raise RuntimeError('Review custom systemd overrides before upgrading.')
        backups(files, previous)
    elif 'max_active' not in old or UNIT.read_text()!=service_text(old) or DROP.exists():
        raise RuntimeError('Unexpected service or settings.')
    return previous


def atomic_code(target, data):
    with tempfile.NamedTemporaryFile('wb', dir=target.parent, delete=False) as temp:
        path = Path(temp.name)
        try:
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            path.replace(target)
        finally:
            path.unlink(missing_ok=True)


@contextlib.contextmanager
def stage_limit(old,n,source,action,automatic=True,size=None):
    previous = check_upgrade(old, source, action)
    new = dict(old,max_active=capacity(n),auto_capacity=bool(automatic))
    if action=='upgrade':
        new['streams_per_tls']=width(size or old.get('streams_per_tls',5))
    if previous == source and old == new:
        yield new
        return
    replace = previous != source
    if replace:
        files = old_files(old, previous)
        for target, data in backups(files, previous).items():
            atomic_code(target, data)
    try:
        if replace:
            atomic_code(BASE/'relay.py', source)
            atomic_code(UNIT, service_text(new).encode())
            UNIT.chmod(0o644)
            for path in (DROP,BIN):
                if path in files:
                    path.unlink()
            ctl('daemon-reload')
        atomic_settings(new)
        if replace:
            ctl('restart', NAME)
            wait_ready(new)
        else:
            apply_running(new)
        yield new
    except BaseException:
        say('Restoring previous local version and settings.')
        if replace:
            atomic_code(BASE/'relay.py', previous)
            for path, data in files.items():
                atomic_code(path,data)
            UNIT.chmod(0o644)
            ctl('daemon-reload')
        atomic_settings(old)
        if replace:
            ctl('restart', NAME)
        else:
            apply_running(old)
        raise


def peer_limit(old, request, source):
    if old is None or any(request[k] != old[k] for k in ('ir','de','link','ports','pool','pair')):
        raise RuntimeError('Different server pair, link or port list.')
    if request['action']=='upgrade':
        check_targets(old['ports'])
    n = select_limit(request)
    with stage_limit(old,n,source,request['action'],request['auto_capacity'],request.get('size')):
        send_record(sys.stdout.buffer, {'limit': n})
        if consume(sys.stdin.buffer).get('commit') != old['pair']:
            raise RuntimeError('No entry confirmation')
    send_record(sys.stdout.buffer, {'ok': True})


def set_limit(cfg, args, source):
    check_upgrade(cfg, source, args.action)
    requested = args.max_active
    automatic = requested is None
    size=getattr(args,'streams',None)
    request = dict(cfg, action=args.action, auto_capacity=automatic, size=size, floor=cfg.get('max_active',160), max_active=requested, suggested=suggested_limit(),
                   ssh_port=args.ssh_port or cfg['ssh_port'])
    if args.action == 'upgrade':
        say('Upgrading 2.0/2.1/2.2 restarts TCP Pilot on both hosts. Current sessions will reconnect via their clients.')
    proc = remote(request, source)
    try:
        n = capacity(consume(proc.stdout)['limit'])
        if requested is not None and n != requested:
            raise RuntimeError('Unexpected session limit from exit')
        with stage_limit(cfg,n,source,args.action,automatic,size) as new:
            if args.action == 'upgrade':
                a.run(probe(new, BASE))
            send_record(proc.stdin, {'commit': cfg['pair']})
        if consume(proc.stdout).get('ok') is not True:
            raise RuntimeError('No final confirmation from exit')
    finally:
        finish(proc)
    log(f"TCP Pilot {VERSION} | both hosts updated | max_active={n}")
    describe(new)
    if n == 160 and requested is None:
        say('Low available memory on at least one host. Review free -h before raising the limit.')
    log('Run status after real traffic. Watch busy, open_sockets and peak_sockets.')


def peer_update(old, request):
    incoming = validated(request['ports'], old['link'])
    if request['action'] != 'sync' and old['ports'] != request['previous']:
        raise RuntimeError('Port lists differ. Use list, then sync on the entry.')
    check_targets(set(incoming) - set(old['ports']))
    new = update_ports(old, incoming)
    try:
        send_record(sys.stdout.buffer, {'ready': incoming})
        if consume(sys.stdin.buffer).get('commit') != old['pair']:
            raise RuntimeError('No commit, rolling back')
    except BaseException:
        update_ports(new, old['ports'])
        raise
    send_record(sys.stdout.buffer, {'ok':True})


def receive_source(source):
    cfg = consume(sys.stdin.buffer)
    cfg['role'] = 'exit'
    if cfg['action'] in ('remove','change','sync','upgrade','capacity'):
        check_host(cfg['de'])
        old = installed()
        if old is not None and (old['role'] != 'exit' or old['pair'] != cfg['pair']):
            raise RuntimeError('The remote installation belongs to a different pair')
        if cfg['action'] in ('upgrade','capacity'):
            peer_limit(old, cfg, source)
        elif cfg['action'] == 'remove':
            cleanup()
            send_record(sys.stdout.buffer, {'removed':True})
        else:
            if old is None:
                raise RuntimeError('Exit not installed')
            peer_update(old,cfg)
        return
    if cfg['action'] != 'install':
        raise ValueError('Unknown peer operation')
    preflight(cfg)
    cfg['max_active'] = select_limit(cfg)
    cfg.pop('suggested', None)
    public = cfg.pop('public')
    pem = setup(cfg, source)
    try:
        trust(BASE, public)
        launch(cfg)
        send_record(sys.stdout.buffer, {'public': pem, 'limit': cfg['max_active']})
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

def install(cfg, source):
    cfg['local_ir']=local_entry(cfg['ir'],cfg['de'])
    preflight(cfg)
    cfg['pair'] = os.urandom(16).hex()
    public = setup(cfg, source)
    committed = False
    try:
        say(f"SSH to {cfg['de']}. Verify any new host fingerprint before accepting it.")
        proc = remote(dict(cfg, public=public, suggested=suggested_limit()), source)
        try:
            ack = consume(proc.stdout)
            trust(BASE, ack['public'])
            cfg['max_active'] = capacity(ack['limit'])
            atomic_settings(cfg)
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
    log(f"READY | {stats['ready']} shared TLS connections available")
    describe(cfg)
    log("Use the entry IPv4 and the SAME user port as on Xray. App playback is not tested.")


def change(cfg, action, requested, source, ssh_port):
    before = set(cfg['ports'])
    wanted = set(requested)
    if action == 'add':
        if before & wanted:
            raise ValueError(f'Already present: {sorted(before & wanted)}')
        after = before | wanted
    elif action == 'remove-ports':
        if wanted - before:
            raise ValueError(f'Not present: {sorted(wanted - before)}')
        after = before - wanted
        if not after:
            raise ValueError('Keep at least one user port. Use remove for full uninstall.')
    else:
        after = before
    ports = validated(sorted(after), cfg['link'])
    added = sorted(after - before)
    check_bind(cfg.get('local_ir',cfg['ir']), added)
    request = dict(cfg, ports=ports, previous=cfg['ports'], ssh_port=ssh_port,
                   action='sync' if action=='sync' else 'change')
    proc = remote(request, source)
    committed = False
    new = None
    try:
        if consume(proc.stdout).get('ready') != ports:
            raise RuntimeError('Unexpected remote port list')
        checks = ports if action=='sync' else added
        if checks:
            a.run(probe(dict(cfg,ports=ports), BASE, checks))
        new = update_ports(cfg, ports)
        send_record(proc.stdin, {'commit':cfg['pair']})
        committed = True
        if not consume(proc.stdout).get('ok'):
            raise RuntimeError('No acknowledgement')
    except BaseException:
        if committed:
            say('SSH interrupted after commit. Check list and run sync on the entry.')
        elif new is not None:
            update_ports(new, cfg['ports'])
        raise
    finally:
        finish(proc)
    log('Port list applied on both servers.')
    describe(new)

def ipv4(s):
    address = ipaddress.IPv4Address(s)
    if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_reserved:
        raise ValueError('Expected a unicast IPv4 address')
    return str(address)

def prompt(value, title, convert):
    if value is not None:
        return value
    if not sys.stdin.isatty():
        raise ValueError(f'Missing {title}. Provide explicit command line flags.')
    return convert(input(title+': ').strip())


def install_options(args):
    ir = prompt(args.ir, 'Entry IPv4 (this server)', ipv4)
    de = prompt(args.de, 'Exit IPv4 (server with Xray)', ipv4)
    if ir == de:
        raise ValueError('Entry and exit must be different servers')
    ports = prompt(args.ports, 'User TCP ports on BOTH servers (e.g. 18001,18002,18003-18005)', ports_from_text)
    link = args.link
    if link is None:
        link = next(p for p in range(24682, 65536) if p not in ports and p != args.ssh_port)
    if link == args.ssh_port:
        raise ValueError('Use a different link port from exit SSH')
    return dict(role='entry', action='install', ir=ir, de=de, ports=validated(ports,link),
                link=link, ssh_port=args.ssh_port, tester=args.tester,
                streams_per_tls=args.streams,auto_capacity=args.max_active is None,
                pool=args.pool, enable=args.enable, max_active=getattr(args,'max_active',None))


@contextlib.contextmanager
def operation_lock():
    # Serialize both halves, including accidental concurrent installers.
    path = RUN.parent / (NAME+'.lock')
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Another TCP Pilot operation is running') from None
        yield
    finally:
        os.close(fd)


def main():
    if len(sys.argv)==4 and sys.argv[1]=='_child':
        creds = Path(os.environ['CREDENTIALS_DIRECTORY'])
        cfg = json.loads((creds/'settings.json').read_text())
        with socket.socket(fileno=int(sys.argv[2])) as channel:
            a.run(Child(channel, globals(), cfg, creds, int(sys.argv[3])).run())
        return
    if sys.argv[1:] == ['run']:
        a.run(run())
        return
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    actions = cli.add_subparsers(dest='action', required=True)
    setup_cli = actions.add_parser('install', help='Install a new pair from this entry')
    setup_cli.add_argument('--ir', type=ipv4, help='Entry IPv4 address')
    setup_cli.add_argument('--de', type=ipv4, help='Exit IPv4 address')
    setup_cli.add_argument('--link', type=number, help='Inter-server TCP port (default 24682 if distinct)')
    setup_cli.add_argument('--streams',type=width,default=5)
    setup_cli.add_argument('--pool', type=int, default=8, choices=range(1,17))
    setup_cli.add_argument('--tester', type=ipv4, help='Accept only this source IPv4 at entry')
    setup_cli.add_argument('--enable', action='store_true', help='Start on future boots')
    setup_cli.add_argument('--ssh-port', type=number, default=22)
    setup_cli.add_argument('--ports', type=ports_from_text, help='TCP ports, e.g. 18001,18002,18005-18010')
    setup_cli.add_argument('--max-active', type=capacity, help='Total concurrent user connections (160 or more, default resource-based automatic)')
    for action, desc in [('upgrade','Update an original 2.0/2.1/2.2 pair in place'), ('capacity','Change total connection limit live')]:
        sub = actions.add_parser(action, help=desc)
        flags=sub.add_mutually_exclusive_group(required=action=='capacity')
        flags.add_argument('--max-active',type=capacity)
        flags.add_argument('--auto',action='store_true')
        if action=='upgrade':
            sub.add_argument('--streams',type=width)
        sub.add_argument('--ssh-port', type=number)
    for action,help_text in [('add','Add ports live'), ('remove-ports','Stop accepting new connections on selected ports'),
                             ('remove','Uninstall on both hosts'), ('sync','Reconcile exit to entry after interrupted SSH')]:
        sub = actions.add_parser(action, help=help_text)
        sub.add_argument('--ssh-port', type=number)
        if action in ('add','remove-ports'):
            sub.add_argument('--ports', type=ports_from_text, help='User TCP port list or range')
    actions.add_parser('streams',help='New connections per TLS link, 1..5').add_argument('size',type=width)
    for action in ('status','list','probe','remove-local'):
        actions.add_parser(action)
    args = cli.parse_args()
    if os.geteuid() != 0:
        raise RuntimeError('Run as root')
    with operation_lock():
        management(args)


def management(args):
    if args.action=='install':
        cfg = install_options(args)
        describe(cfg)
        say('Restrict public access with a firewall or --tester if needed.')
        install(cfg, Path(__file__).read_bytes())
        return
    cfg = installed()
    if not cfg:
        raise RuntimeError('No TCP Pilot installation here.')
    if args.action == 'remove-local':
        cleanup()
        log('Removed this host only.')
    elif args.action == 'list':
        describe(cfg)
    elif args.action == 'status':
        describe(cfg)
        sp.run(['systemctl','is-active',NAME])
        path = RUN / 'stats.json'
        if path.exists():
            log(path.read_text().strip())
        else:
            sp.run(['journalctl','-u',NAME,'-n','8','--no-pager'])
    elif cfg['role'] != 'entry':
        raise RuntimeError('Run on the entry host')
    elif args.action=='streams':
        new=dict(cfg,streams_per_tls=args.size)
        if args.size>1:
            a.run(probe(new,BASE,[cfg['ports'][0]]))
        atomic_settings(new)
        try:
            apply_running(new)
        except BaseException:
            atomic_settings(cfg)
            apply_running(cfg)
            raise
        log(f'New sessions: up to {args.size} per TLS link. Existing sessions unchanged.')
    elif args.action in ('upgrade','capacity'):
        set_limit(cfg, args, Path(__file__).read_bytes())
    elif args.action == 'probe':
        a.run(probe(cfg, BASE))
    elif args.action in ('add','remove-ports','sync'):
        ports = [] if args.action=='sync' else prompt(args.ports, 'User TCP ports', ports_from_text)
        change(cfg,args.action,ports,Path(__file__).read_bytes(),args.ssh_port or cfg['ssh_port'])
    elif args.action == 'remove':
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
        os.umask(0o077)
        if __name__ == '__peer__':
            with operation_lock():
                receive_source(SOURCE)
        else:
            main()
    except Exception as e:
        say(f'ERROR {type(e).__name__} {e}')
        sys.exit(1)
