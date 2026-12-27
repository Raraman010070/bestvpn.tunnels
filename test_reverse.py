"""Run without systemd or root. Use --live in an isolated Linux amd64 CI runner."""
import json, tempfile, subprocess as sp, socket, sys, os, time, tomllib, runpy
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack
import threading
import reverse as r

def cleanup(proc):
    proc.terminate()
    try:
        proc.wait(timeout=4)
    except sp.TimeoutExpired:
        proc.kill()
        proc.wait()

def echo(sock):
    conn,_=sock.accept()
    with conn:
        conn.sendall(conn.recv(1024))

def test(n,live,root):
    entry=root/'entry'
    exitdir=root/'exit'
    entry.mkdir()
    exitdir.mkdir()
    c=dict(ir='127.0.0.1',port=32871,link=32701)
    if n==7:
        with socket.socket() as busy:
            busy.bind(('127.0.0.1',0))
            c['gost_ports']=r.gost_ports(c['port'],c['link'])
            assert not {c['port'],c['link'],busy.getsockname()[1]} & set(c['gost_ports'])
            assert not {31001,31002} & set(r.gost_ports(31001,31002))
    with ExitStack() as stack:
        if live:
            name=r.RELEASES[n][2]
            import zipfile
            with zipfile.ZipFile('bestvpn.tunnels-v4.0-beta.zip') as archive:
                pair=r.binaries(n,archive.read('archives/'+name))
            for d,data in zip((entry,exitdir),pair):
                (d/'engine').write_bytes(data)
                (d/'engine').chmod(0o700)
        else:
            stack.enter_context(patch.object(r,'keypair',side_effect=[('a','b'),('c','d')]))
            if n==6:
                stack.enter_context(patch.object(r.sp,'run'))
        s,k,a,b=r.configs(n,c,entry)
        for directory,files in ((entry,s),(exitdir,k)):
            for filename,content in files.items():
                (directory/filename).write_text(content)
                if filename.endswith('.toml'):
                    tomllib.loads(content)
                if filename.endswith('.json'):
                    json.loads(content)
        if n==4:
            assert tomllib.loads(k['client.toml'])['client']['data']['tunnels']==8
        if n in (5,7):
            sp.run(['openssl','verify','-verify_ip',c['ir'],'-CAfile',entry/'server.crt',exitdir/'server.crt'],check=True)
        if n==7:
            relay,front=json.loads(s['server.json'])['services']
            cfg=json.loads(k['client.json'])
            assert relay['listener']['type']=='tls' and relay['handler']['metadata']['bind']
            assert front['addr']=='0.0.0.0:32871'
            assert front['forwarder']['selector']['strategy']=='round'
            addresses=[x['addr'] for x in front['forwarder']['nodes']]
            assert len(set(addresses))==len(cfg['services'])==64
            assert addresses==[x['addr'] for x in cfg['services']]
            assert all(x['listener']=={'type':'rtcp','chain':'link'} and
                       x['forwarder']['nodes'][0]['addr']=='127.0.0.1:32871' for x in cfg['services'])
            assert cfg['chains'][0]['hops'][0]['nodes'][0]['dialer']['tls']['secure']
            sockets=''.join(f'LISTEN 0 128 {x} *:* users:((engine,pid=22,fd=4))\n' for x in addresses)
            for count,output in [(64,sockets),(63,sockets.replace('pid=22,','pid=222,',1)),(0,'')]:
                with patch.object(r.sp,'check_output',side_effect=['22',output]):
                    assert r.gost_ready(c)==count
        if not live:
            return
        backend=stack.enter_context(socket.socket())
        backend.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        backend.bind(('127.0.0.1',32872))
        backend.listen()
        threading.Thread(target=echo,args=(backend,),daemon=True).start()
        for filename in k:
            p=exitdir/filename
            p.write_text(p.read_text().replace('127.0.0.1:32871','127.0.0.1:32872').replace('localPort = 32871','localPort = 32872'))
        b=b.replace('127.0.0.1:32871','127.0.0.1:32872')
        log=stack.enter_context((entry/'log').open('w'))
        server=sp.Popen(['./engine',*a.split()],cwd=entry,stdout=log,stderr=log)
        stack.callback(cleanup,server)
        time.sleep(2)
        env=os.environ.copy()
        if n==6:
            import re
            fp=re.search(r'Fingerprint\s+([A-Za-z0-9+/]{43}=)',(entry/'log').read_text())[1]
            b=b.replace('FINGERPRINT',fp)
            env['AUTH']=k['auth.env'].strip().split('=',1)[1]
        client=sp.Popen(['./engine',*b.split()],cwd=exitdir,env=env,stdout=log,stderr=log)
        stack.callback(cleanup,client)
        if n==7:
            for _ in range(100):
                if r.gost_ready(c,str(server.pid))==64:
                    break
                time.sleep(.25)
            else:
                raise RuntimeError('Incomplete GOST pool')
        for i in range(25):
            try:
                conn=socket.create_connection(('127.0.0.1',32871),timeout=5)
            except OSError:
                time.sleep(1)
                continue
            with conn:
                conn.sendall(b'check')
                assert conn.recv(5,socket.MSG_WAITALL)==b'check'
            return
        raise RuntimeError('No reverse listener: '+r.LABELS[n])

if __name__=='__main__':
    for number in range(4,8):
        with tempfile.TemporaryDirectory() as d:
            test(number,'--live' in sys.argv,Path(d))
            print(r.LABELS[number],'OK')
    menu=runpy.run_path('bestvpn.tunnels')
    with patch('os.geteuid',return_value=0),patch('builtins.input',return_value='0'):
        menu['main']()
