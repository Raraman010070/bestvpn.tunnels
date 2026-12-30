import json,runpy,shlex,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import tap

class Tun(unittest.TestCase):
    def setUp(self):
        self.t=runpy.run_path('tap.py',init_globals={'TUN_MODE':True})
        self.c=dict(links=16,number=12,ir='192.0.2.1',de='192.0.2.2',link=27541,ssh=22,ports=list(range(41000,41008)))

    def test_isolation(self):
        for key in ('ROOT','BBR','FILTER','ROUTER','TEMPLATE','RUNTIME'):
            self.assertNotEqual(self.t[key],getattr(tap,key))
        self.assertFalse(set(self.t['UNITS'])&set(tap.UNITS))
        self.assertEqual(self.t['FIRST'],27541)
        self.assertIn('maxconn 12000',tap.router(dict(self.c,links=8)))
        self.assertEqual(tap.address(1,1),'10.96.51.1')

    def test_routes(self):
        cfg=self.t['router'](self.c)
        self.assertIn('maxconn 20000',cfg)
        self.assertEqual(cfg.count('server link'),128)
        for i in self.t['LINKS']:
            for p in self.c['ports']:
                self.assertIn(f'10.98.{i}.2:{p} source 10.98.{i}.1',cfg)
            for server in [True,False]:
                a,b=(2,1) if server else (1,2)
                text=self.t['config'](self.c,i,server,'fingerprint')
                for line in (f'dev tunbv{i}','dev-type tun','topology p2p','disable-dco',
                            f'ifconfig 10.98.{i}.{a} 10.98.{i}.{b}','data-ciphers AES-256-GCM',
                            'peer-fingerprint fingerprint','tun-mtu 1400'):
                    self.assertIn(line,text.splitlines())
                self.assertIn('tcp4-server' if server else 'tcp4-client',text)
                self.assertIn(f' {27540+i}\n',text)

    def test_remote_mode(self):
        with patch('subprocess.check_output',return_value=b'') as ssh:
            self.t['remote'](self.c,'start')
            code=shlex.split(ssh.call_args.args[0][-1])[-1]
        ns={}
        exec(code.removesuffix('peer()\n'),ns)
        self.assertEqual(ns['ROOT'],Path('/etc/bvpn-tun'))
        self.assertEqual(ns['UNITS'],self.t['UNITS'])

    def test_dashboard(self):
        g=runpy.run_path('bestvpn.tunnels')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            p=root/'etc/bvpn-tun/pair.json'
            p.parent.mkdir(parents=True)
            p.write_text(json.dumps(self.c))
            rows=list(g['managed_links'](root))
            self.assertEqual(len(rows),16)
            self.assertEqual(rows[-1],(12,'bvpn-tun@16','192.0.2.2',27556))
            with patch('subprocess.check_output',return_value='0 0 192.0.2.1:1234 192.0.2.2:27556 users:(("openvpn",pid=77,fd=5))'):
                self.assertEqual(g['established_links'](rows,{'bvpn-tun@16':{77}}),{'bvpn-tun@16'})

    def test_local_cleanup(self):
        menu=self.t['menu']
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'pair.json').write_text(json.dumps(self.c))
            with patch.dict(menu.__globals__,ROOT=Path(d)),patch('builtins.input',side_effect=['7','REMOVE','']),patch.dict(menu.__globals__,remote=self.fail,manage=lambda *a:self.assertEqual(a,(self.c,False,'remove'))):
                self.assertFalse(menu(None))

    def test_legacy(self):
        old=self.c.copy()
        del old['links']
        self.assertEqual(len(self.t['links_for'](old)),8)
        self.assertEqual(self.t['router'](old).count('server link'),64)
        fn=self.t['manage']
        with patch.dict(fn.__globals__,owned=lambda c:True,ctl=unittest.mock.Mock()):
            fn(old,True,'stop')
            fn.__globals__['ctl'].assert_called_once_with('stop',*self.t['UNITS'][:8])

    def test_last_port_collision(self):
        with patch('builtins.input',side_effect=['192.0.2.2','27556','','']):
            with self.assertRaises(ValueError):
                self.t['install'](lambda:'192.0.2.1')

    def test_selected_address(self):
        for i in self.t['LINKS']:
            cfg=self.t['config'](self.c,i,False,'fingerprint').splitlines()
            self.assertIn('local 192.0.2.1',cfg)
            self.assertIn('lport 0',cfg)
            self.assertNotIn('nobind',cfg)
            server=self.t['config'](self.c,i,True,'fingerprint').splitlines()
            self.assertIn('local 192.0.2.2',server)
            self.assertNotIn('lport 0',server)
