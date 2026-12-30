import json,unittest,runpy
from unittest.mock import patch
import sstp,tap,steady,realm,nps,xhttp,fou
g=runpy.run_path('bestvpn.tunnels')
pub='8.8.8.8'
local='10.10.0.10'
de='192.0.2.2'
def pair():
    return dict(ir=pub,de=de,ports=[29630,17490],link=27463,ssh=22,id='1'*32)
def ips(*addr):
    return json.dumps([dict(addr_info=[dict(local=a) for a in addr])])
def route(ip):
    return json.dumps([dict(prefsrc=ip)])
class NAT(unittest.TestCase):
    def setUp(self):
        g['PUBLIC_CACHE'].clear()
        self.c=dict(pair(),local_ir=local)
    def test_default(self):
        for addr in [local,'100.64.5.1','172.31.0.2','192.168.9.9']:
            with patch('subprocess.check_output',side_effect=[ips(addr),route(addr),OSError(),pub+'\n']):
                self.assertFalse(g['detect_entry']())
                self.assertEqual(g['lookup_public'](addr),pub)
            c=pair()
            with patch('subprocess.check_output',side_effect=[ips(addr),route(addr)]):
                g['ask_entry'].resolve(c)
            self.assertEqual(c['local_ir'],addr)
            self.assertEqual(c['ir'],pub)
    def test_direct_and_multi(self):
        with patch('subprocess.check_output',return_value=ips(local,pub,'8.8.8.8')):
            self.assertEqual(g['local_entry'](pub,de),pub)
        with patch('subprocess.check_output',side_effect=[ips('1.1.1.1'),route('1.1.1.1')]):
            with self.assertRaises(ValueError):g['local_entry'](pub,de)
    def test_offline(self):
        with patch('subprocess.check_output',side_effect=OSError()):
            self.assertEqual(g['lookup_public'](local),'')
    def test_forward(self):
        c=self.c
        for txt in [sstp.router(c),tap.router(c),realm.cfg(c,False),steady.worker(c)]:
            self.assertIn(local,txt)
            self.assertNotIn(pub,txt)
        self.assertIn('local '+local,tap.config(c,1,False,'fake'))
        self.assertIn(pub,sstp.config(c,1,True,'test'))
        self.assertIn(pub,steady.filter_text(c))
        self.assertIn(pub,realm.filter_text(c))
        self.assertEqual(xhttp.configs(c,'a','b',1234)[1]['inbounds'][0]['listen'],local)
    def test_reverse(self):
        self.assertIn('server_addr='+pub,nps.config(self.c,True,'a'*64))
        self.assertIn('server_ip='+local,nps.config(self.c,True,'a'*64))
        self.assertIn('bridge_ip='+local,nps.config(self.c,False,'a'*64))
        self.assertIn(local,nps.filter_text(self.c))
        self.assertEqual(fou.endpoints(dict(self.c,side='entry',net='10.80.0.0/30'))[:2],(local,de))
    def test_real_prompt(self):
        for mod,fn,args in [(sstp,sstp.install,[de,'29630,17490','','','INSTALL']),(steady,steady.setup,[de,'29630,17490','',''])]:
            with patch.dict(g['ask_entry'].__globals__,ENTRY_IP=pub),patch('builtins.input',side_effect=['']+args),patch('subprocess.check_output',side_effect=[ips(local),route(local)]),patch.object(mod,'preflight',side_effect=InterruptedError()) as check:
                with self.assertRaises(InterruptedError):fn(g['ask_entry'])
                self.assertEqual(check.call_args.args[0]['local_ir'],local)
