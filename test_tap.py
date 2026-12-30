import unittest, runpy, tempfile
from pathlib import Path
from unittest.mock import patch
import tap

class TestTap(unittest.TestCase):
    def test_ports(self):
        for n in (1,7,8,12,32):
            ports=list(range(41000,41000+n))
            self.assertEqual(tap.ports(', '.join(map(str,ports))),ports)
            cfg=tap.router(dict(ir='192.0.2.1',ports=ports))
            self.assertEqual(cfg.count('server link'),8*n)
            for p in ports:
                self.assertIn(f'bind 192.0.2.1:{p}\n',cfg)
                for i in tap.LINKS:
                    self.assertIn(f'link{i} 10.96.{50+i}.2:{p} source 10.96.{50+i}.1\n',cfg)
        for raw in ('','0','65536','22,22','22,','22,x'):
            with self.assertRaises(ValueError):
                tap.ports(raw)

    def test_roles(self):
        for i in tap.LINKS:
            for server in (False,True):
                cfg=tap.config(dict(ir="192.0.2.1",link=27001,de='192.0.2.2'),i,server,'fingerprint')
                self.assertIn('data-ciphers AES-256-GCM\n',cfg)
                self.assertIn(f' {27000+i}\n',cfg)
                self.assertIn('peer-fingerprint fingerprint',cfg)
                self.assertIn('tcp4-server' if server else 'tcp4-client',cfg)
                self.assertNotIn('udp',cfg)

    def test_dashboard(self):
        m=runpy.run_path('bestvpn.tunnels')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            p=root/'etc/bvpn-tap/pair.json'
            p.parent.mkdir(parents=True)
            p.write_text('{"link":27001,"de":"192.0.2.2"}')
            records=list(m['managed_links'](root))
            self.assertEqual(len(records),8)
            with patch('subprocess.check_output',return_value='0 0 192.0.2.1:1234 192.0.2.2:27008 users:(("openvpn",pid=77,fd=5))'):
                self.assertEqual(m['established_links'](records,{'bvpn-tap@8':{77}}),{'bvpn-tap@8'})
            p.unlink()
            self.assertEqual(list(m['managed_links'](root)),[])
