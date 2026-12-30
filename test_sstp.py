import json,runpy,unittest,tempfile
from pathlib import Path
from unittest.mock import patch
import sstp as s

class SSTP(unittest.TestCase):
    def setUp(self):
        self.c=dict(ir='192.0.2.1',de='192.0.2.2',ssh=22,link=27441,ports=[41680,42760],id='a'*24)
    def test_order(self):
        g=runpy.run_path('bestvpn.tunnels')
        self.assertEqual(list(g['MENU_IDS'].values()),[10,1,2,3,4,5,6,7,9,11,12,13,14,15,16,17])
        self.assertIn('UDP',g['TUNNELS'][g['MENU_IDS'][1]][1])
    def test_ports(self):
        s.validate(self.c)
        for kw in [dict(ports=[22]),dict(link=65529),dict(ports=[27448]),dict(ports=[1,1]),dict(de=self.c['ir'])]:
            with self.assertRaises(ValueError):
                s.validate(dict(self.c,**kw))
    def test_router(self):
        cfg=s.router(self.c)
        self.assertEqual(cfg.count('maxconn 20000'),1)
        self.assertEqual(cfg.count('server link'),16)
        for i in s.LINKS:
            for port in self.c['ports']:
                self.assertIn(f'10.97.{i}.2:{port} source 10.97.{i}.1',cfg)
            self.assertIn('port='+str(27440+i),s.config(self.c,i,True,''))
            self.assertIn('192.0.2.2:'+str(27440+i),s.config(self.c,i,False,''))
    def test_local_first(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'pair.json'
            f.write_text(json.dumps(dict(server=False,pair=self.c)))
            events=[]
            with patch.object(s,'PAIR',f),patch.object(s,'manage',side_effect=lambda *a:events.append('local')),patch.object(s,'remote',side_effect=lambda *a:events.append('exit')):
                for answer in ['','y']:
                    with patch('builtins.input',side_effect=['7','REMOVE',answer]):
                        s.menu(None)
            self.assertEqual(events,['local','local','exit'])
    def test_dashboard(self):
        g=runpy.run_path('bestvpn.tunnels')
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'etc/bvpn-sstp/pair.json'
            p.parent.mkdir(parents=True)
            p.write_text(json.dumps(dict(server=False,pair=self.c)))
            rows=list(g['managed_links'](Path(d)))
            self.assertEqual(len(rows),8)
            self.assertEqual(rows[-1],(11,'bvpn-sstp@8','192.0.2.2',27448))
