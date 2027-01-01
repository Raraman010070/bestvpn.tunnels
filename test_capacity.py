import re, runpy, unittest
from unittest.mock import patch
import sstp, tap, realm, steady, reverse, nps, orbien, xhttp

class Capacity(unittest.TestCase):
    def setUp(self):
        self.c = dict(ir='192.0.2.1', de='192.0.2.2', ssh=22, link=27441,
                      ports=[41680,42760], id='a'*32, links=8, number=10)
    def test_no_fixed_proxy_ceiling(self):
        c=self.c
        tun=runpy.run_path('tap.py',init_globals={'TUN_MODE':True})
        for config in (sstp.router(c), tap.router(c), tun['router'](dict(c,links=16)),
                       realm.cfg(c,False),steady.cfg(c)):
            self.assertNotRegex(config,r'(?m)^\s*maxconn\s+')
            self.assertIn('mode tcp',config)
    def test_descriptor_budget(self):
        for unit in (sstp.units(self.c,False)[sstp.ROUTER],realm.unit(False),
                     steady.unit(True),nps.unit(False),orbien.unit(False),xhttp.unit(False)):
            self.assertIn('LimitNOFILE=262144',unit)
    def test_pilot_manual_and_dynamic(self):
        p=runpy.run_path('tcp-pilot.py')
        self.assertEqual(p['capacity'](50000),50000)
        with self.assertRaises(ValueError):p['capacity'](159)
        with patch.dict(p['suggested_limit'].__globals__,resources=lambda **kw:(32,32000,64000)):
            self.assertGreater(p['suggested_limit'](),8192)
