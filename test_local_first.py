import contextlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
import fou,reverse,tap

menu=runpy.run_path('bestvpn.tunnels')
pair=dict(ir='192.0.2.1',de='192.0.2.2',side='entry',ports=[41680,42760],net='10.80.0.0/30',
          mtu=1400,link=5555,ssh=22,id='abcd'*6)

class LocalFirst(unittest.TestCase):
    def test_reverse(self):
        for n in range(4,8):
            for answer in ('','n','y'):
                events=[]
                def prompt(_):
                    self.assertEqual(events,['iran'])
                    return answer
                def ssh(*args):
                    events.append('exit')
                    raise OSError('exit rebuilt')
                with patch.object(reverse,'service',side_effect=lambda *a:events.append('iran')),patch.object(
                        reverse,'call',side_effect=ssh),patch('builtins.input',prompt):
                    reverse.remove_pair(n,pair)
                self.assertEqual(events,['iran','exit'] if answer=='y' else ['iran'])

    def test_local_error_stops_ssh(self):
        with patch.object(reverse,'service',side_effect=RuntimeError()),patch.object(reverse,'call') as ssh:
            with self.assertRaises(RuntimeError):
                reverse.remove_pair(7,pair)
            ssh.assert_not_called()

    def test_tap_fou(self):
        for mod,method in ((tap,'manage'),(fou,'action')):
            with tempfile.TemporaryDirectory() as d:
                (Path(d)/'pair.json').write_text(json.dumps(pair))
                with patch.object(mod,'ROOT',Path(d)),patch.object(mod,method) as local,patch.object(mod,'remote') as ssh,patch('builtins.input',side_effect=['7','REMOVE','']):
                    mod.menu(None)
                    local.assert_called_once()
                    ssh.assert_not_called()

    def test_pilot(self):
        p=dict(operation_lock=contextlib.nullcontext,cleanup=Mock(),remote=Mock())
        fn=menu['remove_pilot']
        with patch.dict(fn.__globals__,check_pair=Mock(),PILOT=Path('tcp-pilot.py')),patch('builtins.input',return_value=''):
            fn(p,pair)
        p['cleanup'].assert_called_once()
        p['remote'].assert_not_called()

    def test_atlax(self):
        a=dict(local_config=lambda:dict(role='relay',germany=pair['de']),local_identity=lambda c:{},
               remove_local=Mock(),ssh_session=Mock())
        fn=menu['remove_atlax']
        with patch.dict(fn.__globals__,digest=lambda _:menu['ATLAX_HASH']),patch('runpy.run_path',return_value=a),patch('builtins.input',return_value='n'):
            fn()
        a['remove_local'].assert_called_once()
        a['ssh_session'].assert_not_called()

    def test_tls(self):
        rows=[(pair['ir'],pair['de'],port,23456+i,22) for i,port in enumerate(pair['ports'])]
        host=Mock()
        t=dict(locked=contextlib.nullcontext,inventory=lambda:{r[2]:r for r in rows},select=Mock(),
               Host=lambda _:host,Remote=Mock())
        with patch('builtins.input',return_value=''):
            menu['remove_tls'](t,rows)
        self.assertEqual(host.remove.call_count,2)
        t['Remote'].assert_not_called()

    def test_fou(self):
        fou.validate(pair)
        for key,v in [('link',0),('net','10.80.0.0/24'),('ports',[22]),('ports',[443,443]),('mtu',1550)]:
            with self.assertRaises(ValueError):
                fou.validate(dict(pair,**{key:v}))
        rules=list(fou.rules(pair))
        self.assertEqual(sum('DNAT --to-destination' in spec for _,_,spec in rules),2)
        self.assertTrue(all('bvpfou-'+pair['id'] in fou.firewall(pair,rule,'-D') for rule in rules))
        self.assertFalse(any(t=='nat' for t,_,_ in fou.rules(dict(pair,side='exit'))))
