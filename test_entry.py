import runpy, unittest, json
from unittest.mock import patch
import reverse
m=runpy.run_path('bestvpn.tunnels')
ip='94.183.166.111'
class Entry(unittest.TestCase):
    def detect(self,ips,src):
        data=[{'addr_info':[{'local':i} for i in ips]}]
        with patch('subprocess.check_output',side_effect=[json.dumps(data),json.dumps([{'prefsrc':src}])]):
            return m['detect_entry']()
    def test_select(self):
        self.assertEqual(self.detect(['10.0.0.1',ip,'8.8.8.8'],ip),ip)
        self.assertEqual(self.detect([ip],None),ip)
        self.assertEqual(self.detect(['8.8.8.8',ip],None),'')
        self.assertEqual(self.detect(['10.0.0.1'],'10.0.0.1'),'')
        with patch('subprocess.check_output',side_effect=FileNotFoundError):
            self.assertEqual(m['detect_entry'](),'')
    def test_default_and_override(self):
        with patch.dict(m['ask_entry'].__globals__,ENTRY_IP=ip):
            for answer,expected in [('',ip),('8.8.8.8','8.8.8.8')]:
                with patch('builtins.input',return_value=answer) as prompt:
                    self.assertEqual(m['ask_entry'](),expected)
                    self.assertIn('['+ip+']',prompt.call_args.args[0])
    def test_all_reverse(self):
        for n in range(4,8):
            with patch.object(reverse,'require_free'),patch.object(reverse,'check_entry') as check,patch('builtins.input',side_effect=['185.253.116.83','8443','','','no']):
                reverse.install(n,lambda:ip)
                self.assertEqual(check.call_args.args[0],ip)
