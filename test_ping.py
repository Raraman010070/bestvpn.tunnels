import io, runpy, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

class PingMenu(unittest.TestCase):
    def exercise(self, path, choices):
        m=runpy.run_path('bestvpn.tunnels')['main']
        buf=io.StringIO()
        with patch.dict(m.__globals__,PING_SETTING=path,detect_entry=lambda:''), patch('os.geteuid',return_value=0), patch('builtins.input',side_effect=choices), redirect_stdout(buf):
            m()
        return buf.getvalue()

    def test_action(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'setting'
            f.write_text('0\n')
            self.assertIn('closing ping',self.exercise(f,['0']))
            self.assertEqual(f.read_text(),'0\n')
            result=self.exercise(f,['8','','8','','0'])
            self.assertIn('replies: enabled',result)
            self.assertIn('replies: disabled',result)
            self.assertIn('enable ping',result)
            self.assertEqual(f.read_text(),'0\n')
            self.exercise(f,['8','','0'])
            self.assertEqual(f.read_text(),'1\n')
            self.exercise(f,['8','','0'])
            self.assertEqual(f.read_text(),'0\n')

    def test_consecutive_choices(self):
        for start in ('0','1'):
            with tempfile.TemporaryDirectory() as d:
                f=Path(d)/'setting'
                f.write_text(start)
                result=self.exercise(f,['8','8','0'])
                self.assertEqual(f.read_text().strip(),start)
                for value in ('0','1'):
                    self.assertEqual(result.count('icmp_echo_ignore_all='+value),1)

    def test_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'setting'
            f.write_text('other')
            self.assertIn('FAILED:',self.exercise(f,['8','','0']))
            self.assertEqual(f.read_text(),'other')

    def test_error(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIn('FAILED:',self.exercise(Path(d),['8','','0']))
