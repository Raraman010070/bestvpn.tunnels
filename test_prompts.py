import contextlib, io, socket, unittest
from unittest.mock import patch
import reverse as r

class Prompts(unittest.TestCase):
    def simulate(self, answers):
        out=io.StringIO()
        data=iter(['1','127.0.0.1','192.0.2.2',*answers,'','0'])
        def ask(prompt):
            print(prompt)
            return next(data)
        with patch.object(r,'require_free'),patch.object(r,'call') as ssh,patch('builtins.input',ask),contextlib.redirect_stdout(out):
            r.menu(7)
        ssh.assert_not_called()
        self.assertIn('Press Enter to return',out.getvalue())
        return out.getvalue()

    def test_used_port(self):
        with socket.socket() as sock:
            sock.bind(('0.0.0.0',0))
            sock.listen()
            p=str(sock.getsockname()[1])
            text=self.simulate([p,'7001' if p!='7001' else '7002'])
            self.assertIn('FAILED: Iran user TCP port '+p,text)
            self.assertNotIn('Exit SSH port',text)

    def test_collision(self):
        self.assertIn('both 7001',self.simulate(['7001','7001']))

    @patch.object(r,'check_entry')
    def test_confirmation(self,check):
        for port in ['22','']:
            text=self.simulate(['28721','',port,'no'])
            self.assertIn('Type INSTALL to proceed',text)
            self.assertIn('CANCELLED',text)
        self.assertIn('FAILED: Exit SSH port',self.simulate(['28721','','65536']))

if __name__=='__main__':
    unittest.main()
