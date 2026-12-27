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

    def test_gost_ports(self):
        self.assertEqual(r.parse_gost_ports('41680, 42760'),[41680,42760])
        for raw in ('','41680,','41680-42760','41680,41680','1023','65536','-1',
                    ','.join(map(str,range(2000,2065)))):
            with self.assertRaises(ValueError):
                r.parse_gost_ports(raw)
        self.assertIn('both 7001',self.simulate(['41680,7001','7001']))

    def test_second_listener(self):
        c=dict(number=7,port=41680,ports=[41680,42760])
        rows=['LISTEN 0 128 0.0.0.0:%s *:* users:((engine,pid=22,fd=4))' % p for p in c['ports']]
        for count in (1,2):
            with patch.object(r.sp,'check_output',side_effect=['22',chr(10).join(rows[:count])]):
                self.assertEqual(r.listener(c),count==2)
        with patch.object(r,'require_free'),patch.object(socket,'create_connection') as connect:
            r.preflight(7,c)
            self.assertEqual([x.args[0][1] for x in connect.call_args_list],c['ports'])

    def test_closing_connection(self):
        with socket.socket() as server, socket.socket() as client:
            server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            server.bind(('127.0.0.1',0))
            server.listen()
            p=server.getsockname()[1]
            client.connect(server.getsockname())
            conn,_=server.accept()
            with conn:
                server.close()
                conn.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(1),b'')
                with socket.socket() as strict:
                    with self.assertRaises(OSError):
                        strict.bind(('0.0.0.0',p))
                r.check_entry('127.0.0.1',[p],0)

    def test_active_reusable_listener(self):
        with socket.socket() as server:
            server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            server.bind(('127.0.0.1',0))
            server.listen()
            with self.assertRaises(RuntimeError):
                r.check_entry('127.0.0.1',[server.getsockname()[1]],0)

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
