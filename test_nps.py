import unittest,runpy,secrets,os,socket,socketserver,subprocess,tempfile,threading,time,concurrent.futures as cf
from pathlib import Path
n=runpy.run_path(str(Path(__file__).with_name('nps.py')))
def pair(ports):
 return dict(ir='192.0.2.1',de='192.0.2.2',link=27467,ssh=22,id='a'*32,ports=ports)
class TestNPS(unittest.TestCase):
 def test_ports(self):
  for ports in [[],[22],[27467],[1,1],[0],[70000],list(range(5000,5129))]:
   with self.assertRaises(ValueError):n['validate'](pair(ports))
  c=pair(list(range(5000,5128)))
  self.assertEqual(n['config'](c,True,'a'*64).count('target_addr='),128)
  self.assertIn('allow_ports='+','.join(map(str,c['ports'])),n['config'](c,False,'a'*64))
 @unittest.skipUnless(os.environ.get('TEST_NPS')=='1','local integration')
 def test_echo(self):
  class E(socketserver.BaseRequestHandler):
   def handle(self):
    data=self.request.makefile('rb').read(4096)
    self.request.sendall(str(self.server.server_address[1]).encode()+data)
  with tempfile.TemporaryDirectory() as tmp:
   sv=[];procs=[]
   try:
    for i in range(8):
     t=socketserver.ThreadingTCPServer(('127.0.0.1',0),E);sv.append(t)
     threading.Thread(target=t.serve_forever,daemon=True).start()
    ports=[t.server_address[1] for t in sv]
    front=[]
    for _ in ports:
     t=socket.socket();t.bind(('127.0.0.1',0));front.append(t)
    incoming=[t.getsockname()[1] for t in front]
    for t in front:t.close()
    c=pair(incoming);token=secrets.token_hex(32)
    for ex,b in enumerate(['nps','npc']):
     d=Path(tmp)/b;f=d/'conf'/(b+'.conf');f.parent.mkdir(parents=True)
     data=n['config'](c,ex,token).replace(c['ir'],'127.0.0.1')
     for a,bp in zip(incoming,ports):data=data.replace('target_addr=127.0.0.1:'+str(a)+'\n','target_addr=127.0.0.1:'+str(bp)+'\n')
     f.write_text(data)
     cmd=[str(Path(os.environ['NP_BIN'])/b),('-config=' if ex else '-conf_path=')+str(f)]
     procs.append(subprocess.Popen(cmd,cwd=d,env={'PATH':os.environ['PATH'],'HOME':str(d)},stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT))
     time.sleep(.6)
    for _ in range(60):
     try:socket.create_connection(('127.0.0.1',incoming[0]),1).close();break
     except OSError:time.sleep(.2)
    def test(i):
     p=ports[i%8];data=os.urandom(4096);expected=str(p).encode()+data
     with socket.create_connection(('127.0.0.1',incoming[i%8]),6) as sock:
      sock.sendall(data)
      with sock.makefile('rb') as r:self.assertEqual(r.read(len(expected)),expected)
    with cf.ThreadPoolExecutor(16) as pool:list(pool.map(test,range(64)))
   finally:
    for p in procs:p.terminate();p.wait(timeout=5)
    for t in sv:t.shutdown();t.server_close()
if __name__=='__main__':unittest.main()
