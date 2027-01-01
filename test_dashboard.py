import io,json,runpy,tempfile,unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
import reverse

class Dashboard(unittest.TestCase):
    def setUp(self):
        self.menu=runpy.run_path('bestvpn.tunnels')
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.paths={}
        for i,name in enumerate(['tcp-pilot','tw-trial-8443','atlax-multi','bestvpn-molehill-entry',
                                 'bestvpn-frp-entry','bestvpn-chisel-entry','bestvpn-gost-entry'],1):
            peer=f'192.0.2.{i}'
            data=dict(ir='192.0.2.99',port=8443,de=peer,link=7000+i,number=i)
            path=self.root/'etc'/name/'pair.json'
            if i==1:
                data['role']='entry'
                path=path.with_name('settings.json')
            if i==3:
                data.update(role='relay',germany=peer)
                path=path.with_name('config.json')
            if i==2:
                path=self.root/'opt'/name/'private/owner'
            path.parent.mkdir(parents=True)
            path.write_text(f'tlswrapper-trial-v1 entry 192.0.2.99 {peer} 8443 7002' if i==2 else json.dumps(data))
            self.paths[i]=path

    def render(self,connected):
        rows=list(self.menu['managed_links'](self.root))
        services=detail=ss=''
        for n,u,peer,port in rows:
            services+=u+'.service loaded active running\n'
            detail+=f'Id={u}.service\nMainPID={100+n}\n\n'
            if n in connected:
                a,b=(40100,port) if n<=2 else (port,40100)
                ss+=f'0 0 192.0.2.99:{a} [::ffff:{peer}]:{b} users:(("test",pid={100+n},fd=3))\n'
        ss+='0 0 192.0.2.99:7007 192.0.2.7:40000 users:(("other",pid=999,fd=1))\n'
        out=io.StringIO()
        fn=self.menu['show_links']
        with patch.dict(fn.__globals__,managed_links=lambda:rows),patch('subprocess.check_output',side_effect=[services,detail,ss]),redirect_stdout(out):
            fn()
        return out.getvalue()

    def test_multiple_then_removed(self):
        text=self.render(range(1,8))
        self.assertEqual(text.count('TCP CONNECTED'),7)
        self.paths[7].unlink()
        text=self.render([6,7])
        self.assertIn('192.0.2.6',text)
        self.assertNotIn('192.0.2.7',text)
        for f in self.paths.values(): f.unlink(missing_ok=True)
        text=self.render([])
        self.assertIn('NOT CONNECTED',text)
        self.assertNotIn('192.0.2.',text)

    def test_wrong_owner(self):
        self.assertIn('NOT CONNECTED',self.render([]))

    def test_remove_returns_to_main(self):
        with patch.object(reverse,'names',return_value=(self.paths[7].parent,None,None)),patch.object(reverse,'call'),patch.object(reverse,'service'),patch('builtins.input',side_effect=['7','REMOVE','']):
            reverse.menu(7)

    def test_title(self):
        buf=io.StringIO()
        with redirect_stdout(buf):
            self.menu['heading']('test')
        self.assertIn('Telegram ID : https://t.me/raman_cv',buf.getvalue().split('bestvpn.tunnels')[1].splitlines()[1])

    def test_install_returns_directly_to_dashboard(self):
        main=self.menu['main']
        g=main.__globals__
        engine=dict(installed=lambda:None,ipv4=str,ports_from_text=lambda s:[int(s)],
                    number=int,width=int,inventory=dict,execute=lambda *args:None,
                    plan=lambda ir,de,ports,link,ssh,existing:[(ir,de,ports[0],link,ssh)])
        for n in range(1,8):
            with self.subTest(option=n):
                args=['','192.0.2.2']
                if n==1:
                    args+=['8443','n','y']
                elif n==2:
                    args+=['','8443','','y']
                elif n==3:
                    args+=['8443','','','y']
                else:
                    args+=['8443','','','INSTALL']
                answers=[str(n+1),'1',*args,'0']
                out=io.StringIO()
                module=engine if n==2 else vars(reverse)
                def digest(path):
                    return g['TW_HASH'] if n==2 else g['REVERSE_HASH']
                with patch.dict(g,local_entry=lambda ir,de:ir,detect_entry=lambda:'192.0.2.1',show_links=lambda:None,
                                ping_status=lambda:'enabled',library=lambda:self.root,
                                digest=digest,engine=lambda path:engine,run_cli=lambda *a:True,
                                atlax_cli=lambda *a:True),patch('os.geteuid',return_value=0), \
                     patch('runpy.run_path',return_value=module),patch.object(Path,'is_file',return_value=False), \
                     patch.object(reverse,'ARCHIVES',self.root),patch.object(reverse,'require_free'), \
                     patch.object(reverse,'check_entry'),patch.object(reverse,'call',return_value=b''), \
                     patch.object(reverse,'binaries',return_value=(b'',b'')), \
                     patch.object(reverse,'deploy',return_value=({},'')), \
                     patch.object(reverse,'molehill_ready',return_value=True),patch.object(reverse,'gost_ready',return_value=64),patch.object(reverse,'listener',return_value=True), \
                     patch('builtins.input',side_effect=answers) as prompts,redirect_stdout(out):
                    main()
                self.assertEqual(prompts.call_count,len(answers))
                self.assertEqual(out.getvalue().count('Iran IPv4:'),2)
                self.assertIn('SUCCESS: '+g['TUNNELS'][n][0]+' installed.',out.getvalue())
                self.assertFalse(any('Press Enter' in c.args[0] for c in prompts.call_args_list))
