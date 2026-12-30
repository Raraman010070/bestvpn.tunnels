from pathlib import Path
import hashlib,base64,zlib,zipfile,subprocess
data=Path('manager.py').read_bytes()
sha=lambda b:hashlib.sha256(b).hexdigest()
file='bestvpn.exit-v1.5.0-offline.zip'
launcher="""import os,sys,zipfile,hashlib
if sys.argv[1:] not in ([],['verify'],['--no-menu']):sys.exit('Use verify or --no-menu')
with zipfile.ZipFile(sys.argv[0]) as z:
    data=z.read('bestvpn.exit')
if hashlib.sha256(data).hexdigest()!='@SHA@':sys.exit('Invalid archive')
code=compile(data,'bestvpn.exit','exec')
if sys.argv[1:]==['verify']:
    print('BestVPN Exit Manager 1.5 verified')
    sys.exit(0)
exec(code,dict(__name__='__main__',PAYLOAD=data))
if not sys.argv[1:]:os.execv('/usr/local/bin/bestvpn.exit',['bestvpn.exit'])
""".replace('@SHA@',sha(data))
with zipfile.ZipFile(file,'w',zipfile.ZIP_DEFLATED) as z:
 z.writestr('__main__.py',launcher)
 z.writestr('bestvpn.exit',data)
 z.writestr('README.txt','Ubuntu exit only. Run python3 -I /root/'+file+' as root. Later use bestvpn.exit. No SSH required. Removal is local and deletes credentials. Unverified records are skipped. Service and peer socket counts are not end-to-end tests. Shared packages and accounts remain. Remove this tool with rm /usr/local/bin/bestvpn.exit.')
