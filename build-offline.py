"""Rebuild the self-contained Linux amd64 ZIP from this checkout."""
import os, sys, zipfile, runpy, hashlib, subprocess
from pathlib import Path
os.chdir(Path(__file__).resolve().parent)
mod=runpy.run_path('reverse.py')
target=Path('bestvpn.tunnels-v4.0-beta.zip')
with zipfile.ZipFile(target.with_suffix('.tmp'),'w',zipfile.ZIP_DEFLATED) as z:
    for name in ('__main__.py','install.sh','bestvpn.tunnels','tcp-pilot.py','tlswrapper.py',
                 'tlswrapper-v4.1.1.bundle','atlax-multi.bundle','README.md','README-v3.2.md',
                 'ATLAX-TESTS.txt','atlax-multi-source.tar.gz','reverse.py','build-offline.py'):
        z.write(name)
    sums=[]
    for number in range(4,8):
        name,data=mod['download'](number)
        z.writestr('archives/'+name,data)
        sums.append(hashlib.sha256(data).hexdigest()+"  "+name)
        print(name,hashlib.sha256(data).hexdigest(),flush=True)
    z.writestr("archives/SHA256SUMS",chr(10).join(sums)+chr(10))
target.with_suffix('.tmp').replace(target)
subprocess.run([sys.executable,'-I',str(target),'verify'],check=True)
print(hashlib.sha256(target.read_bytes()).hexdigest(),target)
