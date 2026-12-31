"""Rebuild the self-contained Linux amd64 ZIP from this checkout."""
import os, sys, zipfile, runpy, hashlib, subprocess
from pathlib import Path
os.chdir(Path(__file__).resolve().parent)
mod=runpy.run_path('reverse.py')
target=Path('bestvpn.tunnels-v4.10.2-offline.zip')
with zipfile.ZipFile(target.with_suffix('.tmp'),'w',zipfile.ZIP_DEFLATED) as z:
    for name in ('__main__.py','install.sh','bestvpn.tunnels','tcp-pilot.py','tlswrapper.py',
                 'tlswrapper-v4.1.1.bundle','atlax-multi.bundle','README.md','README-v3.2.md',
                 'ATLAX-TESTS.txt','atlax-multi-source.tar.gz','reverse.py','tap.py','fou.py','sstp.py','realm.py','steady.py','steady.bin','steady-LICENSE','xhttp.py','xhttp.bin','xhttp-LICENSE','orbien.py','orbien.bin','orbien-LICENSE','nps.py','nps.bin','nps-LICENSE','build-offline.py'):
        if name in ('nps.bin','xhttp.bin') and not Path(name).exists():
            z.writestr(name,b''.join(p.read_bytes() for p in sorted(Path('.').glob(name+'.part??'))))
        else:
            z.write(name)
    sums=[]
    tap=runpy.run_path('tap.py')
    for name,data in tap['packages'](Path('packages'),True):
        z.writestr('archives/'+name,data)
        sums.append(hashlib.sha256(data).hexdigest()+"  "+name)
    for number in range(4,8):
        local=Path('archives')/mod['RELEASES'][number][2]
        if local.exists() and (local.parent/'SHA256SUMS').exists():
            name,data=local.name,local.read_bytes()
            if hashlib.sha256(data).hexdigest()+'  '+name not in (local.parent/'SHA256SUMS').read_text().splitlines():
                raise ValueError(name)
        else:
            name,data=mod['download'](number)
        z.writestr('archives/'+name,data)
        sums.append(hashlib.sha256(data).hexdigest()+"  "+name)
        print(name,hashlib.sha256(data).hexdigest(),flush=True)
    z.writestr("archives/SHA256SUMS",chr(10).join(sums)+chr(10))
target.with_suffix('.tmp').replace(target)
subprocess.run([sys.executable,'-I',str(target),'verify'],check=True)
print(hashlib.sha256(target.read_bytes()).hexdigest(),target)
