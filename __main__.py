"""Offline launcher. No external package manager or unzip command needed."""
import os, subprocess, sys, tempfile, zipfile, hashlib, runpy
from pathlib import Path
if sys.argv[1:] not in ([],['--no-menu'],['verify'],['build']):
    sys.exit('Usage: python3 -I bestvpn.tunnels-v4.10.1-offline.zip [verify|--no-menu|build]')
os.umask(0o077)
with tempfile.TemporaryDirectory() as root, zipfile.ZipFile(sys.argv[0]) as z:
    d=Path(root)
    for name in ('install.sh','bestvpn.tunnels','tcp-pilot.py','tlswrapper.py','tlswrapper-v4.1.1.bundle',
                 'atlax-multi.bundle','reverse.py','tap.py','fou.py','sstp.py','realm.py','steady.py','steady.bin','steady-LICENSE','xhttp.py','xhttp.bin','xhttp-LICENSE','orbien.py','orbien.bin','orbien-LICENSE','nps.py','nps.bin','nps-LICENSE','build-offline.py','README.md','README-v3.2.md',
                 'ATLAX-TESTS.txt','atlax-multi-source.tar.gz','__main__.py'):
        (d/name).write_bytes(z.read(name))
    if sys.argv[1:]==['build']:
        subprocess.run([sys.executable,'-I',str(d/'build-offline.py')],check=True)
        import shutil
        shutil.copyfile(d/'bestvpn.tunnels-v4.10.1-offline.zip','bestvpn.tunnels-v4.10.1-offline.zip')
        sys.exit(0)
    mod=runpy.run_path(str(d/'reverse.py'))
    files=[f'archives/{v[2]}' for v in mod['RELEASES'].values()]
    if 'archives/SHA256SUMS' in z.namelist():
        tap=runpy.run_path(str(d/'tap.py'))
        (d/'archives').mkdir()
        files.extend('archives/'+Path(path).name for path in tap['PACKAGES'])
        for name in files+['archives/SHA256SUMS']:
            (d/name).write_bytes(z.read(name))
        sums=(d/'archives/SHA256SUMS').read_text()
        list(tap['packages'](d/'archives'))
        for n,name in enumerate(files[:4],4):
            data=(d/name).read_bytes()
            if hashlib.sha256(data).hexdigest()+'  '+Path(name).name not in sums.splitlines():
                sys.exit('Bad archive: '+name)
            mod['binaries'](n,data)
            print('Verified',name,flush=True)
    else:
        print('Manager ZIP: options 5-8 fetch their archives on the exit at first install.',flush=True)
    sys.exit(subprocess.call(['bash','install.sh',*sys.argv[1:]],cwd=root))
