"""Offline launcher. No external package manager or unzip command needed."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

def main():
    if sys.argv[1:] not in ([],['--no-menu'],['verify']):
        sys.exit('Usage: python3 -I bestvpn.tunnels-v3.3-beta.zip [verify|--no-menu]')
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as root, zipfile.ZipFile(sys.argv[0]) as z:
        for name in ('install.sh','bestvpn.tunnels','tcp-pilot.py','tlswrapper.py','tlswrapper-v4.1.1.bundle','atlax-multi.bundle'):
            (Path(root)/name).write_bytes(z.read(name))
        if sys.argv[1:]==['verify']:
            subprocess.run(['bash','install.sh','verify'],cwd=root,check=True)
            return
        sys.exit(subprocess.call(['bash','install.sh',*sys.argv[1:]],cwd=root))

if __name__=='__main__':
    main()
