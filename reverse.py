"""BestVPN reverse TCP managers. SSH is used only for administration."""
import base64, gzip, hashlib, io, ipaddress, json, os, platform, re, secrets
import shutil, socket, subprocess as sp, sys, tarfile, tempfile, time, urllib.request
from pathlib import Path

RELEASES={
    4:('NIyueeE/molehill','v1.0.0','molehill-v1.0.0-x86_64-unknown-linux-musl.tar.gz','molehill','molehill'),
    5:('fatedier/frp','v0.72.1','frp_0.72.1_linux_amd64.tar.gz','frps','frpc'),
    6:('jpillora/chisel','v1.13.1','chisel_1.13.1_linux_amd64.gz','chisel','chisel'),
    7:('go-gost/gost','v3.3.3','gost_3.3.3_linux_amd64.tar.gz','gost','gost')}
def sha(b):
    return hashlib.sha256(b).hexdigest()
def download(n):
    repo,tag,name,*_=RELEASES[n]
    url=f'https://api.github.com/repos/{repo}/releases/tags/{tag}'
    with urllib.request.urlopen(url,timeout=45) as r:
        release=json.load(r)
    asset=next((x for x in release['assets'] if x['name']==name),None)
    if not asset:
        raise RuntimeError('Missing upstream release: '+name)
    digest=asset.get('digest')
    if n==4:
        digest='sha256:811ca6a06ce8fea91388e055d91e5bf08027c123753ff38a9ac45efdd8984130'
    with urllib.request.urlopen(asset['browser_download_url'],timeout=150) as r:
        data=r.read()
    if 'sha256:'+sha(data)!=digest:
        raise RuntimeError('Missing or incorrect release digest: '+name)
    binaries(n,data)
    return name,data

def binaries(n,data):
    if n==6:
        b=gzip.decompress(data)
        pair=[b,b]
    else:
        with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as t:
            files={Path(x.name).name:x for x in t if x.isfile()}
            pair=[t.extractfile(files[k]).read() for k in RELEASES[n][3:]]
    if any(b[:4]!=b'\x7fELF' or b[18:20]!=b'\x3e\x00' for b in pair):
        raise ValueError('Expected Linux amd64 ELF')
    return pair
