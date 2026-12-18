#!/usr/bin/env python3
"""Verify the modem and desktop gates in the FAT copied from the actual Android boot image."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import tomllib


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('boot','payload-dir','tree','module-dir','source-report','report'):
        p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args()
    tools=Path(__file__).resolve().parent
    layout=runpy.run_path(str(tools/'repack-observer-boot.py'))['layout']
    checks=runpy.run_path(str(tools/'check-aligned-payload.py'))
    meta=json.loads((a.payload_dir/'payload.json').read_text())
    source=json.loads(a.source_report.read_text())
    assert source['result']=='PASS' and source['hardware_verified'] is False
    assert source['kernel_sha256']==meta['kernel_sha256']
    assert sha(a.payload_dir/'payload.img')==meta['payload_sha256']
    with tempfile.TemporaryDirectory() as temp:
        temp=Path(temp)
        fat=temp/'boot-fat.img'
        with a.boot.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as image:
            _,size,start,_=layout(image)
            with fat.open('wb') as out:
                for offset in range(0,size,1024*1024):
                    out.write(image[start+offset:start+min(offset+1024*1024,size)])
        assert sha(fat)==meta['payload_sha256']
        for name,target in [('unixnu.toml',temp/'menu.toml'),('Payloads/kernel.macho',temp/'kernel.macho')]:
            subprocess.run(['mcopy','-i',str(fat),'::/EFI/UniXNU/'+name,str(target)],check=True)
        menu=tomllib.loads((temp/'menu.toml').read_text())
        checks['audit_config'](menu,checks['BASE_ARGS'])
        packed=temp/'kernel.macho'
        assert sha(packed)==meta['payload_kernel_sha256']
        subprocess.run([sys.executable,str(tools/'check-ishtar-baseband.py'),
                        '--kernel',str(packed),'--tree',str(a.tree),
                        '--module-dir',str(a.module_dir),'--report',str(temp/'packed-baseband.json')],check=True)
        packed_report=json.loads((temp/'packed-baseband.json').read_text())
        assert packed_report['required_symbols']==source['required_symbols']
        with packed.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
            for text in (b'ishtar-touch: SPI digitizer personality added=',b'ishtar-touch: event driver bound',
                         b'TOUCH down/up=',b'ishtar-battery: first live sample',
                         b'/private/var/ngpu/iphone-wallpaper',b'/private/var/ngpu/wallpaper-collections'):
                assert data.find(text)>=0,text
            assert data.find(b'UniXNULockscreen')<0
        result=dict(result='PASS',hardware_verified=False,runtime_handshake_verified=False,
                    boot_sha256=sha(a.boot),payload_sha256=meta['payload_sha256'],
                    source_kernel_sha256=meta['kernel_sha256'],packed_kernel_sha256=sha(packed),
                    packed_baseband=packed_report,menu=[e['id'] for e in menu['entry']],
                    default_baseband_enabled=False,default_adsp_enabled=False,
                    stock_springboard=True,desktop_markers_present=True)
    a.report.parent.mkdir(parents=True,exist_ok=True)
    a.report.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
