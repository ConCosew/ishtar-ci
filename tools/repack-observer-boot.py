"""Reuse the exact tested Android-v0 firmware/BootShim/DTB; replace only ramdisk."""
import argparse,hashlib,importlib.util,json,mmap,struct
from pathlib import Path
BASE_SHA='789adbc965a9ddf7a8327deb1fda4d351d448e8fb38464b0dc4593593f64802d'
BASE_SIZE=186494976
ASSET=801541120
TAG='gpu-runtime-rtc-touch-fix-46044410042'
def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def layout(data):
    assert data[:8]==b'ANDROID!'
    k,_,r,_,second,_,_,page,version=struct.unpack_from('<9I',data,8)
    assert page==4096 and version==second==0 and 0<k<16*1024**2 and 0<r<=256*1024**2
    start=page+((k+page-1)//page)*page
    end=start+((r+page-1)//page)*page
    assert len(data)==end and not any(data[start+r:end])
    h=hashlib.sha1();h.update(data[page:page+k]);h.update(struct.pack('<I',k));h.update(data[start:start+r]);h.update(struct.pack('<I',r));h.update(struct.pack('<I',0))
    assert data[576:596]==h.digest()
    return k,r,start,end

def pack(base,payload,output):
    assert digest(base)==BASE_SHA and base.stat().st_size==BASE_SIZE
    size=payload.stat().st_size;assert 0<size<=256*1024**2
    with base.open('rb') as b,mmap.mmap(b.fileno(),0,access=mmap.ACCESS_READ) as data:
        k,r,start,end=layout(data)
        h=hashlib.sha1();h.update(data[4096:4096+k]);h.update(struct.pack('<I',k))
        with payload.open('rb') as p:
            for chunk in iter(lambda:p.read(1024*1024),b''):h.update(chunk)
        h.update(struct.pack('<I',size));h.update(struct.pack('<I',0))
        header=bytearray(data[:4096]);struct.pack_into('<I',header,16,size);header[576:596]=h.digest()
        output.parent.mkdir(parents=True,exist_ok=True)
        with output.open('xb') as out:
            out.write(header);out.write(data[4096:start])
            with payload.open('rb') as p:
                for chunk in iter(lambda:p.read(1024*1024),b''):out.write(chunk)
            out.write(b'\0'*((-size)%4096))
        with output.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as new:
            nk,nr,ns,ne=layout(new)
            assert (nk,nr,ns)==(k,size,start) and new[4096:start]==data[4096:start]
            check=bytearray(new[:4096]);check[16:20]=data[16:20];check[576:596]=data[576:596]
            assert check==data[:4096]
            assert hashlib.sha256(new[start:start+size]).hexdigest()==digest(payload)
            kernel_sha=hashlib.sha256(new[4096:4096+k]).hexdigest()
    return {'result':'PASS','hardware_verified':False,'baseline_run':46044410042,'baseline_boot_sha256':BASE_SHA,'firmware_bootshim_dtb_preserved':True,'header_version':0,'pagesize':4096,'ramdisk_bytes':size,'kernel_sha256':kernel_sha,'payload_sha256':digest(payload),'boot_sha256':digest(output)}

def fetch(path):
    spec=importlib.util.spec_from_file_location('gpu_fetch',Path(__file__).with_name('fetch-touch-baseline-gpu.py'));api=importlib.util.module_from_spec(spec);spec.loader.exec_module(api)
    assert api.metadata('')['private']
    release=api.metadata('/releases/tags/'+TAG)
    asset=next(a for a in release['assets'] if a['id']==ASSET)
    assert asset['name']=='boot.img' and asset['size']==BASE_SIZE and asset['digest']=='sha256:'+BASE_SHA
    path.parent.mkdir(parents=True,exist_ok=True)
    with api.open_api('/releases/assets/'+str(ASSET),binary=True) as response,path.open('xb') as f:
        seen=0
        for _ in range(BASE_SIZE//(1024*1024)+2):
            chunk=response.read(1024*1024)
            if not chunk:break
            seen+=len(chunk);assert seen<=BASE_SIZE;f.write(chunk)
    assert path.stat().st_size==BASE_SIZE and digest(path)==BASE_SHA

def main():
    p=argparse.ArgumentParser();
    for n in ('base','payload','output','report'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args()
    if not a.base.exists():fetch(a.base)
    result=pack(a.base,a.payload,a.output);a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8',newline='\n');print(json.dumps(result))
if __name__=='__main__':main()
