"""Symbolicate retained live addresses against the exact unchanged Phone SystemOS."""
import argparse,bisect,hashlib,json,mmap,plistlib,shutil,struct,subprocess,sys,zipfile
from pathlib import Path
ap=argparse.ArgumentParser();ap.add_argument('--core',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
sys.path.insert(0,str(a.core/'scripts'))
from unixnu.ipsw import RangeFile,decrypt_aea
out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
source=Path(__file__).resolve().parent
url='https://updates.cdn-apple.com/2026FallFCS/3741bcd4-e0a6-43a7-bac1-74f363efb9ab/iPhone17,2_27.0.1_24A446_Restore.ipsw'
member='043-68526-711.dmg.aea';expected_size=2348810240
p=out/member
print('Read fixed Phone BuildManifest and SystemOS only',flush=True)
with zipfile.ZipFile(RangeFile(url)) as z:
 manifest=plistlib.loads(z.read('BuildManifest.plist'))
 assert manifest['ProductBuildVersion']=='24A446' and manifest['ProductVersion']=='27.0.1'
 identities=[i for i in manifest['BuildIdentities'] if i['Info']['DeviceClass']=='d94ap' and i['Info'].get('Variant')=='Customer Erase Install (IPSW)']
 assert len(identities)==1 and identities[0]['Manifest']['Cryptex1,SystemOS']['Info']['Path']==member
 (out/'input-identity.json').write_text(json.dumps(dict(build='24A446',device_class='d94ap',variant=identities[0]['Info']['Variant'],member=member))+'\n')
 info=z.getinfo(member);assert info.file_size==expected_size
 h=hashlib.sha256();total=0
 with z.open(info) as src,p.open('wb') as dst:
  while b:=src.read(8*1024**2):
   dst.write(b);h.update(b);total+=len(b)
 assert total==expected_size
assert h.hexdigest()=='0e14e913f16d9a4e0b94844153f075592dba3c981c87211fbbaac53f59f8c586'
record=dict(member=member,size=total,sha256=h.hexdigest(),source=url)
p.with_suffix('.aea.json').write_text(json.dumps(record)+'\n')
dmg=decrypt_aea(p)
with dmg.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()=='f6d10101770604271c332d27290a48558ceb34f041c4020aae07ee6ca80dbb1b'
mount=out/'systemos';mount.mkdir(exist_ok=True)
print('Mount SystemOS read-only; original bytes remain unchanged',flush=True)
subprocess.run(['hdiutil','attach','-readonly','-nobrowse','-mountpoint',str(mount),str(dmg)],check=True,capture_output=True)
SELECTED={'/usr/lib/system/libsystem_pthread.dylib','/usr/lib/system/libdispatch.dylib'}
def collect_focused_cache(cache_dir, maps, images, symbol, localoff, region, indexed, out):
 import bisect, hashlib, json, mmap, struct
 selected=SELECTED
 def readva(va,size):
  assert 0<=size<=32*1024**2
  m=next((x for x in maps if x['va']<=va and va+size<=x['va']+x['size']),None)
  assert m is not None,(hex(va),size)
  with (cache_dir/m['file']).open('rb') as f:
   f.seek(m['fileoff']+va-m['va']);data=f.read(size)
  assert len(data)==size
  return data
 def uleb(b,at):
  value=shift=0
  for _ in range(10):
   x=b[at];at+=1;value|=(x&127)<<shift
   if not x&128:return value,at
   shift+=7
  raise ValueError('oversized ULEB')
 def export_trie(blob,base):
  result=[];seen=set()
  def walk(at,name,depth):
   assert depth<256 and (at,name) not in seen
   seen.add((at,name));terminal,pos=uleb(blob,at);end=pos+terminal;assert end<len(blob)
   if terminal:
    flags,p=uleb(blob,pos)
    if flags&8:result.append(dict(name=name,flags=flags,reexport=True))
    else:
     address,p=uleb(blob,p);result.append(dict(name=name,flags=flags,va=hex(base+address)))
   children=blob[end];pos=end+1
   for _ in range(children):
    e=blob.index(0,pos);suffix=blob[pos:e].decode();child,pos=uleb(blob,e+1);walk(child,name+suffix,depth+1)
  if blob:walk(0,'',0)
  return result
 targets=[];total=0
 for im in images:
  if im['path'] not in selected:continue
  header=readva(im['va'],32);magic,cpu,sub,filetype,ncmd,szcmd,flags,res=struct.unpack('<8I',header);assert magic==0xfeedfacf and szcmd<65536
  raw=readva(im['va'],32+szcmd);off=32;segments=[];sections=[];linkdata={}
  for _ in range(ncmd):
   cmd,sz=struct.unpack_from('<2I',raw,off);assert sz>=8 and off+sz<=len(raw)
   if cmd==0x19:
    name,va,vsize,fo,fs,mp,prot,nsect,sflags=struct.unpack_from('<16s4Q4I',raw,off+8);name=name.rstrip(b'\0').decode()
    segments.append(dict(name=name,va=va,size=vsize,fileoff=fo,filesize=fs,prot=prot))
    for j in range(nsect):
     sec,seg,addr,size,so,align,rel,nrel,sf,r1,r2,r3=struct.unpack_from('<16s16s2Q8I',raw,off+72+j*80)
     sections.append(dict(name=sec.rstrip(b'\0').decode(),segment=name,va=addr,size=size,flags=sf))
   elif cmd in (0x80000033,0x26):linkdata[cmd]=struct.unpack_from('<2I',raw,off+8)
   elif cmd in (0x22,0x80000022):linkdata.setdefault(0x80000033,struct.unpack_from('<2I',raw,off+40))
   off+=sz
  assert off==len(raw)
  link=next(x for x in segments if x['name']=='__LINKEDIT')
  def linkbytes(cmd):
   fo,n=linkdata.get(cmd,(0,0))
   if not n:return b''
   assert n<=4*1024**2 and link['fileoff']<=fo and fo+n<=link['fileoff']+link['filesize']
   return readva(link['va']+fo-link['fileoff'],n)
  starts=[];va=im['va'];b=linkbytes(0x26);pos=0
  while pos<len(b):
   delta,pos=uleb(b,pos)
   if not delta:break
   va+=delta;starts.append(hex(va))
  exports=export_trie(linkbytes(0x80000033),im['va'])
  regions=[]
  for sec in sections:
   # Retain code and direct reference metadata only; no shared LINKEDIT copy.
   if not sec['size'] or sec['flags']&255 in (1,12,18):continue
   assert sec['size']<=16*1024**2
   total+=sec['size'];assert total<=64*1024**2
   data=readva(sec['va'],sec['size']);regions.append({**sec,'sha256':hashlib.sha256(data).hexdigest(),'bytes':data.hex()})
  key=im['va']-region
  if key not in indexed:
   syms=[]
   with symbol.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as b:
    lo,ls=struct.unpack_from('<2Q',b,localoff);no,nc,so,ss,eo,ec=struct.unpack_from('<6I',b,lo)
    entry=next((struct.unpack_from('<2I',b,lo+eo+i*16+8) for i in range(ec) if struct.unpack_from('<Q',b,lo+eo+i*16)[0]==key),None)
    if entry:
     st,count=entry;assert st+count<=nc
     for i in range(st,st+count):
      string,kind,sect,_,value=struct.unpack_from('<IBBHQ',b,lo+no+i*16)
      if not kind&0xe0 and kind&0xe==0xe and sect and im['va']<=value<im['va']+im['size']:
       assert string<ss;pos=lo+so+string;end=b.find(b'\0',pos,lo+so+ss);assert end>=pos;syms.append((value,b[pos:end].decode(errors='replace')))
   indexed[key]=sorted(syms)
  # Stubs outside the image's text in the split cache still resolve original calls.
  branches=set()
  for sec in regions:
   if not sec['flags']&0x80000000:continue
   data=bytes.fromhex(sec['bytes'])
   for at in range(0,len(data)-3,4):
    word=struct.unpack_from('<I',data,at)[0]
    if word&0x7c000000==0x14000000:
     imm=word&0x3ffffff
     if imm&0x2000000:imm-=1<<26
     dest=sec['va']+at+imm*4
     if not any(s['va']<=dest< s['va']+s['size'] for s in regions):branches.add(dest)
  stubs=[]
  for dest in sorted(branches):
   if any(m['va']<=dest and dest+32<=m['va']+m['size'] for m in maps):stubs.append(dict(va=hex(dest),bytes=readva(dest,32).hex()))
  targets.append(dict(identity=im,segments=segments,regions=regions,function_starts=starts,exports=exports,local_symbols=[dict(va=hex(v),name=n) for v,n in indexed[key]],external_branch_targets=stubs))
 assert len(targets)==len(selected)
 output=dict(result='PASS',cache_region=hex(region),selected_bytes=total,images=targets,limitations=['Read-only sections retain original cache pointer encodings, not runtime pointers.','OCR candidates remain candidates.','Local/nearest symbols alone do not establish the containing function; consult function starts and exports.'],original_files_modified=False,hardware_verified=False)
 (out/'focused-images.json').write_text(json.dumps(output,separators=(',',':'))+'\n')
 print('Focused caller image sections and exports retained: '+str(total)+' bytes',flush=True)
try:
 cache_dir=mount/'System/Library/Caches/com.apple.dyld'
 caches=[p for p in cache_dir.glob('dyld_shared_cache_arm64*') if p.suffix not in ('.symbols',) and p.name in ('dyld_shared_cache_arm64e','dyld_shared_cache_arm64')]
 assert len(caches)==1,[p.name for p in cache_dir.iterdir()]
 main=caches[0];symbol=cache_dir/(main.name+'.symbols');assert symbol.is_file()
 cpp=out/'offsets.cpp'
 cpp.write_text('#include <cstddef>\n#include <cstdio>\n#include "dyld_cache_format.h"\nint main(){printf("%zu %zu %zu %zu %zu %zu %zu\\n",offsetof(dyld_cache_header,imagesTextOffset),offsetof(dyld_cache_header,localSymbolsOffset),offsetof(dyld_cache_header,sharedRegionStart),offsetof(dyld_cache_header,symbolFileUUID),sizeof(dyld_cache_image_text_info),sizeof(dyld_cache_local_symbols_entry_64),sizeof(dyld_cache_header));}\n')
 subprocess.run(['xcrun','clang++','-std=c++17','-I',str(source),str(cpp),'-o',str(out/'offsets')],check=True)
 textoff,localoff,regionoff,uuidfield,textsize,entrysize,headersize=map(int,subprocess.check_output([out/'offsets'],text=True).split())
 assert textsize==32 and entrysize==16
 maps=[];images=[]
 with main.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as b:
  assert b[:7]==b'dyld_v1'
  uuid=b[88:104].hex();symbol_uuid=b[uuidfield:uuidfield+16]
  region=struct.unpack_from('<Q',b,regionoff)[0]
  assert uuid=='1892d244891c3c95a09a2810410fdcf8'
  off,n=struct.unpack_from('<2Q',b,textoff);assert n<100000 and off+n*textsize<=len(b)
  for i in range(n):
   iu,va,size,path=struct.unpack_from('<16sQ2I',b,off+i*textsize)
   end=b.find(b'\0',path,path+4096);assert end>=path
   images.append(dict(va=va,size=size,path=b[path:end].decode(),uuid=iu.hex()))
 cache_inventory=[]
 for path in sorted(cache_dir.glob(main.name+'*')):
  if path==symbol or not path.is_file():continue
  with path.open('rb') as f:
   header=f.read(256)
   cache_inventory.append(dict(file=path.name,bytes=path.stat().st_size,magic=header[:16].hex()))
   if header[:7]!=b'dyld_v1':continue  # the same prefix also names non-cache sidecars
   mo,mc=struct.unpack_from('<2I',header,16);assert mc<64
   f.seek(mo);raw=f.read(mc*32)
   for i in range(mc):
    va,sz,fo,mp,prot=struct.unpack_from('<3Q2I',raw,i*32)
    assert fo+sz<=path.stat().st_size
    maps.append(dict(file=path.name,va=va,size=sz,fileoff=fo,prot=prot))
 (out/'cache-inventory.json').write_text(json.dumps(dict(files=cache_inventory,images=images,mappings=maps),indent=2)+'\n')
 with symbol.open('rb') as f:
  f.seek(88);assert f.read(16)==symbol_uuid,'symbol file UUID mismatch'
 collect_focused_cache(cache_dir,maps,images,symbol,localoff,region,{},out)
 (out/'source-identity.json').write_text(json.dumps(dict(build='24A446',device_class='d94ap',source=record,cache=main.name,cache_uuid=uuid,symbol_uuid=symbol_uuid.hex(),images=sorted(SELECTED),original_files_modified=False,hardware_verified=False),indent=2)+'\n')
finally:
 subprocess.run(['hdiutil','detach',str(mount)],check=True,capture_output=True)
