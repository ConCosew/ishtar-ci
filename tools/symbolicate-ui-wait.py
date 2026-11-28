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
SELECTED={'/usr/lib/system/libdispatch.dylib', '/usr/lib/system/libxpc.dylib', '/System/Library/PrivateFrameworks/RunningBoardServices.framework/RunningBoardServices'}
"""Retain explicit downstream slots, slide metadata and exact local/export symbols."""
import bisect,hashlib,json,mmap,re,struct,subprocess
from pathlib import Path
ADDRESSES=[0x1900cfa00,0x1e8d12408,0x1e016ad80,0x1805b2384,0x1805b22e8,
 0x18c378390,0x18c378f7c,0x26817dc90,0x26817dca0,0x2681b4580,0x2681b2f60,
 0x181d63080,0x18040db64,0x18040ed98,0x180ae4644,0x180b83508]
SLOTS={0x1e8d12408,0x1e016ad80,0x26817dc90,0x26817dca0,0x2681b4580,0x2681b2f60}

def collect_targeted(cache_dir,maps,images,symbol,localoff,region,out,source):
 def readva(va,size):
  matching=[m for m in maps if m['va']<=va and va+size<=m['va']+m['size']]
  assert len(matching)<=1
  if not matching:return None
  m=matching[0]
  with (cache_dir/m['file']).open('rb') as file:
   file.seek(m['fileoff']+va-m['va']);raw=file.read(size)
  assert len(raw)==size
  return raw
 def window(va,size=256):
  raw=readva(va,size)
  return dict(va=hex(va),mapped=raw is not None,size=len(raw) if raw else 0,bytes=raw.hex() if raw else None,sha256=hashlib.sha256(raw).hexdigest() if raw else None)
 windows=[window(va) for va in ADDRESSES];targets=set(ADDRESSES);slots=[]
 for at in sorted(SLOTS):
  raw=readva(at,8);row=dict(slot=hex(at),mapped=raw is not None)
  if raw:
   word=struct.unpack('<Q',raw)[0];candidates=[]
   for name,value in [('raw',word),('low34_plus_shared_region_candidate',region+(word&0x3ffffffff))]:
    im=next((im for im in images if im['va']<=value<im['va']+im['size']),None)
    candidates.append(dict(method=name,va=hex(value),image=im['path'] if im else None))
    if im:targets.add(value);windows.append(window(value))
   row.update(raw=raw.hex(),word=hex(word),candidates=candidates)
  slots.append(row)
 # Preserve exact mapping/slide headers and source pages so encoded slot values
 # can be checked later; candidates above are not declared decoded pointers.
 cpp=out/'slide-layout.cpp'
 cpp.write_text('#include <cstddef>\n#include <cstdio>\n#include "dyld_cache_format.h"\nint main(){printf("%zu %zu %zu %zu %zu\\n",offsetof(dyld_cache_header,mappingWithSlideOffset),offsetof(dyld_cache_header,mappingWithSlideCount),sizeof(dyld_cache_mapping_and_slide_info),offsetof(dyld_cache_slide_info5,value_add),offsetof(dyld_cache_slide_info5,page_starts));}\n')
 subprocess.run(['xcrun','clang++','-std=c++17','-I',str(source),str(cpp),'-o',str(out/'slide-layout')],check=True)
 layout=list(map(int,subprocess.check_output([out/'slide-layout'],text=True).split()));mo_field,mc_field,entrysize,value_field,starts_field=layout
 slides=[]
 for filename in sorted({m['file'] for m in maps}):
  with (cache_dir/filename).open('rb') as file:
   header=file.read(4096);mo=struct.unpack_from('<I',header,mo_field)[0];mc=struct.unpack_from('<I',header,mc_field)[0];assert mc<64
   file.seek(mo);entries=file.read(mc*entrysize)
   for index in range(mc):
    entry=entries[index*entrysize:(index+1)*entrysize];va,size,fileoff,so,ss,flags,maxprot,initprot=struct.unpack('<6Q2I',entry)
    wanted=[at for at in SLOTS if va<=at and at+8<=va+size]
    if not wanted:continue
    row=dict(file=filename,entry_bytes=entry.hex(),va=hex(va),size=size,fileoff=fileoff,slide_offset=so,slide_size=ss,flags=hex(flags),slots=[hex(at) for at in wanted])
    if ss:
     assert ss<8*1024**2;file.seek(so);raw=file.read(ss);assert len(raw)==ss
     version,page_size,count=struct.unpack_from('<3I',raw);row.update(version=version,header=raw[:starts_field].hex(),slide_sha256=hashlib.sha256(raw).hexdigest())
     if version==5:
      assert page_size in (4096,16384) and starts_field+count*2<=len(raw)
      row['value_add']=hex(struct.unpack_from('<Q',raw,value_field)[0]);pages=[]
      for page in sorted({(at-va)//page_size for at in wanted}):
       assert page<count;start=struct.unpack_from('<H',raw,starts_field+page*2)[0]
       file.seek(fileoff+page*page_size);pagebytes=file.read(page_size);assert len(pagebytes)==page_size
       pages.append(dict(page_index=page,va=hex(va+page*page_size),page_start=start,bytes=pagebytes.hex(),sha256=hashlib.sha256(pagebytes).hexdigest()))
      row['pages']=pages
    slides.append(row)
 names=[];linkages=[]
 for im in images:
  if not any(im['va']<=va<im['va']+im['size'] for va in targets):continue
  head=readva(im['va'],32);magic,cpu,sub,kind,ncmd,szcmd,flags,res=struct.unpack('<8I',head);assert magic==0xfeedfacf and szcmd<65536
  raw=readva(im['va'],32+szcmd);off=32;link=None;export=None
  for _ in range(ncmd):
   cmd,size=struct.unpack_from('<2I',raw,off);assert size>=8 and off+size<=len(raw)
   if cmd==0x19 and raw[off+8:off+24].rstrip(b'\0')==b'__LINKEDIT':link=struct.unpack_from('<4Q',raw,off+24)
   elif cmd==0x80000033:export=struct.unpack_from('<2I',raw,off+8)
   elif cmd in (0x22,0x80000022) and export is None:export=struct.unpack_from('<2I',raw,off+40)
   off+=size
  assert off==len(raw) and link is not None
  if export and export[1]:
   va,vsize,fileoff,filesize=link;fo,count=export;assert 0<count<=4*1024**2 and fileoff<=fo and fo+count<=fileoff+filesize
   blob=readva(va+fo-fileoff,count);assert blob is not None
  else:blob=b''
  linkages.append(dict(image=im,header_bytes=raw.hex(),header_sha256=hashlib.sha256(raw).hexdigest(),export_trie_bytes=blob.hex(),export_trie_sha256=hashlib.sha256(blob).hexdigest()))
 with symbol.open('rb') as file,mmap.mmap(file.fileno(),0,access=mmap.ACCESS_READ) as raw:
  lo,ls=struct.unpack_from('<2Q',raw,localoff);no,nc,so,ss,eo,ec=struct.unpack_from('<6I',raw,lo)
  entries={struct.unpack_from('<Q',raw,lo+eo+i*16)[0]:struct.unpack_from('<2I',raw,lo+eo+i*16+8) for i in range(ec)}
  for im in images:
   wanted=[va for va in targets if im['va']<=va<im['va']+im['size']]
   if not wanted:continue
   syms=[];entry=entries.get(im['va']-region)
   if entry:
    start,count=entry;assert start+count<=nc
    for i in range(start,start+count):
     string,kind,section,desc,value=struct.unpack_from('<IBBHQ',raw,lo+no+i*16)
     if not kind&0xe0 and kind&0xe==0xe and section:
      assert string<ss;pos=lo+so+string;end=raw.find(b'\0',pos,lo+so+ss);assert end>=pos
      syms.append((value,raw[pos:end].decode(errors='replace')))
   syms.sort()
   for va in wanted:
    exact=[name for value,name in syms if value==va];index=bisect.bisect_right(syms,(va,chr(0x10ffff)))-1
    nearest=dict(va=hex(syms[index][0]),name=syms[index][1],offset=va-syms[index][0]) if index>=0 else None
    names.append(dict(va=hex(va),image=im['path'],image_uuid=im['uuid'],exact_local_symbols=exact,nearest_local_symbol=nearest))
 sdk=Path(subprocess.check_output(['xcrun','--show-sdk-path'],text=True).strip());header=sdk/'usr/include/mach-o/fixup-chains.h';raw=header.read_bytes()
 text=raw.decode();definitions={}
 for name in ('dyld_chained_ptr_arm64e_shared_cache_rebase','dyld_chained_ptr_arm64e_shared_cache_auth_rebase'):
  match=re.search(r'struct\s+'+re.escape(name)+r'\s*\{[^}]+\};',text);assert match is not None,name
  definitions[name]=match.group()
 report=dict(result='PASS',addresses=[hex(x) for x in ADDRESSES],windows=windows,slots=slots,slide_layout=layout,slide_records=slides,symbols=names,image_linkages=linkages,
  sdk_fixup_header=dict(sha256=hashlib.sha256(raw).hexdigest(),definitions=definitions),hardware_verified=False,original_files_modified=False,
  limitations=['Nearest symbols are context only and do not name a target at nonzero offset.','Low34 values remain candidates until the slot is verified as a rebasing-chain member under its retained slide header.','Static pointer data and symbols do not observe device dispatch or API return status.'])
 (out/'targeted-downstream.json').write_text(json.dumps(report,indent=2)+'\n')
 print('Explicit downstream windows/symbols retained: '+str(len(windows)),flush=True)

# Included into the read-only symbol task after the cache identity is qualified.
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
 indexed={}
 collect_targeted(cache_dir,maps,images,symbol,localoff,region,out,source)
 collect_focused_cache(cache_dir,maps,images,symbol,localoff,region,indexed,out)

finally:
 subprocess.run(['hdiutil','detach',str(mount)],check=True,capture_output=True)
