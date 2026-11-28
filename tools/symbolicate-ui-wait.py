"""Symbolicate retained live addresses against the exact unchanged Phone SystemOS."""
import argparse,bisect,hashlib,json,mmap,plistlib,shutil,struct,subprocess,sys,zipfile
from pathlib import Path
ap=argparse.ArgumentParser();ap.add_argument('--core',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
sys.path.insert(0,str(a.core/'scripts'))
from unixnu.ipsw import RangeFile,decrypt_aea
out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
source=Path(__file__).resolve().parent
queries=json.loads((source/'ui-wait-addresses.json').read_text())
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
"""Additional immutable cache evidence and service files for endpoint follow-up."""
import hashlib,json,mmap,os,plistlib,re,struct
from pathlib import Path

SELECTED={
 '/System/Library/Frameworks/ActivityKit.framework/ActivityKit',
 '/System/Library/PrivateFrameworks/SessionFoundation.framework/SessionFoundation',
 '/System/Library/PrivateFrameworks/ChronoCore.framework/ChronoCore',
 '/System/Library/PrivateFrameworks/ChronoServices.framework/ChronoServices',
 '/System/Library/PrivateFrameworks/ActivityUIServices.framework/ActivityUIServices',
 '/System/Library/PrivateFrameworks/BoardServices.framework/BoardServices',
 '/System/Library/PrivateFrameworks/BaseBoard.framework/BaseBoard',
}

def collect_service_files(mount,out):
 def plain(v):
  if isinstance(v,bytes):return {'data_hex':v.hex()}
  if isinstance(v,dict):return {k:plain(x) for k,x in v.items()}
  if isinstance(v,list):return [plain(x) for x in v]
  if hasattr(v,'isoformat'):return v.isoformat()
  return v
 roots=['System/Library/LaunchDaemons','System/Library/LaunchAgents','Library/LaunchDaemons']
 inventory=[];chosen=[];programs=set();coverage=[]
 for root in roots:
  folder=mount/root;coverage.append(dict(path=root,exists=folder.exists(),symlink=folder.is_symlink()))
  if not folder.is_dir():continue
  for p in sorted(folder.glob('*.plist')):
   if not p.is_file():continue
   data=p.read_bytes();assert len(data)<2*1024**2
   try:r=plistlib.loads(data)
   except Exception as e:inventory.append(dict(path=p.relative_to(mount).as_posix(),error=type(e).__name__,sha256=hashlib.sha256(data).hexdigest()));continue
   item=dict(path=p.relative_to(mount).as_posix(),sha256=hashlib.sha256(data).hexdigest(),size=len(data),label=r.get('Label'),program=r.get('Program'),arguments=r.get('ProgramArguments'),mach_services=plain(r.get('MachServices')))
   inventory.append(item)
   if re.search(r'(?i)activitykit|liveactivities|chrono|SessionFoundation',str(r)+p.name):
    chosen.append({**item,'parsed':plain(r),'original_hex':data.hex()})
    program=r.get('Program') or next(iter(r.get('ProgramArguments',[])),None)
    if program and program.startswith('/'):programs.add(program)
 # Enumerate matching receiver names and related bundle metadata without following links.
 files=[];bundle_plists=[];walk_count=0
 for directory,dirs,names in os.walk(mount,followlinks=False):
  dirs[:]=[x for x in dirs if not (Path(directory)/x).is_symlink()]
  walk_count+=1;assert walk_count<100000
  for name in names:
   p=Path(directory)/name;rel=p.relative_to(mount).as_posix()
   if name in ('liveactivitiesd','chronod'):programs.add('/'+rel)
   if name=='Info.plist' and re.search(r'(?i)activitykit|liveactivit|chrono|SessionFoundation',rel):
    data=p.read_bytes();assert len(data)<2*1024**2
    try:value=plain(plistlib.loads(data))
    except Exception as e:value={'error':type(e).__name__}
    bundle_plists.append(dict(path=rel,size=len(data),sha256=hashlib.sha256(data).hexdigest(),parsed=value,original_hex=data.hex()))
 total=0
 for program in sorted(programs):
  p=mount/program.lstrip('/');item=dict(path=program,exists=p.exists(),symlink=p.is_symlink())
  if p.is_file() and not p.is_symlink():
   size=p.stat().st_size;assert size<48*1024**2;total+=size;assert total<96*1024**2
   data=p.read_bytes();item.update(size=size,sha256=hashlib.sha256(data).hexdigest(),file='receiver-'+str(len(files))+'.json')
   (out/item['file']).write_text(json.dumps(dict(path=program,size=size,sha256=item['sha256'],bytes=data.hex()),separators=(',',':'))+'\n')
  files.append(item)
 result=dict(result='PASS',launchd_coverage=coverage,walked_directories=walk_count,launchd_inventory=inventory,selected_plists=chosen,bundle_plists=bundle_plists,programs=files,original_files_modified=False,hardware_verified=False,limitations=['Absence from this mounted SystemOS volume is not absence from the complete installed system.','All programs were read as bytes, never executed.'])
 (out/'service-files.json').write_text(json.dumps(result,indent=2)+'\n')
 print('Service files retained: '+str(len(chosen))+' launchd plists, '+str(len(files))+' program candidates',flush=True)

def collect_cache_extras(cache_dir,maps,images,region,main,out):
 def readva(va,size):
  m=next((x for x in maps if x['va']<=va and va+size<=x['va']+x['size']),None)
  if m is None:return None
  with (cache_dir/m['file']).open('rb') as f:
   f.seek(m['fileoff']+va-m['va']);b=f.read(size)
  assert len(b)==size;return b
 # Preserve main cache header for exact ObjC optimization offsets and versions.
 with main.open('rb') as f:header=f.read(4096)
 # Selected original address resolves the formerly unnamed outgoing selector.
 windows=[]
 for va in [0x1f68a326e]:
  b=readva(va,512)
  windows.append(dict(va=hex(va),mapped=b is not None,bytes=b.hex() if b else None,sha256=hashlib.sha256(b).hexdigest() if b else None))
 # Cache-wide literal search records which original image contains the endpoint,
 # without treating a string match alone as a receiver registration.
 needles=[b'com.apple.activitykit.output',b'ActivityOutputService',b'ActivityOutputClient',b'XPCInterfaceDomain']
 hits=[]
 for im in images:
  raw=readva(im['va'],32)
  if raw is None:continue
  n,sz=struct.unpack_from('<2I',raw,16)
  assert n<2048 and sz<256*1024
  raw=readva(im['va']+32,sz)
  if raw is None:continue
  off=0
  for _ in range(n):
   cmd,size=struct.unpack_from('<2I',raw,off);assert size>=8 and off+size<=len(raw)
   if cmd==0x19:
    nsec=struct.unpack_from('<I',raw,off+64)[0];assert 72+nsec*80<=size
    for j in range(nsec):
     s=off+72+j*80;name=raw[s:s+16].rstrip(b'\0').decode();va,count=struct.unpack_from('<2Q',raw,s+32)
     if name in ('__cstring','__swift5_reflstr','__objc_classname','__objc_methname') and 0<count<=16*1024**2:
      b=readva(va,count)
      if b is None:continue
      for needle in needles:
       at=0
       while (at:=b.find(needle,at))>=0:
        end=b.find(b'\0',at,min(len(b),at+512));end=end if end>=0 else min(len(b),at+len(needle)+128)
        hits.append(dict(image=im['path'],section=name,va=hex(va+at),needle=needle.decode(),context=b[at:end].decode(errors='replace')));at+=len(needle)
        assert len(hits)<20000
   off+=size
 result=dict(result='PASS',cache_header=dict(bytes=header.hex(),sha256=hashlib.sha256(header).hexdigest()),address_windows=windows,cache_string_hits=hits,selected_images=sorted(SELECTED),original_files_modified=False,hardware_verified=False)
 (out/'cache-extras.json').write_text(json.dumps(result,indent=2)+'\n')
 for hit in hits:
  if hit['needle'] in ('com.apple.activitykit.output','ActivityOutputService'):SELECTED.add(hit['image'])
 print('Cache-wide endpoint literals retained: '+str(len(hits)),flush=True)
 return hits

def collect_external_strings(maps,cache_dir,out):
 r=json.loads((out/'focused-images.json').read_text());targets={}
 def add(va,origin):
  if va in targets:return
  m=next((x for x in maps if x['va']<=va and va+512<=x['va']+x['size']),None)
  if m is None:return
  with (cache_dir/m['file']).open('rb') as f:
   f.seek(m['fileoff']+va-m['va']);data=f.read(512)
  end=data.find(b'\0')
  if end<=0:return
  try:s=data[:end].decode('utf-8')
  except UnicodeError:return
  if not s.isprintable():return
  targets[va]=dict(va=hex(va),text=s,bytes=data[:end+1].hex(),origin=origin,sha256=hashlib.sha256(data[:end+1]).hexdigest())
 for im in r['images']:
  for stub in im['external_branch_targets']:
   b=bytes.fromhex(stub['bytes']);w0,w1=struct.unpack_from('<2I',b)
   if w0&0x9f000000==0x90000000 and w1&0x7f000000==0x11000000 and (w0&31)==((w1>>5)&31):
    imm=((w0>>29)&3)|(((w0>>5)&0x7ffff)<<2)
    if imm&0x100000:imm-=0x200000
    va=(int(stub['va'],16)&~4095)+(imm<<12)+(((w1>>10)&4095)<<(12 if w1&(1<<22) else 0))
    add(va,dict(kind='external stub adrp/add',stub=stub['va']))
  for sec in im['regions']:
   if sec['name']=='__objc_selrefs':
    b=bytes.fromhex(sec['bytes'])
    for off in range(0,len(b)-7,8):
     raw=struct.unpack_from('<Q',b,off)[0]
     for va in {raw,raw&0xfffffffff,raw&0x7ffffffff}:add(va,dict(kind='raw selector reference candidate',at=hex(sec['va']+off),raw=hex(raw)))
 (out/'external-strings.json').write_text(json.dumps(dict(result='PASS',strings=list(targets.values()),original_files_modified=False),indent=2)+'\n')
 print('External selector strings retained: '+str(len(targets)),flush=True)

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
 # Literal readings and explicitly-labelled single-character OCR candidates.
 items=[dict(role='PC',token=None,raw_va=queries['raw_pc'],ocr_uncertain=False),dict(role='LR',token=None,raw_va=queries['raw_lr'],ocr_uncertain=False)]
 items += [r for r in queries['addresses'] if 'raw_va' in r]
 digits='0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_'
 confusions=[('B','8','6'),('G','6'),('S','6'),('U','l','u','W'),('1','l','I'),('H','h'),('0','O'),('9','q')]
 extra=[]
 for item in items:
  token=item.get('token')
  if not token:continue
  for at,c in enumerate(token):
   replacements={v for group in confusions if c in group for v in group if v!=c}
   for v in replacements:
    t=token[:at]+v+token[at+1:];value=0
    for d in t:value=value*64+digits.index(d)
    if not value&3 and any(im['va']<=value-0x2540000<im['va']+im['size'] for im in images):
     extra.append(dict(role=item['role'],token=t,source_token=token,raw_va=hex(value),ocr_uncertain=True,generated_candidate=True))
 items+=extra;results=[];relevant=set()
 with symbol.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as b:
  assert b[88:104]==symbol_uuid,'symbol file UUID mismatch'
  lo,ls=struct.unpack_from('<2Q',b,localoff)
  no,nc,so,ss,eo,ec=struct.unpack_from('<6I',b,lo)
  assert lo+no+nc*16<=len(b) and lo+so+ss<=len(b) and ec<100000
  entries={struct.unpack_from('<Q',b,lo+eo+i*16)[0]:struct.unpack_from('<2I',b,lo+eo+i*16+8) for i in range(ec)}
  indexed={}
  for item in items:
   pc=int(item['raw_va'],16);va=pc-0x2540000-(0 if item['role']=='PC' else 4)
   im=next((im for im in images if im['va']<=va<im['va']+im['size']),None)
   row={**item,'lookup_va':hex(va),'image':im['path'] if im else None}
   if im:
    relevant.add(im['path']);key=im['va']-region
    if key in entries:
     if key not in indexed:
      st,count=entries[key];assert st+count<=nc;syms=[]
      for i in range(st,st+count):
       string,kind,section,_,value=struct.unpack_from('<IBBHQ',b,lo+no+i*16)
       if not kind&0xe0 and kind&0xe==0xe and section and im['va']<=value<im['va']+im['size']:
        assert string<ss;pos=lo+so+string;end=b.find(b'\0',pos,lo+so+ss);assert end>=pos
        syms.append((value,b[pos:end].decode(errors='replace')))
      indexed[key]=sorted(syms)
     syms=indexed[key];at=bisect.bisect_right(syms,(va,chr(0x10ffff)))-1
     if at>=0:row.update(symbol=syms[at][1],symbol_va=hex(syms[at][0]),symbol_offset=va-syms[at][0])
   results.append(row)
 snippets=[]
 for row in results:
  if not row.get('image'):continue
  va=int(row['lookup_va'],16);start=va-64
  mapping=next((m for m in maps if m['va']<=start and start+192<=m['va']+m['size']),None)
  if mapping:
   with (cache_dir/mapping['file']).open('rb') as f:f.seek(mapping['fileoff']+start-mapping['va']);raw=f.read(192)
   snippets.append(dict(token=row['token'],va=hex(start),bytes=raw.hex(),symbol=row.get('symbol'),image=row['image']))
 result=dict(result='PASS',source=record,cache=main.name,cache_uuid=uuid,symbol_uuid_matches=True,cache_slide=queries['cache_slide'],images=images,frames=results,snippets=snippets,original_files_modified=False,hardware_verified=False)
 (out/'symbolication.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps(dict(cache=main.name,frames=results),indent=2),flush=True)
 collect_cache_extras(cache_dir,maps,images,region,main,out)
 collect_service_files(mount,out)
 collect_focused_cache(cache_dir, maps, images, symbol, localoff, region, indexed, out)
 collect_external_strings(maps,cache_dir,out)
finally:
 subprocess.run(['hdiutil','detach',str(mount)],check=True,capture_output=True)
