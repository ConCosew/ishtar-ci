"""Read original Phone OS launchd registration and candidate receiver bytes only."""
import argparse,hashlib,json,os,plistlib,re,subprocess,sys,zipfile
from pathlib import Path
ap=argparse.ArgumentParser();ap.add_argument('--core',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
sys.path.insert(0,str(a.core/'scripts'))
from unixnu.ipsw import RangeFile,decrypt_aea
out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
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
   if re.search(r'(?i)activitykit|liveactivities|chrono|sessionservices|SessionCore|SessionFoundation',str(r)+p.name):
    chosen.append({**item,'parsed':plain(r),'original_hex':data.hex()})
    program=r.get('Program') or next(iter(r.get('ProgramArguments',[])),None)
    if program and program.startswith('/'):programs.add(program)
 (out/'service-registration-checkpoint.json').write_text(json.dumps(dict(launchd_coverage=coverage,launchd_inventory=inventory,selected_plists=chosen),indent=2)+'\n')
 # Enumerate matching receiver names and related bundle metadata without following links.
 files=[];bundle_plists=[];walk_count=0
 for root in ['System/Library/PrivateFrameworks/SessionCore.framework','System/Library/PrivateFrameworks/SessionFoundation.framework','System/Library/PrivateFrameworks/ChronoCore.framework','System/Library/Frameworks/ActivityKit.framework']:
  folder=mount/root
  coverage.append(dict(path=root,exists=folder.exists(),symlink=folder.is_symlink()))
  if not folder.is_dir() or folder.is_symlink():continue
  for directory,dirs,names in os.walk(folder,followlinks=False):
   dirs[:]=[x for x in dirs if not (Path(directory)/x).is_symlink()]
   walk_count+=1;assert walk_count<10000
   for name in names:
    p=Path(directory)/name;rel=p.relative_to(mount).as_posix()
    if name in ('liveactivitiesd','chronod','sessionservicesd'):programs.add('/'+rel)
    if name=='Info.plist':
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
url='https://updates.cdn-apple.com/2026FallFCS/3741bcd4-e0a6-43a7-bac1-74f363efb9ab/iPhone17,2_27.0.1_24A446_Restore.ipsw'
member='043-69909-664.dmg.aea';p=out/member
print('Read the fixed Phone OS member, separately from the completed SystemOS audit',flush=True)
with zipfile.ZipFile(RangeFile(url)) as z:
 manifest=z.read('BuildManifest.plist')
 assert hashlib.sha256(manifest).hexdigest()=='70037532e9e2c66a7f9a7a8a7d75a5280d071eb5d5074ae7bad50f9ee7ef2b24'
 m=plistlib.loads(manifest)
 identities=[i for i in m['BuildIdentities'] if i['Info']['DeviceClass']=='d94ap' and i['Info']['Variant']=='Customer Erase Install (IPSW)']
 assert len(identities)==1 and identities[0]['Manifest']['OS']['Info']['Path']==member
 info=z.getinfo(member);expected_size=info.file_size;assert 0<expected_size<12*1024**3
 h=hashlib.sha256();h384=hashlib.sha384();total=0
 with z.open(info) as src,p.open('wb') as dst:
  while b:=src.read(8*1024**2):dst.write(b);h.update(b);h384.update(b);total+=len(b)
 assert total==expected_size==8858370048
 assert h.hexdigest()=='ee84dfca484b170d7f0ace1a9c9e3141f7e4602f7470d66a2cabfd6f8813e576'
 record=dict(member=member,size=total,sha256=h.hexdigest(),sha384=h384.hexdigest(),source=url,build='24A446',device_class='d94ap',variant=identities[0]['Info']['Variant'],manifest_sha256=hashlib.sha256(manifest).hexdigest())
 expected=identities[0]['Manifest']['OS'].get('Digest');record['manifest_component_digest']=expected.hex() if expected else None
 record['manifest_digest_matches_file_sha384']=expected==h384.digest()
 p.with_suffix('.aea.json').write_text(json.dumps(record,indent=2)+'\n')
dmg=decrypt_aea(p)
with dmg.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()=='4b8719fe44a2b80cba9e108ebcec91b6b8a03a3c3ffe353befce3b100f2e6f25'
mount=out/'os-volume';mount.mkdir(exist_ok=True)
print('Mount original OS volume read-only',flush=True)
subprocess.run(['hdiutil','attach','-readonly','-nobrowse','-mountpoint',str(mount),str(dmg)],check=True,capture_output=True)
try:
 collect_service_files(mount,out)
 (out/'verification.json').write_text(json.dumps(dict(result='PASS',source=record,root_read_only=True,original_files_modified=False,hardware_verified=False))+'\n')
finally:subprocess.run(['hdiutil','detach',str(mount)],check=True,capture_output=True)
