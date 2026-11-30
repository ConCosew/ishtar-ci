"""Execute the real observer with guarded framebuffer storage and kernel stubs."""
from pathlib import Path
import argparse,hashlib,json,subprocess
p=argparse.ArgumentParser();p.add_argument('--kit',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
a=p.parse_args();kit=a.kit.resolve();out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
tests=Path(__file__).resolve().parent/'ui-observe-host'
exe=out/'test-ui-observe.exe'
subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-Wno-unused-function','-I',str(tests),'-I',str(kit),str(tests/'test-ui-observe.c'),'-o',str(exe)],check=True)
subprocess.run([str(exe)],check=True,timeout=30)
no_hook=out/'test-ui-observe-no-hook.exe'
subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-Wno-unused-function','-DWQ_DIAG_NO_STUB','-I',str(tests),'-I',str(kit),str(tests/'test-ui-observe.c'),'-o',str(no_hook)],check=True)
subprocess.run([str(no_hook)],check=True,timeout=30)
files=[kit/n for n in ('IshtarUiObserve.c','IshtarUiObserveAdreno.h','BootProgressDisplay.h','UiWqDiagABI.h')]
(out/'observer-host.json').write_text(json.dumps({'result':'PASS','hardware_verified':False,'actual_observer_executed':True,'source_sha256':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files}},indent=2)+'\n',encoding='utf-8',newline='\n')
