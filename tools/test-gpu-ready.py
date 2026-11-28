"""Execute the exact publication guard against incomplete and failed startup states."""
from pathlib import Path
import argparse,hashlib,json,subprocess
ap=argparse.ArgumentParser();ap.add_argument('--kit',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=True)
source=a.out/'test-gpu-ready.cpp';exe=a.out/'test-gpu-ready.exe'
source.write_text('''#include "IshtarGpuReady.h"
#include <cassert>
int main() {
    unsigned cases=0;
    for(uint32_t cp=0;cp<12;++cp)
      for(int32_t zap=-1;zap<11;++zap)
        for(int32_t status: {-1,0,1}) {
          const bool allow=ishtar_gpu_ready(cp,zap,status);
          if(cp!=10 || zap!=9 || status!=0)assert(!allow);
          else assert(allow);
          ++cases;
        }
    assert(cases==432);
}
'''.replace('#include <cassert>','#include <cassert>\n#include <initializer_list>'))
subprocess.run(['c++','-std=c++17','-O2','-Wall','-Wextra','-Werror','-I',str(a.kit),str(source),'-o',str(exe)],check=True)
subprocess.run([str(exe.resolve())],check=True,timeout=15)
r=dict(result='PASS',cases=432,guard_sha256=hashlib.sha256((a.kit/'IshtarGpuReady.h').read_bytes()).hexdigest(),hardware_verified=False)
(a.out/'gpu-ready-host.json').write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r))
