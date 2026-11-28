"""Verify the emitted startup worker and its potential hardware/publication call paths."""
import argparse,bisect,importlib.util,json,mmap,struct,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location('observer_check',Path(__file__).with_name('check-ui-observe.py'));helpers=importlib.util.module_from_spec(spec);spec.loader.exec_module(helpers)

def worker_reference(image,start,target):
    ends=image.function_starts();i=bisect.bisect_right(ends,start);code=image.read(start,ends[i]-start)
    for j in range(0,len(code)-3,4):
        w=struct.unpack_from('<I',code,j)[0]
        if w&0x9f000000!=0x90000000:continue
        reg=w&31;imm=((w>>29)&3)|(((w>>5)&0x7ffff)<<2)
        if imm&(1<<20):imm-=1<<21
        base=((start+j)&~4095)+(imm<<12)
        for k in range(j+4,min(j+32,len(code)-3),4):
            add=struct.unpack_from('<I',code,k)[0]
            if add&0xff000000==0x91000000 and (add>>5)&31==reg:
                value=base+(((add>>10)&4095)<<(12 if add&(1<<22) else 0))
                if value==target:return dict(adrp=hex(start+j),add=hex(start+k),worker=hex(target))
    raise AssertionError('Startup must reference the exact emitted worker')

def main():
    ap=argparse.ArgumentParser()
    for n in ('module-dir','kernel','tree','report'):ap.add_argument('--'+n,type=Path,required=True)
    a=ap.parse_args();sys.path.insert(0,str(a.module_dir));from kc_image import Image
    build=a.tree/'build/native-legacy-display';r=json.loads((build/'build-report.json').read_text());sources=r['source_sha256']
    for path,digest in sources.items():assert helpers.sha(a.tree/path)==digest,path
    required_sources={'IshtarGpuBootstrap.cpp','GpuPowerBoard.h','IshtarGpuReady.h','IshtarGpuInputs.h','prepare-ishtar-gpu.py'}
    assert required_sources<={Path(p).name for p in sources}
    inputs=json.loads((build/'ishtar-gpu-inputs.json').read_text());assert inputs['windows'][0]['base']==0x3d68000 and inputs['defines']['ISHTAR_GMU_CORE_GPU_DELTA']==0x68000
    assert helpers.sha(build/'IshtarGpuInputs.h')==inputs['header_sha256']
    assert helpers.sha(build/'libNativeLegacyDisplay.late.a')==r['archive_sha256']
    assert r['gpu_static_initialization']=='explicit-allocated-state-no-dynamic-initializer'
    assert 0<r['gpu_static_bytes']<=512
    assert helpers.sha(build/'IshtarGpuBootstrap.o')==r['gpu_object_sha256']
    assert helpers.sha(build/'IshtarGpuBootstrap.late.o')==r['gpu_late_object_sha256']
    expected=['_ishtar_gpu_bootstrap_start','_native_legacy_display_late_probe','_kernel_thread_start','_native_adreno_publish','_NativeAdrenoGmuContextBringup','_NativeAdrenoGpuContextBringup','_ShengGmuColdStart','_native_adreno_accelerator_allocate','_native_gpu_power_stage','_ishtar_gpu_metal_stage','_ishtar_gpu_runtime_status','_ishtar_gpu_boot_rows']
    with a.kernel.open('rb') as f,helpers.Mapped(f.fileno(),0,access=mmap.ACCESS_READ) as data:
        kc=Image(data);native=Image(data,kc.entries['com.apple.kernel'][1]);symbols={n:va for va,names in native.symbols().items() for n in names}
        for name in expected:assert name in symbols,name
        starts=set(native.function_starts());owned={va:n for n,va in symbols.items() if 'ishtar_gpuboot' in n and va in starts}
        workers=[(va,n) for va,n in owned.items() if '11probeThread' in n];assert len(workers)==1
        worker,worker_name=workers[0]
        assert symbols['_ishtar_gpu_bootstrap_start'] in helpers.calls(native,symbols['_native_legacy_display_late_probe'])
        assert symbols['_kernel_thread_start'] in helpers.calls(native,symbols['_ishtar_gpu_bootstrap_start'])
        reference=worker_reference(native,symbols['_ishtar_gpu_bootstrap_start'],worker)
        graph={va:helpers.calls(native,va) for va in owned}
        pending=[worker];seen=set();edges=[]
        while pending:
            caller=pending.pop()
            if caller in seen:continue
            seen.add(caller)
            for target in graph[caller]:
                if target in owned:
                    edges.append(dict(caller=owned[caller],callee=owned[target]));pending.append(target)
        targets=set().union(*(graph[va] for va in seen))
        for name in ['_native_adreno_publish','_NativeAdrenoGmuContextBringup','_NativeAdrenoGpuContextBringup','_ShengGmuColdStart','_native_adreno_accelerator_allocate']:
            assert symbols[name] in targets,'Worker does not reach '+name
        callsites=[]
        for va in seen:
            for name in expected:
                if symbols[name] in graph[va]:callsites.append(dict(caller=owned[va],callee=name))
    result=dict(result='PASS',kernel_sha256=helpers.sha(a.kernel),source_sha256=sources,inputs=inputs,worker=worker_name,worker_reference=reference,required_symbols={n:hex(symbols[n]) for n in expected},owned_functions_reachable=len(seen),owned_edges=edges,external_edges=callsites,semantic_limit='Potential compiled paths, not observed execution or successful readiness',hardware_verified=False)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k not in ('source_sha256','owned_edges','required_symbols')}))
if __name__=='__main__':main()
