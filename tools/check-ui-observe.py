"""Check the emitted live-page symbols, call edges and exact compiled source."""
import argparse,bisect,hashlib,json,mmap,struct,sys
from pathlib import Path
class Mapped(mmap.mmap):
    def index(self,needle,start=0,end=None):
        p=self.find(needle,start,len(self) if end is None else end)
        if p<0:raise ValueError('bounded string missing')
        return p

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def calls(image,addr):
    starts=image.function_starts();i=bisect.bisect_right(starts,addr)
    assert i and starts[i-1]==addr and i<len(starts),'missing function boundary'
    length=starts[i]-addr;assert 0<length<256*1024
    code=image.read(addr,length);targets=set()
    for j in range(0,len(code)-3,4):
        w=struct.unpack_from('<I',code,j)[0]
        if w>>26 in (5,37):
            v=w&0x3ffffff;v=v-0x4000000 if v&0x2000000 else v
            targets.add(addr+j+4*v)
    return targets

def main():
    p=argparse.ArgumentParser();
    for n in ('module-dir','kernel','tree','host-report','report'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();sys.path.insert(0,str(a.module_dir));from kc_image import Image
    tree=a.tree;build=tree/'build/native-legacy-display';report=json.loads((build/'build-report.json').read_text())
    sources=report['source_sha256']
    for path,digest in sources.items():assert sha(tree/path)==digest,path
    needed={'IshtarUiObserve.c','IshtarUiObserveAdreno.h','BootProgressDisplay.h','UiWqDiagABI.h','LegacyDisplayProbe.cpp'}
    assert needed<={Path(path).name for path in sources}
    assert sha(build/'libNativeLegacyDisplay.late.a')==report['archive_sha256']
    host=json.loads(a.host_report.read_text());assert host['result']=='PASS' and host['actual_observer_executed']
    for name,digest in host['source_sha256'].items():assert digest==sha(tree/'kits/ishtar'/name),name
    assert sha(tree/'drivers/Adreno740/NativeAdrenoPublish.cpp')=='ffb7601c5c16a44d2dd4e79bfc22024c985ef60680650c42c899c637ec707a48'
    required=('_boot_progress_pulse_anchor','_boot_progress_prepare_scanout','_boot_progress_cancel_scanout','_ishtar_ui_scanout_finished','_ui_worker','_boot_process_start','_boot_process_snapshot','_boot_ui_trace_snapshot','_native_adreno_metal_diag','_native_legacy_transfer_observed','_native_legacy_gop_mapping_observed','_ui_wait_wq_diag_snapshot')
    with a.kernel.open('rb') as f,Mapped(f.fileno(),0,access=mmap.ACCESS_READ) as image:
        kc=Image(image);native=Image(image,kc.entries['com.apple.kernel'][1]);symbols={n:va for va,names in native.symbols().items() for n in names}
        for name in required:assert name in symbols,name
        edges=[('_native_legacy_gop_mapping_observed','_boot_progress_pulse_anchor'),('_native_legacy_transfer_observed','_ishtar_ui_scanout_finished'),('_ui_worker','_boot_process_start')]
        for caller,callee in edges:assert symbols[callee] in calls(native,symbols[caller]),(caller,callee)
        diag_callers=('_ui_wq_page_rows','_ui_rows','_ui_tick','_ui_worker')
        diag_edges=[(caller,'_ui_wait_wq_diag_snapshot') for caller in diag_callers
                    if caller in symbols and symbols['_ui_wait_wq_diag_snapshot'] in calls(native,symbols[caller])]
        assert diag_edges,'observer does not call the workqueue snapshot hook from its own render path'
        edges.extend(diag_edges)
        for text in (b'ishtar-ui-observe',b'ui-wq-diag',b'WQ1 REG',b'WQ1 S',b'hook-not-linked',b'LIVE USERSPACE',b'MARKS oldest->newest'):
            assert image.find(text)>=0,text
    result={'result':'PASS','hardware_verified':False,'intentional_stop':False,'disk_log_enabled':False,'kernel_sha256':sha(a.kernel),'source_sha256':sources,'host':host,'required_symbols':{n:hex(symbols[n]) for n in required},'call_edges':[{'caller':x,'callee':y} for x,y in edges],'observer_bootarg':'ishtar-ui-observe=1','tag':'ui-wqdiag-01','quiet_scanout_ms':10000,'direct_scanout_supported':False}
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8',newline='\n');print(json.dumps(result))
if __name__=='__main__':main()
