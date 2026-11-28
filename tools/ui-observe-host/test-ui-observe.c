#define ISHTAR_UI_OBSERVE_HOST_TEST 1
#include "IshtarUiObserve.c"
char boot_process_rows[10][120];
volatile uint32_t native_gpu_power_stage,ishtar_gpu_metal_stage,ishtar_gpu_runtime_status;
char (*ishtar_gpu_boot_rows)[64];
static char test_gpu_rows[8][64];
volatile unsigned boot_process_passes,boot_process_seen,boot_process_attempts,boot_process_busy;
char boot_ui_trace_rows[14][120],boot_ui_trace_label[120];
volatile unsigned boot_ui_trace_phase,boot_ui_trace_index;
struct NativeAdrenoMetalDiag native_adreno_metal_diag;
struct NativeAdrenoClientText native_adreno_client_text[8];
struct NativeAdrenoAsker native_adreno_metal_askers[12];
volatile uint32_t native_legacy_swap_accepted_count,native_legacy_swap_rejected_count,native_legacy_retirement_calls;
volatile uint64_t native_legacy_copy_n,native_legacy_copy_bytes_sum;
volatile uint64_t native_gop_gpu_offers,native_gop_gpu_completions,native_gop_gpu_failures,native_gop_gpu_abandoned;
void boot_process_start(void) {}
void boot_process_snapshot(void) {if(view && view->lock)++format_while_locked;}
void boot_ui_trace_snapshot(unsigned seconds) {(void)seconds;if(view && view->lock)++format_while_locked;}
static void reset(void) {
    free(view);view=NULL;binding=0;fake_ms=0;observe_enabled=1;
    allocation_failure=thread_failure=allocations=threads_created=format_while_locked=direct_mode=0;
}
static int anchor(uint8_t *pixels,uint64_t bytes,unsigned stride) {
    return boot_progress_pulse_anchor((uintptr_t)pixels,bytes,1440,3200,stride);
}
int main(void) {
    const unsigned width=1440,height=3200,stride=width*4+16;
    const size_t bytes=(size_t)stride*height;
    uint8_t *allocation=malloc(bytes+64);assert(allocation);uint8_t *pixels=allocation+32;
    memset(allocation,0x5a,bytes+64);
    observe_enabled=0;
    assert(!anchor(pixels,bytes,stride) && !view && !allocations && !threads_created);
    assert(boot_progress_prepare_scanout()==1);ishtar_ui_scanout_finished();boot_progress_cancel_scanout();
    reset();
    assert(!anchor(pixels,bytes-17,stride));
    assert(!anchor(pixels,bytes,width*4-4));
    assert(!anchor(pixels,bytes,stride+1));
    assert(!boot_progress_pulse_anchor(UINTPTR_MAX-31,bytes,width,height,stride));
    assert(!view && !allocations && !threads_created);
    direct_mode=2;assert(!anchor(pixels,bytes,stride) && !view && !allocations);direct_mode=0;
    allocation_failure=1;assert(!anchor(pixels,bytes,stride) && !view && !binding);
    allocation_failure=0;thread_failure=1;assert(!anchor(pixels,bytes,stride) && !view && !binding);
    thread_failure=0;assert(anchor(pixels,bytes,stride) && view && view->armed);
    unsigned created=threads_created;
    assert(anchor(pixels,bytes,stride) && threads_created==created);
    assert(!anchor(pixels+4,bytes-4,stride) && threads_created==created);
    ui_tick(view);assert(!view->paints);
    fake_ms=9999;ui_tick(view);assert(!view->paints);
    fake_ms=10000;
    native_adreno_metal_diag.marks_total=20;
    for(unsigned i=0;i<16;++i)native_adreno_metal_diag.marks[i]=0x6800+i;
    strcpy(boot_process_rows[2],"SpringBoard p71 n12 r0 w12");
    strcpy(boot_ui_trace_rows[0],"STKS p71 pc=1234 lr=5678");
    native_gpu_power_stage=3;ishtar_gpu_metal_stage=2;
    assert(!ishtar_gpu_boot_rows);ui_rows(view,fake_ms);
    assert(strcmp(view->rows[44],"GPU boot 4: ")==0);
    __atomic_store_n(&ishtar_gpu_boot_rows,test_gpu_rows,__ATOMIC_RELEASE);
    memset(ishtar_gpu_boot_rows[4],'G',64);
    ui_tick(view);assert(view->paints==1 && view->visible);
    assert(strstr(view->rows[43],"stage=3") && strstr(view->rows[43],"metal=2"));
    assert(strlen(view->rows[44])==strlen("GPU boot 4: ")+63);
    assert(strstr(view->rows[5],"6804") && strstr(view->rows[5],"6803"));
    assert(strstr(view->rows[12],"SpringBoard") && strstr(view->rows[20],"STKS"));
    for(unsigned i=0;i<32;++i)assert(allocation[i]==0x5a && pixels[bytes+i]==0x5a);
    for(unsigned row=0;row<height;++row)
        for(unsigned x=width*4;x<stride;++x)assert(pixels[(size_t)row*stride+x]==0x5a);
    assert(!format_while_locked);
    // A live renderer yields without spinning; a retried prepare gets exclusive
    // ownership. Repeated prepares of one copy are idempotent, not refcounts.
    view->lock=1;assert(!boot_progress_prepare_scanout());
    assert(view->requesting && view->display.yield_requested);
    view->lock=0;assert(boot_progress_prepare_scanout());
    assert(boot_progress_prepare_scanout());assert(view->copy_active && !view->requesting && !view->visible);
    unsigned paints=view->paints;
    fake_ms+=120000;ui_tick(view);assert(view->paints==paints);
    // Counter changes cannot synthesize a completion or permit an in-flight GPU
    // transfer to be overwritten. Only the real transfer callback releases it.
    native_gop_gpu_offers=3;native_gop_gpu_failures=7;native_gop_gpu_completions=3;
    ui_tick(view);assert(view->paints==paints);
    ishtar_ui_scanout_finished();assert(!view->copy_active);
    fake_ms+=9999;ui_tick(view);assert(view->paints==paints);
    fake_ms+=1;ui_tick(view);assert(view->paints==paints+1);
    view->lock=1;assert(!boot_progress_prepare_scanout());view->lock=0;
    boot_progress_cancel_scanout();assert(!view->requesting);
    ui_tick(view);assert(view->paints==paints+2);
    assert(!format_while_locked);
    reset();free(allocation);
    puts("PASS: actual observer disabled/failure paths, mapped bounds/padding, yield/retry, stalled transfer, real completion and resumed rendering");
    return 0;
}
