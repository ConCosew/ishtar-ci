#define ISHTAR_UI_OBSERVE_HOST_TEST 1
#include "IshtarUiObserve.c"
#ifndef WQ_DIAG_NO_STUB
static unsigned wq_snapshot_calls;
static int wq_snapshot_seen_pid;
static int wq_snapshot_fail;
int ui_wait_wq_diag_snapshot(int32_t pid,struct ui_wait_wq_diag_record *registration,
    struct ui_wait_wq_diag_record *events,uint32_t max_events,struct ui_wait_wq_diag_stats *stats) {
    ++wq_snapshot_calls;wq_snapshot_seen_pid=pid;
    if(wq_snapshot_fail || pid<=0 || max_events<8)return -1;
    memset(registration,0,sizeof(*registration));memset(events,0,sizeof(*events)*max_events);
    memset(stats,0,sizeof(*stats));
    registration->sequence=7;registration->ticks=0x123456789abcdef0ULL;registration->pid=pid;
    registration->event=1;registration->error=0;registration->flags=3;registration->result=67;
    registration->a=2;registration->b=0x30;registration->c=0x18;registration->d=0x4000;
    for(unsigned i=0;i<8;++i) {
        events[i].sequence=100+i;events[i].ticks=0x200000000ULL+i*100;
        events[i].pid=pid;events[i].event=(i%9)+1;events[i].error=(int32_t)i;
        events[i].flags=0x400+i;events[i].result=0x1000+i;
        events[i].a=0xa000+i;events[i].b=0xb000+i;events[i].c=0xc000+i;events[i].d=0xd000+i;
    }
    stats->newest_sequence=107;stats->overwritten=2;stats->ring_dropped=3;
    stats->registration_overflow=1;stats->ring_capacity=128;stats->registration_capacity=128;
    return 8;
}
#endif
char boot_process_rows[10][120];
volatile uint32_t native_gpu_power_stage,ishtar_gpu_metal_stage,ishtar_gpu_runtime_status;
volatile uint32_t ishtar_touch_hid_stats[6];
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
    free(view);view=NULL;binding=0;fake_ms=0;observe_enabled=1;ui_wq_diag_enabled=0;
    allocation_failure=thread_failure=allocations=threads_created=format_while_locked=direct_mode=0;
#ifndef WQ_DIAG_NO_STUB
    wq_snapshot_calls=0;wq_snapshot_seen_pid=0;wq_snapshot_fail=0;
#endif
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
    thread_failure=0;ui_wq_diag_enabled=1;assert(anchor(pixels,bytes,stride) && view && view->armed);
    unsigned created=threads_created;
    assert(anchor(pixels,bytes,stride) && threads_created==created);
    assert(!anchor(pixels+4,bytes-4,stride) && threads_created==created);
    strcpy(boot_process_rows[2],"SpringBoard p71 n12 r0 w12");
    strcpy(boot_ui_trace_rows[0],"STKS p71 pc=1234 lr=5678");
    strcpy(native_adreno_client_text[0].name,"client");strcpy(native_adreno_client_text[0].text,"GPU client detail");
    boot_process_passes=1;ui_rows(view,0);assert(strncmp(view->rows[35],"GPU ",4)==0);
    ui_tick(view);assert(!view->paints);
    fake_ms=9999;ui_tick(view);assert(!view->paints);
    fake_ms=10000;++boot_process_passes;
    native_adreno_metal_diag.marks_total=20;
    for(unsigned i=0;i<16;++i)native_adreno_metal_diag.marks[i]=0x6800+i;
    strcpy(boot_process_rows[2],"SpringBoard p71 n12 r0 w12");
    strcpy(boot_ui_trace_rows[0],"STKS p71 pc=1234 lr=5678");
    native_gpu_power_stage=3;ishtar_gpu_metal_stage=2;
    ishtar_touch_hid_stats[3]=1;ishtar_touch_hid_stats[4]=3;
    assert(!ishtar_gpu_boot_rows);ui_rows(view,fake_ms);
    assert(strstr(view->rows[9],"bound=1 sent=3"));
    assert(strcmp(view->rows[44],"GPU boot 4: ")==0);
    __atomic_store_n(&ishtar_gpu_boot_rows,test_gpu_rows,__ATOMIC_RELEASE);
    memset(ishtar_gpu_boot_rows[4],'G',64);
    ui_tick(view);assert(view->paints==1 && view->visible);
#ifndef WQ_DIAG_NO_STUB
    assert(strstr(view->rows[35],"WQ1 S p=71") && strstr(view->rows[36],"WQ1 REG p=71"));
    assert(strstr(view->rows[37],"b=30") && wq_snapshot_seen_pid==71 && wq_snapshot_calls==2);
    assert(strstr(view->rows[38],"s=66"));
    for(unsigned i=35;i<=42;++i)assert(strlen(view->rows[i])<BP_COLS);
    ui_rows(view,12000);assert(strstr(view->rows[38],"s=68"));
    ui_rows(view,14000);assert(strstr(view->rows[38],"s=6a"));
    ui_rows(view,16000);assert(strncmp(view->rows[35],"GPU ",4)==0);
    unsigned calls=wq_snapshot_calls;ui_rows(view,23000);
    assert(strstr(view->rows[35],"GPU ") && wq_snapshot_calls==calls);
    boot_process_passes=3;ui_rows(view,24000);assert(strstr(view->rows[38],"s=64"));
    wq_snapshot_fail=1;ui_rows(view,26000);assert(strstr(view->rows[42],"snapshot-error"));
    wq_snapshot_fail=0;ui_rows(view,28000);assert(strstr(view->rows[42],"count=8"));
    calls=wq_snapshot_calls;ui_rows(view,40001);
    assert(strstr(view->rows[35],"pid=unavailable") && wq_snapshot_calls==calls);
#else
    assert(strstr(view->rows[35],"unavailable=hook-not-linked"));
#endif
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
    puts("PASS: observer weak-hook fallback, SpringBoard PID filter/age guard, registration/event rows, 2s event-window rotation, restored GPU clients, bounded framebuffer and scanout yield");
    return 0;
}
