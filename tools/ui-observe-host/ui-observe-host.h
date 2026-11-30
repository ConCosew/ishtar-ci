#ifndef ISHTAR_UI_OBSERVE_HOST_H
#define ISHTAR_UI_OBSERVE_HOST_H
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
typedef void *event_t;
typedef int wait_result_t;
typedef int thread_t;
#define THREAD_UNINT 0
#define NSEC_PER_MSEC 1000000
#define THREAD_CONTINUE_NULL NULL
#define MINPRI_KERNEL 1
#define KERN_SUCCESS 0
static uint64_t fake_ms;
static unsigned observe_enabled=1,direct_mode,ui_wq_diag_enabled,allocations,threads_created,allocation_failure,thread_failure,format_while_locked;
static int PE_parse_boot_argn(const char *name,void *out,int length) {
    if(!strcmp(name,"ishtar-ui-observe")) {assert(length==(int)sizeof(unsigned));memcpy(out,&observe_enabled,sizeof observe_enabled);return 1;}
    if(!strcmp(name,"sheng-dpu-scanout")) {assert(length==(int)sizeof(unsigned));memcpy(out,&direct_mode,sizeof direct_mode);return 1;}
    if(!strcmp(name,"ui-wq-diag")) {assert(length==(int)sizeof(unsigned));memcpy(out,&ui_wq_diag_enabled,sizeof ui_wq_diag_enabled);return 1;}
    return 0;
}
static void *IOMalloc(size_t bytes) {++allocations;return allocation_failure?NULL:malloc(bytes);}
static void IOFree(void *p,size_t bytes) {(void)bytes;free(p);}
static uint64_t mach_absolute_time(void) {return fake_ms*1000000;}
static void absolutetime_to_nanoseconds(uint64_t time,uint64_t *out) {*out=time;}
static int kernel_thread_start_priority(void (*entry)(void *,wait_result_t),void *argument,int priority,thread_t *out) {
    (void)entry;(void)argument;(void)priority;++threads_created;*out=1;return thread_failure?1:0;
}
static thread_t current_thread(void) {return 1;}
static void thread_set_thread_name(thread_t thread,const char *name) {(void)thread;(void)name;}
static void thread_deallocate(thread_t thread) {(void)thread;}
static void assert_wait_timeout(event_t event,int flag,unsigned delay,unsigned scale) {(void)event;(void)flag;(void)delay;(void)scale;}
static void thread_block(void *continuation) {(void)continuation;assert(!"host test must not execute a perpetual worker");}
// Keep the test implementation separate from libc declarations and fortify macros.
static size_t ui_test_strlcpy(char *out,const char *text,size_t size) {size_t n=strlen(text);if(size){size_t copy=n<size-1?n:size-1;memcpy(out,text,copy);out[copy]=0;}return n;}
#ifdef strlcpy
#undef strlcpy
#endif
#define strlcpy ui_test_strlcpy
#endif
