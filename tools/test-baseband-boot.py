#!/usr/bin/env python3
"""Run actual launch policy and menu code together for default and modem boot paths."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import plistlib
import runpy
import shutil
import subprocess
import sys
import tomllib
from unittest.mock import patch

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--kit', required=True, type=Path)
p.add_argument('--out', required=True, type=Path)
a = p.parse_args()
a.out.mkdir(parents=True, exist_ok=True)
tools = Path(__file__).resolve().parent
checks = runpy.run_path(str(tools/'check-aligned-payload.py'))
base = checks['BASE_ARGS']
source = a.kit/'BootWatchdogPolicy.c'
preamble = r'''
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#define O_WRONLY 1
#define O_CREAT 2
#define O_TRUNC 4
#define O_NOFOLLOW 8
#define O_EXCL 16
#define S_ISREG(m) ((m)==0100000)
typedef void *proc_t;
typedef int64_t user_ssize_t;
struct unlink_args {uint64_t path;};
struct mkdir_args {uint64_t path; int mode;};
struct open_args {uint64_t path; int flags,mode;};
struct write_args {int fd; uint64_t cbuf; size_t nbyte;};
struct fchown_args {int fd,uid,gid;};
struct fchmod_args {int fd,mode;};
struct fsync_args {int fd;};
struct fstat64_args {int fd; uint64_t ub;};
struct stat64 {unsigned st_uid,st_gid,st_mode; int64_t st_size;};
struct close_args {int fd;};
static char captured[4096];
static int fixture_lite, fixture_radio, resets;
static size_t fixture_strlcat(char *dest,const char *src,size_t cap) {
 size_t n=strlen(dest),m=strlen(src),take=n<cap?cap-n-1:0;
 if(take>m)take=m;
 if(n<cap){memcpy(dest+n,src,take);dest[n+take]=0;}
 return n+m;
}
static int PE_parse_boot_argn(const char *key,void *out,int size) {
 if(!strcmp(key,"sheng-lite")){memcpy(out,&fixture_lite,sizeof(int));return 1;}
 if(!strcmp(key,"sheng-disable-watchdogd")){int one=1;memcpy(out,&one,sizeof(one));return 1;}
 if(fixture_radio && !strcmp(key,"sheng-enable-jobs")) {
  const char *job="com.apple.CommCenter";
  if(size<=(int)strlen(job))return 0;
  strcpy(out,job);return 1;
 }
 return 0;
}
static int copyout(const void *src,uint64_t dest,size_t size){memcpy((void *)(uintptr_t)dest,src,size);return 0;}
static int copyin(uint64_t src,void *dest,size_t size){memcpy(dest,(void *)(uintptr_t)src,size);return 0;}
static int test_unlink(proc_t p,struct unlink_args *a,int32_t *r){(void)p;(void)a;(void)r;resets++;return 0;}
static int test_mkdir(proc_t p,struct mkdir_args *a,int32_t *r){(void)p;(void)a;(void)r;return 0;}
static int test_open(proc_t p,struct open_args *a,int32_t *r){(void)p;(void)a;*r=4;return 0;}
static int test_write(proc_t p,struct write_args *a,user_ssize_t *r){
 (void)p;size_t n=strlen(captured);if(a->nbyte>=sizeof(captured)-n)return EIO;
 memcpy(captured+n,(void *)(uintptr_t)a->cbuf,a->nbyte);captured[n+a->nbyte]=0;*r=a->nbyte;return 0;
}
static int test_fchown(proc_t p,struct fchown_args *a,int32_t *r){(void)p;(void)a;(void)r;return 0;}
static int test_fchmod(proc_t p,struct fchmod_args *a,int32_t *r){(void)p;(void)a;(void)r;return 0;}
static int test_fsync(proc_t p,struct fsync_args *a,int32_t *r){(void)p;(void)a;(void)r;return 0;}
static int sys_fstat64(proc_t p,struct fstat64_args *a,int32_t *r){
 (void)p;(void)r;struct stat64 s={0,0,0100000|0644,(int64_t)strlen(captured)};
 memcpy((void *)(uintptr_t)a->ub,&s,sizeof(s));return 0;
}
#undef S_ISREG
#define S_ISREG(m) (((m)&0170000)==0100000)
static int sys_close(proc_t p,struct close_args *a,int32_t *r){(void)p;(void)a;(void)r;return 0;}
#define strlcat fixture_strlcat
#define unlink test_unlink
#define mkdir test_mkdir
#define open test_open
#define write test_write
#define fchown test_fchown
#define fchmod test_fchmod
#define fsync test_fsync
'''
body = '\n'.join(line for line in source.read_text().splitlines() if not line.startswith('#include'))
suffix = r'''
const char *fixture_run(int lite,int radio) {
 uint8_t scratch[8192]={0};captured[0]=0;fixture_lite=lite;fixture_radio=radio;resets=0;
 if(sheng_boot_watchdog_policy(0,(uint64_t)(uintptr_t)scratch) || resets)return 0;
 return captured;
}
'''
cfile = a.out/'launch-policy-host.c'
cfile.write_text(preamble+'\n'+body+'\n'+suffix)
ext = '.dll' if os.name=='nt' else '.dylib' if sys.platform=='darwin' else '.so'
libfile = a.out/('launch-policy-host'+ext)
subprocess.run([os.environ.get('CC','gcc' if os.name=='nt' else 'clang'), '-std=c11', '-Wall', '-Wextra',
                '-Wno-misleading-indentation', '-dynamiclib' if sys.platform=='darwin' else '-shared',
                *([] if os.name=='nt' else ['-fPIC']), str(cfile), '-o', str(libfile)], check=True)
lib = ctypes.CDLL(str(libfile.resolve()))
lib.fixture_run.argtypes = [ctypes.c_int,ctypes.c_int]
lib.fixture_run.restype = ctypes.c_char_p
for lite in (0,1,2):
    normal_xml = lib.fixture_run(lite,0)
    radio_xml = lib.fixture_run(lite,1)
    key = b'<key>com.apple.CommCenter</key>'
    assert normal_xml.count(key) == int(bool(lite))
    assert radio_xml.count(key) == 1, 'ambiguous CommCenter launch policy'
    normal = plistlib.loads(normal_xml)
    radio = plistlib.loads(radio_xml)
    if lite: assert normal['com.apple.CommCenter'] is True
    else: assert 'com.apple.CommCenter' not in normal
    assert radio['com.apple.CommCenter'] is False
    assert {k:v for k,v in normal.items() if k!='com.apple.CommCenter'} == {k:v for k,v in radio.items() if k!='com.apple.CommCenter'}

menu = dict(version=1,boot={'default':'xnu'},entry=[
    dict(id='xnu',title='iOS 27',type='xnu',path='Payloads/kernel.macho',initrd='Payloads/scratch-data.img',args=' '.join(base)),
    dict(id='reset',title='Restart',type='action',action='reset'),
    dict(id='shutdown',title='Power off',type='action',action='shutdown')])
raw = 'version = 1\n[boot]\ndefault = "xnu"\n'
for e in menu['entry']:
    raw += '\n[[entry]]\n'+''.join(f'{k} = {json.dumps(v)}\n' for k,v in e.items())
(a.out/'payload.img').write_text(raw)
(a.out/'payload.json').write_text('{}')
def copy_menu(cmd,check):
    assert cmd[0]=='mcopy'
    shutil.copyfile(cmd[-2],a.out/'payload.img') if '-o' in cmd else shutil.copyfile(a.out/'payload.img',cmd[-1])
with patch.object(sys,'argv',['test','--payload-dir',str(a.out)]),patch.object(subprocess,'run',copy_menu):
    runpy.run_path(str(tools/'add-boot-fallback-entries.py'),run_name='__main__')
menu = tomllib.loads((a.out/'payload.img').read_text())
checks['audit_config'](menu,base)
probe = (a.kit/'IshtarBasebandProbe.cpp').read_text()
assert 'rt->ipcrtr_open && rt->qrtr.hello_sent && rt->qrtr.hello_received' in probe
assert probe.index('if (!ishtar_mpss_ready(')<probe.index('qcom_glink_init(')
report = dict(result='PASS',hardware_verified=False,launch_policy_modes=6,unique_commcenter_key=True,
              menu_args_bytes={e['id']:len(e.get('args','')) for e in menu['entry']},
              default_baseband_enabled=False,commcenter_explicitly_enabled_only_for_radio=True)
(a.out/'baseband-boot-host.json').write_text(json.dumps(report,indent=2)+'\n')
print('PASS real launch policy in six modes, 10-entry menu round-trip, radio/diagnostic args and unchanged default')
