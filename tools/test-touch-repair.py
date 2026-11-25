"""Compile real HID queue/stop/timer methods with fake IOKit and real C cores."""
from pathlib import Path
import subprocess
import json
import hashlib
import argparse
ROOT=Path(__file__).resolve().parent
parser=argparse.ArgumentParser()
parser.add_argument('--kit',type=Path,default=ROOT/'stage/device/package/touch')
parser.add_argument('--out',type=Path,default=ROOT/'host-hid')
args=parser.parse_args()
KIT=args.kit.resolve()
OUT=args.out.resolve()
OUT.mkdir(parents=True,exist_ok=True)
source=(KIT/'IshtarTouchHid.cpp').read_text()
body=source.split('    IOWorkLoop *inputLoop = nullptr;',1)[1].split('\npublic:',1)[0]
body='    IOWorkLoop *inputLoop = nullptr;'+body
shim=r'''#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include "TouchContacts.h"
#include "Ftm5.h"
#include "IshtarTouchPlatform.h"
using IOReturn=int;
constexpr int kIOReturnSuccess=0,kIOReturnBadArgument=2,kIODirectionNone=0;
enum IOHIDReportType:unsigned {};
struct OSObject {virtual ~OSObject()=default;};
#define OSDynamicCast(Type, value) dynamic_cast<Type *>(value)
#define OSSafeReleaseNULL(value) do{if(value){(value)->release();(value)=nullptr;}}while(0)
struct IOBufferMemoryDescriptor {
 std::vector<uint8_t> bytes;
 static IOBufferMemoryDescriptor *withBytes(const void *p,unsigned n,int){auto d=new IOBufferMemoryDescriptor;auto b=static_cast<const uint8_t *>(p);d->bytes.assign(b,b+n);return d;}
 void release(){delete this;}
};
static unsigned submitted=0,rejects=0,polls=0,stops=0,destroys=0;
static std::vector<std::vector<uint8_t>> accepted,attempted;
struct IOHIDDevice:OSObject {
 IOReturn handleReport(IOBufferMemoryDescriptor *d,IOHIDReportType,unsigned){++submitted;attempted.push_back(d->bytes);if(rejects){--rejects;return 1;}accepted.push_back(d->bytes);return 0;}
};
struct IOTimerEventSource {void cancelTimeout(){}void release(){}void setTimeoutMS(unsigned){}};
struct IOWorkLoop {
 using Action=IOReturn(*)(OSObject *,void *,void *,void *,void *);
 void removeEventSource(IOTimerEventSource *){}
 IOReturn runAction(Action a,OSObject *o){return a(o,nullptr,nullptr,nullptr,nullptr);}
};
struct IshtarTouchPlatform {IshtarTouchCallbacks callbacks;};
extern "C" bool ishtar_touch_platform_poll(IshtarTouchPlatform *p){++polls;p->callbacks.fault(p->callbacks.context);return false;}
extern "C" void ishtar_touch_platform_stop(IshtarTouchPlatform *p){++stops;p->callbacks.contact(p->callbacks.context,0,false,0,0);}
extern "C" void ishtar_touch_platform_destroy(IshtarTouchPlatform *){++destroys;}
class NativeIshtarTouch:public IOHIDDevice {
public:
'''
tests=r'''
};
static void reset(){submitted=rejects=polls=stops=destroys=0;accepted.clear();attempted.clear();}
static void setup(NativeIshtarTouch &d,IshtarTouchPlatform &p){
 touch_contacts_init(&d.contacts);d.reportReady=true;d.platform=&p;d.platformStarted=true;
 p.callbacks={&d,NativeIshtarTouch::contact,NativeIshtarTouch::frame,NativeIshtarTouch::platformFault};
 assert(touch_contacts_update(&d.contacts,0,true,7200,16000));assert(d.drainReports());
 assert(d.contacts.committed[0].down&&accepted.size()==1);
 assert(touch_contacts_update(&d.contacts,0,true,14400,32000));rejects=1;assert(!d.drainReports());assert(d.pendingReport);
}
static void stop(NativeIshtarTouch &d){assert(NativeIshtarTouch::stopOnWorkLoop(&d,nullptr,nullptr,nullptr,nullptr)==0);}
static GpiSpiResult ready(void *,const uint8_t *,unsigned,uint8_t *rx,unsigned n){std::memset(rx,0,n);rx[1]=3;rx[9]=0x13;return GpiSpiOk;}
static void unexpected(void *,unsigned,bool,unsigned,unsigned){assert(false);}
int main(){
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;setup(d,p);stop(d);assert(accepted.size()==2&&accepted.back()[1]==2);assert(!d.contacts.committed[0].down&&!d.contacts.count&&!d.pendingReport);assert(stops==1&&destroys==1);auto n=submitted;stop(d);assert(submitted==n);}
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;setup(d,p);rejects=1;stop(d);assert(accepted.size()==2&&accepted.back()[1]==2);assert(attempted[2]==attempted[3]);assert(!d.contacts.committed[0].down);}
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;setup(d,p);rejects=10;auto n=submitted;stop(d);assert(submitted==n+3&&accepted.size()==1);assert(d.contacts.committed[0].down&&d.contacts.count==1&&!d.pendingReport&&!d.reportReady);assert(stops==1&&destroys==1);}
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;setup(d,p);rejects=0;NativeIshtarTouch::timerFired(&d,nullptr);assert(polls==1&&d.faulted&&!d.platformStarted);assert(!d.contacts.committed[0].down&&accepted.back()[1]==2);stop(d);}
 {Ftm5Io io={nullptr,ready,nullptr,unexpected};assert(ftm5_read_events(&io)==Ftm5NotReady);}
 std::puts("PASS real HID methods: pending-move stop, byte-identical lift retry, bounded rejected lift without commit, fault timer clear and runtime FTM5 reset");
}
'''
(OUT/'test-hid.cpp').write_text(shim+body+tests,newline='\n')
for name in ('TouchContacts','Ftm5','GpiSpiTransfer'):
 subprocess.run(['gcc','-std=c11','-pedantic-errors','-Wall','-Wextra','-Werror','-I',str(KIT),'-c',str(KIT/(name+'.c')),'-o',str(OUT/(name+'.o'))],check=True)
subprocess.run(['g++','-std=c++17','-pedantic-errors','-Wall','-Wextra','-Werror','-I',str(KIT),str(OUT/'test-hid.cpp'),str(OUT/'TouchContacts.o'),str(OUT/'Ftm5.o'),'-o',str(OUT/'test-hid.exe')],check=True)
subprocess.run([str(OUT/'test-hid.exe')],check=True)
(OUT/'hid-host-result.json').write_text(json.dumps({'result':'PASS','source_sha256':hashlib.sha256((KIT/'IshtarTouchHid.cpp').read_bytes()).hexdigest(),'hardware_verified':False,'actual_hid_methods':True,'iokit_stubs':True},indent=2)+'\n',newline='\n')
