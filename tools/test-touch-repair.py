"""Compile real HID queue/stop/timer methods with fake IOKit and real C cores."""
from pathlib import Path
import subprocess
import json
import hashlib
import argparse
import plistlib
ROOT=Path(__file__).resolve().parent
parser=argparse.ArgumentParser()
parser.add_argument('--kit',type=Path,default=ROOT/'stage/device/package/touch')
parser.add_argument('--out',type=Path,default=ROOT/'host-hid')
args=parser.parse_args()
KIT=args.kit.resolve()
OUT=args.out.resolve()
OUT.mkdir(parents=True,exist_ok=True)
source=(KIT/'IshtarTouchHid.cpp').read_text()
xml=source.split('personality[] = R"xml(',1)[1].split(')xml";',1)[0]
rule,=plistlib.loads(('<plist version="1.0">'+xml+'</plist>').encode())
assert rule['IOClass']=='IOHIDEventDriver' and rule['IOProviderClass']=='IOHIDInterface'
assert rule['IOPropertyMatch']=={'Product':'Ishtar Touch Screen'} and rule['Transport']=='SPI'
page,usage=rule['DeviceUsagePage'],rule['DeviceUsage']
assert (page,usage)==(13,4)
descriptor=source.split('static const uint8_t descriptor[] = {',1)[1].split('};',1)[0]
assert descriptor.strip().startswith('0x05,0x0d,0x09,0x04,0xa1,0x01,')
assert '0x85,' not in descriptor and descriptor.count('0xa1,0x01')==1
assert source.index('bool added = registerIshtarDigitizer()') < source.index('device->start(provider)')
print('PASS SPI touchscreen personality, primary digitizer usage and no report ID')
body=source.split('    IOWorkLoop *inputLoop = nullptr;',1)[1].split('\npublic:',1)[0]
body='    IOWorkLoop *inputLoop = nullptr;'+body
shim=r'''#define KERNEL 1
#define IOLog std::printf
#include <cassert>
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
static volatile uint32_t ishtar_touch_hid_stats[6];
struct MetaClass {const char *getClassName(){return "IOHIDEventDriver";}};
static bool attached=true, registered=true;
static unsigned references=0;
struct IORegistryEntry {
 MetaClass *getMetaClass(){static MetaClass meta;return &meta;}
 unsigned getState(){return registered ? 1u : 0u;}
 void release(){assert(references);--references;}
};
using IOService=IORegistryEntry;
constexpr unsigned kIOServiceRegisteredState=1;
static IORegistryEntry *findHidEventDriver(void *, unsigned){static IORegistryEntry driver;if(!attached)return nullptr;++references;return &driver;}
static void publishDigitizerProperties(IORegistryEntry *){}
namespace ishtar_touch_edge {static void install(IORegistryEntry *){}}
#define OSDynamicCast(Type, value) dynamic_cast<Type *>(value)
#define OSSafeReleaseNULL(value) do{if(value){(value)->release();(value)=nullptr;}}while(0)
struct IOBufferMemoryDescriptor {
 std::vector<uint8_t> bytes;
 static IOBufferMemoryDescriptor *withBytes(const void *p,unsigned n,int){auto d=new IOBufferMemoryDescriptor;auto b=static_cast<const uint8_t *>(p);d->bytes.assign(b,b+n);return d;}
 void release(){delete this;}
};
static unsigned submitted=0,rejects=0,polls=0,stops=0,destroys=0;
static bool pollFault=true;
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
extern "C" bool ishtar_touch_platform_poll(IshtarTouchPlatform *p){
 ++polls;
 if(pollFault){p->callbacks.fault(p->callbacks.context);return false;}
 p->callbacks.contact(p->callbacks.context,0,true,7200,16000);
 p->callbacks.frame(p->callbacks.context);return true;
}
extern "C" void ishtar_touch_platform_stop(IshtarTouchPlatform *p){++stops;p->callbacks.contact(p->callbacks.context,0,false,0,0);}
extern "C" void ishtar_touch_platform_destroy(IshtarTouchPlatform *){++destroys;}
class NativeIshtarTouch:public IOHIDDevice {
public:
'''
tests=r'''
};
static void reset(){assert(!references);registered=true;submitted=rejects=polls=stops=destroys=0;accepted.clear();attempted.clear();attached=true;pollFault=true;for(auto &s:ishtar_touch_hid_stats)s=0;}
static void setup(NativeIshtarTouch &d,IshtarTouchPlatform &p){
 touch_contacts_init(&d.contacts);d.reportReady=true;d.platform=&p;d.platformStarted=true;
 p.callbacks={&d,NativeIshtarTouch::contact,NativeIshtarTouch::frame,NativeIshtarTouch::platformFault};
 assert(touch_contacts_update(&d.contacts,0,true,7200,16000));assert(d.drainReports());
 assert(d.contacts.committed[0].down&&accepted.size()==1);
 assert(touch_contacts_update(&d.contacts,0,true,14400,32000));rejects=1;assert(!d.drainReports());assert(d.pendingReport);
}
static void stop(NativeIshtarTouch &d){assert(NativeIshtarTouch::stopOnWorkLoop(&d,nullptr,nullptr,nullptr,nullptr)==0);}
static GpiSpiResult ready(void *,const uint8_t *,unsigned,uint8_t *rx,unsigned n){std::memset(rx,0,n);rx[1]=3;rx[9]=0x13;return GpiSpiOk;}
static GpiSpiResult ftm5Err(void *ctx,const uint8_t *,unsigned,uint8_t *rx,unsigned n){std::memset(rx,0,n);rx[1]=0xF3;rx[2]=*static_cast<uint8_t *>(ctx);return GpiSpiOk;}
static GpiSpiResult ftm5MajorAndHover(void *,const uint8_t *,unsigned,uint8_t *rx,unsigned n){
 std::memset(rx,0,n);
 // Event 0: enter with major-axis bits set (0x17), id=2, touch_type=1 (finger), x=7200, y=16000
 rx[1]=0x17;rx[2]=0x21;rx[3]=7200&0xff;rx[4]=7200>>8;rx[5]=16000&0xff;rx[6]=16000>>8;
 // Event 1: hover (touch_type=5) must be ignored
 rx[9]=0x23;rx[10]=0x25;rx[11]=100;rx[13]=200;
 // Event 2: motion with major-axis bits set (0x2B), id=2, touch_type=1, x=7300, y=12000
 rx[17]=0x2B;rx[18]=0x21;rx[19]=7300&0xff;rx[20]=7300>>8;rx[21]=12000&0xff;rx[22]=12000>>8;
 // Event 3: leave with major-axis bits set (0x3F), id=2, touch_type=1
 rx[25]=0x3F;rx[26]=0x21;
 return GpiSpiOk;
}
struct Ftm5Rec{unsigned id;bool down;unsigned x,y;};
static void recordContact(void *ctx,unsigned id,bool down,unsigned x,unsigned y){static_cast<std::vector<Ftm5Rec> *>(ctx)->push_back({id,down,x,y});}
struct Ftm5StartSim{bool emitEcho;unsigned phase;};
static void noopSleep(void *,unsigned){}
static GpiSpiResult ftm5StartExchange(void *ctx,const uint8_t *tx,unsigned txN,uint8_t *rx,unsigned rxN){
 auto *s=static_cast<Ftm5StartSim *>(ctx);
 if(rx&&rxN)std::memset(rx,0,rxN);
 if(txN==5&&tx[0]==0xfb){rx[1]=0x36;rx[2]=0x48;return GpiSpiOk;}
 if(txN==6&&tx[0]==0xfa){s->phase=1;return GpiSpiOk;}
 if(txN==1&&tx[0]==0x87){
  if(s->phase==1){rx[1]=0x03;s->phase=2;return GpiSpiOk;}
  if(s->phase==2&&s->emitEcho){rx[1]=0x43;rx[2]=0x01;rx[3]=0xc0;rx[4]=0x21;rx[5]=0x01;s->phase=3;return GpiSpiOk;}
  return GpiSpiOk;
 }
 return GpiSpiOk;
}
struct GpiSim{uint8_t dma[GPI_DMA_BYTES];uint32_t txRp,rxRp,evRp;bool stall;};
static uint32_t gpiSimRead(void *ctx,uint32_t off){
 auto *s=static_cast<GpiSim *>(ctx);
 if(off==GPI_TX_STATE||off==GPI_RX_STATE)return 2u<<20;
 if(off==GPI_TX_RP)return s->txRp;
 if(off==GPI_RX_RP)return s->rxRp;
 if(off==GPI_EVENT_RP)return s->evRp;
 return 0;
}
static void gpiSimWrite(void *ctx,uint32_t off,uint32_t val){
 auto *s=static_cast<GpiSim *>(ctx);
 if(!s->stall&&off==GPI_TX_DB)s->txRp=val;
 if(!s->stall&&off==GPI_RX_DB)s->rxRp=val;
}
static void gpiSimSync(void *,unsigned,unsigned,bool){}
static void gpiSimDelay(void *,unsigned){}
static void unexpected(void *,unsigned,bool,unsigned,unsigned){assert(false);}
static const uint8_t hidDescriptor[]={
''' + descriptor + r'''};
static void checkDescriptor(){
 unsigned bits=0,size=0,count=0,fingers=0;
 for(unsigned i=0;i<sizeof(hidDescriptor);){
  unsigned tag=hidDescriptor[i++],n=tag&3;
  if(n==3)n=4;
  assert(i+n<=sizeof(hidDescriptor));
  unsigned v=n?hidDescriptor[i]:0;
  if(tag==0x75) size=v;
  if(tag==0x95) count=v;
  if(tag==0x81) bits+=size*count;
  if(tag==0xa1 && v==2) ++fingers;
  assert(tag!=0x85);
  i+=n;
 }
 assert(fingers==10 && bits==488 && bits==8*TOUCH_REPORT_BYTES);
}
int main(){
 checkDescriptor();
 {TouchContacts state;touch_contacts_init(&state);uint8_t packet[61];
  for(unsigned i=0;i<10;++i){
   assert(touch_contacts_update(&state,i,true,14400,32000));
   assert(touch_contacts_prepare(&state,packet)&&packet[60]==i+1);
   assert(packet[6*i]==3&&packet[6*i+1]==i+1&&packet[6*i+5]==127);
   unsigned seen=0;
   for(unsigned s=0;s<10;++s){unsigned cid=packet[6*s+1];assert(cid>=1&&cid<=10&&!(seen&(1u<<cid)));seen|=(1u<<cid);if(s>i)assert(packet[6*s]==0);}
   touch_contacts_commit(&state);
  }
  touch_contacts_release_all(&state);assert(touch_contacts_prepare(&state,packet)&&packet[60]==10);
  for(unsigned i=0;i<10;++i)assert(packet[6*i]==2&&packet[6*i+1]==i+1);
  touch_contacts_commit(&state);assert(!state.count&&!state.committed[9].down);}
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;setup(d,p);stop(d);assert(accepted.size()==2&&accepted.back()[0]==2);assert(!d.contacts.committed[0].down&&!d.contacts.count&&!d.pendingReport);assert(stops==1&&destroys==1);auto n=submitted;stop(d);assert(submitted==n);}
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;setup(d,p);rejects=1;stop(d);assert(accepted.size()==2&&accepted.back()[0]==2);assert(attempted[2]==attempted[3]);assert(!d.contacts.committed[0].down);}
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;setup(d,p);rejects=10;auto n=submitted;stop(d);assert(submitted==n+3&&accepted.size()==1);assert(d.contacts.committed[0].down&&d.contacts.count==1&&!d.pendingReport&&!d.reportReady);assert(stops==1&&destroys==1);}
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;setup(d,p);rejects=0;NativeIshtarTouch::timerFired(&d,nullptr);assert(polls==1&&d.faulted&&!d.platformStarted);assert(!d.contacts.committed[0].down&&accepted.back()[0]==2);stop(d);}
 {Ftm5Io io={nullptr,ready,nullptr,unexpected};assert(ftm5_read_events(&io)==Ftm5NotReady);}
 {uint8_t wdt=0x06,esd=0xF0;Ftm5Io i1={&wdt,ftm5Err,nullptr,unexpected},i2={&esd,ftm5Err,nullptr,unexpected};
  assert(ftm5_read_events(&i1)==Ftm5NotReady&&ftm5_read_events(&i2)==Ftm5NotReady);}
 {std::vector<Ftm5Rec> recs;Ftm5Io io={&recs,ftm5MajorAndHover,nullptr,recordContact};
  assert(ftm5_read_events(&io)==Ftm5Ok&&recs.size()==3);
  assert(recs[0].id==2&&recs[0].down&&recs[0].x==7200&&recs[0].y==16000);
  assert(recs[1].id==2&&recs[1].down&&recs[1].x==7300&&recs[1].y==12000);
  assert(recs[2].id==2&&!recs[2].down&&recs[2].x==0&&recs[2].y==0);}
 {Ftm5StartSim noEcho={false,0},withEcho={true,0};
  Ftm5Io i1={&noEcho,ftm5StartExchange,noopSleep,unexpected},i2={&withEcho,ftm5StartExchange,noopSleep,unexpected};
  assert(ftm5_start(&i1)==Ftm5NotReady);
  assert(ftm5_start(&i2)==Ftm5Ok);}
 {GpiSim sim={};sim.txRp=GPI_DMA_IOVA+GPI_RING_TX;sim.rxRp=GPI_DMA_IOVA+GPI_RING_RX;sim.evRp=GPI_DMA_IOVA+GPI_RING_EVENT;sim.stall=true;
  GpiSpiEngine eng={sim.dma,&sim,gpiSimRead,gpiSimWrite,gpiSimSync,gpiSimDelay,0,0,0,true};
  uint8_t tx[1]={0x87},rx[9]={};
  assert(gpi_spi_exchange(&eng,tx,1,rx,9)==GpiSpiTimedOut&&!eng.ready);
  assert(gpi_spi_exchange(&eng,tx,1,rx,9)==GpiSpiInvalid);
  sim.stall=false;
  assert(gpi_spi_recover(&eng)==GpiSpiOk&&eng.ready);
  assert(gpi_spi_exchange(&eng,tx,1,rx,9)==GpiSpiOk);}
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;setup(d,p);pollFault=false;rejects=200;
  for(unsigned i=0;i<200;++i)NativeIshtarTouch::timerFired(&d,nullptr);
  assert(polls==200&&!d.faulted);stop(d);}
 {reset();NativeIshtarTouch d;IshtarTouchPlatform p;touch_contacts_init(&d.contacts);
  d.reportReady=true;d.platform=&p;d.platformStarted=true;
  p.callbacks={&d,NativeIshtarTouch::contact,NativeIshtarTouch::frame,NativeIshtarTouch::platformFault};
  attached=false;pollFault=false;
  for(unsigned i=0;i<100;++i)NativeIshtarTouch::timerFired(&d,nullptr);
  assert(polls==100&&!submitted&&!d.contacts.count&&!d.faulted&&ishtar_touch_hid_stats[2]==100);
  attached=true;registered=false;NativeIshtarTouch::timerFired(&d,nullptr);
  assert(!references&&polls==101&&!submitted&&!d.contacts.count&&!d.faulted);
  registered=true;NativeIshtarTouch::timerFired(&d,nullptr);
  assert(submitted==1&&ishtar_touch_hid_stats[3]==1&&d.contacts.committed[0].down);
  p.callbacks.contact(p.callbacks.context,0,false,0,0);p.callbacks.frame(p.callbacks.context);
  assert(submitted==2&&!d.contacts.committed[0].down&&!references);
  p.callbacks.contact(p.callbacks.context,0,true,7200,32000);
  p.callbacks.contact(p.callbacks.context,0,true,7200,12500);
  p.callbacks.contact(p.callbacks.context,0,false,0,0);
  p.callbacks.frame(p.callbacks.context);
  assert(accepted.size()==5 && accepted[2].size()==61 && accepted[2][0]==3 && accepted[2][1]==1);
  assert(accepted[2][4]==255 && accepted[2][5]==127 && accepted[2][60]==1);
  assert(accepted[3][0]==3 && accepted[3][5]<127 && accepted[4][0]==2 && !d.contacts.count);
  stop(d);}
 std::puts("PASS real HID methods: pending-move stop, byte-identical lift retry, bounded rejected lift without commit, fault timer clear, runtime FTM5 reset, FIFO polling across late HID binding");
}
'''
(OUT/'test-hid.cpp').write_text(shim+body+tests,newline='\n')
for name in ('TouchContacts','Ftm5','GpiSpiTransfer'):
 subprocess.run(['gcc','-std=c11','-pedantic-errors','-Wall','-Wextra','-Werror','-I',str(KIT),'-c',str(KIT/(name+'.c')),'-o',str(OUT/(name+'.o'))],check=True)
subprocess.run(['g++','-std=c++17','-pedantic-errors','-Wall','-Wextra','-Werror','-I',str(KIT),str(OUT/'test-hid.cpp'),str(OUT/'TouchContacts.o'),str(OUT/'Ftm5.o'),str(OUT/'GpiSpiTransfer.o'),'-o',str(OUT/'test-hid.exe')],check=True)
subprocess.run([str(OUT/'test-hid.exe')],check=True)
(OUT/'hid-host-result.json').write_text(json.dumps({'result':'PASS','source_sha256':hashlib.sha256((KIT/'IshtarTouchHid.cpp').read_bytes()).hexdigest(),'hardware_verified':False,'actual_hid_methods':True,'iokit_stubs':True},indent=2)+'\n',newline='\n')
