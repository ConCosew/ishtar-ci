#!/usr/bin/env python3
"""Execute the real battmgr sample conversion with deterministic DSP replies."""
import argparse
import subprocess
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument('--kit', type=Path, required=True)
p.add_argument('--out', type=Path, required=True)
a = p.parse_args()
a.out.mkdir(parents=True, exist_ok=True)
source = (a.kit / 'IshtarBatteryTransport.c').read_text()
constants = source[source.index('#define BM_OWNER'):source.index('static struct {', source.index('#define BM_OWNER'))]
body = source[source.index('static void\nbattmgr_poll'):source.index('/* ---- the thread ---- */')]
shim = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "IshtarBatteryTransport.h"
static uint32_t sample_seq;
static uint32_t status=1, online=1, capacity=8200;
static int32_t current=-733000;
static bool fail;
static struct ishtar_battmgr_sample captured;
static unsigned samples, invalid;
void native_ishtar_battery_sample(const struct ishtar_battmgr_sample *s) {
    if (!s) {++invalid; return;}
    captured=*s; ++samples;
}
'''
replies = r'''
static bool battmgr_get(uint32_t opcode, uint32_t prop, uint32_t *value) {
    if (opcode==BM_USB_GET) {
        if (fail) return false;
        switch(prop) {case USB_ONLINE:*value=online;break;case USB_VOLT_NOW:*value=5000000;break;case USB_CURR_NOW:*value=1500000;break;default:*value=0;}
        return true;
    }
    switch(prop) {
    case BATT_CAPACITY:*value=capacity;break;
    case BATT_STATUS:*value=status;break;
    case BATT_PRESENT:*value=1;break;
    case BATT_VOLT_NOW:*value=4250000;break;
    case BATT_CURR_NOW:*value=(uint32_t)current;break;
    case BATT_TEMP:*value=3430;break;
    case BATT_CHG_FULL:*value=4756000;break;
    case BATT_CHG_FULL_DESIGN:*value=4880000;break;
    case BATT_CYCLE_COUNT:*value=211;break;
    default:return false;
    }
    return true;
}
'''
tests = r'''
int main(void) {
    battmgr_poll(0);
    assert(samples==1&&!invalid&&captured.seq==1);
    assert(captured.percent==82&&captured.status==1&&captured.external);
    assert(captured.mv==4250&&captured.ma==733&&captured.temp_centi==3430);
    assert(captured.full_mah==4756&&captured.design_mah==4880&&captured.cycles==211);
    status=2; online=0; current=125000;
    battmgr_poll(1);
    assert(samples==2&&!captured.external&&captured.status==2&&captured.ma==-125);
    assert(!captured.usb_mv&&!captured.usb_ma);
    fail=true; battmgr_poll(2);
    assert(samples==2&&invalid==1);
    fail=false; capacity=10001; battmgr_poll(3);
    assert(samples==2&&invalid==2);
    puts("PASS live battery: current sign, voltage/temperature/capacity units, cable removal, timeout and malformed SOC");
}
'''
program = a.out / 'battery.c'
program.write_text(shim + constants + replies + body + tests, newline='\n')
exe = a.out / 'battery.exe'
subprocess.run(['gcc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic-errors', '-I', str(a.kit.resolve()), str(program), '-o', str(exe)], check=True)
subprocess.run([str(exe.resolve())], check=True)
