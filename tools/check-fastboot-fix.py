#!/usr/bin/env python3
"""Verify emitted fast-boot kernel patches, AppleKeyStoreState linkage, segment layout, and iPhone-safe gpuaddon."""
import argparse
import importlib.util
import json
import mmap
import struct
import sys
import zlib
from pathlib import Path

spec = importlib.util.spec_from_file_location('observer_check', Path(__file__).with_name('check-ui-observe.py'))
helpers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)


def read_addon_entry(addon_path, target_name):
    data = addon_path.read_bytes()
    assert data[:8] == b'NGPUADD2'
    count, _, total = struct.unpack_from('<IIQ', data, 8)
    assert total == len(data)
    at = 24
    for _ in range(count):
        nb, mode, sz, pk = struct.unpack_from('<IIQQ', data, at)
        at += 24
        name = data[at:at + nb - 1].decode('utf-8')
        at += (nb + 7) & ~7
        blob = data[at:at + pk]
        at += (pk + 7) & ~7
        if name == target_name:
            raw = zlib.decompress(blob)
            assert len(raw) == sz
            return raw
    raise AssertionError('Missing addon entry: ' + target_name)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for n in ('module-dir', 'kernel', 'addon', 'report'):
        ap.add_argument('--' + n, type=Path, required=True)
    args = ap.parse_args()

    sys.path.insert(0, str(args.module_dir))
    from kc_image import Image

    required_syms = (
        '_native_keyevents_register_classes',
        '_native_keystore_probe',
        '_native_keyevents_allocate',
        '_native_aks_encode_state',
        '_native_aks_state_enabled',
        '_native_aks_lock_state',
        '__GLOBAL__sub_I_NativeKeyStoreEvents.cpp',
        '_sheng_boot_watchdog_policy',
        '_PE_builtin_boot_args',
        '_cs_native4k_lazy_pending',
        '_switch_vm_lazy_rw_fault',
    )
    required_strings = (
        b'validation_disables=0x11040',
        b'sched_preemption_disable_debug_mode=0',
        b'interrupt-masked-debug-mode=0',
        b'cs-lazy=1',
        b'sheng-aks',
        b'sheng-aks-sls',
        b'com.apple.fairplayd.H2',
        b'com.apple.PerfPowerServices',
        b'sheng-lite',
        b'sheng-disable-watchdogd',
        b'sheng-no-lc',
        b'armcpu-edge',
        b'armcpu-spi-ipi',
        b'armcpu-self-ipi',
        b'/System/Library/Extensions/AGXMetalG17P.bundle',
    )
    forbidden_strings = (
        b'/System/Library/Extensions/AGXMetalG17G.bundle',
        b'sched_preemption_disable_debug_mode=1',
    )

    with args.kernel.open('rb') as f, helpers.Mapped(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        kc = Image(data)
        native = Image(data, kc.entries['com.apple.kernel'][1])
        symbols = {n: va for va, names in native.symbols().items() for n in names}
        for sym in required_syms:
            assert sym in symbols, 'Missing required symbol: ' + sym

        assert symbols['_native_keyevents_register_classes'] in helpers.calls(
            native, symbols['_native_legacy_display_probe']), 'Missing display probe -> keystore class registration call'
        assert symbols['_native_keystore_probe'] in helpers.calls(
            native, symbols['_native_legacy_display_late_probe']), 'Missing late probe -> keystore probe call'

        for s in required_strings:
            assert data.find(s) >= 0, b'Missing required string: ' + s
        for s in forbidden_strings:
            assert data.find(s) < 0, b'Forbidden string still present: ' + s

        dc = next(s for s in native.segments if s['name'] == '__DATA_CONST')
        dt = next(s for s in native.segments if s['name'] == '__DATA')
        dc_end = dc['va'] + dc['size']
        dt_end = dt['va'] + dt['size']
        other_segs = []
        for kname, (_, foff) in kc.entries.items():
            if kname == 'com.apple.kernel':
                continue
            kimg = Image(data, foff)
            for s in kimg.segments:
                if s['size']:
                    other_segs.append((s['va'], s['va'] + s['size'], kname, s['name']))
        other_segs.sort()
        next_dc = next(x for x in other_segs if x[0] >= dc['va'])
        next_dt = next(x for x in other_segs if x[0] >= dt['va'])
        dc_gap = next_dc[0] - dc_end
        dt_gap = next_dt[0] - dt_end
        assert dc_gap >= 0, f'__DATA_CONST overflow by {-dc_gap} bytes into {next_dc[2]}:{next_dc[3]}'
        assert dt_gap >= 0, f'__DATA overflow by {-dt_gap} bytes into {next_dt[2]}:{next_dt[3]}'

    plugin_bin = read_addon_entry(args.addon, 'addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal')
    assert b'CARenderServerStart' not in plugin_bin, 'iPad17,3 QuartzCore hook must remain disabled on iPhone17,2'
    assert b'ca virtualized key' not in plugin_bin, 'iPad17,3 QuartzCore option reader must remain disabled on iPhone17,2'
    assert b'CA_DISPLAY_EDR_HEADROOM' in plugin_bin, 'Expected CA_DISPLAY_EDR_HEADROOM env override missing'
    try:
        read_addon_entry(args.addon, 'tu_debug')
    except AssertionError:
        pass
    else:
        raise AssertionError('Experimental tu_debug must not be present in gpuaddon')

    report = {
        'result': 'PASS',
        'hardware_verified': False,
        'kernel_sha256': helpers.sha(args.kernel),
        'addon_sha256': helpers.sha(args.addon),
        'required_symbols': {s: hex(symbols[s]) for s in required_syms},
        'segments': {
            'data_const_end': hex(dc_end),
            'next_dc_kext': f'{next_dc[2]}:{next_dc[3]}',
            'data_const_gap_bytes': dc_gap,
            'data_end': hex(dt_end),
            'next_data_kext': f'{next_dt[2]}:{next_dt[3]}',
            'data_gap_bytes': dt_gap,
        },
        'adreno_metal_ipad_quartzcore_absent': True,
        'adreno_metal_iphone_quartzcore_rebased': False,
        'tu_debug_sysmem_nocb': False,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
