#!/usr/bin/env python3
"""Verify emitted smoothness + tear-free symbols, GPU DCVS/coherence, DPU probe, and Prime X3 hook."""
import argparse
import importlib.util
import json
import mmap
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location('observer_check', Path(__file__).with_name('check-ui-observe.py'))
helpers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for n in ('module-dir', 'kernel', 'tree', 'report'):
        ap.add_argument('--' + n, type=Path, required=True)
    args = ap.parse_args()

    sys.path.insert(0, str(args.module_dir))
    from kc_image import Image

    required_syms = (
        '_native_gpu_dcvs',
        '_native_gpu_restart',
        '_native_hid_input_events',
        '_ishtar_touch_diag',
        '_native_touch_edge_stats',
        '_native_touch_edge_install',
        '_native_adreno_submit_count',
        '_native_adreno_surface_fence',
        '_native_adreno_arm_display_watch',
        '_native_adreno_register_display_wake',
        '_native_adreno_disarm_display_watch',
        '_native_adreno_io_coherent',
        '_native_adreno_walk_coherent',
        '_native_ufs_dpu_map',
        '_native_ufs_dpu_state',
        '_native_legacy_last_display_wait',
        '_sheng_sched_note_gpu_client_thread',
        '_sheng_thermal_boost_snapshot',
    )
    required_strings = (
        b'gpu-dcvs',
        b'gpu-dcvs-display-top',
        b'gpu-coherent',
        b'gpu-preempt',
        b'dpu-scanout',
        b'gop-surface-fence',
        b'gop-fence-irq',
        b'gop-vsync-pll',
        b'gop-latch-2stage',
        b'dpu-scanout verified',
        b'dpu-scanout probe declined',
        b'AppleMetalOpenGLRenderer',
        b'PM8008i L7 3.3V AVDD',
        b'RPMh QUP2 BCM votes',
        b'digitizer usage pair published',
        b'FTM5 ready (L12B=',
    )

    build_report = json.loads((args.tree / 'build/native-legacy-display/build-report.json').read_text())
    assert build_report['gpu_static_initialization'] == 'explicit-allocated-state-no-dynamic-initializer'
    assert 0 < build_report['gpu_static_bytes'] <= 512, build_report['gpu_static_bytes']

    with args.kernel.open('rb') as f, helpers.Mapped(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        kc = Image(data)
        native = Image(data, kc.entries['com.apple.kernel'][1])
        symbols = {n: va for va, names in native.symbols().items() for n in names}
        for sym in required_syms:
            assert sym in symbols, 'Missing perf/tear symbol: ' + sym
        for text in required_strings:
            assert data.find(text) >= 0, b'Missing perf/tear string: ' + text

        # Verify TouchContacts -> native_hid_input_events exists and IshtarGpuBootstrap reaches GPU DCVS & coherence
        starts = set(native.function_starts())
        owned_gpu = {va: n for n, va in symbols.items() if 'ishtar_gpuboot' in n and va in starts}
        gpu_source = (args.tree / 'kits/ishtar/IshtarGpuBootstrap.cpp').read_text()
        assert 'resume < 100;' in gpu_source and 'resume < 10000;' not in gpu_source, 'GPU SCM interrupted-call resume loop must cap at 100'
        assert 'unsigned preempt = 2; PE_parse_boot_argn("gpu-preempt"' in gpu_source, 'retain the existing two-ring GPU preemption default in source'
        bsrc = (args.tree / 'kits/ishtar/board.toml').read_text()
        assert 'gop-direct-pipeline=1' in bsrc and 'early-retire=1' in bsrc, 'keep GPU direct-scanout pipeline and early retirement enabled'
        assert any('13gpuDcvsThread' in n for n in owned_gpu.values()), 'gpuDcvsThread missing from emitted kernel'
        assert any('14coherenceProbe' in n for n in owned_gpu.values()), 'coherenceProbe missing from emitted kernel'
        assert any('14openCpAperture' in n for n in owned_gpu.values()), 'openCpAperture missing from emitted kernel'
        assert any('10gpuRestart' in n for n in owned_gpu.values()), 'gpuRestart missing from emitted kernel'

        # Verify NativeAdrenoSubmit / Publish (AGXDeviceUserClient runCore) calls _sheng_sched_note_gpu_client_thread (Prime X3 GPU-render steering!)
        sched_hook_va = symbols['_sheng_sched_note_gpu_client_thread']
        gpu_callers = [n for n, va in symbols.items()
                       if any(k in n for k in ('NativeAdreno', 'AGXDeviceUserClient', 'adreno'))
                       and va in starts and sched_hook_va in helpers.calls(native, va)]
        assert gpu_callers, 'No Adreno740/AGXDeviceUserClient function calls _sheng_sched_note_gpu_client_thread'

        # Verify the 3 regressed 24A446 original-kext imports are bound to real native kernel functions (NOT _unixnu_fileset_unmapped!)
        fixups = kc.fixups()
        unmapped_va = symbols.get('_unixnu_fileset_unmapped')
        verified_gots = {}
        for label, site, expected_sym in (
            ('sandbox:_thread_tid', 0xfffffff0083c23c0, '_thread_tid'),
            ('apfs:_thread_tid', 0xfffffff0083d63f8, '_thread_tid'),
            ('apfs:_vnode_clearmountedon', 0xfffffff0083d6790, '_vnode_clearmountedon'),
            ('iogpu:_thread_set_allocation_name', 0xfffffff00829caa8, '_thread_set_allocation_name'),
        ):
            assert expected_sym in symbols, f'Missing native symbol {expected_sym}'
            got = fixups.get(site)
            assert got is not None, f'Missing fileset fixup at {hex(site)} for {label}'
            assert got[0] != unmapped_va and got[0] == symbols[expected_sym], (
                f'GOT {label} ({hex(site)}) resolved to {hex(got[0])}, expected {expected_sym} ({hex(symbols[expected_sym])})'
            )
            verified_gots[label] = {'site': hex(site), 'target': hex(got[0]), 'symbol': expected_sym}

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

    report = {
        'result': 'PASS',
        'hardware_verified': False,
        'kernel_sha256': helpers.sha(args.kernel),
        'gpu_static_bytes': build_report['gpu_static_bytes'],
        'required_symbols': {s: hex(symbols[s]) for s in required_syms},
        'verified_original_gots': verified_gots,
        'prime_x3_gpu_callers': gpu_callers,
        'segments': {
            'data_const_end': hex(dc_end),
            'next_dc_kext': f'{next_dc[2]}:{next_dc[3]}',
            'data_const_gap_bytes': dc_gap,
            'data_end': hex(dt_end),
            'next_data_kext': f'{next_dt[2]}:{next_dt[3]}',
            'data_gap_bytes': dt_gap,
        },
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
