#!/usr/bin/env python3
"""Verify emitted SM8550 Edge scheduler, Prime X3 steering, EPSS CPUFreq, and TSENS thermal symbols and layout."""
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
    for n in ('module-dir', 'kernel', 'report'):
        ap.add_argument('--' + n, type=Path, required=True)
    args = ap.parse_args()

    sys.path.insert(0, str(args.module_dir))
    from kc_image import Image

    required_syms = (
        '_armcpu_cpu_init_completed',
        '_sheng_sched_has_active_gpu_render',
        '_sheng_sched_update_prime_cpu_role',
        '_sheng_cpufreq_probe',
        '_sheng_cpufreq_poll',
        '_sheng_thermal_probe',
        '_sheng_thermal_sample',
        '_qcom_cmd_db_find',
    )
    required_strings = (
        b'armcpu-edge',
        b'edge-prime-cpu',
        b'edge-ep-bg-keep',
        b'edge-gold-spill-e',
        b'cpufreq-boost',
        b'thermal-ms',
    )

    with args.kernel.open('rb') as f, helpers.Mapped(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        kc = Image(data)
        native = Image(data, kc.entries['com.apple.kernel'][1])
        symbols = {n: va for va, names in native.symbols().items() for n in names}
        for sym in required_syms:
            assert sym in symbols, 'Missing required scheduling symbol: ' + sym
        late_calls = helpers.calls(native, symbols['_native_legacy_display_late_probe'])
        assert symbols['_sheng_thermal_probe'] in late_calls, 'late probe missing sheng_thermal_probe call'
        assert symbols['_sheng_cpufreq_probe'] in late_calls, 'late probe missing sheng_cpufreq_probe call'
        for s in required_strings:
            assert data.find(s) >= 0, b'Missing required scheduling string: ' + s

        dc = next(s for s in native.segments if s['name'] == '__DATA_CONST')
        dt = next(s for s in native.segments if s['name'] == '__DATA')
        dc_end, dt_end = dc['va'] + dc['size'], dt['va'] + dt['size']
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
        dc_gap, dt_gap = next_dc[0] - dc_end, next_dt[0] - dt_end
        assert dc_gap >= 0, f'__DATA_CONST overflow by {-dc_gap} bytes into {next_dc[2]}:{next_dc[3]}'
        assert dt_gap >= 0, f'__DATA overflow by {-dt_gap} bytes into {next_dt[2]}:{next_dt[3]}'

    report = {
        'result': 'PASS',
        'hardware_verified': False,
        'kernel_sha256': helpers.sha(args.kernel),
        'required_symbols': {s: hex(symbols[s]) for s in required_syms},
        'segments': {
            'data_const_gap_bytes': dc_gap,
            'next_dc_kext': f'{next_dc[2]}:{next_dc[3]}',
            'data_gap_bytes': dt_gap,
            'next_data_kext': f'{next_dt[2]}:{next_dt[3]}',
        },
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
