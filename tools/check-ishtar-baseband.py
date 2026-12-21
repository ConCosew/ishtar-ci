#!/usr/bin/env python3
"""Verify emitted QcomBaseband + SM8550 IPC/PIL symbols, metaclass registration edges, and fileset segment gaps."""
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

    qbb_report = json.loads((args.tree / 'build/qcom-baseband/build-report.json').read_text())
    assert qbb_report['result'] == 'PASS' and qbb_report['mod_init_removed'] is True

    required_syms = (
        '_ishtar_baseband_register_classes',
        '_ishtar_baseband_probe',
        '__GLOBAL__sub_I_coachz_baseband.cpp',
        '_coachz_baseband_enabled',
        '_coachz_baseband_configure',
        '_coachz_baseband_new_server',
        '_coachz_baseband_del_server',
        '_coachz_baseband_qrtr',
        '_coachz_baseband_poll',
        '_coachz_baseband_report',
        '_coachz_modem_data_send',
        '_coachz_modem_data_receiver',
        '_ishtar_modem_validate_memory_map',
        '_ishtar_mpss_state',
        '_ishtar_mpss_ready',
        '_ishtar_mpss_fifos',
        '_ishtar_ipcrtr_channel',
        '_ishtar_ipa5_qmap5_encode_ul',
        '_ishtar_ipa5_qmap5_decode_dl',
        '_qcom_qrtr_parse_header',
        '_qcom_qrtr_is_local_port',
        '_qcom_qrtr_send_del_client',
        '_qcom_qrtr_reset_peer',
        '_qcom_smem_partition',
        '_qcom_glink_init',
        '_qcom_glink_poll',
        '_qcom_qrtr_init',
        '_qcom_qrtr_receive',
    )
    required_strings = (
        b'ishtar-baseband',
        b'AppleBaseband',
        b'AppleBasebandPCIControl',
        b'AppleBasebandPCIInterface',
        b'AppleBasebandPCIMAVPDPManager',
        b'IPCRTR',
        b'ishtar-bb: MPSS IPCRTR QRTR HELLO exchanged, bridge configured',
        b'ishtar-bb: MPSS slave-kernel not ready, leaving GLINK untouched',
    )

    with args.kernel.open('rb') as f, helpers.Mapped(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        kc = Image(data)
        native = Image(data, kc.entries['com.apple.kernel'][1])
        symbols = {n: va for va, names in native.symbols().items() for n in names}
        for sym in required_syms:
            assert sym in symbols, 'Missing required baseband symbol: ' + sym

        assert symbols['_ishtar_baseband_register_classes'] in helpers.calls(
            native, symbols['_native_legacy_display_probe']), 'display probe missing ishtar_baseband_register_classes call'
        assert symbols['_ishtar_baseband_probe'] in helpers.calls(
            native, symbols['_native_legacy_display_late_probe']), 'late probe missing ishtar_baseband_probe call'

        for s in required_strings:
            assert data.find(s) >= 0, b'Missing required baseband string: ' + s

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

    display = json.loads((args.tree / 'build/native-legacy-display/build-report.json').read_text())
    sources = {}
    for name in ('IshtarBasebandProbe.cpp', 'IshtarModemPlatform.c', 'IshtarModemPlatform.h',
                 'QcomGlink.c', 'QcomGlink.h', 'QcomQrtr.c', 'QcomQrtr.h'):
        rel = 'kits/ishtar/' + name
        sources[name] = helpers.sha(args.tree / rel)
        assert sources[name] == display['source_sha256'][rel], 'stale modem build input: ' + rel

    report = {
        'result': 'PASS',
        'control_plane_source_sha256': sources,
        'live_dtb_sha256': 'd9cef8508e1169ce235c3a895b0e79715c5668372a0980b04361228a45e4f7aa',
        'runtime_handshake_verified': False,
        'hardware_verified': False,
        'kernel_sha256': helpers.sha(args.kernel),
        'qcom_baseband_build': qbb_report,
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
