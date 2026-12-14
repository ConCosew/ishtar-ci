#!/usr/bin/env python3
"""Audit actual final FAT contents against the grown 2048 MiB seed and built iPhone-safe GPU addon."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib

SEED_MIB = 2048
SETUP = '143ac4dbe6141f523a9a1e4a192dce696cb2833aef16eb98c8ad50ce3f1fa2df'
BASE_ARGS = ['debug=0x14e', 'kt_fixed_zones=120', '-no_slto_panic', 'use_contiguous_hint=0', 'native-source-storage=1', 'native-ufs-root=1', 'sheng-data-persist=2', 'sheng-smp=1', 'armcpu-spi-ipi=1', 'armcpu-self-ipi=1', 'cs-lazy=1', 'offline-mobile-graphics-load=1', 'offline-mobile-graphics-client=1', 'offline-iogpu-load=1', 'sheng-fb-gpu=0', 'offline-legacy-register=1', 'offline-legacy-gop=1', 'offline-legacy-unit-scale=3', 'offline-legacy-pm=1', 'offline-legacy-validate=1', 'offline-legacy-transfer=1', 'offline-legacy-cpu-present=1', 'offline-legacy-phase=4', 'offline-key-events=1', 'sheng-aks=1', 'sheng-aks-sls=3', 'sheng-disable-watchdogd=1', 'sheng-lite=1', 'sheng-no-lc=1', 'ishtar-touch=1', 'ishtar-gpu-start=1', 'gpu-metal=1', 'sheng-vsync=60', 'build-tag=ishtar-baseband-01', 'sheng-gpu-addon=1']


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def audit_metadata(payload, base, addon_report):
    assert payload['skip_setup'] is False, 'final source seed must not be transformed again'
    assert payload['data_ramdisk_sha256'] == base['data_ramdisk_sha256'], 'packed seed differs from the baseline report'
    assert payload['gpu_addon_sha256'] == addon_report['gpu_addon_sha256']
    assert payload['trust_cache_sha256'] == addon_report['trust_cache_sha256']
    assert base['result'] == 'PASS' and base['source_run_id'] == 44502687562
    assert base['seed_logical_bytes'] == base['container_bytes'] == SEED_MIB * 1024**2
    assert base['volume_uuid'] == '82B443ED-0E24-40D0-808D-57444E4E7119'
    assert len(base['seed_identity_sha256']) == 64 and base['seed_encoded_bytes'] > 0
    assert base['skip_setup'] is True and base['no_auto_dim'] is True
    assert base['setup_transform_reapplied'] is False
    args = payload['kernel_args'].split()
    assert args == BASE_ARGS, f'default args mismatch: {args} != {BASE_ARGS}'
    assert len(payload['kernel_args']) < 900, f'kernel_args too long: {len(payload["kernel_args"])}'
    assert len(args) == len({arg.split('=', 1)[0] for arg in args})
    return args


def audit_config(config, args):
    assert config['boot']['default'] == 'xnu'
    entries = config['entry']
    assert len(entries) == 6 and {e['id'] for e in entries} == {'xnu', 'xnu-baseband', 'xnu-diag', 'xnu-cpu', 'reset', 'shutdown'}
    bb = next(e for e in entries if e['id'] == 'xnu-baseband')
    assert 'ishtar-baseband=1' in bb['args'].split() and len(bb['args']) < 1000
    entry = next(e for e in entries if e['id'] == 'xnu')
    assert entry['type'] == 'xnu' and entry['path'] == 'Payloads/kernel.macho'
    assert entry['args'].split() == args and not entry.get('confirm_args')
    assert entry['initrd'] == 'Payloads/scratch-data.img'
    diag = next(e for e in entries if e['id'] == 'xnu-diag')
    assert diag['type'] == 'xnu' and diag['path'] == 'Payloads/kernel.macho'
    assert 'sheng-log=1' in diag['args'].split() and 'sheng-diag-export=240' in diag['args'].split()
    assert len(diag['args']) < 1000
    cpu = next(e for e in entries if e['id'] == 'xnu-cpu')
    assert cpu['type'] == 'xnu' and cpu['path'] == 'Payloads/kernel.macho'
    assert 'ishtar-gpu-start=1' not in cpu['args'].split() and 'gpu-metal=1' not in cpu['args'].split()
    assert next(e for e in entries if e['id'] == 'reset') == {'id': 'reset', 'title': 'Restart', 'type': 'action', 'action': 'reset'}
    assert next(e for e in entries if e['id'] == 'shutdown') == {'id': 'shutdown', 'title': 'Power off', 'type': 'action', 'action': 'shutdown'}
    assert all(not e.get('confirm_args') for e in entries)
    for e in entries:
        if e.get('args'):
            assert not any(a.startswith(('sheng-data-reset=', 'data-reset=')) for a in e['args'].split())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('payload-dir', 'baseline-report', 'source-setup', 'gpu-addon-report'):
        ap.add_argument('--' + name, type=Path, required=True)
    args = ap.parse_args()
    payload = json.loads((args.payload_dir / 'payload.json').read_text())
    base = json.loads(args.baseline_report.read_text())
    addon_report = json.loads(args.gpu_addon_report.read_text())
    assert addon_report['result'] == 'PASS' and addon_report['ipad_quartzcore_patched'] is True
    kernel_args = audit_metadata(payload, base, addon_report)
    assert args.source_setup.stat().st_size == 1021 and sha(args.source_setup) == SETUP
    image = args.payload_dir / 'payload.img'
    assert image.stat().st_size == payload['payload_bytes'] and sha(image) == payload['payload_sha256']
    with tempfile.TemporaryDirectory() as name:
        temp = Path(name)
        for embedded, size, digest in [
            ('scratch-data.img', base['seed_encoded_bytes'], base['data_ramdisk_sha256']),
            ('kernel.macho.gpuaddon', addon_report['gpu_addon_bytes'], addon_report['gpu_addon_sha256']),
            ('kernel.macho.trustcache', addon_report['trust_cache_bytes'], addon_report['trust_cache_sha256']),
        ]:
            target = temp / embedded
            subprocess.run(['mcopy', '-i', str(image), '::/EFI/UniXNU/Payloads/' + embedded, str(target)], check=True)
            assert target.stat().st_size == size and sha(target) == digest, 'final FAT input mismatch: ' + embedded
        config_path = temp / 'unixnu.toml'
        subprocess.run(['mcopy', '-i', str(image), '::/EFI/UniXNU/unixnu.toml', str(config_path)], check=True)
        assert config_path.stat().st_size <= 16384
        audit_config(tomllib.loads(config_path.read_text()), kernel_args)
    base['kernel_args'] = kernel_args
    base['ishtar_latency_seconds'] = 0
    base['payload_checks'] = 'PASS'
    base['final_fat_inputs_verified'] = True
    base['payload_sha256'] = payload['payload_sha256']
    base['source_payload_sha256'] = '7b484a4aaad3d7377b7a05c5e0368b3c6d30f61f18666c49024fd4dd5e5fc136'
    base['gpu_addon_sha256'] = addon_report['gpu_addon_sha256']
    base['trust_cache_sha256'] = addon_report['trust_cache_sha256']
    args.baseline_report.write_text(json.dumps(base, indent=2) + '\n')
    (args.baseline_report.parent / 'data-setup.json').write_bytes(args.source_setup.read_bytes())
    print('Aligned final FAT 2048 MiB seed / iPhone-safe addon / trust / fast-boot args verified')


if __name__ == '__main__':
    main()
