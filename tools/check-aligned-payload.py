#!/usr/bin/env python3
"""Audit actual final FAT contents, grown 2048 MiB APFS seed contents/owners, and iPhone-safe GPU addon."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile
import tomllib

SEED_MIB = 2048
BUILD = '24A446'
SETUP = '143ac4dbe6141f523a9a1e4a192dce696cb2833aef16eb98c8ad50ce3f1fa2df'
BASE_ARGS = ['debug=0x14e', 'kt_fixed_zones=120', '-no_slto_panic', 'use_contiguous_hint=0', 'native-source-storage=1', 'native-ufs-root=1', 'data-persist=2', 'smp=1', 'armcpu-edge=1', 'armcpu-spi-ipi=1', 'armcpu-self-ipi=1', 'cs-lazy=1', 'offline-mobile-graphics-load=1', 'offline-mobile-graphics-client=1', 'offline-iogpu-load=1', 'fb-gpu=1', 'dpu-scanout=2', 'offline-legacy-register=1', 'offline-legacy-gop=1', 'offline-legacy-unit-scale=3', 'offline-legacy-pm=1', 'offline-legacy-validate=1', 'offline-legacy-transfer=1', 'offline-legacy-cpu-present=1', 'offline-legacy-phase=4', 'offline-key-events=1', 'dk=0', 'sheng-aks=1', 'sheng-aks-sls=3', 'sheng-disable-watchdogd=1', 'sheng-lite=1', 'sheng-no-lc=1', 'ishtar-touch=1', 'ishtar-gpu-start=1', 'gpu-metal=1', 'vsync=60', 'vsync-fixed=1', 'cpufreq=4', 'cpufreq-boost=1', 'thermal=1', 'thermal-ms=100', 'gpu-dcvs=1', 'gpu-dcvs-display-top=1', 'gpu-preempt=2', 'gop-direct-pipeline=1', 'early-retire=1', 'build-tag=ishtar-desk4', 'sheng-gpu-addon=1']

EXPECTED_DIRS = [
    ('containers', '0:0:755'),
    ('containers/Bundle', '0:0:755'),
    ('containers/Data', '0:0:755'),
    ('containers/Data/System', '0:0:755'),
    ('containers/Shared', '0:0:755'),
    ('containers/Shared/SystemGroup', '0:0:755'),
    ('containers/Temp', '0:0:755'),
    ('root', '0:0:755'),
    ('root/Library', '0:0:755'),
    ('root/Library/Preferences', '0:0:755'),
    ('mobile/Library', '501:501:755'),
    ('mobile/Library/Preferences', '501:501:755'),
    ('mobile/Library/Caches', '501:501:755'),
    ('mobile/Library/Caches/com.apple.backboardd', '501:501:755'),
    ('mobile/Library/Caches/com.apple.backboardd/m2v', '501:501:755'),
    ('mobile/Library/Logs', '501:501:755'),
    ('mobile/Library/Logs/CrashReporter', '501:501:755'),
]
RENDER_PREF_KEYS = (
    'CAEnableDeepFramebuffer',
    'CAEnableFramebufferCompression',
    'CAEnableIOSurfaceCompression',
)


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _sudo_stat(path):
    return subprocess.check_output(['sudo', '-n', 'stat', '-f', '%u:%g:%Lp', str(path)], text=True).strip()


def _sudo_plist(path):
    return plistlib.loads(subprocess.check_output(['sudo', '-n', 'cat', str(path)]))


def audit_seed_contents(seed_dbr, temp_dir):
    """Mount final packed scratch-data.img read-only with -owners on and verify migration, layout, and RenderServer prefs."""
    spec = importlib.util.spec_from_file_location('packed_ramdisk', Path('drivers/DarwinBoot/Test/packed_ramdisk.py'))
    packed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packed)
    logical, extents = packed.regions(seed_dbr.read_bytes())
    assert logical == SEED_MIB * 1024**2
    raw = temp_dir / 'audit-seed.raw'
    with raw.open('wb') as f:
        f.truncate(logical)
        for offset, data in extents:
            f.seek(offset)
            f.write(data)
    attached = subprocess.run(
        ['sudo', '-n', 'hdiutil', 'attach', '-readonly', '-plist', '-nobrowse', '-owners', 'on',
         '-imagekey', 'diskimage-class=CRawDiskImage', str(raw)],
        check=True, capture_output=True,
    )
    info = plistlib.loads(attached.stdout)
    device = info['system-entities'][0]['dev-entry']
    mount = next((e['mount-point'] for e in info.get('system-entities', []) if e.get('mount-point')), None)
    assert mount, 'audit mount point missing'
    root = Path(mount)
    try:
        assert subprocess.run(['sudo', '-n', 'test', '-e', str(root / 'private/var/containers/Bundle')], check=False).returncode != 0, 'stray private/var tree present'
        for rel, expected_stat in EXPECTED_DIRS:
            p = root / rel
            assert subprocess.run(['sudo', '-n', 'test', '-d', str(p)], check=False).returncode == 0, f'missing dir: {rel}'
            got = _sudo_stat(p)
            assert got == expected_stat, f'dir {rel} owner/mode mismatch: {got} != {expected_stat}'

        mig_path = root / 'mobile/Library/Preferences/com.apple.migration.plist'
        assert subprocess.run(['sudo', '-n', 'test', '-f', str(mig_path)], check=False).returncode == 0, 'com.apple.migration.plist MISSING (would trigger 20+ min DataMigrator!)'
        assert _sudo_stat(mig_path) == '501:501:600', f'com.apple.migration.plist stat={_sudo_stat(mig_path)}'
        mig = _sudo_plist(mig_path)
        assert mig.get('LastSystemVersion') == BUILD, f'bad LastSystemVersion: {mig}'
        disp = mig.get('DMUserDataDisposition') or {}
        assert disp.get('SyntheticDidUpgrade') is False and disp.get('buildVersion') == BUILD, f'bad DMUserDataDisposition: {mig}'

        pb_path = root / 'mobile/Library/Preferences/com.apple.purplebuddy.plist'
        pb = _sudo_plist(pb_path)
        assert _sudo_stat(pb_path).startswith('501:501:')
        assert pb.get('SetupDone') is True and pb.get('SetupFinishedAllSteps') is True and pb.get('daemonizeNeedsToRun') is False, f'bad purplebuddy: {pb}'

        sb_path = root / 'mobile/Library/Preferences/com.apple.springboard.plist'
        sb = _sudo_plist(sb_path)
        assert _sudo_stat(sb_path).startswith('501:501:')
        assert sb.get('BKNoWatchdogs') is True and sb.get('SBDisableAutoDim') is True and sb.get('SBDontDimOrLockOnAC') is True and sb.get('SBDisableIdleSleep') is True, f'bad springboard: {sb}'

        verified_render = []
        for home, expected_stat in (('mobile', '501:501:644'), ('root', '0:0:644')):
            for fname in ('backboardd.plist', 'com.apple.backboardd.plist', '.GlobalPreferences.plist'):
                rp = root / home / 'Library/Preferences' / fname
                assert subprocess.run(['sudo', '-n', 'test', '-f', str(rp)], check=False).returncode == 0, f'missing render pref: {home}/{fname}'
                got = _sudo_stat(rp)
                assert got == expected_stat, f'render pref {home}/{fname} stat={got} != {expected_stat}'
                vals = _sudo_plist(rp)
                for key in RENDER_PREF_KEYS:
                    assert vals.get(key) is False, f'{home}/{fname} {key}={vals.get(key)!r} != False'
                verified_render.append(f'{home}/Library/Preferences/{fname}')

        return {
            'result': 'PASS',
            'owners_enforced': True,
            'migration_skipped': True,
            'migration_build': BUILD,
            'setup_skipped': True,
            'no_auto_dim': True,
            'container_dirs_verified': len(EXPECTED_DIRS),
            'stray_private_var_absent': True,
            'render_prefs_verified': verified_render,
        }
    finally:
        res = subprocess.run(['sudo', '-n', 'hdiutil', 'detach', device], check=False)
        if res.returncode != 0:
            subprocess.run(['sudo', '-n', 'hdiutil', 'detach', device, '-force'], check=True)
        raw.unlink(missing_ok=True)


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
    assert len(entries) == 10 and {e['id'] for e in entries} == {'xnu', 'xnu-blit', 'xnu-diag', 'xnu-cpu', 'xnu-hid', 'xnu-battery', 'xnu-baseband', 'xnu-baseband-diag', 'reset', 'shutdown'}
    blit = next(e for e in entries if e['id'] == 'xnu-blit')
    assert blit['type'] == 'xnu' and blit['path'] == 'Payloads/kernel.macho'
    assert 'dpu-scanout=0' in blit['args'].split() and 'fb-gpu=1' in blit['args'].split() and len(blit['args']) < 1000
    entry = next(e for e in entries if e['id'] == 'xnu')
    assert entry['type'] == 'xnu' and entry['path'] == 'Payloads/kernel.macho'
    assert entry['args'].split() == args and not entry.get('confirm_args')
    assert entry['initrd'] == 'Payloads/scratch-data.img'
    diag = next(e for e in entries if e['id'] == 'xnu-diag')
    assert diag['type'] == 'xnu' and diag['path'] == 'Payloads/kernel.macho'
    assert 'sheng-log=1' in diag['args'].split() and 'sheng-diag-export=240' in diag['args'].split()
    assert len(diag['args']) < 1000
    assert {'ishtar-ui-observe=1', 'dpu-scanout=0'} <= set(diag['args'].split())
    hid = next(e for e in entries if e['id'] == 'xnu-hid')
    assert hid['args'].split() == [t for t in args if t != 'dk=0']
    battery = next(e for e in entries if e['id'] == 'xnu-battery')
    assert battery['args'].split() == args + ['ishtar-adsp=1']
    radio_args = ['ishtar-baseband=1', 'sheng-enable-jobs=com.apple.CommCenter']
    radio = next(e for e in entries if e['id'] == 'xnu-baseband')
    radio_diag = next(e for e in entries if e['id'] == 'xnu-baseband-diag')
    assert radio['args'].split() == args + radio_args
    assert radio_diag['args'].split() == diag['args'].split() + radio_args
    for e in entries:
        if e['type'] == 'xnu':
            assert e['path'] == entry['path'] and e['initrd'] == entry['initrd']
            tokens = e['args'].split()
            assert len(e['args']) < 1000 and len({t.partition('=')[0] for t in tokens}) == len(tokens)
            assert not any(t.startswith('ishtar-island=') for t in tokens)
            assert ('ishtar-adsp=1' in tokens) == (e['id'] == 'xnu-battery')
            is_radio = e['id'] in ('xnu-baseband', 'xnu-baseband-diag')
            assert ('ishtar-baseband=1' in tokens) == is_radio
            assert ('sheng-enable-jobs=com.apple.CommCenter' in tokens) == is_radio
    cpu = next(e for e in entries if e['id'] == 'xnu-cpu')
    assert cpu['type'] == 'xnu' and cpu['path'] == 'Payloads/kernel.macho'
    assert 'ishtar-gpu-start=1' not in cpu['args'].split() and 'gpu-metal=1' not in cpu['args'].split()
    assert {'fb-gpu=0', 'dpu-scanout=0'} <= set(cpu['args'].split())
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
        seed_audit = audit_seed_contents(temp / 'scratch-data.img', temp)
        config_path = temp / 'unixnu.toml'
        subprocess.run(['mcopy', '-i', str(image), '::/EFI/UniXNU/unixnu.toml', str(config_path)], check=True)
        assert config_path.stat().st_size <= 16384
        audit_config(tomllib.loads(config_path.read_text()), kernel_args)
    base['kernel_args'] = kernel_args
    base['ishtar_latency_seconds'] = 0
    base['payload_checks'] = 'PASS'
    base['final_fat_inputs_verified'] = True
    base['seed_content_audit'] = seed_audit
    base['payload_sha256'] = payload['payload_sha256']
    base['source_payload_sha256'] = '7b484a4aaad3d7377b7a05c5e0368b3c6d30f61f18666c49024fd4dd5e5fc136'
    base['gpu_addon_sha256'] = addon_report['gpu_addon_sha256']
    base['trust_cache_sha256'] = addon_report['trust_cache_sha256']
    args.baseline_report.write_text(json.dumps(base, indent=2) + '\n')
    (args.baseline_report.parent / 'data-setup.json').write_bytes(args.source_setup.read_bytes())
    print('Aligned final FAT 2048 MiB seed (migration-skip/layout/owners/RenderServer prefs verified):', json.dumps(seed_audit))


if __name__ == '__main__':
    main()
