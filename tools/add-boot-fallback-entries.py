#!/usr/bin/env python3
"""Add stock-SpringBoard test entries to the board menu before FAT verification."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib

GPU_ONLY_ARGS = {'ishtar-gpu-start=1', 'gpu-metal=1', 'fb-gpu=1', 'sheng-fb-gpu=1', 'dpu-scanout=2', 'gpu-dcvs=1', 'gpu-dcvs-display-top=1', 'gpu-preempt=2'}
DIAG_EXTRA_ARGS = ['sheng-log=1', 'sheng-diag-export=240', 'sheng-autoreset=300']
BASEBAND_ARGS = ['ishtar-baseband=1', 'sheng-enable-jobs=com.apple.CommCenter']
# Fastboot-fix-compatible default: CPU GOP copy and no untested Edge/CPUFreq/Thermal/GPU-DCVS defaults.


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--payload-dir', type=Path, required=True)
    args = ap.parse_args()

    image = args.payload_dir / 'payload.img'
    meta_path = args.payload_dir / 'payload.json'
    assert image.is_file() and meta_path.is_file()

    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = Path(tmp) / 'unixnu.toml'
        subprocess.run(['mcopy', '-i', str(image), '::/EFI/UniXNU/unixnu.toml', str(cfg_path)], check=True)
        raw = cfg_path.read_text(encoding='utf-8')
        parsed = tomllib.loads(raw)
        entries = parsed['entry']
        assert [e['id'] for e in entries] == ['xnu', 'reset', 'shutdown'], entries
        xnu = entries[0]
        base_tokens = xnu['args'].split()

        def set_arg(tokens, key, value):
            out = [f'{key}={value}' if t.split('=', 1)[0] == key else t for t in tokens]
            if not any(t.split('=', 1)[0] == key for t in out):
                out.append(f'{key}={value}')
            return out
        blit = set_arg(set_arg(base_tokens, 'dpu-scanout', '0'), 'fb-gpu', '1')
        cpu = set_arg(set_arg([t for t in base_tokens if t not in GPU_ONLY_ARGS], 'fb-gpu', '0'), 'dpu-scanout', '0')
        alternatives = [
            ('xnu-hid', 'iOS 27 (normal DriverKit matching)', [t for t in base_tokens if t != 'dk=0']),
            ('xnu-blit', 'iOS 27 (GPU blit, no DPU flip)', blit),
            ('xnu-diag', 'iOS 27 (blit and touch diagnostics)', blit + DIAG_EXTRA_ARGS + ['ishtar-ui-observe=1', 'boot-ui-trace=1']),
            ('xnu-cpu', 'iOS 27 (CPU GOP fallback)', cpu),
            ('xnu-battery', 'iOS 27 (test UEFI battery handover)', base_tokens + ['ishtar-adsp=1']),
            ('xnu-baseband', 'iOS 27 (test MPSS handover and CommCenter)', base_tokens + BASEBAND_ARGS),
            ('xnu-baseband-diag', 'iOS 27 (MPSS, CommCenter and UI diagnostics)', blit + DIAG_EXTRA_ARGS + ['ishtar-ui-observe=1', 'boot-ui-trace=1'] + BASEBAND_ARGS),
        ]
        additions = ''
        for name, title, tokens in alternatives:
            additions += '\n[[entry]]\n'
            entry = dict(id=name, title=title, type='xnu', path=xnu['path'], initrd=xnu['initrd'], args=' '.join(tokens))
            additions += ''.join(f'{k} = {json.dumps(v)}\n' for k, v in entry.items())
        cfg_path.write_text(raw.rstrip() + '\n' + additions, encoding='utf-8')
        assert cfg_path.stat().st_size <= 16384
        subprocess.run(['mcopy', '-o', '-i', str(image), str(cfg_path), '::/EFI/UniXNU/unixnu.toml'], check=True)

    meta = json.loads(meta_path.read_text(encoding='utf-8'))
    meta['payload_bytes'] = image.stat().st_size
    meta['payload_sha256'] = sha(image)
    meta_path.write_text(json.dumps(meta, indent=2) + '\n', encoding='utf-8')
    print('Added HID, blit, diagnostic, CPU, battery and baseband entries; updated payload sha256', meta['payload_sha256'])


if __name__ == '__main__':
    main()
