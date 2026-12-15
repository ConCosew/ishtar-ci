#!/usr/bin/env python3
"""Add xnu-blit (GPU blit, no DPU flip), xnu-diag (UFS log + diag export), and xnu-cpu (CPU GOP fallback)."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib

GPU_ONLY_ARGS = {'ishtar-gpu-start=1', 'gpu-metal=1', 'fb-gpu=1', 'sheng-fb-gpu=1', 'dpu-scanout=2', 'gpu-dcvs=1', 'gpu-dcvs-display-top=1', 'gpu-preempt=2'}
DIAG_EXTRA_ARGS = ['sheng-log=1', 'sheng-diag-export=240', 'sheng-autoreset=300']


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

        blit_tokens = [('dpu-scanout=0' if t.startswith('dpu-scanout=') else t) for t in base_tokens]
        if not any(t.startswith('dpu-scanout=') for t in blit_tokens):
            blit_tokens.append('dpu-scanout=0')
        blit_args = ' '.join(blit_tokens)
        assert len(blit_args) < 1000

        diag_tokens = list(base_tokens)
        for extra in DIAG_EXTRA_ARGS:
            key = extra.split('=', 1)[0]
            if not any(t.split('=', 1)[0] == key for t in diag_tokens):
                diag_tokens.append(extra)
        diag_args = ' '.join(diag_tokens)
        assert len(diag_args) < 1000, f'xnu-diag args exceed 1000 bytes: {len(diag_args)}'

        cpu_tokens = [tok for tok in base_tokens if tok not in GPU_ONLY_ARGS]
        cpu_tokens.extend(['fb-gpu=0', 'dpu-scanout=0'])
        cpu_args = ' '.join(cpu_tokens)
        assert len(cpu_args) < 1000

        additions = (
            '\n[[entry]]\n'
            'id = "xnu-blit"\n'
            'title = "iOS 27 (GPU blit, no DPU flip)"\n'
            'type = "xnu"\n'
            f'path = {json.dumps(xnu["path"])}\n'
            f'args = {json.dumps(blit_args)}\n'
            f'initrd = {json.dumps(xnu["initrd"])}\n'
            '\n[[entry]]\n'
            'id = "xnu-diag"\n'
            'title = "iOS 27 (Diagnostic log)"\n'
            'type = "xnu"\n'
            f'path = {json.dumps(xnu["path"])}\n'
            f'args = {json.dumps(diag_args)}\n'
            f'initrd = {json.dumps(xnu["initrd"])}\n'
            '\n[[entry]]\n'
            'id = "xnu-cpu"\n'
            'title = "iOS 27 (CPU GOP fallback)"\n'
            'type = "xnu"\n'
            f'path = {json.dumps(xnu["path"])}\n'
            f'args = {json.dumps(cpu_args)}\n'
            f'initrd = {json.dumps(xnu["initrd"])}\n'
        )
        cfg_path.write_text(raw.rstrip() + '\n' + additions, encoding='utf-8')
        assert cfg_path.stat().st_size <= 16384
        subprocess.run(['mcopy', '-o', '-i', str(image), str(cfg_path), '::/EFI/UniXNU/unixnu.toml'], check=True)

    meta = json.loads(meta_path.read_text(encoding='utf-8'))
    meta['payload_bytes'] = image.stat().st_size
    meta['payload_sha256'] = sha(image)
    meta_path.write_text(json.dumps(meta, indent=2) + '\n', encoding='utf-8')
    print('Added xnu-blit, xnu-diag, and xnu-cpu fallback entries; updated payload sha256', meta['payload_sha256'])


if __name__ == '__main__':
    main()
