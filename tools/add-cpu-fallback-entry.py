#!/usr/bin/env python3
"""Add a CPU-GOP fallback entry (`xnu-cpu`) alongside default `xnu` in payload.img."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib

GPU_ONLY_ARGS = {'ishtar-gpu-start=1', 'gpu-metal=1', 'sheng-fb-gpu=1'}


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
        cpu_args = ' '.join(tok for tok in xnu['args'].split() if tok not in GPU_ONLY_ARGS)
        fallback = (
            '\n[[entry]]\n'
            'id = "xnu-cpu"\n'
            'title = "iOS 27 (CPU GOP fallback)"\n'
            'type = "xnu"\n'
            f'path = {json.dumps(xnu["path"])}\n'
            f'args = {json.dumps(cpu_args)}\n'
            f'initrd = {json.dumps(xnu["initrd"])}\n'
        )
        cfg_path.write_text(raw.rstrip() + '\n' + fallback, encoding='utf-8')
        assert cfg_path.stat().st_size <= 16384
        subprocess.run(['mcopy', '-o', '-i', str(image), str(cfg_path), '::/EFI/UniXNU/unixnu.toml'], check=True)

    meta = json.loads(meta_path.read_text(encoding='utf-8'))
    meta['payload_bytes'] = image.stat().st_size
    meta['payload_sha256'] = sha(image)
    meta_path.write_text(json.dumps(meta, indent=2) + '\n', encoding='utf-8')
    print('Added xnu-cpu fallback entry; updated payload sha256', meta['payload_sha256'])


if __name__ == '__main__':
    main()
