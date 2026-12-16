#!/usr/bin/env python3
"""Append the generated wallpaper overlay files to the cached GPU addon archive.

Keeps every existing plugin entry (including the single final publication marker)
and appends wallpaper files before that marker, preserving the NGPUADD2 layout.
"""
import argparse
import hashlib
import json
import os
import struct
import tempfile
import zlib
from pathlib import Path

MARKER = 'addons/NativeAdrenoMetal.publish'


def pad(data):
    return data + bytes(-len(data) % 8)


def read_entries(blob):
    if len(blob) < 24 or blob[:8] != b'NGPUADD2':
        raise SystemExit('bad NGPUADD2 header')
    count, reserved, total = struct.unpack_from('<IIQ', blob, 8)
    if reserved != 0 or total != len(blob) or not (0 < count < 4096):
        raise SystemExit('bad NGPUADD2 bounds')
    entries = []
    at = 24
    for _ in range(count):
        if len(blob) - at < 24:
            raise SystemExit('truncated addon record')
        nb, mode, size, packed = struct.unpack_from('<IIQQ', blob, at)
        at += 24
        np, pp = (nb + 7) & ~7, (packed + 7) & ~7
        if nb < 2 or at + np + pp > len(blob):
            raise SystemExit('bad addon record bounds')
        raw_name = blob[at:at + nb]
        if raw_name[-1] != 0 or b'\0' in raw_name[:-1]:
            raise SystemExit('bad addon path')
        name = raw_name[:-1].decode('utf-8')
        at += np
        payload = blob[at:at + packed]
        at += pp
        entries.append((name, mode, size, payload))
    if at != len(blob):
        raise SystemExit('trailing addon bytes')
    return entries


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--addon', type=Path, required=True)
    ap.add_argument('--wallpaper-dir', type=Path, required=True)
    ap.add_argument('--extra', action='append', default=[], metavar='PREFIX=DIR')
    ap.add_argument('--report', type=Path, required=True)
    args = ap.parse_args()
    entries = read_entries(args.addon.read_bytes())
    if sum(1 for name, *_ in entries if name == MARKER) != 1 or entries[-1][0] != MARKER:
        raise SystemExit('addon does not end with exactly one publication marker')
    trees = [('wallpaper', args.wallpaper_dir)]
    for item in args.extra:
        if '=' not in item:
            raise SystemExit('--extra takes PREFIX=DIR')
        prefix, directory = item.split('=', 1)
        if not prefix or '/' in prefix or '..' in prefix:
            raise SystemExit('invalid --extra prefix ' + prefix)
        trees.append((prefix, Path(directory)))
    prefixes = tuple(prefix + '/' for prefix, _ in trees)
    kept = [entry for entry in entries if not entry[0].startswith(prefixes) and entry[0] != MARKER]
    marker = [entry for entry in entries if entry[0] == MARKER][0]
    files = []
    for prefix, directory in trees:
        if not directory.is_dir():
            raise SystemExit('missing addon tree ' + str(directory))
        for path in sorted(p for p in directory.rglob('*') if p.is_file()):
            rel = path.relative_to(directory).as_posix()
            name = prefix + '/' + rel
            encoded = name.encode() + b'\0'
            if len(encoded) > 160 or '..' in name.split('/') or name.startswith('/'):
                raise SystemExit('bad addon path ' + name)
            raw = path.read_bytes()
            files.append((name, 0o644, len(raw), zlib.compress(raw, 9)))
    if not files:
        raise SystemExit('no wallpaper files found')
    all_entries = kept + files + [marker]
    body = b''
    for name, mode, size, packed in all_entries:
        encoded = name.encode() + b'\0'
        if len(encoded) > 160 or '..' in name.split('/') or name.startswith('/'):
            raise SystemExit('bad addon path ' + name)
        body += struct.pack('<IIQQ', len(encoded), mode, size, len(packed)) + pad(encoded) + pad(packed)
    blob = b'NGPUADD2' + struct.pack('<IIQ', len(all_entries), 0, 24 + len(body)) + body
    with tempfile.NamedTemporaryFile(dir=args.addon.parent, prefix='.addon-', delete=False) as tmp:
        tmp.write(blob)
        temp_name = tmp.name
    os.replace(temp_name, args.addon)
    report = {'result': 'PASS', 'wallpaper_entries': len(files), 'total_entries': len(all_entries),
              'addon_bytes': len(blob), 'addon_sha256': hashlib.sha256(blob).hexdigest()}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
