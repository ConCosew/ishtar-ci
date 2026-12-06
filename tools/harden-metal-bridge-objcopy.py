#!/usr/bin/env python3
"""Harden Metal bridge static archive copying and llvm-objcopy PAC symbol renaming."""
import hashlib
import os
from pathlib import Path
import shutil
import sys

BRIDGE_OLD = "shutil.copyfile(library, final)"
BRIDGE_NEW = """with library.open('rb') as _src, final.open('wb') as _dst:
    shutil.copyfileobj(_src, _dst, 1024 * 1024)
    _dst.flush()
    os.fsync(_dst.fileno())
with library.open('rb') as _fa, final.open('rb') as _fb:
    if hashlib.file_digest(_fa, 'sha256').hexdigest() != hashlib.file_digest(_fb, 'sha256').hexdigest():
        raise RuntimeError(f'Metal bridge copy checksum mismatch: {library} vs {final}')"""

PLUGIN_ANCHOR = "if IOS27:\n    objcopy = next("
PLUGIN_HELPER = '''def _sha256_file(path):
    with Path(path).open('rb') as _f:
        return hashlib.file_digest(_f, 'sha256').hexdigest()


def _copy_chunked_fsync(src_path, dst_path):
    import os
    with Path(src_path).open('rb') as _src, Path(dst_path).open('wb') as _dst:
        shutil.copyfileobj(_src, _dst, 1024 * 1024)
        _dst.flush()
        os.fsync(_dst.fileno())


def _diagnose_ar_container(path):
    p = Path(path)
    if not p.is_file():
        return f'{p}: missing'
    size = p.stat().st_size
    digest = _sha256_file(p)
    with p.open('rb') as _f:
        magic = _f.read(8)
        if magic != b'!<arch>\\n':
            return f'{p}: size={size} sha256={digest} invalid_magic={magic!r}'
        off = 8
        idx = 0
        while off < size:
            _f.seek(off)
            hdr = _f.read(60)
            if len(hdr) < 60 or hdr[58:60] != b'`\\n':
                return f'{p}: size={size} sha256={digest} invalid member#{idx} at offset={off} preview={hdr[:64].hex()}'
            try:
                msize = int(hdr[48:58].decode('ascii', errors='replace').strip())
            except ValueError:
                return f'{p}: size={size} sha256={digest} bad member#{idx} size at offset={off} preview={hdr[:64].hex()}'
            off += 60 + ((msize + 1) & ~1)
            idx += 1
        return f'{p}: size={size} sha256={digest} ar_walk_ok ({idx} members)'


def _redefine_members_fallback(objcopy, rename_flags, bridge_path, pac_bridge):
    import tempfile
    llvm_ar = Path(objcopy).with_name('llvm-ar')
    ar_extract_cmds = [['xcrun', 'ar', 'x', str(bridge_path)]]
    if llvm_ar.exists():
        ar_extract_cmds.append([str(llvm_ar), 'x', str(bridge_path)])
    with tempfile.TemporaryDirectory() as _tmp:
        tmp_dir = Path(_tmp)
        extracted = False
        for cmd in ar_extract_cmds:
            for existing in tmp_dir.iterdir():
                existing.unlink()
            res = subprocess.run(cmd, cwd=tmp_dir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if res.returncode == 0 and any(tmp_dir.iterdir()):
                extracted = True
                break
        if not extracted:
            return False
        redef_dir = tmp_dir / '_redef'
        redef_dir.mkdir()
        out_members = []
        for member in sorted(tmp_dir.iterdir()):
            if not member.is_file():
                continue
            if member.name.startswith('__.SYMDEF') or member.name in ('/', '//'):
                continue
            with member.open('rb') as _mf:
                if _mf.read(4) != b'\\xcf\\xfa\\xed\\xfe':
                    print(f'Invalid Mach-O member {member.name} extracted from {bridge_path}')
                    return False
            dst_member = redef_dir / member.name
            subprocess.run([objcopy, *rename_flags, str(member), str(dst_member)], check=True)
            out_members.append(dst_member)
        if not out_members:
            return False
        Path(pac_bridge).unlink(missing_ok=True)
        ar_pack = str(llvm_ar) if llvm_ar.exists() else 'xcrun'
        pack_cmd = ([str(llvm_ar), 'rcs', str(pac_bridge)] if llvm_ar.exists() else ['xcrun', 'ar', 'rcs', str(pac_bridge)]) + [str(m) for m in out_members]
        subprocess.run(pack_cmd, check=True)
        return True


def _redefine_bridge_archive(objcopy, pac_renames, bridge_path, pac_bridge, root_dir, bridge_target):
    import os
    import sys
    rename_flags = [f'--redefine-sym={a}={b}' for a, b in pac_renames.items()]
    res = subprocess.run([objcopy, *rename_flags, str(bridge_path), str(pac_bridge)])
    if res.returncode == 0:
        return
    triples = {'ios': 'aarch64-apple-ios', 'ios27': 'arm64e-apple-ios', 'macos27': 'arm64e-apple-darwin', 'host': 'aarch64-apple-darwin'}
    src_bridge = Path(root_dir) / 'build/m2v-target' / triples[bridge_target] / 'release/libadreno_metal_bridge.a'
    print('WARN: initial llvm-objcopy failed on bridge archive; collecting diagnostics...')
    print('  BRIDGE:', _diagnose_ar_container(bridge_path))
    print('  SOURCE:', _diagnose_ar_container(src_bridge))
    if src_bridge.is_file() and _sha256_file(src_bridge) != _sha256_file(bridge_path):
        print('INFO: bridge differed from cargo output; re-copying with fsync and retrying llvm-objcopy...')
        _copy_chunked_fsync(src_bridge, bridge_path)
        if subprocess.run([objcopy, *rename_flags, str(bridge_path), str(pac_bridge)]).returncode == 0:
            return
    print('INFO: trying per-member Mach-O objcopy fallback...')
    if _redefine_members_fallback(objcopy, rename_flags, bridge_path, pac_bridge):
        return
    print('INFO: rebuilding staticlib once from cached crate artifacts and retrying...')
    src_bridge.unlink(missing_ok=True)
    Path(bridge_path).unlink(missing_ok=True)
    subprocess.run([sys.executable, str(Path(root_dir) / 'scripts/build-adreno-metal-bridge.py'), '--target', bridge_target], check=True)
    if subprocess.run([objcopy, *rename_flags, str(bridge_path), str(pac_bridge)]).returncode == 0:
        return
    if _redefine_members_fallback(objcopy, rename_flags, bridge_path, pac_bridge):
        return
    raise RuntimeError(f'Failed to redefine PAC symbols in {bridge_path} after all fallbacks')


'''
PLUGIN_OBJCOPY_OLD = "    subprocess.run([objcopy, *[f'--redefine-sym={a}={b}' for a, b in PAC_RENAMES.items()], BRIDGE, pac_bridge], check=True)"
PLUGIN_OBJCOPY_NEW = "    _redefine_bridge_archive(objcopy, PAC_RENAMES, BRIDGE, pac_bridge, ROOT, BRIDGE_TARGET)"


def patch_file(path, replacements):
    text = path.read_text(encoding='utf-8')
    updated = text
    for old, new in replacements:
        if new in updated:
            continue
        assert updated.count(old) == 1, f'{path}: expected exactly 1 match for anchor: {old[:80]!r}'
        updated = updated.replace(old, new, 1)
    if updated != text:
        path.write_text(updated, encoding='utf-8')
        print(f'PATCHED {path}')
    else:
        print(f'ALREADY PATCHED {path}')


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f'Usage: {sys.argv[0]} <unixnu_root>')
    root = Path(sys.argv[1]).resolve()
    patch_file(root / 'scripts/build-adreno-metal-bridge.py', [(BRIDGE_OLD, BRIDGE_NEW)])
    patch_file(
        root / 'scripts/build-adreno-metal-plugin.py',
        [(PLUGIN_ANCHOR, PLUGIN_HELPER + PLUGIN_ANCHOR), (PLUGIN_OBJCOPY_OLD, PLUGIN_OBJCOPY_NEW)],
    )


if __name__ == '__main__':
    main()
