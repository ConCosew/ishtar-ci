#!/usr/bin/env python3
"""Disable the hardcoded iPad17,3 24A446 QuartzCore writes in NativeAdrenoMetalPlugin.mm.

On iPhone17,2 (24A446), rebasing or writing the hardcoded iPad17,3 QuartzCore
__DATA_DIRTY globals in backboardd causes lockscreen clock text to disappear on
update. Disable the hardcoded block and keep the portable env overrides
(CA_DISPLAY_EDR_HEADROOM, CA_FP16_MIN_HEADROOM, CA_ALLOW_EDR_MIRRORING,
CA_DISABLE_FRAMEBUFFER_COMPRESSION).
"""
from pathlib import Path
import sys


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: patch-adreno-metal-iphone.py PATH/TO/NativeAdrenoMetalPlugin.mm')
    path = Path(sys.argv[1])
    text = path.read_text(encoding='utf-8')
    if '#if 0  // Disabled for iPhone17,2' in text:
        print('ALREADY PATCHED', path, 'iPad17,3 QuartzCore block already disabled')
        return
    old = '#if !TARGET_OS_OSX\n        // The stored option values and the framebuffer branch are addresses of iPadOS 27\'s QuartzCore (24A446).\n'
    if old not in text:
        raise SystemExit('Expected iPad17,3 QuartzCore #if !TARGET_OS_OSX marker not found in ' + str(path))
    if '0x1846dce88' not in text or '0x1e7021014' not in text:
        raise SystemExit('Expected iPad17,3 QuartzCore constants missing in ' + str(path))
    new = '#if 0  // Disabled for iPhone17,2 (24A446): hardcoded addresses belong to iPad17,3 QuartzCore\n        // The stored option values and the framebuffer branch are addresses of iPadOS 27\'s QuartzCore (24A446).\n'
    patched = text.replace(old, new, 1)
    assert patched.count('#if 0  // Disabled for iPhone17,2') == 1
    path.write_text(patched, encoding='utf-8')
    print('PATCHED', path, 'iPad17,3 QuartzCore block disabled cleanly')


if __name__ == '__main__':
    main()
