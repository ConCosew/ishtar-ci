#!/usr/bin/env python3
"""Rebase the hardcoded iPad17,3 24A446 QuartzCore addresses in NativeAdrenoMetalPlugin.mm to iPhone17,2.

The shared QuartzCore code addresses are unchanged on iPhone17,2, while its
__DATA_DIRTY globals and the referenced constant CFString sit 0x4000 higher
than on iPad17,3. Rebase those addresses before compiling instead of disabling
the runtime option writes, so the render server still selects the 8-bit
framebuffer path while retaining the portable env overrides
(CA_DISPLAY_EDR_HEADROOM, CA_FP16_MIN_HEADROOM, CA_ALLOW_EDR_MIRRORING,
CA_DISABLE_FRAMEBUFFER_COMPRESSION).
"""
from pathlib import Path
import sys

# iPad17,3 24A446 address -> iPhone17,2 24A446 address (verified in the
# extracted iPhone17,2 SystemOS dyld shared cache QuartzCore image).
REBASE = {
    '0x1e7021014': '0x1e7025014',  # Display::edr_headroom stored override
    '0x1e7021104': '0x1e7025104',  # CA_FP16_MIN_HEADROOM stored threshold
    '0x1e702116c': '0x1e702516c',  # _ca_debug_options (CA_ALLOW_EDR_MIRRORING +156)
    '0x1e701bdd9': '0x1e701fdd9',  # CADeviceIsVirtualized byte
    '0x1e9021680': '0x1e9025680',  # constant CFString for the option reader
}


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: patch-adreno-metal-iphone.py PATH/TO/NativeAdrenoMetalPlugin.mm')
    path = Path(sys.argv[1])
    text = path.read_text(encoding='utf-8')
    if all(new in text for new in REBASE.values()) and not any(old in text for old in REBASE):
        print('ALREADY PATCHED', path, 'iPhone17,2 QuartzCore addresses present')
        return
    if '#if 0  // Disabled for iPhone17,2' in text:
        raise SystemExit('Source has the old disabled iPhone17,2 QuartzCore block; use a fresh driver checkout: ' + str(path))
    if '0x1846dce88' not in text or '0x184461928' not in text:
        raise SystemExit('Expected shared QuartzCore code addresses missing in ' + str(path))
    for old in REBASE:
        if old not in text:
            raise SystemExit(f'Expected iPad17,3 QuartzCore address {old} missing in {path}')
    for old, new in REBASE.items():
        text = text.replace(old, new)
    for old, new in REBASE.items():
        if old in text or new not in text:
            raise SystemExit(f'QuartzCore rebase failed for {old} -> {new} in {path}')
    path.write_text(text, encoding='utf-8')
    print('PATCHED', path, 'iPad17,3 QuartzCore addresses rebased +0x4000 for iPhone17,2')


if __name__ == '__main__':
    main()
