#!/usr/bin/env python3
"""Verify the emitted non-diagnostic RTC startup path and native Data layout."""
import argparse
import bisect
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys


class Mapped(mmap.mmap):
    def index(self, value, start=0, end=None):
        at = self.find(value, start, len(self) if end is None else end)
        if at < 0:
            raise ValueError('Missing terminated string')
        return at


def branches(data, start):
    for i, (word,) in enumerate(struct.iter_unpack('<I', data)):
        if word & 0x7c000000 == 0x14000000:
            delta = word & 0x03ffffff
            if delta & 0x02000000:
                delta -= 0x04000000
            site = start + 4 * i
            yield site, site + 4 * delta


def check(data, Image):
    root = Image(data)
    image = Image(data, root.entries['com.apple.kernel'][1])
    symbols = {name: address for address, names in image.symbols().items() for name in names}
    starts = sorted(set(image.function_starts()))
    text, = [s for s in image.sections if s['segment'] == '__TEXT_EXEC' and s['name'] == '__text']
    text_end = text['va'] + text['size']

    def calls(name):
        start = symbols[name]
        index = bisect.bisect_right(starts, start)
        end = min(text_end, starts[index]) if index < len(starts) else text_end
        if not (text['va'] <= start < end <= start + 256 * 1024):
            raise ValueError(f'Invalid function bounds: {name}')
        return list(branches(image.read(start, end - start), start))

    rtc = '_IOKitInitializeTime'
    lookup = '__ZN9IOService19copyMatchingServiceEP12OSDictionary'
    matching = '__ZN9IOService16resourceMatchingEPKcP12OSDictionary'
    calendar = '_clock_initialize_calendar'
    bsd = dict(calls('_bsd_init'))
    if list(bsd.values()).count(symbols[rtc]) != 1:
        raise ValueError('Expected one BSD call to IOKitInitializeTime')
    names = {symbols[name]: name for name in (matching, lookup, calendar)}
    forbidden = {address for name, address in symbols.items()
                 if 'IOService' in name and ('waitForService' in name or 'waitForMatchingService' in name)}
    if not forbidden:
        raise ValueError('Missing IOService wait control symbols')
    sites = calls(rtc)
    if any(target in forbidden for _, target in sites):
        raise ValueError('IOKitInitializeTime still calls a timed readiness wait')
    relevant = [(hex(site), names[target]) for site, target in sites if target in names]
    if [name for _, name in relevant] != [matching, lookup, calendar]:
        raise ValueError('Expected resourceMatching, copyMatchingService and calendar in order')
    diagnostic = {symbols[name] for name in ('_ishtar_boot_latency_init', '_ishtar_boot_latency_start') if name in symbols}
    if any(target in diagnostic for _, target in calls('_kernel_bootstrap_thread')):
        raise ValueError('Boot still activates the optional diagnostic worker')

    def segment(obj):
        s, = [s for s in obj.segments if s['name'] == '__DATA']
        return s['va'], s['va'] + s['size']

    native = segment(image)
    libm = segment(Image(data, root.entries['com.apple.kec.Libm'][1]))
    if not native[0] < native[1] <= libm[0] < libm[1]:
        raise ValueError('Native __DATA overlaps retained Libm __DATA')
    return {'result': 'PASS', 'kernel_sha256': hashlib.sha256(data).hexdigest(),
            'hardware_verified': False, 'rtc_policy': 'existing-match-only',
            'calendar_call_retained': True, 'diagnostic_bootstrap_calls': 0,
            'rtc_call_sites': relevant, 'native_data': list(map(hex, native)),
            'retained_libm_data': list(map(hex, libm))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('module-dir', 'kernel', 'report'):
        parser.add_argument('--' + arg, type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.module_dir))
    from kc_image import Image

    try:
        with args.kernel.open('rb') as stream, Mapped(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            result = check(data, Image)
    except (KeyError, ValueError, struct.error) as error:
        result = {'result': 'FAIL', 'reason': str(error), 'hardware_verified': False}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))
    return 0 if result['result'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
