#!/usr/bin/env python3
"""Run the same host regressions in checks and full builds, with separate outputs."""
import argparse
import hashlib
import runpy
import subprocess
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument('--kit', required=True, type=Path)
p.add_argument('--out', required=True, type=Path)
p.add_argument('--unixnu', required=True, type=Path)
p.add_argument('--qbb', required=True, type=Path)
a = p.parse_args()
tools = Path(__file__).resolve().parent
board = tomllib.loads((a.kit.parent / 'board.toml').read_text())
expected = runpy.run_path(str(tools / 'check-aligned-payload.py'))['BASE_ARGS']
if board['payload']['kernel_args'] + ['sheng-gpu-addon=1'] != expected:
    sys.exit('Default boot arguments disagree with the payload gate')
pins = (tools / 'check-ishtar-touch.py').read_text()
for name in ('IshtarTouchHid.cpp', 'IshtarTouchPlatform.cpp', 'TouchContacts.c', 'TouchContacts.h', 'Ftm5.c'):
    digest = hashlib.sha256((a.kit / 'touch' / name).read_text().encode()).hexdigest()
    if f"'{name}': '{digest}'" not in pins:
        sys.exit(name + ' differs from the reviewed source pin')


def run(test):
    name, out = test
    if name == 'ipsw-range':
        subprocess.run([sys.executable, tools / 'test-ipsw-range.py', '--unixnu', a.unixnu,
                        '--out', a.out / out], check=True)
        return
    if name == 'ishtar-baseband':
        subprocess.run([sys.executable, tools / 'test-ishtar-baseband.py', '--kit', a.kit,
                        '--qbb', a.qbb, '--out', a.out / out], check=True)
        return
    kit = a.kit / 'touch' if name == 'touch-repair' else a.kit
    subprocess.run([sys.executable, tools / f'test-{name}.py', '--kit', kit, '--out', a.out / out], check=True)


tests = [('ui-observe', 'ui-observe-host'), ('touch-repair', 'touch-host'), ('ishtar-battery', 'battery-host'),
         ('gpu-ready', 'gpu-ready-host'), ('ishtar-sched', 'sched-host'), ('ipsw-range', 'ipsw-range-host'),
         ('ishtar-baseband', 'baseband-host'), ('baseband-boot', 'baseband-boot-host')]
with ThreadPoolExecutor(max_workers=3) as pool:
    list(pool.map(run, tests))
print('All eight host checks passed. No device was booted.')
