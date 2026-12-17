#!/usr/bin/env python3
"""Compile and execute QcomBaseband model tests, QRTR host tests, and ishtar SM8550 modem platform tests."""
import argparse
import json
import os
import subprocess
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--kit', type=Path, required=True)
    ap.add_argument('--qbb', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    tests = [
        ('ishtar_baseband_host', [
            'clang', '-std=c11', '-Wall', '-Wextra', '-Werror',
            '-I', str(args.kit),
            str(args.kit / 'tests/ishtar_baseband_host.c'),
            str(args.kit / 'IshtarModemPlatform.c'),
            str(args.kit / 'QcomSmem.c'), str(args.kit / 'QcomSmp2p.c'), str(args.kit / 'QcomGlink.c'),
        ]),
        ('qrtr_host', [
            'clang', '-std=c11', '-Wall', '-Wextra',
            '-I', str(args.kit),
            str(args.kit / 'tests/qrtr_host.c'),
            str(args.kit / 'QcomQrtr.c'),
        ]),
        ('coachz_bb_model_test', [
            'clang', '-std=c11', '-Wall', '-Wextra',
            '-I', str(args.qbb / 'baseband'),
            str(args.qbb / 'tests/coachz_bb_model_test.c'),
        ]),
    ]
    results = {}
    for name, cmd in tests:
        cmd[0] = os.environ.get('CC', cmd[0])
        exe = args.out / (name + ('.exe' if os.name == 'nt' else ''))
        subprocess.run([*cmd, '-o', str(exe)], check=True)
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        if run.returncode:
            print(run.stdout + run.stderr, flush=True)
            run.check_returncode()
        results[name] = {'status': 'PASS', 'stdout': run.stdout.strip()[:500]}
        print(f'HOST TEST PASS {name}: {run.stdout.strip()[:200]}')

    report = {'result': 'PASS', 'hardware_verified': False, 'tests': results}
    (args.out / 'baseband-host.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
