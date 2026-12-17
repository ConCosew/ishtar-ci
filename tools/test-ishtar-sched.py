#!/usr/bin/env python3
"""Compile and execute SM8550 CPUFreq snapshot and TSENS thermal policy host unit tests."""
import argparse
import json
import os
import subprocess
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--kit', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    tests = [
        ('cpufreq_rpmh_host', ['clang', '-std=c11', '-Wall', '-Wextra', '-Werror',
                               '-I', str(args.kit),
                               str(args.kit / 'tests/cpufreq_rpmh_host.c'),
                               str(args.kit / 'QcomRpmh.c')]),
        ('thermal_host', ['clang', '-std=c11', '-Wall', '-Wextra', '-Werror',
                          '-I', str(args.kit), str(args.kit / 'tests/thermal_host.c')]),
        ('thermal_policy_host', ['clang', '-std=c11', '-Wall', '-Wextra', '-Werror',
                                 '-I', str(args.kit), str(args.kit / 'tests/thermal_policy_host.c')]),
    ]
    results = {}
    for name, cmd in tests:
        cmd[0] = os.environ.get('CC', 'gcc' if os.name == 'nt' else cmd[0])
        exe = args.out / (name + ('.exe' if os.name == 'nt' else ''))
        subprocess.run([*cmd, '-o', str(exe)], check=True)
        run = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        results[name] = {'status': 'PASS', 'stdout': run.stdout.strip()}
        print(f'HOST TEST PASS {name}: {run.stdout.strip()}')

    report = {'result': 'PASS', 'hardware_verified': False, 'tests': results}
    (args.out / 'sched-host.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
