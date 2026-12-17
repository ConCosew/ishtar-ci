#!/usr/bin/env python3
"""Prepare the two independent OS volumes while XNU generates compile records."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path.cwd() / 'scripts'))
from unixnu import cli, ipsw, kernel


def volume(ctx, name):
    # A ZipFile owns a mutable seek position. Give each worker its own connection.
    start = time.monotonic()
    source = ipsw.Ipsw(ctx)
    try:
        image = source.disk_image(name)
        print(f'{name} ready: {image.name} in {time.monotonic()-start:.1f}s', flush=True)
    finally:
        source.zip.close()
        source.stream.close()


def main():
    ctx = cli.Context(cli.parser().parse_args(['build', 'kernel', '-D', '../device']))
    ctx.refuse_example()
    ctx.need_config()
    with ThreadPoolExecutor(max_workers=2) as pool:
        images = [pool.submit(volume, ctx, name) for name in ('OS', 'Cryptex1,SystemOS')]
        modules = cli.prepare(ctx, ['kernel'])
        kernel.prepare_compile_records(ctx, modules)
        for image in images:
            image.result()


if __name__ == '__main__':
    main()
