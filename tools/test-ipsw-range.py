#!/usr/bin/env python3
"""Test ZIP member range prefetch with truncated, reordered, and invalid HTTP ranges."""
import hashlib
import io
import random
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import argparse
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--unixnu', type=Path, required=True)
p.add_argument('--out', type=Path, required=True)
a = p.parse_args()
a.out.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str((a.unixnu / 'scripts').resolve()))
from unixnu import ipsw

block = 16384
raw = random.Random(14).randbytes(block * 29 + 115)
archive = io.BytesIO()
with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('test.img', raw)
    z.writestr('later', raw[:block * 7])
body = archive.getvalue()
lock = threading.Lock()
peak = active = 0
calls = []

class Server(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()

    def do_GET(self):
        global peak, active
        start, end = map(int, self.headers['Range'].split('=')[1].split('-'))
        with lock:
            active += 1
            peak = max(peak, active)
            calls.append(start)
            truncated = start == block * 5 and calls.count(start) == 1
        time.sleep(.024 if (start // block) % 4 == 0 else .009)
        chunk = body[start:end + 1]
        if truncated:
            chunk = chunk[:-5]
        self.send_response(206)
        self.send_header('Content-Length', str(len(chunk)))
        response_start = start + block if self.path == '/wrong' and end > 0 else start
        self.send_header('Content-Range', f'bytes {response_start}-{end}/{len(body)}')
        self.end_headers()
        try:
            self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            with lock:
                active -= 1

with ThreadingHTTPServer(('127.0.0.1', 0), Server) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f'http://127.0.0.1:{server.server_port}'
    stream = ipsw.RangeFile(url + '/ok', block=block, retries=2)
    image = object.__new__(ipsw.Ipsw)
    image.stream, image.remote, image.cache = stream, True, a.out
    image.zip = zipfile.ZipFile(stream)
    image.member = lambda component: 'test.img'
    image.config = {'sha256': {'test.img': hashlib.sha256(raw).hexdigest()}}
    calls.clear()
    with patch.object(ipsw, 'CHUNK', block):
        extracted = image.extract('OS')
        assert extracted.read_bytes() == raw and 2 <= peak <= 4
        assert calls.count(block * 5) == 2 and max(calls) == block * 29, (calls.count(block * 5), max(calls), sorted(set(calls)))
        assert len(stream.cache) <= 4 and not stream.pending and stream.pool is None
        assert image.zip.read('later') == raw[:block * 7]
        before = len(calls)
        image.extract('OS')
        assert len(calls) == before
        print('PASS shuffled ZIP blocks, short-read retry, exact range/CRC/SHA, later seek, cache. Peak:', peak)
    image.zip.close()
    stream.close()

    bad = ipsw.RangeFile(url + '/wrong', block=block, retries=1)
    try:
        with bad.sequential(block * 8):
            try:
                bad.read(block)
            except OSError as error:
                assert 'unexpected IPSW range' in str(error)
            else:
                raise AssertionError('mismatched Content-Range accepted')
        assert bad.pool is None and not bad.pending
    finally:
        bad.close()
    server.shutdown()
print('PASS mismatched Content-Range rejection and worker cleanup')
