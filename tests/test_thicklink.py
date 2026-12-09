"""thicklink 附加回归测试：python3 -B -m unittest discover -s tests -v

自包含（仅标准库），种子配方与 scripts/lab.py 一致。
"""

from __future__ import annotations

import array
import os
import random
import socket
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import thicklink  # noqa: E402
from thicklink import wire  # noqa: E402

IMAGE = wire.IMAGE_SIZE
BASE = random.Random(9173).randbytes(IMAGE)
_rng = random.Random(9174)
_IDS = [0] + _rng.sample(range(1, wire.BLOCK_ID_MAX), wire.BLOCK_COUNT_MAX - 2) + [wire.BLOCK_ID_MAX]
BLOCKS = [(bid, _rng.randbytes(wire.BLOCK_SIZE)) for bid in _IDS]
GOOD = wire.encode_revision(BASE, BLOCKS)

_EXPECTED = bytearray(BASE)
for _bid, _data in BLOCKS:
    _EXPECTED[_bid * wire.BLOCK_SIZE : _bid * wire.BLOCK_SIZE + wire.BLOCK_SIZE] = _data
_SAMPLES = array.array("h")
_SAMPLES.frombytes(bytes(_EXPECTED))
if sys.byteorder != "little":
    _SAMPLES.byteswap()
EXPECTED_RANGE = max(_SAMPLES) - min(_SAMPLES)

SENTINEL = b"unittest-out-sentinel" * 64


def _range_of(data: bytes) -> int:
    arr = array.array("h")
    arr.frombytes(data)
    if sys.byteorder != "little":
        arr.byteswap()
    return max(arr) - min(arr)


class ThicklinkSocketTests(unittest.TestCase):
    def _pair(self):
        return socket.socketpair()

    def _run_recv(self, sock, cache, out):
        holder = {}

        def target():
            holder["value"] = thicklink.recv(sock, cache, out)

        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        return thread, holder

    def test_fixture_hits_65535(self):
        self.assertEqual(len(BASE), 8 * 1024 * 1024)
        self.assertEqual(len(BLOCKS), 64)
        self.assertEqual(_IDS[0], 0)
        self.assertEqual(_IDS[-1], 8191)
        self.assertEqual(EXPECTED_RANGE, 65535)

    def test_good_delivery_report_range_and_readback(self):
        a, b = self._pair()
        cache = bytearray(BASE)
        out = bytearray()
        thread, holder = self._run_recv(b, cache, out)
        thicklink.send(a, BASE, BLOCKS)
        report = thicklink.read_report(a)
        thread.join(10)
        self.assertFalse(thread.is_alive())
        a.close()
        b.close()
        self.assertEqual(holder["value"], EXPECTED_RANGE)
        self.assertEqual(holder["value"], 65535)
        self.assertEqual(report.status, wire.REPORT_STATUS_IMAGE)
        self.assertEqual(report.cache_state, wire.CACHE_OK)
        self.assertEqual(report.range_value, 65535)
        self.assertEqual(bytes(out), bytes(_EXPECTED))
        self.assertEqual(bytes(cache), bytes(_EXPECTED))  # 原地换图

    def test_wire_budget(self):
        total = len(GOOD) + wire.REPORT_SIZE
        self.assertLessEqual(total, 96 * 1024)
        self.assertEqual(len(GOOD), 66076)
        self.assertEqual(total, 66094)

    def test_tcp_loopback_good(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect(("127.0.0.1", port))
        conn, _ = server.accept()
        server.close()
        out = bytearray()
        thread, holder = self._run_recv(conn, bytes(BASE), out)
        thicklink.send(client, BASE, BLOCKS)
        report = thicklink.read_report(client)
        thread.join(10)
        client.close()
        conn.close()
        self.assertEqual(holder["value"], 65535)
        self.assertEqual(report.status, 1)
        self.assertEqual(bytes(out), bytes(_EXPECTED))

    def _bad_case(self, payload: bytes, *, shutdown_wr: bool = False):
        a, b = self._pair()
        out = bytearray(SENTINEL)
        thread, holder = self._run_recv(b, bytearray(BASE), out)
        a.sendall(payload)
        if shutdown_wr:
            a.shutdown(socket.SHUT_WR)
        thread.join(10)
        a.close()
        b.close()
        self.assertFalse(thread.is_alive())
        self.assertIsNone(holder["value"])
        self.assertEqual(bytes(out), SENTINEL)

    def test_bad_magic(self):
        self._bad_case(b"XXXX" + GOOD[4:])

    def test_bad_record_length(self):
        buf = bytearray(GOOD)
        wire.RECORD_HEAD_STRUCT.pack_into(buf, wire.HEADER_SIZE, 0, 1023)
        self._bad_case(bytes(buf))

    def test_block_id_out_of_range(self):
        buf = bytearray(GOOD)
        wire.RECORD_HEAD_STRUCT.pack_into(buf, wire.HEADER_SIZE, 8192, 1024)
        self._bad_case(bytes(buf))

    def test_truncated(self):
        self._bad_case(GOOD[: wire.HEADER_SIZE + 100], shutdown_wr=True)

    def test_bad_checksum(self):
        buf = bytearray(GOOD)
        pos = wire.HEADER_SIZE + wire.RECORD_HEAD_SIZE
        buf[pos] ^= 0xFF
        self._bad_case(bytes(buf))

    def test_bad_then_good_same_process(self):
        # 先一件坏件
        self._bad_case(b"NOPE" + GOOD[4:])
        # 同一进程、新套接字、同一 out 缓冲：好件照收并替换
        a, b = self._pair()
        out = bytearray(SENTINEL)
        thread, holder = self._run_recv(b, bytearray(BASE), out)
        thicklink.send(a, BASE, BLOCKS)
        thicklink.read_report(a)
        thread.join(10)
        a.close()
        b.close()
        self.assertEqual(holder["value"], 65535)
        self.assertEqual(bytes(out), bytes(_EXPECTED))

    def test_cache_content_mismatch_still_delivers(self):
        zero = b"\x00" * IMAGE
        a, b = self._pair()
        out = bytearray()
        thread, holder = self._run_recv(b, zero, out)
        thicklink.send(a, BASE, BLOCKS)
        report = thicklink.read_report(a)
        thread.join(10)
        a.close()
        b.close()
        expected_zero = bytearray(zero)
        for bid, data in BLOCKS:
            expected_zero[bid * 1024 : bid * 1024 + 1024] = data
        self.assertEqual(holder["value"], _range_of(bytes(expected_zero)))
        self.assertEqual(report.cache_state, wire.CACHE_CONTENT_MISMATCH)
        self.assertEqual(bytes(out), bytes(expected_zero))

    def test_missing_cache_returns_none_and_keeps_out(self):
        a, b = self._pair()
        out = bytearray(SENTINEL)
        thread, holder = self._run_recv(b, "/nonexistent/thicklink-cache.bin", out)
        a.sendall(GOOD)
        thread.join(10)
        a.close()
        b.close()
        self.assertIsNone(holder["value"])
        self.assertEqual(bytes(out), SENTINEL)

    def test_file_object_cache_and_out(self):
        import io

        a, b = self._pair()
        cache_fp = io.BytesIO(BASE)
        out_fp = io.BytesIO()
        thread, holder = self._run_recv(b, cache_fp, out_fp)
        thicklink.send(a, BASE, BLOCKS)
        report = thicklink.read_report(a)
        thread.join(10)
        a.close()
        b.close()
        self.assertEqual(holder["value"], 65535)
        self.assertEqual(report.status, 1)
        self.assertEqual(out_fp.getvalue(), bytes(_EXPECTED))


if __name__ == "__main__":
    unittest.main(verbosity=2)
