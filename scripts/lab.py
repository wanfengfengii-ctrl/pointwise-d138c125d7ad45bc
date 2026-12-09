"""verify.py 与 demo.py 共用的备料、独立预言、造件与套接字实验工具。

仅使用 Python 标准库。所有随机性严格按题目种子：

* 底图：``Random(9173).randbytes(8 MiB)``
* 64 个替换块：``Random(9174)``，编号含首块 0 与末块 8191。

本模块不依赖 thicklink 的内部实现来计算期望值——极差用独立的
``array('h')`` 路径复核，字节比对直接构造期望修订图。
"""

from __future__ import annotations

import array
import hashlib
import os
import random
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_DIR = Path(__file__).resolve().parent
for _p in (str(ROOT), str(SCRIPT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import thicklink  # noqa: E402
from thicklink import wire  # noqa: E402

BASE_SEED = 9173
BLOCK_SEED = 9174
WORK_ROOT = ROOT / ".pointwise-work"


# ---------------------------------------------------------------------------
# 确定性备料
# ---------------------------------------------------------------------------

def make_base() -> bytes:
    """题目指定的 8 MiB 小端 i16 底图。"""
    return random.Random(BASE_SEED).randbytes(wire.IMAGE_SIZE)


def make_blocks() -> List[Tuple[int, bytes]]:
    """种子 9174 造 64 个替换块，含首块 0 与末块 8191。

    抽取方式固定且可复现：先从 1..8190 抽 62 个中间块号，
    再在同一 Random 流上依次生成 64 个 1 KiB 块载荷。
    """
    rng = random.Random(BLOCK_SEED)
    middle = rng.sample(range(1, wire.BLOCK_ID_MAX), wire.BLOCK_COUNT_MAX - 2)
    ids = [0] + list(middle) + [wire.BLOCK_ID_MAX]
    return [(block_id, rng.randbytes(wire.BLOCK_SIZE)) for block_id in ids]


def expected_revised(base: bytes, blocks: List[Tuple[int, bytes]]) -> Tuple[bytearray, int]:
    """独立构造期望修订图并计算小端 i16 全图极差。"""
    image = bytearray(base)
    for block_id, payload in blocks:
        off = block_id * wire.BLOCK_SIZE
        image[off : off + wire.BLOCK_SIZE] = payload
    return image, range_i16_independent(image)


def range_i16_independent(image: bytes | bytearray) -> int:
    """用 array 独立计算小端有符号 i16 的 max-min。"""
    samples = array.array("h")
    samples.frombytes(bytes(image))
    if sys.byteorder != "little":
        samples.byteswap()
    return int(max(samples)) - int(min(samples))


def sha256(data: bytes | bytearray) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def sha256_file(path: str | os.PathLike[str]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def work_dir(name: str) -> Path:
    path = WORK_ROOT / name
    path.mkdir(parents=True, exist_ok=True)
    return path


# ---------------------------------------------------------------------------
# 计数套接字包装与套接字对
# ---------------------------------------------------------------------------

class CountedSocket:
    """透明计数包装：统计本端实际收发字节，其余属性委托给真实套接字。"""

    def __init__(self, sock: socket.socket) -> None:
        object.__setattr__(self, "_sock", sock)
        object.__setattr__(self, "tx", 0)
        object.__setattr__(self, "rx", 0)

    def sendall(self, data: bytes) -> None:
        self._tx_add(len(data))
        self._sock.sendall(data)

    def send(self, data: bytes) -> int:
        sent = self._sock.send(data)
        self._tx_add(sent)
        return sent

    def recv(self, size: int) -> bytes:
        chunk = self._sock.recv(size)
        if chunk:
            self._rx_add(len(chunk))
        return chunk

    def shutdown(self, how: int) -> None:
        self._sock.shutdown(how)

    def close(self) -> None:
        self._sock.close()

    def _tx_add(self, n: int) -> None:
        object.__setattr__(self, "tx", self.tx + n)

    def _rx_add(self, n: int) -> None:
        object.__setattr__(self, "rx", self.rx + n)

    @property
    def tx_bytes(self) -> int:
        return self.tx

    @property
    def rx_bytes(self) -> int:
        return self.rx

    def __getattr__(self, item: str) -> Any:
        return getattr(object.__getattribute__(self, "_sock"), item)


def socket_pair(counted: bool = False) -> Tuple[Any, Any]:
    a, b = socket.socketpair()
    if counted:
        return CountedSocket(a), CountedSocket(b)
    return a, b


def tcp_pair() -> Tuple[socket.socket, socket.socket]:
    """一对真实 IPv4 回环阻塞 TCP 套接字。"""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", server.getsockname()[1]))
    conn, _addr = server.accept()
    server.close()
    return client, conn


# ---------------------------------------------------------------------------
# recv 线程作业
# ---------------------------------------------------------------------------

class RecvJob:
    """在后台线程运行 thicklink.recv，收集返回值/异常。"""

    def __init__(self, sock: Any, cache: Any, out: Any) -> None:
        self.sock = sock
        self.cache = cache
        self.out = out
        self.result: Any = "PENDING"
        self.error: Optional[BaseException] = None
        self.thread = threading.Thread(target=self._run, name="thicklink-recv", daemon=True)

    def _run(self) -> None:
        try:
            self.result = thicklink.recv(self.sock, self.cache, self.out)
        except BaseException as exc:  # recv 自身已兜底；这里再保一层便于诊断
            self.error = exc
            self.result = None

    def start(self) -> "RecvJob":
        self.thread.start()
        return self

    def join(self, timeout: float = 20.0) -> "RecvJob":
        self.thread.join(timeout)
        if self.thread.is_alive():
            raise TimeoutError("recv 线程未在超时内结束（可能在等待截断数据）")
        return self


def run_good_delivery(
    base: bytes,
    blocks: List[Tuple[int, bytes]],
    cache: Any,
    out: Any,
    *,
    counted: bool = True,
    family: str = "pair",
    read_report: bool = True,
) -> Dict[str, Any]:
    """开一条全新双向套接字跑完整好件：send -> recv -> 有图回报。

    返回 recv 结果、回报、计数包装与字节统计。
    """
    if family == "tcp":
        raw_a, raw_b = tcp_pair()
        a: Any = CountedSocket(raw_a) if counted else raw_a
        b: Any = CountedSocket(raw_b) if counted else raw_b
    else:
        a, b = socket_pair(counted=counted)

    job = RecvJob(b, cache, out).start()
    thicklink.send(a, base, blocks)
    report = thicklink.read_report(a) if read_report else None
    job.join()

    stats: Dict[str, int] = {}
    if counted:
        stats = {
            "sender_tx": a.tx_bytes,      # S->R 修订消息实传
            "sender_rx": a.rx_bytes,      # R->S 回报实传
            "receiver_tx": b.tx_bytes,    # 与 sender_rx 同一回报
            "receiver_rx": b.rx_bytes,     # 与 sender_tx 同一消息
            "bidirectional_total": a.tx_bytes + b.tx_bytes,
        }
    return {"range": job.result, "report": report, "a": a, "b": b, "job": job, "stats": stats}


# ---------------------------------------------------------------------------
# 独立造件：按 PROTOCOL.md 字节表手工构造各类件
# ---------------------------------------------------------------------------

def craft_good(base: bytes, blocks: List[Tuple[int, bytes]]) -> bytes:
    return wire.encode_revision(base, blocks)


def craft_bad_magic(good: bytes) -> bytes:
    return b"XXXX" + good[4:]


def craft_bad_record_length(good: bytes) -> bytes:
    buf = bytearray(good)
    # 头 24 字节后第一条记录：block_id(u16) 在 24，block_len(u16) 在 26。
    head_struct = wire.RECORD_HEAD_STRUCT
    block_id, _length = head_struct.unpack_from(buf, wire.HEADER_SIZE)
    head_struct.pack_into(buf, wire.HEADER_SIZE, block_id, wire.BLOCK_SIZE - 1)
    return bytes(buf)


def craft_block_id_out_of_range(good: bytes, bad_id: int = wire.BLOCK_ID_MAX + 1) -> bytes:
    buf = bytearray(good)
    wire.RECORD_HEAD_STRUCT.pack_into(buf, wire.HEADER_SIZE, bad_id, wire.BLOCK_SIZE)
    return bytes(buf)


def craft_truncated(good: bytes, cut: int = 37) -> bytes:
    return good[: max(wire.HEADER_SIZE + wire.RECORD_HEAD_SIZE + 11, len(good) - cut)]


def craft_bad_checksum(good: bytes) -> bytes:
    buf = bytearray(good)
    # 翻转第一条记录载荷的第一个字节（记录头 4 + 头 24 之后）。
    pos = wire.HEADER_SIZE + wire.RECORD_HEAD_SIZE
    buf[pos] ^= 0xFF
    return bytes(buf)


def craft_bad_message_crc(good: bytes) -> bytes:
    buf = bytearray(good)
    buf[-1] ^= 0xFF  # 翻转尾 CRC 的最后一个字节
    return bytes(buf)


# ---------------------------------------------------------------------------
# 坏件套接字执行：发完即关写端/关套接字，确保截断类能见到 EOF
# ---------------------------------------------------------------------------

def run_raw_item(
    payload: bytes,
    cache: Any,
    out: Any,
    *,
    shutdown_wr: bool = False,
    linger_close: bool = True,
) -> Tuple[Any, Optional[BaseException]]:
    """在全新 socketpair 上发送一段原始字节并运行 recv，返回 (recv 返回值, 线程异常)。"""
    a, b = socket.socketpair()
    job = RecvJob(b, cache, out).start()
    try:
        if payload:
            a.sendall(payload)
        if shutdown_wr:
            a.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    job.join()
    if linger_close:
        try:
            a.close()
        except OSError:
            pass
        try:
            b.close()
        except OSError:
            pass
    return job.result, job.error


def timed(fn: Callable[[], Any]) -> Tuple[Any, float]:
    start = time.perf_counter()
    value = fn()
    return value, time.perf_counter() - start
