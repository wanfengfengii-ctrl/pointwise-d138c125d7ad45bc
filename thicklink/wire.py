"""thicklink 线格式 v1（公开、可独立造件）。

所有多字节整数均为小端（little-endian）。校验和统一使用
``zlib.crc32``（IEEE 802.3 CRC-32），返回无符号 32 位值。

一次交件 = 一条全新的阻塞双向套接字上的一条修订消息：

* 发送方 -> 接收方：``THLK`` 修订消息（见 :data:`HEADER_STRUCT` 等）。
* 接收方验收成功后 -> 发送方：恰好一帧 ``THLR`` 有图回报（:data:`REPORT_STRUCT`）。

接收方在任何线格式错误时返回 ``None``，且不得改动 ``out``。
"""

from __future__ import annotations

import struct
import zlib
from typing import Any, Dict, List, Tuple

# ---------------------------------------------------------------------------
# 常量（与 PROTOCOL.md 完全一致；独立造件以 PROTOCOL.md 的字节表为准）
# ---------------------------------------------------------------------------

MAGIC_REVISION = b"THLK"   # 修订消息魔数 4 字节
MAGIC_REPORT = b"THLR"     # 有图回报魔数 4 字节
PROTOCOL_VERSION = 1

BLOCK_SIZE = 1024                       # 每块 1 KiB
BLOCK_COUNT_MAX = 64                    # 每件至多 64 个块
BLOCK_ID_MAX = 8191                     # 块号 0..8191
IMAGE_SIZE = 8 * 1024 * 1024            # 底图 8 MiB
BLOCKS_PER_IMAGE = IMAGE_SIZE // BLOCK_SIZE  # 8192 块

#: 修订头：magic(4s) version(B) flags(B) count(H) base_len(I)
#:          base_crc(I) rev_crc(I) header_crc(I) = 24 字节
HEADER_STRUCT = struct.Struct("<4sBBHIIII")
HEADER_SIZE = HEADER_STRUCT.size                 # 24
HEADER_CRC_COVER = 20                           # header_crc 覆盖前 20 字节

#: 块记录头：block_id(H) block_len(H) = 4 字节；随后 1024 字节数据；
#: 再随后 record_crc(I) = crc32(记录头 4 字节 + 块数据)。
RECORD_HEAD_STRUCT = struct.Struct("<HH")
RECORD_HEAD_SIZE = RECORD_HEAD_STRUCT.size      # 4
RECORD_CRC_SIZE = 4

#: 消息尾：message_crc(I) = crc32(头 + 全部块记录)，4 字节。
TRAILER_STRUCT = struct.Struct("<I")
TRAILER_SIZE = TRAILER_STRUCT.size              # 4

#: 有图回报：magic(4s) version(B) status(B) cache_state(B) flags(B)
#:          range(H) base_crc(I) report_crc(I) = 18 字节。
REPORT_STRUCT = struct.Struct("<4sBBBBHII")
REPORT_SIZE = REPORT_STRUCT.size                # 18
REPORT_CRC_COVER = 14                          # report_crc 覆盖前 14 字节

#: 回报 status 取值。
REPORT_STATUS_IMAGE = 1   # 有图（验收通过，out 已换成修订图原字节）

#: 回报 cache_state 取值。
CACHE_OK = 0                 # 缓存底图与 base_crc 相符
CACHE_CONTENT_MISMATCH = 1  # 缓存同为 8 MiB 但内容/指纹不符，仍贴齐原修订
CACHE_MISSING = 2           # 缓存缺失或长度不符（此时 recv 不发回报、返回 None）

#: recv 内部可区分的拒绝原因（仅用于诊断/测试；对外一律 None）。
REASON_BAD_MAGIC = "bad-magic"
REASON_BAD_VERSION = "bad-version"
REASON_BAD_HEADER_CRC = "bad-header-crc"
REASON_BAD_COUNT = "bad-count"
REASON_BAD_BASE_LENGTH = "bad-base-length"
REASON_BAD_RECORD_LENGTH = "bad-record-length"
REASON_BLOCK_ID_RANGE = "block-id-out-of-range"
REASON_TRUNCATED = "truncated"
REASON_BAD_RECORD_CRC = "bad-record-crc"
REASON_BAD_MESSAGE_CRC = "bad-message-crc"
REASON_DUPLICATE_BLOCK = "duplicate-block"


class WireError(Exception):
    """线格式/校验失败。``reason`` 取本模块 ``REASON_*`` 常量。"""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


class RevisionMessage:
    """一条已完整校验的修订消息。"""

    __slots__ = (
        "version",
        "flags",
        "count",
        "base_len",
        "base_crc",
        "rev_crc",
        "blocks",
    )

    def __init__(
        self,
        version: int,
        flags: int,
        count: int,
        base_len: int,
        base_crc: int,
        rev_crc: int,
        blocks: Dict[int, bytes],
    ) -> None:
        self.version = version
        self.flags = flags
        self.count = count
        self.base_len = base_len
        self.base_crc = base_crc
        self.rev_crc = rev_crc
        self.blocks = blocks


class Report:
    """接收方回发的有图回报。"""

    __slots__ = ("status", "cache_state", "range_value", "base_crc")

    def __init__(self, status: int, cache_state: int, range_value: int, base_crc: int) -> None:
        self.status = status
        self.cache_state = cache_state
        self.range_value = range_value
        self.base_crc = base_crc

    def __repr__(self) -> str:  # pragma: no cover - 调试辅助
        return (
            f"Report(status={self.status}, cache_state={self.cache_state}, "
            f"range={self.range_value}, base_crc=0x{self.base_crc:08x})"
        )


def crc32(data: Any, initial: int = 0) -> int:
    """返回无符号 CRC-32。"""
    return zlib.crc32(data, initial) & 0xFFFFFFFF


def _recv_exactly(reader: Any, size: int) -> bytes:
    """从具备 ``recv(n)`` 的对象读满 ``size`` 字节；EOF/截断抛 WireError。"""
    chunks: List[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = reader.recv(remaining)
        if not chunk:
            raise WireError(REASON_TRUNCATED, f"need {size} bytes, got EOF")
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise WireError(REASON_TRUNCATED, "reader returned non-bytes")
        chunks.append(bytes(chunk))
        remaining -= len(chunk)
    return b"".join(chunks)


class BufferReader:
    """把一段完整字节包装成带 ``recv`` 的读取器，供独立解析/测试复用同一解析器。"""

    def __init__(self, data: bytes) -> None:
        self._data = bytes(data)
        self._pos = 0

    def recv(self, size: int) -> bytes:
        if self._pos >= len(self._data):
            return b""
        chunk = self._data[self._pos : self._pos + size]
        self._pos += len(chunk)
        return chunk


def read_revision(reader: Any) -> RevisionMessage:
    """从套接字/类套接字读取并完整校验一条 ``THLK`` 修订消息。

    任何魔数、长度、块号、截断或校验问题都抛 :class:`WireError`。
    """
    header = _recv_exactly(reader, HEADER_SIZE)
    (
        magic,
        version,
        flags,
        count,
        base_len,
        base_crc,
        rev_crc,
        header_crc,
    ) = HEADER_STRUCT.unpack(header)

    if magic != MAGIC_REVISION:
        raise WireError(
            REASON_BAD_MAGIC,
            f"expected {MAGIC_REVISION!r}, got {magic!r}",
        )
    if version != PROTOCOL_VERSION:
        raise WireError(REASON_BAD_VERSION, f"unsupported version {version}")
    if crc32(header[:HEADER_CRC_COVER]) != header_crc:
        raise WireError(REASON_BAD_HEADER_CRC, "header crc mismatch")
    if count > BLOCK_COUNT_MAX:
        raise WireError(REASON_BAD_COUNT, f"count {count} > {BLOCK_COUNT_MAX}")
    if base_len != IMAGE_SIZE:
        raise WireError(REASON_BAD_BASE_LENGTH, f"base_len {base_len} != {IMAGE_SIZE}")

    blocks: Dict[int, bytes] = {}
    message_crc = crc32(header)

    for _ in range(count):
        head = _recv_exactly(reader, RECORD_HEAD_SIZE)
        block_id, block_len = RECORD_HEAD_STRUCT.unpack(head)
        message_crc = crc32(head, message_crc)

        if block_len != BLOCK_SIZE:
            raise WireError(
                REASON_BAD_RECORD_LENGTH,
                f"block {block_id} length {block_len} != {BLOCK_SIZE}",
            )
        if block_id > BLOCK_ID_MAX:
            raise WireError(
                REASON_BLOCK_ID_RANGE,
                f"block id {block_id} > {BLOCK_ID_MAX}",
            )

        data = _recv_exactly(reader, block_len)
        message_crc = crc32(data, message_crc)

        record_crc_bytes = _recv_exactly(reader, RECORD_CRC_SIZE)
        (record_crc,) = TRAILER_STRUCT.unpack(record_crc_bytes)
        message_crc = crc32(record_crc_bytes, message_crc)

        if crc32(head + data) != record_crc:
            raise WireError(
                REASON_BAD_RECORD_CRC,
                f"block {block_id} record crc mismatch",
            )
        if block_id in blocks:
            raise WireError(REASON_DUPLICATE_BLOCK, f"block {block_id} repeated")
        blocks[block_id] = data

    trailer_bytes = _recv_exactly(reader, TRAILER_SIZE)
    (message_crc_field,) = TRAILER_STRUCT.unpack(trailer_bytes)
    if message_crc_field != message_crc:
        raise WireError(REASON_BAD_MESSAGE_CRC, "trailer message crc mismatch")

    return RevisionMessage(
        version=version,
        flags=flags,
        count=count,
        base_len=base_len,
        base_crc=base_crc,
        rev_crc=rev_crc,
        blocks=blocks,
    )


def parse_bytes(data: bytes) -> RevisionMessage:
    """解析一条完整消息字节（独立造件/测试用），失败抛 :class:`WireError`。"""
    return read_revision(BufferReader(data))


def _validate_blocks(blocks: Any) -> List[Tuple[int, bytes]]:
    """只遍历 ``blocks`` 一次，做结构校验并固化为 ``(id, bytes)`` 列表。"""
    prepared: List[Tuple[int, bytes]] = []
    seen = set()
    for item in blocks:  # 唯一一次遍历
        try:
            block_id, payload = item
        except (TypeError, ValueError) as exc:
            raise ValueError("blocks 的每个元素必须是 (块号, bytes)") from exc
        block_id = int(block_id)
        if not 0 <= block_id <= BLOCK_ID_MAX:
            raise ValueError(f"块号越界: {block_id}")
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise ValueError(f"块 {block_id} 的数据必须是 bytes-like")
        if len(payload) != BLOCK_SIZE:
            raise ValueError(f"块 {block_id} 长度必须为 {BLOCK_SIZE}，实际 {len(payload)}")
        if block_id in seen:
            raise ValueError(f"块号重复: {block_id}")
        seen.add(block_id)
        prepared.append((block_id, bytes(payload)))
    if len(prepared) > BLOCK_COUNT_MAX:
        raise ValueError(f"块数至多 {BLOCK_COUNT_MAX}，实际 {len(prepared)}")
    return prepared


def prepare_revision(base: Any, blocks: Any) -> Tuple[bytes, List[bytes], bytes, int, int]:
    """把底图与块准备成可直接发送的线片段。

    返回 ``(header, records, trailer, base_crc, rev_crc)``。
    ``blocks`` 在此被遍历且仅遍历一次；底图按 1 KiB 分块流式扫描，
    不复制整幅 8 MiB 底图。
    """
    base_view = memoryview(base)
    if len(base_view) != IMAGE_SIZE:
        raise ValueError(f"base 必须为 {IMAGE_SIZE} 字节（8 MiB），实际 {len(base_view)}")

    prepared = _validate_blocks(blocks)
    patch: Dict[int, bytes] = dict(prepared)
    count = len(prepared)

    base_crc = 0
    rev_crc = 0
    for index in range(BLOCKS_PER_IMAGE):
        chunk = base_view[index * BLOCK_SIZE : (index + 1) * BLOCK_SIZE]
        base_crc = crc32(chunk, base_crc)
        replacement = patch.get(index)
        rev_crc = crc32(chunk if replacement is None else replacement, rev_crc)

    header_prefix = HEADER_STRUCT.pack(
        MAGIC_REVISION,
        PROTOCOL_VERSION,
        0,
        count,
        IMAGE_SIZE,
        base_crc,
        rev_crc,
        0,  # 占位，随后填 header_crc
    )[:HEADER_CRC_COVER]
    header_crc = crc32(header_prefix)
    header = HEADER_STRUCT.pack(
        MAGIC_REVISION,
        PROTOCOL_VERSION,
        0,
        count,
        IMAGE_SIZE,
        base_crc,
        rev_crc,
        header_crc,
    )

    records: List[bytes] = []
    message_crc = crc32(header)
    for block_id, payload in sorted(prepared, key=lambda pair: pair[0]):
        head = RECORD_HEAD_STRUCT.pack(block_id, BLOCK_SIZE)
        record_crc = crc32(head + payload)
        record = head + payload + TRAILER_STRUCT.pack(record_crc)
        records.append(record)
        message_crc = crc32(record, message_crc)

    trailer = TRAILER_STRUCT.pack(message_crc)
    return header, records, trailer, base_crc, rev_crc


def encode_revision(base: Any, blocks: Any) -> bytes:
    """把一条修订编码为完整消息字节（参考编码器，供独立造件/测试）。"""
    header, records, trailer, _, _ = prepare_revision(base, blocks)
    return header + b"".join(records) + trailer


def pack_report(status: int, cache_state: int, range_value: int, base_crc: int) -> bytes:
    """构造 18 字节有图回报帧。"""
    prefix = REPORT_STRUCT.pack(
        MAGIC_REPORT,
        PROTOCOL_VERSION,
        status,
        cache_state,
        0,
        int(range_value) & 0xFFFF,
        base_crc & 0xFFFFFFFF,
        0,
    )[:REPORT_CRC_COVER]
    report_crc = crc32(prefix)
    return REPORT_STRUCT.pack(
        MAGIC_REPORT,
        PROTOCOL_VERSION,
        status,
        cache_state,
        0,
        int(range_value) & 0xFFFF,
        base_crc & 0xFFFFFFFF,
        report_crc,
    )


def read_report(reader: Any) -> Report:
    """读取并校验一帧 ``THLR`` 有图回报；失败抛 :class:`WireError`。"""
    frame = _recv_exactly(reader, REPORT_SIZE)
    (
        magic,
        version,
        status,
        cache_state,
        flags,
        range_value,
        base_crc,
        report_crc,
    ) = REPORT_STRUCT.unpack(frame)
    if magic != MAGIC_REPORT:
        raise WireError(REASON_BAD_MAGIC, f"report magic {magic!r}")
    if version != PROTOCOL_VERSION:
        raise WireError(REASON_BAD_VERSION, f"unsupported report version {version}")
    if crc32(frame[:REPORT_CRC_COVER]) != report_crc:
        raise WireError(REASON_BAD_HEADER_CRC, "report crc mismatch")
    return Report(status=status, cache_state=cache_state, range_value=range_value, base_crc=base_crc)
