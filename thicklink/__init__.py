"""thicklink —— 测厚复核修订的补丁收发库。

公开接口（签名与题目一致，参数名不可改）::

    send(sock, base, blocks) -> None
    recv(sock, cache, out)   -> int | None
    read_report(sock)        -> thicklink.wire.Report

约定：

* 每件交件使用一条**全新的阻塞双向套接字**；库本身不创建套接字，
  只在调用方传入的 ``sock`` 上收发。一条套接字只承载一条修订。
* ``base`` 为 8 MiB 小端 i16 底图（bytes-like）；``blocks`` 是至多 64 个
  互异 ``(块号, bytes)``，块号 0..8191，每块 1024 字节；可迭代一次。
* ``cache`` 是收方底图缓存：文件路径（str/os.PathLike）或
  bytearray/memoryview/bytes。``out`` 是修订图落点：文件路径或
  可写 bytearray/memoryview。
* ``recv`` 仅在完整验收后把 ``out`` 换成修订图原字节，返回全图极差
  （小端 i16 的 max-min；极值恰为 -32768/32767 时自然得到 65535）。
  坏魔数、非法长度、块号越界、截断、校验失败等一律返回 ``None``，
  并保留原 ``out``；库无进程级状态，同一进程随后的新好件照常接收。
"""

from __future__ import annotations

import os
import sys
import tempfile
from typing import Any, Optional, Tuple

from . import wire
from .wire import (
    BLOCK_SIZE,
    CACHE_CONTENT_MISMATCH,
    CACHE_OK,
    IMAGE_SIZE,
    REPORT_STATUS_IMAGE,
    WireError,
    crc32,
    encode_revision,
    pack_report,
    prepare_revision,
    read_revision,
    read_report,
)

__all__ = [
    "send",
    "recv",
    "read_report",
    "wire",
    "encode_revision",
    "WireError",
    "__version__",
]

__version__ = "1.0.0"

# 收方允许额外暂存的一幅 8 MiB 图；这里只做极差计算，尽量零拷贝。
_I16_VIEW_CAST = "h" if sys.byteorder == "little" else None


def _sendall(sock: Any, data: bytes) -> None:
    """在真实套接字或带 sendall/send 的计数包装器上全量发送。"""
    sendall = getattr(sock, "sendall", None)
    if callable(sendall):
        sendall(data)
        return
    view = memoryview(data)
    while view:
        sent = sock.send(view)
        if not sent:
            raise OSError("socket send returned 0")
        view = view[sent:]


def _image_range_i16(image: bytearray) -> int:
    """计算 8 MiB 图像按小端有符号 i16 样值的全图极差。

    小端机器上用 memoryview 零拷贝视图；大端机器回退到 struct 解析，
    保证字节序语义正确。
    """
    if _I16_VIEW_CAST is not None:
        samples = memoryview(image).cast(_I16_VIEW_CAST)
        return int(max(samples)) - int(min(samples))
    import struct

    minimum = 32767
    maximum = -32768
    for (value,) in struct.iter_unpack("<h", bytes(image)):
        if value < minimum:
            minimum = value
        if value > maximum:
            maximum = value
    return maximum - minimum


def _resolve_cache(cache: Any, base_len: int, base_crc: int) -> Tuple[Optional[bytearray], int]:
    """把 ``cache`` 解析为可原地贴块的 8 MiB 工作图像。

    返回 ``(image, cache_state)``。缓存缺失/长度不符时 ``image`` 为 ``None``。
    路径缓存读入一幅新的 8 MiB bytearray（收方允许的那一幅暂存图）；
    bytearray/memoryview 缓存直接在其上原地换图；bytes 缓存复制为可变工作图。
    """
    if cache is None:
        return None, wire.CACHE_MISSING

    if isinstance(cache, (str, os.PathLike)):
        path = os.fspath(cache)
        if not os.path.exists(path):
            return None, wire.CACHE_MISSING
        image = bytearray(base_len)  # 收方允许暂存的那一幅 8 MiB 图
        with open(path, "rb") as handle:
            view = memoryview(image)
            read_total = 0
            while read_total < base_len:
                chunk = handle.readinto(view[read_total:])
                if not chunk:
                    break
                read_total += chunk
        if read_total != base_len:
            return None, wire.CACHE_MISSING
        state = CACHE_OK if crc32(image) == base_crc else CACHE_CONTENT_MISMATCH
        return image, state

    if isinstance(cache, bytearray):
        image = cache
    elif isinstance(cache, memoryview):
        if cache.format != "B" or not cache.contiguous or cache.readonly:
            # 只读或非常规视图：复制成可变 bytearray 工作图。
            image = bytearray(cache)
        else:
            image = cache  # type: ignore[assignment]
    elif isinstance(cache, (bytes,)):
        image = bytearray(cache)
    elif hasattr(cache, "read") and callable(cache.read):
        # 二进制文件对象（含 BytesIO）：读满 base_len 后作为工作图。
        data = cache.read(base_len)
        if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) != base_len:
            return None, wire.CACHE_MISSING
        image = bytearray(data)
    else:
        raise TypeError("cache 必须是文件路径、bytes-like 缓冲或二进制文件对象")

    if len(image) != base_len:
        return None, wire.CACHE_MISSING
    state = CACHE_OK if crc32(image) == base_crc else CACHE_CONTENT_MISMATCH
    return image, state


def _commit_out(out: Any, image: bytearray) -> None:
    """验收通过后才把修订图原字节交给 ``out``；失败路径不会调用本函数。

    * 路径：同目录临时文件写全 + flush + fsync，再 ``os.replace`` 原子换名，
      保证原 ``out`` 在成功前保持原样、换名后即为修订图原字节。
    * 可写 bytearray/memoryview：原地整体替换内容（不重新绑定调用方变量）。
    """
    if isinstance(out, (str, os.PathLike)):
        path = os.fspath(out)
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        # 同目录唯一临时文件，保证 os.replace 前后 out 路径的原子性与并发安全。
        fd, tmp_path = tempfile.mkstemp(
            dir=parent, prefix=f".{os.path.basename(path)}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(image)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return

    if isinstance(out, bytearray):
        out[:] = image
        return

    if isinstance(out, memoryview):
        if out.readonly or out.format != "B" or not out.contiguous:
            raise TypeError("out memoryview 必须是可写、连续、格式 B")
        out[:] = image
        return

    write = getattr(out, "write", None)
    if callable(write):
        # 二进制文件对象（含 BytesIO / 已打开的 'wb'/'r+b' 文件）：
        # 回到起点写入完整修订图并截断尾部，保证内容恰为修订图原字节。
        try:
            out.seek(0)
        except (OSError, AttributeError, ValueError):
            pass
        write(image)
        try:
            out.truncate()
        except (OSError, AttributeError, ValueError):
            pass
        flush = getattr(out, "flush", None)
        if callable(flush):
            try:
                flush()
            except OSError:
                pass
        return

    raise TypeError("out 必须是文件路径、可写 bytearray/memoryview 或二进制文件对象")


def send(sock: Any, base: Any, blocks: Any) -> None:
    """通过 ``sock`` 发送一件修订（``THLK`` 消息）。

    ``blocks`` 只遍历一次；发送为阻塞全量写。函数返回后消息已全部交给
    套接字；是否读取对端的 ``THLR`` 有图回报由调用方用 :func:`read_report`
    决定（通常在收方线程完成后读取）。
    """
    header, records, trailer, _base_crc, _rev_crc = prepare_revision(base, blocks)
    _sendall(sock, header)
    for record in records:
        _sendall(sock, record)
    _sendall(sock, trailer)


def recv(sock: Any, cache: Any, out: Any) -> Optional[int]:
    """接收一件修订并验收落盘。

    成功返回全图极差（int，0..65535），并在 ``sock`` 上回发一帧
    ``THLR`` 有图回报；任何线格式/校验/缓存不可验收问题返回 ``None``，
    且不改动 ``out``。本函数不关闭 ``sock``（套接字归调用方所有）。
    """
    # 1) 先把整份修订完整收齐并做线格式校验——与缓存状态无关。
    try:
        message = read_revision(sock)
    except Exception:
        return None

    # 2) 解析缓存底图并原地贴块、计算极差、验收、换 out、发回报。
    try:
        image, cache_state = _resolve_cache(cache, message.base_len, message.base_crc)
        if image is None:
            # 缓存缺失或长度不符：无法重建整幅图，安全拒绝并保留 out。
            return None

        for block_id, payload in message.blocks.items():
            offset = block_id * BLOCK_SIZE
            image[offset : offset + BLOCK_SIZE] = payload

        range_value = _image_range_i16(image)

        if cache_state == CACHE_OK and crc32(image) != message.rev_crc:
            # 底图指纹相符却得不到发送方承诺的修订图：端到端验收失败。
            raise WireError("rev-checksum", "revised image crc mismatch")

        # 只有验收走到这里才替换 out。
        _commit_out(out, image)

        report = pack_report(
            REPORT_STATUS_IMAGE,
            cache_state,
            range_value,
            message.base_crc,
        )
        try:
            _sendall(sock, report)
        except OSError:
            # 回报是旁路通知；业务结果（out 已换、极差已算出）仍然成立。
            pass

        return range_value
    except Exception:
        return None
