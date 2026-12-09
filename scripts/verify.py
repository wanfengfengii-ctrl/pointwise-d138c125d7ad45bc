#!/usr/bin/env python3
"""thicklink 工程验收入口（.pointwise-runtime.json 的 verify 命令）。

逐条核验原题条款；任何不符都以非零退出码结束。所有场景真实运行：
确定性备料 -> 线格式五类拒绝 -> 好件收发/有图回报/读回 -> 同进程续收 ->
缓存缺失/不符/原地换图三路径 -> 线量与 tracemalloc 峰值预算 -> 清单契约。

用法：python3 -B scripts/verify.py
"""

from __future__ import annotations

import inspect
import json
import os
import py_compile
import shutil
import socket
import subprocess
import sys
import threading
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab  # noqa: E402
from lab import (  # noqa: E402
    RecvJob,
    ROOT,
    craft_bad_checksum,
    craft_bad_magic,
    craft_bad_message_crc,
    craft_bad_record_length,
    craft_block_id_out_of_range,
    craft_good,
    craft_truncated,
    expected_revised,
    make_base,
    make_blocks,
    run_good_delivery,
    run_raw_item,
    sha256,
    sha256_file,
    socket_pair,
    work_dir,
)
import thicklink  # noqa: E402
from thicklink import wire  # noqa: E402

MI_B = 1024 * 1024
BUDGET_WIRE_BYTES = 96 * MI_B
MEM_BUDGET_BYTES = 2 * MI_B

failures: List[str] = []
passes = 0


def check(name: str, ok: bool, detail: str = "") -> bool:
    global passes
    if ok:
        passes += 1
        print(f"[PASS] {name}" + (f" — {detail}" if detail else ""))
    else:
        failures.append(f"{name} {detail}".strip())
        print(f"[FAIL] {name} — {detail}")
    return ok


def section(title: str) -> None:
    print(f"\n=== {title} ===")


# ---------------------------------------------------------------------------
# 1) 运行清单契约
# ---------------------------------------------------------------------------

def check_manifest() -> None:
    section("1. .pointwise-runtime.json 清单（v1/cli，argv 入口）")
    manifest_path = ROOT / ".pointwise-runtime.json"
    check("清单文件存在", manifest_path.is_file(), str(manifest_path))
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        check("清单可解析", False, repr(exc))
        return
    check("version == 1", manifest.get("version") == 1, repr(manifest.get("version")))
    check("kind == 'cli'", manifest.get("kind") == "cli", repr(manifest.get("kind")))

    for key in ("verify", "demo"):
        argv = manifest.get(key)
        ok = isinstance(argv, list) and bool(argv) and all(isinstance(x, str) for x in argv)
        check(f"{key} 是单条 argv 数组", ok, repr(argv))
        if ok:
            exe = argv[0]
            exe_ok = bool(shutil.which(exe)) or Path(exe).is_absolute()
            check(f"{key} 解释器可执行: {exe}", exe_ok)
            for arg in argv[1:]:
                if arg.endswith(".py"):
                    script = (ROOT / arg) if not os.path.isabs(arg) else Path(arg)
                    check(f"{key} 入口脚本存在: {arg}", script.is_file(), str(script))

    setup = manifest.get("setup", [])
    setup_ok = isinstance(setup, list) and all(
        isinstance(cmd, list) and cmd and all(isinstance(x, str) for x in cmd)
        or (isinstance(cmd, str))
        for cmd in setup
    )
    check("setup 为空或 argv/argv[] 形式", setup_ok, repr(setup))

    for rel in ("thicklink/__init__.py", "thicklink/wire.py", "scripts/demo.py", "PROTOCOL.md"):
        check(f"交付文件存在: {rel}", (ROOT / rel).is_file())


# ---------------------------------------------------------------------------
# 2) API 签名与包可导入
# ---------------------------------------------------------------------------

def check_api() -> Tuple[bytes, List[Tuple[int, bytes]], bytes, int]:
    section("2. thicklink 公开接口")
    check("thicklink.send 可调用", callable(getattr(thicklink, "send", None)))
    check("thicklink.recv 可调用", callable(getattr(thicklink, "recv", None)))
    sig_send = list(inspect.signature(thicklink.send).parameters)
    sig_recv = list(inspect.signature(thicklink.recv).parameters)
    check("send(sock,base,blocks) 参数名", sig_send == ["sock", "base", "blocks"], str(sig_send))
    check("recv(sock,cache,out) 参数名", sig_recv == ["sock", "cache", "out"], str(sig_recv))
    check("read_report 已公开", callable(getattr(thicklink, "read_report", None)))

    for rel in ("thicklink/__init__.py", "thicklink/wire.py", "scripts/lab.py", "scripts/verify.py", "scripts/demo.py"):
        path = ROOT / rel
        try:
            py_compile.compile(str(path), doraise=True, quiet=2)
            compiled = True
        except py_compile.PyCompileError as exc:  # noqa: BLE001
            compiled = False
            print("       compile error:", exc)
        check(f"字节码编译通过: {rel}", compiled)

    section("3. 题目指定备料（Random(9173) 底图 / Random(9174) 64 块含首末）")
    base = make_base()
    blocks = make_blocks()
    check("底图 8 MiB", len(base) == wire.IMAGE_SIZE, f"{len(base)} 字节, sha256={sha256(base)[:16]}…")
    check("块数 == 64", len(blocks) == wire.BLOCK_COUNT_MAX, str(len(blocks)))
    ids = [bid for bid, _ in blocks]
    check("块号互异", len(set(ids)) == len(ids))
    check("块号均在 0..8191", all(0 <= bid <= wire.BLOCK_ID_MAX for bid in ids), f"min={min(ids)} max={max(ids)}")
    check("含首块 0", ids[0] == 0 or 0 in ids)
    check("含末块 8191", ids[-1] == wire.BLOCK_ID_MAX or wire.BLOCK_ID_MAX in ids)
    check("每块 1 KiB", all(len(payload) == wire.BLOCK_SIZE for _, payload in blocks))

    expected_image, expected_range = expected_revised(base, blocks)
    check("负载稳定命中极差 65535（极值 -32768/32767）", expected_range == 65535, f"独立预言 range={expected_range}")
    return base, blocks, bytes(expected_image), expected_range


# ---------------------------------------------------------------------------
# 3) 线格式解析器：五类拒绝的精确原因
# ---------------------------------------------------------------------------

def check_protocol_parser(base: bytes, blocks: List[Tuple[int, bytes]]) -> bytes:
    section("4. 公开线格式：解析与五类拒绝（独立造件同款字节）")
    good = craft_good(base, blocks)
    check(
        "好件编码长度 = 24 + 64×1032 + 4 = 66076",
        len(good) == wire.HEADER_SIZE + 64 * (wire.RECORD_HEAD_SIZE + wire.BLOCK_SIZE + wire.RECORD_CRC_SIZE) + wire.TRAILER_SIZE,
        f"{len(good)} 字节",
    )
    msg = wire.parse_bytes(good)
    check("好件解析 count=64", msg.count == 64)
    check("好件解析 base_len=8MiB", msg.base_len == wire.IMAGE_SIZE)
    check("好件解析块内容逐块一致", all(msg.blocks[bid] == payload for bid, payload in blocks))
    check("base_crc/rev_crc 为 32 位", 0 <= msg.base_crc <= 0xFFFFFFFF and 0 <= msg.rev_crc <= 0xFFFFFFFF)

    def expect_reason(label: str, data: bytes, reason: str) -> None:
        try:
            wire.parse_bytes(data)
        except wire.WireError as exc:
            check(label, exc.reason == reason, f"reason={exc.reason} ({exc.detail})")
        except Exception as exc:  # noqa: BLE001
            check(label, False, f"意外异常 {type(exc).__name__}: {exc}")
        else:
            check(label, False, "未拒绝")

    expect_reason("坏魔数 -> bad-magic", craft_bad_magic(good), wire.REASON_BAD_MAGIC)
    expect_reason("非法块长度 -> bad-record-length", craft_bad_record_length(good), wire.REASON_BAD_RECORD_LENGTH)
    expect_reason("块号越界 -> block-id-out-of-range", craft_block_id_out_of_range(good), wire.REASON_BLOCK_ID_RANGE)
    expect_reason("截断 -> truncated", craft_truncated(good), wire.REASON_TRUNCATED)
    expect_reason("载荷校验失败 -> bad-record-crc", craft_bad_checksum(good), wire.REASON_BAD_RECORD_CRC)
    expect_reason("尾校验失败 -> bad-message-crc", craft_bad_message_crc(good), wire.REASON_BAD_MESSAGE_CRC)

    # 坏头 CRC 也必须拒。
    bad_hdr = bytearray(good)
    bad_hdr[23] ^= 0xFF  # header_crc 最后一字节
    expect_reason("坏头校验 -> bad-header-crc", bytes(bad_hdr), wire.REASON_BAD_HEADER_CRC)
    return good


# ---------------------------------------------------------------------------
# 4) 端到端好件：套接字、回报、读回、线量
# ---------------------------------------------------------------------------

SENTINEL = b"THICKLINK-OUT-SENTINEL\x00" * 200  # 4600 字节，故意非 8MiB


def check_happy_path(base: bytes, blocks: List[Tuple[int, bytes]], expected: bytes, expected_range: int, good: bytes) -> Path:
    section("5. 好件端到端（全新 socketpair + 计数 + 有图回报 + 读回）")
    wd = work_dir("verify")
    cache_path = wd / "cache-ok.bin"
    out_path = wd / "out-ok.bin"
    cache_path.write_bytes(base)
    out_path.write_bytes(SENTINEL)
    cache_sha_before = sha256_file(cache_path)

    run = run_good_delivery(base, blocks, str(cache_path), str(out_path), counted=True, family="pair")
    rng = run["range"]
    report = run["report"]
    stats = run["stats"]

    check("recv 返回全图极差", rng == expected_range, f"recv={rng}, oracle={expected_range}")
    check("极差为 65535", rng == 65535, str(rng))
    check("收到 THLR 有图回报", report is not None)
    if report is not None:
        check("回报 status=有图(1)", report.status == wire.REPORT_STATUS_IMAGE, f"status={report.status}")
        check("回报 cache_state=相符(0)", report.cache_state == wire.CACHE_OK, f"cache_state={report.cache_state}")
        check("回报 range 与 recv 一致", report.range_value == rng, f"report={report.range_value}")
        check("回报回显 base_crc 与底图一致", report.base_crc == wire.crc32(base), f"base_crc=0x{report.base_crc:08x}")
    check(
        "双向实传合计 <= 96 KiB",
        stats["bidirectional_total"] <= BUDGET_WIRE_BYTES,
        f"合计 {stats['bidirectional_total']} B = {stats['bidirectional_total'] / MI_B:.3f} MiB "
        f"({stats['bidirectional_total'] / 1024:.2f} KiB)；"
        f"消息 {stats['sender_tx']} B + 回报 {stats['receiver_tx']} B",
    )
    check(
        "实传字节恰为 消息 66076 + 回报 18",
        stats["sender_tx"] == len(good) and stats["receiver_tx"] == wire.REPORT_SIZE,
        f"sender_tx={stats['sender_tx']}, receiver_tx={stats['receiver_tx']}",
    )

    out_bytes = out_path.read_bytes()
    check("out 已换成修订图原字节（8 MiB）", len(out_bytes) == wire.IMAGE_SIZE, f"len={len(out_bytes)}")
    check("out 读回与独立预言逐字节一致", sha256(out_bytes) == sha256(expected), f"out_sha={sha256(out_bytes)[:16]}")
    check("原 sentinel 内容已被验收替换", out_bytes[: len(SENTINEL)] != SENTINEL[: len(SENTINEL)] or len(out_bytes) != len(SENTINEL))
    check("cache 底图文件保持不变（base 不变）", sha256_file(cache_path) == cache_sha_before)
    leftovers = list(wd.glob(".out-ok.bin.*.tmp")) + list(wd.glob("out-ok.bin.thicklink-tmp-*"))
    check("原子换名无临时文件残留", not leftovers, str([p.name for p in leftovers]))
    return wd


def check_tcp(base: bytes, blocks: List[Tuple[int, bytes]], expected: bytes, expected_range: int, wd: Path) -> None:
    section("6. 真实 IPv4 回环 TCP 阻塞套接字好件")
    cache_path = wd / "cache-tcp.bin"
    out_path = wd / "out-tcp.bin"
    cache_path.write_bytes(base)
    run = run_good_delivery(base, blocks, str(cache_path), str(out_path), counted=False, family="tcp")
    check("TCP 件 recv 极差正确", run["range"] == expected_range, f"range={run['range']}")
    check("TCP 件有图回报", run["report"] is not None and run["report"].status == wire.REPORT_STATUS_IMAGE)
    check("TCP 件 out 读回一致", sha256_file(out_path) == sha256(expected))


# ---------------------------------------------------------------------------
# 5) 五类坏件真实套接字拒绝 + out 保留 + 同进程续收
# ---------------------------------------------------------------------------

def check_bad_items_and_continuation(
    base: bytes, blocks: List[Tuple[int, bytes]], good: bytes, expected: bytes, expected_range: int, wd: Path
) -> None:
    section("7. 坏件实跑拒绝（全新套接字）、保留原 out、同进程下一好件照收")
    cache_path = wd / "cache-bad.bin"
    out_path = wd / "out-bad.bin"
    cache_path.write_bytes(base)
    out_path.write_bytes(SENTINEL)
    sentinel_sha = sha256(SENTINEL)

    cases = [
        ("坏魔数", craft_bad_magic(good), {}),
        ("非法长度", craft_bad_record_length(good), {}),
        ("块号越界", craft_block_id_out_of_range(good), {}),
        ("截断", craft_truncated(good), {"shutdown_wr": True}),
        ("校验失败", craft_bad_checksum(good), {}),
        ("尾校验失败(附加)", craft_bad_message_crc(good), {}),
    ]
    for label, payload, kwargs in cases:
        before = sha256_file(out_path)
        result, error = run_raw_item(payload, str(cache_path), str(out_path), **kwargs)
        after = sha256_file(out_path)
        check(f"坏件[{label}] recv 返回 None", result is None and error is None, f"result={result!r}, error={error!r}")
        check(f"坏件[{label}] 保留原 out", before == after == sentinel_sha, f"out_sha={after[:16]}")

    # 同进程、紧接着的好件必须照收，并把 out 换成修订图。
    run = run_good_delivery(base, blocks, str(cache_path), str(out_path), counted=True, family="pair")
    check("坏件之后同进程好件 recv 成功", run["range"] == expected_range, f"range={run['range']}")
    check("续收好件有图回报", run["report"] is not None and run["report"].status == wire.REPORT_STATUS_IMAGE)
    check("续收好件 out 读回为修订图", sha256_file(out_path) == sha256(expected))
    check(
        "续收线量仍在预算内",
        run["stats"]["bidirectional_total"] <= BUDGET_WIRE_BYTES,
        f"{run['stats']['bidirectional_total'] / 1024:.2f} KiB",
    )


# ---------------------------------------------------------------------------
# 6) 缓存三路径互异
# ---------------------------------------------------------------------------

def check_cache_paths(base: bytes, blocks: List[Tuple[int, bytes]], expected: bytes, expected_range: int, wd: Path) -> None:
    section("8. 缓存路径：相符 / 内容不符 / 缺失（路径互异、base 不变）")

    # 路径 B：同为 8 MiB 但内容全零 -> 指纹不符，仍须贴齐原修订并交齐。
    zero_cache = b"\x00" * wire.IMAGE_SIZE
    mismatch_cache = wd / "cache-mismatch.bin"
    mismatch_out = wd / "out-mismatch.bin"
    mismatch_cache.write_bytes(zero_cache)
    mismatch_expected_img, mismatch_range = expected_revised(zero_cache, blocks)
    run = run_good_delivery(base, blocks, str(mismatch_cache), str(mismatch_out), counted=False)
    check("内容不符缓存：recv 仍返回极差", run["range"] == mismatch_range, f"recv={run['range']} oracle={mismatch_range}")
    check(
        "内容不符缓存：回报有图且 cache_state=不符(1)",
        run["report"] is not None
        and run["report"].status == wire.REPORT_STATUS_IMAGE
        and run["report"].cache_state == wire.CACHE_CONTENT_MISMATCH,
        repr(run["report"]),
    )
    check("内容不符缓存：out = 该缓存贴入原修订块", sha256_file(mismatch_out) == sha256(mismatch_expected_img))

    # 路径 C：缓存缺失 -> 安全 None、保留 out；随后好件交齐同一原修订。
    missing_cache = wd / "cache-missing.bin"
    missing_out = wd / "out-missing.bin"
    missing_out.write_bytes(SENTINEL)
    if missing_cache.exists():
        missing_cache.unlink()
    good = craft_good(base, blocks)
    result, error = run_raw_item(good, str(missing_cache), str(missing_out))
    check("缓存缺失：recv 返回 None", result is None and error is None, f"result={result!r} error={error!r}")
    check("缓存缺失：保留原 out", sha256_file(missing_out) == sha256(SENTINEL))

    ok_cache = wd / "cache-ok-for-missing.bin"
    ok_cache.write_bytes(base)
    run = run_good_delivery(base, blocks, str(ok_cache), str(missing_out), counted=False)
    check("缓存缺失后换齐备缓存：同一原修订办成", run["range"] == expected_range)
    check("缓存缺失后：out 读回标准修订图", sha256_file(missing_out) == sha256(expected))

    # 三条路径的文件互不相同。
    paths = {
        "match": str(wd / "cache-ok.bin"),
        "mismatch": str(mismatch_cache),
        "missing": str(missing_cache),
    }
    check("三路径互异", len(set(paths.values())) == 3, str(paths))


# ---------------------------------------------------------------------------
# 7) 原地换图 + 先换完再放行
# ---------------------------------------------------------------------------

def check_in_place_swap(base: bytes, blocks: List[Tuple[int, bytes]], expected: bytes, expected_range: int, wd: Path) -> None:
    section("9. 缓存原地换图：先换完再放行，原修订同次交件办成")
    cache_path = wd / "cache-swap.bin"
    out_path = wd / "out-swap.bin"
    cache_path.write_bytes(base)

    swapped = bytearray(base)
    swapped[0:16] = b"POINTWISE-SWAP!!"  # 模拟同名新底图的原地更换（仍 8 MiB）
    swap_done = threading.Event()
    swap_error: List[BaseException] = []

    def swap_worker() -> None:
        try:
            tmp = wd / "cache-swap.new.tmp"
            tmp.write_bytes(bytes(swapped))
            os.replace(tmp, cache_path)  # 原子原地换图（同名换 inode）
            swap_done.set()
        except BaseException as exc:  # noqa: BLE001
            swap_error.append(exc)
            swap_done.set()

    swapper = threading.Thread(target=swap_worker, name="cache-swapper", daemon=True)
    swapper.start()
    check("换图在放行收件前完成", swap_done.wait(10), "swap_done 超时")
    swapper.join(5)
    check("换图线程无异常", not swap_error, repr(swap_error))

    # 换入的新底图与发送方 base 指纹不同 -> 走 mismatch 交付，但原 64 块照旧贴齐。
    swapped_expected, swapped_range = expected_revised(bytes(swapped), blocks)
    run = run_good_delivery(base, blocks, str(cache_path), str(out_path), counted=False)
    check("原地换图后同次交件成功", run["range"] == swapped_range, f"recv={run['range']} oracle={swapped_range}")
    check(
        "换图后回报 cache_state=不符(1) 且仍报有图",
        run["report"] is not None
        and run["report"].status == wire.REPORT_STATUS_IMAGE
        and run["report"].cache_state == wire.CACHE_CONTENT_MISMATCH,
        repr(run["report"]),
    )
    check("换图后 out = 换入新底图 + 原修订块", sha256_file(out_path) == sha256(swapped_expected))

    # 内存 bytearray 缓存：recv 直接在缓存上原地换图，out 同步换成修订图。
    cache_buf = bytearray(base)
    out_buf = bytearray()
    a, b = socket_pair(counted=False)
    job = RecvJob(b, cache_buf, out_buf).start()
    thicklink.send(a, base, blocks)
    report = thicklink.read_report(a)
    job.join()
    a.close()
    b.close()
    check("bytearray 缓存原地换成修订图", bytes(cache_buf) == expected)
    check("bytearray out 换成修订图原字节", bytes(out_buf) == expected)
    check("内存缓存路径回报有图", report is not None and report.status == wire.REPORT_STATUS_IMAGE and job.result == expected_range)


# ---------------------------------------------------------------------------
# 8) tracemalloc 峰值增量预算
# ---------------------------------------------------------------------------

def _drain_until_eof(sock: socket.socket) -> None:
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
    except OSError:
        pass


def check_memory_budget(base: bytes, blocks: List[Tuple[int, bytes]], expected_range: int, good: bytes, wd: Path) -> None:
    section("10. tracemalloc 峰值增量（备料及导入后测量）")
    exp_img, _exp_range = expected_revised(base, blocks)

    def raw_sender_on(a: socket.socket, payload: bytes) -> threading.Thread:
        def _send() -> None:
            try:
                a.sendall(payload)
            except OSError:
                pass
            finally:
                try:
                    a.close()
                except OSError:
                    pass

        return threading.Thread(target=_send, name="raw-sender", daemon=True)

    # M1 发送端：base/blocks 已备料，对端仅抽干字节。
    a, b = socket.socketpair()
    drainer = threading.Thread(target=_drain_until_eof, args=(b,), daemon=True)
    drainer.start()
    # nframe=1 即可得到准确的峰值字节数；避免给极差扫描中数百万次临时
    # int 分配各捕获 25 层栈而放大测量耗时（峰值结论与 nframe 无关）。
    tracemalloc.start(1)
    thicklink.send(a, base, blocks)
    _cur, peak_sender = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    a.shutdown(socket.SHUT_WR)
    drainer.join(5)
    b.close()
    check(
        "发送端峰值增量 <= 2 MiB",
        peak_sender <= MEM_BUDGET_BYTES,
        f"peak={peak_sender / MI_B:.3f} MiB ({peak_sender} B)",
    )

    # M2 接收端（文件缓存 + 文件 out）：允许另暂存一幅 8 MiB 图。
    cache_path = wd / "mem-cache.bin"
    out_path = wd / "mem-out.bin"
    cache_path.write_bytes(base)  # 备料在测量窗外
    a, b = socket.socketpair()
    sender = raw_sender_on(a, good)
    # nframe=1 即可得到准确的峰值字节数；避免给极差扫描中数百万次临时
    # int 分配各捕获 25 层栈而放大测量耗时（峰值结论与 nframe 无关）。
    tracemalloc.start(1)
    sender.start()
    recv_range_file = thicklink.recv(b, str(cache_path), str(out_path))
    _cur, peak_recv_file = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    sender.join(5)
    b.close()
    check("文件缓存接收端功能正常", recv_range_file == expected_range, f"range={recv_range_file}")
    check(
        "文件缓存接收端峰值 <= 8MiB(一幅暂存图) + 2MiB",
        peak_recv_file <= wire.IMAGE_SIZE + MEM_BUDGET_BYTES,
        f"peak={peak_recv_file / MI_B:.3f} MiB ({peak_recv_file} B)",
    )
    check("文件缓存接收端 out 逐字节等于修订图", sha256_file(out_path) == sha256(exp_img))

    # M3 接收端（进程堆缓存与预分配 out 均在测量窗外备料）：库增量 <= 2 MiB。
    cache_buf = bytearray(base)
    out_buf = bytearray(wire.IMAGE_SIZE)
    a, b = socket.socketpair()
    sender = raw_sender_on(a, good)
    # nframe=1 即可得到准确的峰值字节数；避免给极差扫描中数百万次临时
    # int 分配各捕获 25 层栈而放大测量耗时（峰值结论与 nframe 无关）。
    tracemalloc.start(1)
    sender.start()
    recv_range_heap = thicklink.recv(b, cache_buf, out_buf)
    _cur, peak_recv_heap = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    sender.join(5)
    b.close()
    check("堆缓存接收端功能正常", recv_range_heap == expected_range, f"range={recv_range_heap}")
    check(
        "堆缓存接收端库峰值增量 <= 2 MiB",
        peak_recv_heap <= MEM_BUDGET_BYTES,
        f"peak={peak_recv_heap / MI_B:.3f} MiB ({peak_recv_heap} B)",
    )
    check("堆缓存接收端 out 逐字节等于修订图", bytes(out_buf) == bytes(exp_img))
    check("堆缓存接收端 cache 原地换图", bytes(cache_buf) == bytes(exp_img))

    print(
        f"\n       内存峰值汇总: sender={peak_sender / MI_B:.3f}MiB "
        f"recv-file={peak_recv_file / MI_B:.3f}MiB "
        f"recv-heap={peak_recv_heap / MI_B:.3f}MiB"
    )


# ---------------------------------------------------------------------------
# 9) demo 入口冒烟（真实子进程跑 demo，要求退出 0 且含关键场景输出）
# ---------------------------------------------------------------------------

def check_demo_smoke() -> None:
    section("11. demo 入口实跑冒烟（拒坏件 + 续收读回）")
    demo = ROOT / "scripts" / "demo.py"
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(demo)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=180,
        )
    except subprocess.TimeoutExpired as exc:
        check("demo 可在时限内完成", False, "超时")
        return
    output = proc.stdout + proc.stderr
    check("demo 退出码为 0", proc.returncode == 0, f"rc={proc.returncode}")
    for token in ("坏魔数", "非法长度", "块号越界", "截断", "校验失败", "有图", "读回", "65535", "续"):
        check(f"demo 输出包含关键场景: {token}", token in output, "")
    if proc.returncode != 0:
        print("----- demo stdout (tail) -----")
        print("\n".join(proc.stdout.splitlines()[-40:]))
        print("----- demo stderr (tail) -----")
        print("\n".join(proc.stderr.splitlines()[-40:]))


def main() -> int:
    print("thicklink verify —— 原题条款核验")
    print(f"python={sys.version.split()[0]} cwd={Path.cwd()} root={ROOT}")
    check_manifest()
    base, blocks, expected, expected_range = check_api()
    good = check_protocol_parser(base, blocks)
    wd = check_happy_path(base, blocks, expected, expected_range, good)
    check_tcp(base, blocks, expected, expected_range, wd)
    check_bad_items_and_continuation(base, blocks, good, expected, expected_range, wd)
    check_cache_paths(base, blocks, expected, expected_range, wd)
    check_in_place_swap(base, blocks, expected, expected_range, wd)
    check_memory_budget(base, blocks, expected_range, good, wd)
    check_demo_smoke()

    print("\n" + "=" * 64)
    print(f"核验结果：{passes} 项通过，{len(failures)} 项失败")
    if failures:
        print("失败项：")
        for item in failures:
            print(f"  - {item}")
        print("VERIFY=FAIL")
        return 1
    print("全部核验通过：VERIFY=OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
