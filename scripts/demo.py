#!/usr/bin/env python3
"""thicklink 终端演示（.pointwise-runtime.json 的 demo 命令）。

真实运行、不打桩：

1. 按题目种子备料（Random(9173) 底图 8 MiB；Random(9174) 64 块含首末）。
2. 在五条全新阻塞双向套接字上分别投递坏魔数 / 非法长度 / 块号越界 /
   截断 / 校验失败件，展示 recv 一律返回 None 且原 out 原样保留。
3. 同进程再开新套接字投出 64 块好件：收到 THLR「有图」回报与全图极差，
   双向实传字节数，读回 out 与独立预言逐字节一致。

任何一步与预期不符都以非零退出码结束。
"""

from __future__ import annotations

import array
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import lab  # noqa: E402
from lab import (  # noqa: E402
    craft_bad_checksum,
    craft_bad_magic,
    craft_bad_record_length,
    craft_block_id_out_of_range,
    craft_truncated,
    expected_revised,
    make_base,
    make_blocks,
    run_good_delivery,
    run_raw_item,
    sha256,
    sha256_file,
    work_dir,
)
from thicklink import wire  # noqa: E402

SENTINEL = b"DEMO-OUT-MUST-STAY-INTACT\x00" * 120  # 3240 字节旧内容


def main() -> int:
    print("=" * 72)
    print("thicklink 演示：测厚修订收发（线格式 v1，小端 i16，8 MiB 底图）")
    print("=" * 72)

    wd = work_dir("demo")
    cache_path = wd / "cache.bin"
    out_path = wd / "out.bin"

    # ---- 备料（与题目同一组种子；期望结果由独立 array 路径预言） ----
    t0 = time.perf_counter()
    base = make_base()
    blocks = make_blocks()
    expected_image, expected_range = expected_revised(base, blocks)
    good = lab.craft_good(base, blocks)
    cache_path.write_bytes(base)
    out_path.write_bytes(SENTINEL)
    print(f"[备料] Random(9173).randbytes 底图 {len(base)} B "
          f"sha256={sha256(base)[:20]}…")
    print(f"[备料] Random(9174) 替换块 {len(blocks)} 个，"
          f"块号 {blocks[0][0]}..{blocks[-1][0]}（含首末），每块 {wire.BLOCK_SIZE} B")
    print(f"[预言] 独立计算修订图全图极差 = {expected_range} "
          f"（i16 极值 -32768 / 32767 时恰为 65535）")
    print(f"[线格式] 好件 {len(good)} B；有图回报 {wire.REPORT_SIZE} B；"
          f"公开格式见 PROTOCOL.md")
    print(f"[备料耗时] {time.perf_counter() - t0:.2f}s；工作目录 {wd}")

    failures = 0

    def expect(condition: bool, message: str) -> None:
        nonlocal failures
        print(("  [OK] " if condition else "  [FAIL] ") + message)
        if not condition:
            failures += 1

    # ---- 场景一：五类坏件逐一受控拒绝，out 保留 ----
    print("\n" + "-" * 72)
    print("场景一：拒坏件（每件新开 socketpair；坏件后 out 必须原样保留）")
    print("-" * 72)
    sentinel_sha = sha256(SENTINEL)
    cases = [
        ("坏魔数", craft_bad_magic(good), False, "首 4 字节魔数被改成 XXXX"),
        ("非法长度", craft_bad_record_length(good), False, "首条记录 block_len 被改成 1023"),
        ("块号越界", craft_block_id_out_of_range(good), False, "首条记录 block_id 被改成 8192"),
        ("截断", craft_truncated(good), True, "消息只保留前半段并半关闭写端"),
        ("校验失败", craft_bad_checksum(good), False, "翻转首块载荷 1 字节，记录 CRC 不符"),
    ]
    for label, payload, shutdown_wr, narration in cases:
        before = sha256_file(out_path)
        t1 = time.perf_counter()
        result, error = run_raw_item(
            payload, str(cache_path), str(out_path), shutdown_wr=shutdown_wr
        )
        elapsed = (time.perf_counter() - t1) * 1000
        after = sha256_file(out_path)
        preserved = before == after == sentinel_sha
        print(f"\n● {label}：{narration}（{len(payload)} B，{elapsed:.1f} ms）")
        print(f"  recv(...) = {result!r}（返回 None 即受控拒绝）"
              + (f"；线程异常 {error!r}" if error else ""))
        print(f"  原 out 保留：{'是' if preserved else '否'}（sha256={after[:16]}…）")
        expect(result is None and error is None, f"[{label}] recv 返回 None 且无逃逸异常")
        expect(preserved, f"[{label}] 原 out 字节未被改动")

    # ---- 场景二：同进程续收好件 + 有图回报 + 读回 ----
    print("\n" + "-" * 72)
    print("场景二：同进程续收 64 块好件（新套接字）→ 有图回报 → 读回校验")
    print("-" * 72)
    t2 = time.perf_counter()
    run = run_good_delivery(base, blocks, str(cache_path), str(out_path), counted=True, family="pair")
    elapsed = time.perf_counter() - t2
    rng = run["range"]
    report = run["report"]
    stats = run["stats"]
    try:
        run["a"].close()
        run["b"].close()
    except OSError:
        pass

    print(f"\n● send(...) 已发出 {stats['sender_tx']} B 修订消息（24B 头 + 64×1032B 记录 + 4B 尾 CRC）")
    if report is not None:
        state_text = {0: "缓存相符", 1: "缓存内容不符(仍交齐)", 2: "缓存缺失"}.get(
            report.cache_state, str(report.cache_state)
        )
        print(f"● 收到 THLR 有图回报：status={report.status}（1=有图），"
              f"cache_state={report.cache_state}（{state_text}），"
              f"range={report.range_value}，base_crc=0x{report.base_crc:08x}")
    print(f"● recv(...) 返回全图极差 = {rng}（期望 {expected_range}）")
    total_ki_b = stats["bidirectional_total"] / 1024
    print(f"● 双向实传合计 = {stats['bidirectional_total']} B ≈ {total_ki_b:.2f} KiB "
          f"（预算 96 KiB；其中去程 {stats['sender_tx']} B，回程回报 {stats['receiver_tx']} B）")

    readback = out_path.read_bytes()
    readback_sha = sha256(readback)
    ext = array.array("h")
    ext.frombytes(readback)
    if sys.byteorder != "little":
        ext.byteswap()
    print(f"● 读回 out：{len(readback)} B，sha256={readback_sha[:24]}…")
    print(f"  读回图 i16 极值：min={min(ext)} max={max(ext)} → 极差 {max(ext) - min(ext)}")

    expect(rng == expected_range == 65535, "recv 极差与独立预言一致且命中 65535")
    expect(report is not None and report.status == wire.REPORT_STATUS_IMAGE, "稳定命中「有图」回报")
    expect(report is not None and report.range_value == rng, "回报极差与 recv 返回一致")
    expect(stats["bidirectional_total"] <= 96 * 1024,
           "双向实传合计 ≤ 96 KiB")
    expect(len(readback) == wire.IMAGE_SIZE and readback_sha == sha256(expected_image),
           "out 读回字节与修订图原字节逐字节一致")
    expect(sha256_file(cache_path) == sha256(base), "缓存底图文件未被发送/收件过程改动")
    expect(time.perf_counter() - t2 < 30, f"好件全链路耗时合理（{elapsed:.2f}s）")

    print("\n" + "=" * 72)
    if failures:
        print(f"DEMO=FAIL：{failures} 项预期未满足")
        return 1
    print("DEMO=OK：坏件全部受控拒绝且 out 保留；续收好件报有图、极差 65535、读回一致。")
    print("独立造件请参照 PROTOCOL.md 的字节表与可粘贴参考构造器。")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
