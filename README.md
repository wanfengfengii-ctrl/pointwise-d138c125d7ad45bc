# thicklink

测厚复核修订的补丁收发库：发送方用 `thicklink.send(sock, base, blocks)`
把 8 MiB 小端 i16 底图上至多 64 个 1 KiB 替换块（块号 0–8191）经一条
全新阻塞双向套接字发出；接收方用 `thicklink.recv(sock, cache, out)`
收件、贴块、验收，把修订图原字节写入 `out` 并返回全图极差，同时回发
一帧公开的 `THLR`「有图」回报。

线格式与回报字节契约见 **[PROTOCOL.md](PROTOCOL.md)**（含可独立造件的
纯标准库参考构造器与确定性向量）。

## 运行入口（`.pointwise-runtime.json`，v1/cli）

```bash
python3 -B scripts/verify.py   # 全条款核验；任一不符退出非零
python3 -B scripts/demo.py     # 实跑五类坏件拒绝 + 同进程续收读回
```

仅依赖 Python 3.11 标准库，`setup` 为空。执行目录为仓库根。

`verify` 覆盖：清单契约、函数签名、题目种子备料（`Random(9173)` 底图、
`Random(9174)` 64 块含首末）、五类线错误的精确原因、socketpair 与 TCP
好件、有图回报、96 KiB 双向线量、out 读回逐字节一致、坏件后同进程续收、
缓存相符/内容不符/缺失三路径、缓存原地换图同步、tracemalloc 峰值预算、
demo 子进程冒烟。

## 库用法

```python
import socket, threading
import thicklink

base = random.Random(9173).randbytes(8 * 1024 * 1024)   # 8 MiB
rng = random.Random(9174)
ids = [0] + rng.sample(range(1, 8191), 62) + [8191]
blocks = [(bid, rng.randbytes(1024)) for bid in ids]     # 至多 64 块

a, b = socket.socketpair()          # 每件新开一条阻塞双向套接字
result = {}
def receiver():
    result["range"] = thicklink.recv(b, "cache/base.bin", "out/revised.bin")
threading.Thread(target=receiver, daemon=True).start()

thicklink.send(a, base, blocks)     # blocks 只遍历一次；流式 CRC，不复制整图
report = thicklink.read_report(a)   # THLR 有图回报：status/cache_state/range
```

`recv` 返回值：

- 成功：全图极差 `int`（小端 i16 `max - min`；极值 −32768/32767 时为 65535）。
- 失败（坏魔数、非法长度、块号越界、截断、校验失败、缓存不可验收）：`None`，
  原 `out` 保留。

`cache`/`out` 均支持文件路径（`str`/`pathlib.Path`）或 `bytearray`/
可写 `memoryview`；路径 `out` 走临时文件 + `os.replace` 原子换名，
仅验收通过后替换。

## 目录

```
thicklink/            库包
  __init__.py         send / recv / read_report、缓存与原子落盘、极差
  wire.py             公开线格式常量、编解码、CRC、解析与参考编码器
scripts/
  lab.py              verify/demo 共用：种子备料、独立预言、造件、计数套接字
  verify.py           验收入口（退出码即核验结论）
  demo.py             演示入口（真实拒坏件 + 续收读回）
tests/test_thicklink.py  附加 unittest 回归
PROTOCOL.md           公开线格式与有图回报（供独立造件）
.pointwise-runtime.json  运行清单 v1/cli
.pointwise-work/      运行时产物（备料图、缓存、out；已 gitignore）
```

## 约束落实

- 本负载去程 66 076 B + 回报 18 B = 66 094 B ≈ 64.55 KiB ≤ 96 KiB。
- 发送端按 1 KiB 分块流式计算双 CRC；`blocks` 单次遍历。
- tracemalloc（备料与导入后起测）：发送端峰值增量 ≤ 2 MiB；堆缓存接收端
  库增量 ≤ 2 MiB；文件缓存接收端仅额外暂存一幅 8 MiB 工作图。
- 全程仅用进程堆、传入套接字与 `cache`/`out` 所述文件，无第三方依赖、
  无网络监听（脚本中的 TCP 检查只连本机回环）。
