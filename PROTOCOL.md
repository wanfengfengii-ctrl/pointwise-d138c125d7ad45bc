# thicklink 公开线格式 v1 与「有图」回报

本文件是 thicklink 补丁收发协议的唯一公开字节契约。**不依赖 `thicklink` 库
也能按本文独立造件、独立收发、独立校验。** 库实现位于 `thicklink/wire.py`，
与本文逐字段对应；`scripts/verify.py` 用本文同款手工字节覆盖全部拒绝类。

- 字节序：所有多字节整数均为**小端（little-endian）**。
- 校验和：CRC-32/ISO-HDLC（与 Python `zlib.crc32` 相同），无符号 32 位。
- 传输：每件交件使用**一条全新的阻塞双向套接字**（`socketpair()` 或
  `127.0.0.1` TCP 均可）。一条套接字只承载一条修订；接收方读完一条即止，
  不继续读下一条。
- 图像：底图固定 **8 MiB = 8 388 608 字节**，样值为小端有符号 `int16`，
  共 4 194 304 个样值；按 1 KiB 分块共 8192 块，块号 `0..8191`。
- 修订块：至多 64 个互异 `(块号, 1024 字节)`；编号合法域 `0..8191`，
  每块长度必须恰为 1024。

---

## 1. 方向与帧总览

```
发送方 send(sock, base, blocks)                     接收方 recv(sock, cache, out)
  |  THLK 修订消息（头 + N 个块记录 + 尾 CRC）  ----> |  完整校验、贴块、算极差、验收
  |                                                  |  out 原子换成修订图原字节
  |  <---- THLR 有图回报（18 字节，仅成功时） ------  |  回发后返回极差 int
```

失败（坏魔数、非法长度、块号越界、截断、校验失败等）时 `recv` 返回
`None`，**不发回报**，且原 `out` 原样保留；套接字由调用方关闭。
同一进程随后在新套接字上的好件照常接收（库无进程级状态）。

## 2. `THLK` 修订消息（发送方 → 接收方）

总长度（N=64 时）= 24 + N×1032 + 4 = **66 076 字节**。

### 2.1 固定头（24 字节，`struct` 格式 `<4sBBHIIII`）

| 偏移 | 长度 | 字段 | 类型 | 说明 |
|---:|---:|---|---|---|
| 0 | 4 | magic | `4s` | 固定 ASCII `THLK` = `54 48 4C 4B` |
| 4 | 1 | version | `B` | 固定 `1` |
| 5 | 1 | flags | `B` | 保留，发送方填 `0` |
| 6 | 2 | count | `H` LE | 块数 N，`0..64`；本负载为 `64`（`40 00`） |
| 8 | 4 | base_len | `I` LE | 底图字节数，固定 `8388608 = 0x00800000`，线字节 `00 00 80 00` |
| 12 | 4 | base_crc | `I` LE | 原始 8 MiB 底图的 CRC-32 |
| 16 | 4 | rev_crc | `I` LE | 修订图（底图对应块被替换后）的 CRC-32，端到端验收用 |
| 20 | 4 | header_crc | `I` LE | `crc32(header[0:20])` |

确定性负载（`Random(9173)` 底图 + 第 5 节配方的 64 块）的头为：

```
54484c4b 01 00 4000 00008000 e43656da 5b1e4b3a ebe34d9d
\magic   v  fl cnt  base_len   base_crc  rev_crc  hdr_crc
```

即 `base_crc=0xDA5636E4`、`rev_crc=0x3A4B1E5B`、`header_crc=0x9D4DE3EB`。

### 2.2 块记录（每条 1032 字节，按块号升序排列）

| 偏移 | 长度 | 字段 | 类型 | 说明 |
|---:|---:|---|---|---|
| 0 | 2 | block_id | `H` LE | 块号 `0..8191`；越界（≥8192）即拒 |
| 2 | 2 | block_len | `H` LE | 必须等于 `1024`（`00 04`）；否则非法长度 |
| 4 | 1024 | data | bytes | 该块的 1 KiB 替换字节（小端 i16 样值的原始字节） |
| 1028 | 4 | record_crc | `I` LE | `crc32(记录头 4 字节 + data)` |

首条记录（块 0）前 8 字节示例：`0000 0004 7e9ac9dd…`
（id=0，len=1024，随后是载荷首 4 字节）。末条记录块号为 `8191 = 0x1FFF`
（线字节 `ff 1f`）。

### 2.3 消息尾（4 字节）

| 偏移 | 长度 | 字段 | 类型 | 说明 |
|---:|---:|---|---|---|
| 0 | 4 | message_crc | `I` LE | `crc32(整个头 + 全部块记录)` 的流式累计值 |

示例尾字节：`a8 61 66 43`（`message_crc=0x436661A8`）。

### 2.4 接收方校验顺序与拒绝映射

解析器按下列顺序检查；任一不满足即丢弃本件并令 `recv` 返回 `None`：

1. 读不满 24 字节头 / 记录 / CRC → **截断** `truncated`（对端应半关闭或关闭）。
2. magic ≠ `THLK` → **坏魔数** `bad-magic`。
3. version ≠ 1 → `bad-version`（同样返回 `None`）。
4. `header_crc` 不符 → 校验失败 `bad-header-crc`。
5. `count > 64` → **非法长度/计数** `bad-count`；`base_len ≠ 8388608` →
   **非法长度** `bad-base-length`。
6. 每条记录 `block_len ≠ 1024` → **非法长度** `bad-record-length`。
7. `block_id > 8191` → **块号越界** `block-id-out-of-range`。
8. `record_crc` 不符 → **校验失败** `bad-record-crc`。
9. 块号重复 → `duplicate-block`。
10. 尾 `message_crc` 不符 → **校验失败** `bad-message-crc`。

线格式全部通过后才进入缓存/图像验收；缓存缺失或长度不符同样不换 `out`、
返回 `None`（见第 4 节）。

## 3. `THLR` 有图回报（接收方 → 发送方，18 字节）

仅当整份修订被验收、`out` 已换成修订图原字节后，接收方回发**恰好一帧**。
`struct` 格式 `<4sBBBBHII`：

| 偏移 | 长度 | 字段 | 类型 | 说明 |
|---:|---:|---|---|---|
| 0 | 4 | magic | `4s` | 固定 `THLR` = `54 48 4C 52` |
| 4 | 1 | version | `B` | 固定 `1` |
| 5 | 1 | status | `B` | `1` = **有图**（验收通过） |
| 6 | 1 | cache_state | `B` | `0`=缓存底图指纹相符；`1`=缓存同为 8 MiB 但内容不符（仍贴齐原修订交付）；`2`=缓存缺失（此时不发回报） |
| 7 | 1 | flags | `B` | 保留 `0` |
| 8 | 2 | range | `H` LE | 全图极差 `max(i16样值)-min(i16样值)`，域 `0..65535` |
| 10 | 4 | base_crc | `I` LE | 回显修订头里的 `base_crc` |
| 14 | 4 | report_crc | `I` LE | `crc32(frame[0:14])` |

相符缓存、极差 65535 的回报示例（hex）：

```
54484c52 01 01 00 00 ffff e43656da 7b7c2c38
\magic   v  st cs fl rng=65535 base_crc   report_crc
```

缓存内容不符时第 6 字节为 `01`：
`54484c5201010100ffffe43656dae57c86f4`。

极差语义：样值按**有符号**小端 i16 解释。最小可能 `-32768`、最大可能
`32767`，二者同时出现时 `32767 - (-32768) = 65535`，以 `u16` 存放恰好
可表示，无需取模或钳制。题目种子负载的 8 MiB 底图确定性同时包含这两个
极值（各百余处），64 个替换块不改变结论，故该负载稳定回报 `range=65535`。

发送方可用库函数 `thicklink.read_report(sock)` 读取并校验本帧；
独立造件方按上表自行 `recv(18)` 后解析即可。

## 4. `recv(sock, cache, out)` 的文件/缓冲契约

- `cache`：收方底图缓存，可为
  - 路径（`str`/`pathlib.Path`）：读取恰好 8 MiB；不存在或长度不符视为
    缓存缺失；内容 CRC 与头 `base_crc` 不符视为内容不符。
  - `bytearray` / 可写连续 `memoryview`：直接在其上**原地贴块换图**。
  - `bytes`：复制为可变工作图。
- `out`：修订图落点，可为路径或可写 `bytearray`/`memoryview`。
  - 路径：先写同目录临时文件（flush + fsync），再 `os.replace` 原子换名；
    **只有验收通过才执行替换**。任何失败都不会创建/截断/替换原 `out`。
  - 缓冲：验收通过后 `out[:] = revised` 原地整体替换。
- 成功返回极差 `int`（`0..65535`）并发送 `THLR`；任何失败返回 `None`。
- 缓存策略：
  - 指纹相符：贴块后重算修订图 CRC 必须等于头 `rev_crc`（端到端验收），
    然后换 `out`、回报 `cache_state=0`。
  - 内容不符但同为 8 MiB：线格式本身已校验通过，仍把**原 64 块**贴到该缓存
    图像上，计算并交付极差、换 `out`，回报 `cache_state=1`
    （即“缓存内容不符也须交齐原修订”）。
  - 缓存缺失/长度不符：无法重建整幅图，返回 `None`、保留 `out`、不发回报；
    补齐缓存后在**新套接字**上的同一原修订可照常办成。
- 库不创建/关闭传入的套接字，不监听端口，不写协议之外的文件。

## 5. 题目确定性负载配方（独立造件用）

```python
import random
from thicklink import wire  # 仅取常量；手工造件可直接用本文数值

base = random.Random(9173).randbytes(8 * 1024 * 1024)

rng = random.Random(9174)
middle = rng.sample(range(1, 8191), 62)          # 62 个中间块号
ids = [0] + middle + [8191]                       # 含首块 0 与末块 8191
blocks = [(bid, rng.randbytes(1024)) for bid in ids]
```

线量核算（本负载，双向实传）：

- 去程消息：`24 + 64×(4+1024+4) + 4 = 66 076 B`（≈64.52 KiB）。
- 回程回报：`18 B`。
- 合计 **66 094 B ≈ 64.55 KiB ≤ 96 KiB（98 304 B）**，余量充足。

资源预算（`scripts/verify.py` 实测并断言）：备料与导入之后，发送端
`tracemalloc` 峰值增量 ≤ 2 MiB；堆缓存接收端库增量 ≤ 2 MiB；
文件缓存接收端除允许暂存的一幅 8 MiB 工作图外，其余增量 ≤ 2 MiB。

## 6. 可粘贴的独立参考构造器（仅标准库）

```python
import struct, zlib, socket, threading, random, array, sys

MAGIC, RMAGIC, VER = b"THLK", b"THLR", 1
BS, MAXID, NMAX, IMG = 1024, 8191, 64, 8 * 1024 * 1024

def crc(b, init=0): return zlib.crc32(b, init) & 0xFFFFFFFF

def build_message(base: bytes, blocks) -> bytes:
    # blocks: 至多 64 个 (block_id, 1024 bytes)；这里遍历一次。
    patch = {bid: data for bid, data in blocks}
    assert len(patch) <= NMAX and all(0 <= b <= MAXID and len(d) == BS for b, d in patch.items())
    bcrc = rcrc = 0
    for i in range(IMG // BS):
        chunk = base[i*BS:(i+1)*BS]
        bcrc = crc(chunk, bcrc)
        rcrc = crc(patch.get(i, chunk), rcrc)
    head0 = struct.pack("<4sBBHIII", MAGIC, VER, 0, len(patch), IMG, bcrc, rcrc)
    header = head0 + struct.pack("<I", crc(head0))
    out = bytearray(header); mcrc = crc(header)
    for bid in sorted(patch):
        rh = struct.pack("<HH", bid, BS)
        rec = rh + patch[bid] + struct.pack("<I", crc(rh + patch[bid]))
        out += rec; mcrc = crc(rec, mcrc)
    out += struct.pack("<I", mcrc)
    return bytes(out)

def parse_report(frame: bytes):
    magic, ver, status, cs, flags, rng, bcrc, rcrc = struct.unpack("<4sBBBBHII", frame)
    assert magic == RMAGIC and crc(frame[:14]) == rcrc
    return status, cs, rng, bcrc

# 独立收发演练（不导入 thicklink 也能造发送件；接收可用 thicklink.recv 验证互操作）：
if __name__ == "__main__":
    base = random.Random(9173).randbytes(IMG)
    r = random.Random(9174)
    ids = [0] + r.sample(range(1, 8191), 62) + [MAXID]
    blocks = [(i, r.randbytes(BS)) for i in ids]
    msg = build_message(base, blocks)

    a, b = socket.socketpair()
    def receiver():
        # 最简独立接收：按本文格式读完整消息后自行贴块、算极差、回 THLR。
        def rx(n):
            buf = b""
            while len(buf) < n:
                part = b.recv(n - len(buf))
                if not part: raise EOFError
                buf += part
            return buf
        hdr = rx(24)
        assert hdr[:4] == MAGIC
        _, _, _, count, base_len, bcrc, rcrc, hcrc = struct.unpack("<4sBBHIIII", hdr)
        assert crc(hdr[:20]) == hcrc and base_len == IMG
        img = bytearray(base)          # 独立接收方本地缓存
        mcrc = crc(hdr)
        for _ in range(count):
            rh = rx(4); bid, blen = struct.unpack("<HH", rh)
            assert blen == BS and bid <= MAXID
            data = rx(BS)
            crc_bytes = rx(4)
            (record_crc,) = struct.unpack("<I", crc_bytes)
            assert crc(rh + data) == record_crc
            img[bid*BS:bid*BS+BS] = data
            mcrc = crc(rh, mcrc)
            mcrc = crc(data, mcrc)
            mcrc = crc(crc_bytes, mcrc)
        (message_crc_field,) = struct.unpack("<I", rx(4))
        assert message_crc_field == mcrc
        samples = array.array("h")          # 独立按小端 i16 求极差
        samples.frombytes(bytes(img))
        if sys.byteorder != "little":
            samples.byteswap()
        rng = max(samples) - min(samples)
        rep_prefix = struct.pack("<4sBBBBHI", RMAGIC, VER, 1, 0, 0, rng, bcrc)
        b.sendall(rep_prefix + struct.pack("<I", crc(rep_prefix)))
    t = threading.Thread(target=receiver, daemon=True); t.start()
    a.sendall(msg)
    report = b""
    while len(report) < 18:
        report += a.recv(18 - len(report))
    print("report:", parse_report(report))
    t.join()
```

> 造**坏件**时直接在好件字节上做单点变异即可：改前 4 字节→坏魔数；
> 改偏移 26 的长度字段→非法长度；改偏移 24 的块号为 8192→块号越界；
> 截断尾部并半关闭→截断；翻转任一载荷字节→校验失败。`scripts/lab.py`
> 的 `craft_*` 与 `scripts/verify.py` 已把这些变异全部自动化，并对
> `thicklink.recv` 做真实套接字断言。

## 7. 互操作入口

```python
import thicklink
thicklink.send(sock, base, blocks)     # 发送（blocks 仅遍历一次）
rng = thicklink.recv(sock2, cache, out) # 接收：成功 int 极差 / 失败 None
report = thicklink.read_report(sock)    # 读取 THLR 有图回报
```

`cache`/`out` 均可为路径或内存缓冲，详见第 4 节与 `README.md`。
