"""pytest 根引导：保证从仓库根运行任意 pytest 调用时都能导入 thicklink。

运行清单的正式入口是 .pointwise-runtime.json 中的 scripts/verify.py 与
scripts/demo.py；本文件仅为额外的 pytest/独立测试提供稳定的 sys.path。
"""

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
