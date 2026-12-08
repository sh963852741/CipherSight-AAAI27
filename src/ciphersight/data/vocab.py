"""词表与编码契约。

**与 dataset_builder/schema.py 必须保持一致**——dataset_builder 在落盘 parquet 时
即把 MIME / encoding / method / 外层 ctype 写成这里定义的整数码，本模块只是把同一套
常量在训练侧再声明一遍并补充模型用到的维度常量。改动时两处务必同步。
"""

from __future__ import annotations

import math

# ── 方向 ────────────────────────────────────────────────────────────────────
DIR_C2S = 0
DIR_S2C = 1
DIR_PAD = 2
DIR_NUM = 3

# ── 外层 TLS content_type ─────────────────────────────────────────────────────
CTYPE_HANDSHAKE = 0
CTYPE_APPDATA = 1
CTYPE_ALERT = 2
CTYPE_CCS = 3
CTYPE_OTHER = 4
CTYPE_NUM = 5

# ── MIME 大类（inner_ctype / res_mime）────────────────────────────────────────
MIME_HTML, MIME_CSS, MIME_JS, MIME_JSON = 0, 1, 2, 3
MIME_IMG, MIME_FONT, MIME_VIDEO, MIME_AUDIO = 4, 5, 6, 7
MIME_OCTET, MIME_UNKNOWN = 8, 9
MIME_NUM = 10

# ── content_encoding ─────────────────────────────────────────────────────────
ENC_IDENTITY, ENC_GZIP, ENC_BR, ENC_DEFLATE, ENC_OTHER = 0, 1, 2, 3, 4
ENC_NUM = 5

# ── method ───────────────────────────────────────────────────────────────────
METHOD_GET, METHOD_POST, METHOD_OTHER, METHOD_NONE = 0, 1, 2, 3
METHOD_NUM = 4

# ── 长度分桶 ──────────────────────────────────────────────────────────────────
LEN_NUM_BUCKETS = 64
DT_NUM_BUCKETS = 32

# ── 边界 BIO（结构头 P1）──────────────────────────────────────────────────────
# 训练标签里：1=资源首条(B), 0=续接(I), -1=非资源(O / ignore)
# 模型分类用 3 类：0=O, 1=B, 2=I（由 boundary_label_to_class 转换）
BIO_NUM = 3

# 忽略标签（CE ignore_index）
IGNORE_INDEX = -100


def len_bucket(n: int, num_buckets: int = LEN_NUM_BUCKETS) -> int:
    """长度对数分桶：min(num_buckets-1, floor(log2(max(1,n))*4))。"""
    if n <= 0:
        return 0
    b = int(math.log2(n) * 4.0)
    if b < 0:
        b = 0
    return min(num_buckets - 1, b)


def dt_bucket(dt: float, num_buckets: int = DT_NUM_BUCKETS) -> int:
    """到达间隔对数分桶。dt 秒；0 → 桶 0；每 2 倍跨一桶（带偏移）。"""
    if dt <= 0:
        return 0
    # dt 以 1ms 为基准做 log2：1ms→~0, 1s→~10, 单位换算后裁剪
    b = int(math.log2(dt * 1000.0 + 1.0))
    if b < 0:
        b = 0
    return min(num_buckets - 1, b)


def boundary_label_to_class(boundary: int) -> int:
    """parquet 的 rec_boundary(1/0/-1) → BIO 分类标签(B=1/I=2/O=ignore)。

    -1（非资源）映射到 IGNORE_INDEX，不参与边界 CE；
    1（资源首条）→ 1(B)；0（续接）→ 2(I)。
    """
    if boundary == 1:
        return 1
    if boundary == 0:
        return 2
    return IGNORE_INDEX
