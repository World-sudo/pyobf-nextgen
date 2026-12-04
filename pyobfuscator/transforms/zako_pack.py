#!/usr/bin/env python3
# coding: utf-8
"""zako_pack.py —— 单文件零依赖的 Python 源码压缩器（打包 / 解包 / 校验）。

特性
  1. 纯源码路线：产物仍是 .py，运行时不需要任何第三方库，不做字节码序列化，
     因此不绑定 Python 小版本（3.x 通用，只要求标准库 lzma 可用）。
  2. 保真压缩：token 级"最小间隔重排"（去注释、去空行、去掉多余空白、摊平续行、
     把每层缩进归一化成 1 个空格），**不改动任何 token 的类型与字符串**；
     另有两道签名校验（token 流 + 块结构），任一不过就整份回退原文。
  3. 高密度文本容器（把二进制塞进 latin-1 源码字符串，5 个字节值不可直接出现）：
       escape（默认）原始字节照抄，只有 6 个值写成两字节 -> 1.023x，解码是 6 趟
                      bytes.replace（C 层），实测比 251 进制快 13-15x；
       base251      251 进制分块 -> 1.005x（理论下限 1.0045x），解码要在 Python 层
                      做大整数乘加，慢；保留用于**读旧产物**；
       base64       binascii.a2b_base64（C 层）-> 1.33x，解码最快，适合"启动优先"。
  4. 自解压外壳：把还原出的源码落成临时文件并把 __file__ 指过去，再 exec，
     保证被压缩脚本"读自己源码"一类的行为不变。

用法
  python3 zako_pack.py pack   in.py  out.py  [--container escape|base64|base251]
  python3 zako_pack.py unpack in.py  out.py
  python3 zako_pack.py verify a.py   b.py
  python3 zako_pack.py selftest
  python3 zako_pack.py search file.py ...      # lzma 参数网格，报每个文件的最省组合
"""
import base64
import binascii
import io
import lzma
import os
import sys
import tokenize

FORBID = frozenset((0, 10, 13, 34, 92))          # 源码字符串里不能直接出现的字节
ALPHA = bytes(b for b in range(256) if b not in FORBID)   # 251 符号
BASE = len(ALPHA)
CHUNK = 192
DIGITS = 193
DICT = 1 << 26
SKIP = frozenset((tokenize.COMMENT, tokenize.NL, tokenize.ENCODING, tokenize.ENDMARKER,
                  # INDENT/DEDENT 的**串**就是空白（`'    '` / `'\t'` / `'  '`）。缩进归一化
                  # 会把它们换成 `' '`，串一比就"不保真"——但块结构本身由
                  # `_structure_signature()`（INDENT/DEDENT/NEWLINE 的类型序列）单独把关，
                  # 所以这里跳过它们的串，既不放过结构性变化，也不误杀缩进归一化。
                  tokenize.INDENT, tokenize.DEDENT))

CONTAINERS = ('escape', 'base64', 'base251')
DEFAULT_CONTAINER = 'escape'
PAYLOAD_LINE = 4000

# 转义容器：转义符 + 6 个"第二字节"代号（覆盖 5 个禁用字节与转义符自己）
ESCAPE = 0x7E                                    # '~'，本身是安全字节
_ESC_CODES = bytes(value for value in ALPHA if value != ESCAPE)[:6]
_ESC_TARGETS = tuple(sorted(FORBID | {ESCAPE}))
_STUB_PAIRS = tuple((bytes((ESCAPE, code)), bytes((target,)))
                    for code, target in zip(_ESC_CODES, _ESC_TARGETS))

# 0..255 -> 该字节在 ALPHA 里的下标（禁用字节给 0，正常载荷里不会出现），供
# `bytes.translate` 在 C 层一次映射完，替代热循环里的 dict 查找。
_DIGIT_TABLE = bytes(
    (ALPHA.index(value) if value in ALPHA else 0) for value in range(256)
)

# "词"类 token：两个相邻的词之间如果不留空格，重排后就会粘成一个 token。
# 3.12 起（PEP 701）f-string 不再是单个 STRING，而是 FSTRING_START / FSTRING_MIDDLE /
# FSTRING_END 加里面正常的表达式 token。于是 `return f"..."` 会被重排成
# `returnf"..."`（NAME 'returnf' + STRING），token 流一变签名校验就失败，整份文件退回
# **未压缩**原文——压缩率直接归零（实测 examples/photo_stats.py：10337 -> 10337 字节）。
_WORD = frozenset(
    item for item in (
        tokenize.NAME, tokenize.NUMBER, tokenize.STRING,
        getattr(tokenize, 'FSTRING_START', None),
    ) if item is not None
)

# lzma 参数网格：源码行首缩进规律强，pb/lc 的影响比默认值明显。只在采样上跑，
# 结果注入 STUB 的 filters=（FORMAT_RAW 解码必须拿到完全一致的参数）。
LZMA_GRID = ((3, 0, 0), (3, 0, 1), (3, 0, 2), (2, 0, 0), (4, 0, 0), (2, 0, 1), (4, 0, 1))
SAMPLE_CAP = 1 << 21

def _lzma_filters(lc, lp, pb, dict_size=DICT):
    return [{"id": lzma.FILTER_LZMA2, "dict_size": dict_size, "lc": lc, "lp": lp, "pb": pb,
             "mode": lzma.MODE_NORMAL, "nice_len": 273, "mf": lzma.MF_BT4, "depth": 0}]

# 语料实测（`zako_pack.py search`，7 组参数 × 6 个文件累计）：源码类数据 `pb=0` 全面优于
# 默认的 `pb=1`，`lc=4, lp=0, pb=0` 最省（累计 250408 vs 现有默认 251447，约 -0.4%）。
# 小文件上 `lc=2, pb=0` 略胜，差异在 0.3% 量级；需要逐文件最优就传 `search=True`
# （构建期多压几次采样，几秒成本）。
ENC_FILTERS = _lzma_filters(4, 0, 0)
DEC_FILTERS = [{"id": lzma.FILTER_LZMA2, "dict_size": DICT, "lc": 4, "lp": 0, "pb": 0}]

def decode_filters(enc_filters):
    """编码参数 -> 解码参数（解码只认 id/dict_size/lc/lp/pb）。"""

    item = enc_filters[0]
    return [{"id": item["id"], "dict_size": item["dict_size"],
             "lc": item["lc"], "lp": item["lp"], "pb": item["pb"]}]

STUB_ESCAPE = '''# coding: latin-1
# zako-pack-container: escape
import sys,tempfile,os
try:
 from _lzma import decompress as _D,FORMAT_RAW as _FR
except ImportError:
 from lzma import decompress as _D,FORMAT_RAW as _FR
_P=__PAIRS__
_S=(
__PAYLOAD__
)
def _unpack(t):
 d=t.encode('latin-1')
 for a,b in _P: d=d.replace(a,b)
 return d
def _run(src):
 d=tempfile.mkdtemp(prefix='_zpk')
 p=os.path.join(d,'module.py')
 with open(p,'w',encoding='utf-8',newline='') as f:
  f.write(src)
 exec(compile(src,p,'exec'),{'__name__':'__main__','__file__':p,'__builtins__':__builtins__})
_run(_D(_unpack(_S),format=_FR,filters=__FILTERS__).decode('utf-8'))
'''

STUB_BASE64 = '''# coding: latin-1
# zako-pack-container: base64
import sys,tempfile,os
from binascii import a2b_base64 as _B
try:
 from _lzma import decompress as _D,FORMAT_RAW as _FR
except ImportError:
 from lzma import decompress as _D,FORMAT_RAW as _FR
_S=(
__PAYLOAD__
)
def _run(src):
 d=tempfile.mkdtemp(prefix='_zpk')
 p=os.path.join(d,'module.py')
 with open(p,'w',encoding='utf-8',newline='') as f:
  f.write(src)
 exec(compile(src,p,'exec'),{'__name__':'__main__','__file__':p,'__builtins__':__builtins__})
_run(_D(_B(_S.encode('ascii')),format=_FR,filters=__FILTERS__).decode('utf-8'))
'''

# 旧格式（251 进制）外壳：只用于 `--container base251` 或读老产物。
STUB_BASE251 = '''# coding: latin-1
# zako-pack-container: base251
import sys,tempfile,os
import lzma
_A=bytes(b for b in range(256) if b not in {0,10,13,34,92})
_T=bytes((_A.index(b) if b in _A else 0) for b in range(256))
_S=(
__PAYLOAD__
)
def _unpack(t):
 d=t.encode('latin-1').translate(_T)
 v=0
 for c in d[:8]: v=v*251+c
 n=v
 o=bytearray()
 for j in range(8,len(d),193):
  x=0
  for c in d[j:j+193]: x=x*251+c
  o+=x.to_bytes(192,'big')
 cnt=len(o)//192
 cut=(cnt-1)*192
 return bytes(o[:cut]+o[cut+cnt*192-n:])
def _run(src):
 d=tempfile.mkdtemp(prefix='_zpk')
 p=os.path.join(d,'module.py')
 with open(p,'w',encoding='utf-8',newline='') as f:
  f.write(src)
 exec(compile(src,p,'exec'),{'__name__':'__main__','__file__':p,'__builtins__':__builtins__})
_run(lzma.decompress(_unpack(_S),format=lzma.FORMAT_RAW,filters=__FILTERS__).decode('utf-8'))
'''

STUBS = {'escape': STUB_ESCAPE, 'base64': STUB_BASE64, 'base251': STUB_BASE251}
CONTAINER_MARK = '# zako-pack-container: '
STREAM_MARK = '# zako-pack-streams: 1'

# 多流外壳：骨架（字面量换成 \x01 占位）与字面量流（\x02 分隔）各压一遍，
# 运行期用 `''.join(chain.from_iterable(zip(parts, lits)))` 重组——join/chain 都在 C 层，
# 实测 50 万个占位符约 65ms（见 <PROJECT_ROOT>\zako_rejoin_bench.py）。
# 对**生成代码**省 2-3%（实测 -3.09% / -3.32% / -2.16%），对**手写源码**反而涨 4-5%
# （骨架丢掉上下文，LZMA 匹配变差），所以只在"确实更小"时才采用。
STUB_ESCAPE_STREAMS = '''# coding: latin-1
# zako-pack-container: escape
# zako-pack-streams: 1
import sys,tempfile,os
from itertools import chain
try:
 from _lzma import decompress as _D,FORMAT_RAW as _FR
except ImportError:
 from lzma import decompress as _D,FORMAT_RAW as _FR
_P=__PAIRS__
_S=(
__PAYLOAD__
)
def _unpack(t):
 d=t.encode('latin-1')
 for a,b in _P: d=d.replace(a,b)
 return d
def _run(src):
 d=tempfile.mkdtemp(prefix='_zpk')
 p=os.path.join(d,'module.py')
 with open(p,'w',encoding='utf-8',newline='') as f:
  f.write(src)
 exec(compile(src,p,'exec'),{'__name__':'__main__','__file__':p,'__builtins__':__builtins__})
_b=_unpack(_S)
_n=int.from_bytes(_b[:4],'big')
_p=_D(_b[4:4+_n],format=_FR,filters=__FILTERS__).decode('utf-8').split('\\x01')
_l=_D(_b[4+_n:],format=_FR,filters=__FILTERS__).decode('utf-8').split('\\x02')
_run(''.join(chain.from_iterable(zip(_p,_l)))+_p[-1])
'''

def _tokens(text):
    return [(t.type, t.string, t.start[0], t.start[1])
            for t in tokenize.generate_tokens(io.StringIO(text).readline)]

def _signature(text, newline_blind=False):
    """token 签名：忽略注释/空行；``newline_blind`` 时把行尾差异也忽略。

    `NEWLINE` 的串是 `'\\n'` 还是 `'\\r\\n'` 会进签名，于是**CRLF 文件的重排永远"不保真"**
    并静默回退原文（Windows 上一整类文件的压缩直接失效）。行尾归一化之后要用这个开关去
    比对，才能既接受 CRLF->LF 又不放过真正的语义变化（例如三引号字符串里真的躺着 CRLF）。
    """

    items = []
    for ty, s, _, _ in _tokens(text):
        if ty in SKIP:
            continue
        if newline_blind and ty in (tokenize.NEWLINE, tokenize.NL):
            s = '\n'
        items.append((ty, s))
    return items

def _structure_signature(text):
    """块结构签名：只留 INDENT/DEDENT/NEWLINE 的类型序列。

    缩进归一化（每层 1 个空格）会改 `INDENT` 的**串**，而串不在这个签名里；块结构一变
    （少一层/多一层）序列长度就会变，这里正好挡住。没有这道校验，缩进改错是"签名看不出来"
    的静默语义变化。
    """

    keep = (tokenize.INDENT, tokenize.DEDENT, tokenize.NEWLINE)
    return tuple(ty for ty, _, _, _ in _tokens(text) if ty in keep)

def _normalized_indent(raw, stack):
    """把某行的原始缩进映射成"第几层"（每层 1 个空格）；不确定就返回 None。

    用**原始缩进串**做栈的键：更深（前缀关系）就压栈，更浅且已知就弹栈。遇到"更浅但栈里
    没有"的缩进（同一文件里混用不同宽度的缩进风格）直接放弃归一化，保持原样最安全。
    """

    if raw == stack[-1]:
        return ' ' * (len(stack) - 1)
    if len(raw) > len(stack[-1]) and raw.startswith(stack[-1]):
        stack.append(raw)
        return ' ' * (len(stack) - 1)
    if raw in stack:
        while len(stack) > 1 and stack[-1] != raw:
            stack.pop()
        return ' ' * (len(stack) - 1)
    return None

def compact_source(text, normalize_indent=True):
    """token 级最小间隔重排：不改 token 串，只删注释/空行/多余空白、摊平续行、缩进归一化。"""

    lines = text.split('\n')
    out = []
    buf = []
    prev = None
    prefix = ''
    stack = ['']
    for ty, s, row, col in _tokens(text):
        if ty in (tokenize.COMMENT, tokenize.NL, tokenize.ENDMARKER,
                  tokenize.INDENT, tokenize.DEDENT):
            continue
        if ty == tokenize.NEWLINE:
            out.append(prefix + ''.join(buf) + '\n')
            buf, prev, prefix = [], None, ''
            continue
        if not buf:
            raw = lines[row - 1][:col] if row - 1 < len(lines) else ''
            if normalize_indent:
                normalized = _normalized_indent(raw, stack)
                if normalized is None:
                    normalize_indent = False        # 放弃归一化，后面一律用原始缩进
                    prefix = raw
                else:
                    prefix = normalized
            else:
                prefix = raw
        need = False
        if prev is not None:
            pt, ps = prev
            if pt in _WORD and ty in _WORD:
                need = True
            # `1 .real`：数字后面跟一个独立的点号，粘起来会变成浮点字面量 `1.`。
            if pt == tokenize.NUMBER and ty == tokenize.OP and s == '.':
                need = True
            if pt == tokenize.OP and ps in ('-', '+') and ty == tokenize.NUMBER and s[0] == ps:
                need = True
        if need:
            buf.append(' ')
        buf.append(s)
        prev = (ty, s)
    if buf:
        out.append(prefix + ''.join(buf) + '\n')
    got = ''.join(out)
    if text and not text.endswith('\n') and got.endswith('\n'):
        got = got[:-1]
    return got

def _fix_cookie(text):
    head = text.split('\n', 2)[:2]
    if any('coding' in h and 'utf-8' not in h.lower() and 'utf8' not in h.lower() for h in head):
        for i, h in enumerate(head):
            if 'coding' in h:
                head[i] = h.split('coding:')[0] + 'coding: utf-8' + ('-' + h.split('coding:')[1].split('-', 1)[1]
                                                                    if '-' in h.split('coding:')[1] else '')
        rest = '\n'.join(text.split('\n')[2:])
        return '\n'.join(head) + '\n' + rest
    return text

# ---------------------------------------------------------------- 容器编码

def _wrap_base251(blob):
    body = []
    head = len(blob)
    hd = []
    for _ in range(8):
        head, r = divmod(head, BASE)
        hd.append(ALPHA[r])
    packed = bytes(reversed(hd))
    for i in range(0, len(blob), CHUNK):
        part = blob[i:i + CHUNK]
        part = b'\x00' * (CHUNK - len(part)) + part
        v = int.from_bytes(part, 'big')
        digs = []
        for _ in range(DIGITS):
            v, r = divmod(v, BASE)
            digs.append(ALPHA[r])
        digs.reverse()
        body.append(bytes(digs))
    return (packed + b''.join(body)).decode('latin-1')

def _unwrap_base251(payload):
    digits = payload.encode('latin-1').translate(_DIGIT_TABLE)
    v = 0
    for value in digits[:8]:
        v = v * BASE + value
    n = v
    out = bytearray()
    for j in range(8, len(digits), DIGITS):
        x = 0
        for value in digits[j:j + DIGITS]:
            x = x * BASE + value
        out += x.to_bytes(CHUNK, 'big')
    cnt = len(out) // CHUNK
    cut = (cnt - 1) * CHUNK
    return bytes(out[:cut]) + bytes(out[cut + cnt * CHUNK - n:])

def _wrap_escape(blob):
    """原始字节照抄，只有 6 个值（5 个禁用字节 + 转义符）写成两字节。"""

    table = {target: bytes((ESCAPE, code))
             for code, target in zip(_ESC_CODES, _ESC_TARGETS)}
    out = bytearray()
    for value in blob:
        pair = table.get(value)
        if pair is None:
            out.append(value)
        else:
            out += pair
    return bytes(out).decode('latin-1')

def _unwrap_escape(payload):
    data = payload.encode('latin-1')
    for pair, target in _STUB_PAIRS:
        data = data.replace(pair, target)
    return data

def _wrap_base64(blob):
    return base64.b64encode(blob).decode('ascii')

def _unwrap_base64(payload):
    return binascii.a2b_base64(payload.encode('ascii'))

def container_encode(blob, container):
    if container == 'escape':
        return _wrap_escape(blob)
    if container == 'base64':
        return _wrap_base64(blob)
    if container == 'base251':
        return _wrap_base251(blob)
    raise ValueError('unknown container %r; choose one of %s' % (container, CONTAINERS))

def container_decode(payload, container):
    if container == 'escape':
        return _unwrap_escape(payload)
    if container == 'base64':
        return _unwrap_base64(payload)
    if container == 'base251':
        return _unwrap_base251(payload)
    raise ValueError('unknown container %r' % container)

def detect_container(packed_text):
    """从外壳里的标记认出容器；没有标记的老产物按 251 进制处理。"""

    for line in packed_text.split('\n', 6):
        if line.startswith(CONTAINER_MARK):
            name = line[len(CONTAINER_MARK):].strip()
            if name in CONTAINERS:
                return name
    if '_T=' in packed_text or '_A=bytes(' in packed_text:
        return 'base251'
    if 'a2b_base64' in packed_text:
        return 'base64'
    return 'base251'

def _split_payload(payload):
    return '\n'.join('"%s"' % payload[i:i + PAYLOAD_LINE]
                     for i in range(0, len(payload), PAYLOAD_LINE))

def _line_offsets(text):
    offsets = [0]
    for line in text.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    return offsets

def split_streams(text):
    """把源码切成 (骨架, 字面量流)，不保真就返回 None。

    用 token 的**位置**在原文上切片（不是重新拼 token）：重排后的源码里 token 之间的空格
    是有意义的（`return f"x"`），重拼会丢。切完立刻重组校验一遍——源码里真有 `\\x01`/`\\x02`
    这类控制字符时会不一致，那就老实放弃多流。
    """

    offsets = _line_offsets(text)
    spans = []
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type in (tokenize.STRING, tokenize.NUMBER):
            spans.append((token.start, token.end))
    if not spans:
        return None
    skeleton = []
    literals = []
    last = 0
    for (start_row, start_col), (end_row, end_col) in spans:
        start = offsets[start_row - 1] + start_col
        end = offsets[end_row - 1] + end_col
        if start < last:
            return None
        skeleton.append(text[last:start])
        skeleton.append('\x01')
        literals.append(text[start:end])
        last = end
    skeleton.append(text[last:])
    sk = ''.join(skeleton)
    lit = '\x02'.join(literals)
    if rejoin_streams(sk, lit) != text:
        return None
    return sk, lit, len(literals)

def rejoin_streams(skeleton, literals):
    parts = skeleton.split('\x01')
    items = literals.split('\x02')
    return ''.join(part + literal for part, literal in zip(parts, items)) + parts[-1]

def _stub_for(container, payload, dec_filters, streams=False):
    stub = STUB_ESCAPE_STREAMS if (streams and container == 'escape') else STUBS[container]
    stub = stub.replace('__FILTERS__', repr(dec_filters))
    if container == 'escape':
        stub = stub.replace('__PAIRS__', repr(_STUB_PAIRS))
    return stub.replace('__PAYLOAD__', _split_payload(payload))

# ---------------------------------------------------------------- 压缩 / 重排

def compact(text, normalize_indent=True):
    """重排并校验保真：返回 (源码, 是否保真)。

    步骤：先把行尾统一成 `\\n`（Python 自己读源码时也是通用换行，所以这一步等价），
    再 token 级重排（含缩进归一化），然后**三道**校验：

    * 重排前后 token 签名一致（放行行尾归一化带来的 NEWLINE 差异）；
    * 原文（归一化前）与归一化后的签名在"行尾无关"口径下一致——挡住"三引号字符串里
      真的嵌着 CRLF"这类会改变运行期字符串值的情况；
    * 块结构签名（INDENT/DEDENT/NEWLINE 序列）一致——挡住缩进归一化改错层次。

    不保真、或者源文件本身分不了词（语法错/半截文件）时**回退原文**，宁大不错。

    ``normalize_indent=False`` 保留原始缩进宽度：缩进归一化会改 `INDENT` token 的**串**，
    如果有脚本自读源码、按 token 串（含缩进空白）做哈希自校验，就会判自己"被改过"。
    本项目管线自带的完整性校验已经对缩进宽度不敏感（见 transforms/security/integrity.py），
    但第三方脚本未必，所以留这个开关。
    """

    normalized = text.replace('\r\n', '\n').replace('\r', '\n')
    try:
        small = compact_source(normalized, normalize_indent=normalize_indent)
        faithful = (
            _signature(small) == _signature(normalized)
            and _signature(text, newline_blind=True) == _signature(normalized, newline_blind=True)
            and _structure_signature(small) == _structure_signature(normalized)
        )
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return text, False
    return (small if faithful else text), faithful

def choose_filters(raw):
    """在采样上跑 lzma 参数网格，返回最省的编码参数（解码参数由 decode_filters 派生）。"""

    if len(raw) > SAMPLE_CAP:
        half = SAMPLE_CAP // 2
        sample = raw[:half] + raw[-half:]
    else:
        sample = raw
    best = None
    best_size = None
    for lc, lp, pb in LZMA_GRID:
        filters = _lzma_filters(lc, lp, pb)
        try:
            size = len(lzma.compress(sample, format=lzma.FORMAT_RAW, filters=filters))
        except lzma.LZMAError:
            continue
        if best_size is None or size < best_size:
            best, best_size = filters, size
    return best or ENC_FILTERS, best_size

def pack(src_text, stats=None, container=DEFAULT_CONTAINER, search=False, streams=False,
         normalize_indent=True):
    """源码文本 -> 打包后的 .py 文本。

    ``stats`` 传入 dict 时回填 ``compacted`` / ``source_bytes`` / ``small_bytes`` /
    ``blob_bytes`` / ``packed_bytes`` / ``container`` / ``filters`` / ``worthwhile`` /
    ``streams`` / ``stream_gain`` / ``indent_normalized``。

    ``streams=True`` 时把"骨架 + 字面量流"分开压，**只有确实更小才采用**（手写源码上
    分流的压缩率反而更差，见模块头部说明）。
    """

    if container not in CONTAINERS:
        raise ValueError('unknown container %r; choose one of %s' % (container, CONTAINERS))
    text = _fix_cookie(src_text)
    small, faithful = compact(text, normalize_indent=normalize_indent)
    source_bytes = len(text.encode('utf-8'))
    raw = small.encode('utf-8')
    enc_filters = ENC_FILTERS
    if search:
        enc_filters, _ = choose_filters(raw)
    blob = lzma.compress(raw, format=lzma.FORMAT_RAW, filters=enc_filters)
    used_streams = False
    gain = 0
    if streams and container == 'escape':
        split = split_streams(small)
        if split is not None:
            skeleton, literals, _ = split
            blob_a = lzma.compress(skeleton.encode('utf-8'), format=lzma.FORMAT_RAW,
                                   filters=enc_filters)
            blob_b = lzma.compress(literals.encode('utf-8'), format=lzma.FORMAT_RAW,
                                   filters=enc_filters)
            if len(blob_a) + len(blob_b) + 4 < len(blob):
                gain = len(blob) - (len(blob_a) + len(blob_b) + 4)
                blob = len(blob_a).to_bytes(4, 'big') + blob_a + blob_b
                used_streams = True
    payload = container_encode(blob, container)
    out = _stub_for(container, payload, decode_filters(enc_filters), streams=used_streams)
    if stats is not None:
        stats.update({
            'compacted': faithful,
            'source_bytes': source_bytes,
            'small_bytes': len(raw),
            'blob_bytes': len(blob),
            'packed_bytes': len(out.encode('latin-1')),
            'container': container,
            'filters': enc_filters,
            'streams': used_streams,
            'stream_gain': gain,
            'indent_normalized': normalize_indent,
            'worthwhile': len(out.encode('latin-1')) < source_bytes,
        })
    return out, len(raw), len(blob)

def unpack(packed_text):
    """打包后的 .py 文本 -> 还原源码文本（自动认容器，兼容老产物）。"""

    lines = packed_text.split('\n')
    try:
        i = lines.index('_S=(')
    except ValueError:
        raise ValueError('不是本工具打的包')
    segs = []
    for ln in lines[i + 1:]:
        if ln.rstrip('\r') == ')':
            break
        ln = ln.strip('\r')
        if len(ln) >= 2 and ln[0] == '"' and ln[-1] == '"':
            segs.append(ln[1:-1])
    if not segs:
        raise ValueError('载荷缺失')
    container = detect_container(packed_text)
    filters = DEC_FILTERS
    marker = 'filters='
    if marker in packed_text:
        head = packed_text[packed_text.index(marker) + len(marker):]
        literal = head.split(').decode', 1)[0].rstrip()
        try:
            filters = eval(literal, {'__builtins__': {}})  # noqa: S307 - 只解析自己的字面量
        except Exception:  # noqa: BLE001
            filters = DEC_FILTERS
    data = container_decode(''.join(segs), container)
    if STREAM_MARK in packed_text:
        size = int.from_bytes(data[:4], 'big')
        skeleton = lzma.decompress(data[4:4 + size], format=lzma.FORMAT_RAW,
                                   filters=filters).decode('utf-8')
        literals = lzma.decompress(data[4 + size:], format=lzma.FORMAT_RAW,
                                   filters=filters).decode('utf-8')
        return rejoin_streams(skeleton, literals)
    return lzma.decompress(data, format=lzma.FORMAT_RAW,
                           filters=filters).decode('utf-8')

def _read(path):
    with open(path, 'rb') as f:
        raw = f.read()
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('latin-1')

# 自检用例：(名字, 源码, 期望 stdout 或 None 表示只做往返)。
# 重点是 3.12+ 的 f-string token 化：`return f"..."`、嵌套引号、多行 f-string。
SELFTEST = [
    ('fstring_after_keyword', 'def f(x):\n    return f"v={x}"\n\n\nprint(f(1))\n', 'v=1\n'),
    ('fstring_nested_quote', 'x = 1\ny = 2\nprint(f"{f\'{x}\' if x else y}")\n', '1\n'),
    ('fstring_multiline', 'x = 3\nprint(f"{\n    x + 1\n}")\n', '4\n'),
    ('fstring_adjacent_string', 'x = 1\nprint(f"a{x}" "b")\n', 'a1b\n'),
    ('fstring_in_ternary', 'x = 2\nprint("big" if x > 1 else f"small{x}")\n', 'big\n'),
    ('number_dot_name', 'x = 1\nprint(x .bit_length(), (5).bit_length())\n', '1 3\n'),
    ('walrus_lambda_decorator',
     'def d(fn):\n    return fn\n\n\n@d\ndef g(v):\n    return (n := v * 2) + n\n\n\nprint(g(3), (lambda q: q + 1)(4))\n', '12 5\n'),
    ('comments_only', '# a\n\n# b\n', None),
    ('tabs_crlf', 'def f():\n\tx = 1\r\n\treturn x\r\n\r\n\r\nprint(f())\r\n', '1\n'),
    ('no_trailing_newline', 'print("tail")', 'tail\n'),
    ('semicolons_and_slices', 'a = [1, 2, 3]; print(a[1:], a[::-1], a[0])\n', '[2, 3] [3, 2, 1] 1\n'),
    # 缩进归一化：4 空格 / 2 空格 / 制表符 / 混合兄弟块，都要保持块结构
    ('indent_four_spaces',
     'def f(n):\n    if n:\n        for i in range(n):\n            print(i)\n    return n\n\n\nf(2)\n', '0\n1\n'),
    ('indent_two_spaces',
     'def f(n):\n  if n:\n    return "yes"\n  return "no"\n\n\nprint(f(1), f(0))\n', 'yes no\n'),
    ('indent_tabs', 'def f():\n\tif True:\n\t\treturn 7\n\treturn 0\n\n\nprint(f())\n', '7\n'),
    ('indent_nested_class',
     'class A:\n    class B:\n        def m(self):\n            return 3\n\n\nprint(A.B().m())\n', '3\n'),
]

# 3.12 之前 f-string 里不能换行（PEP 701 才放开），这类用例在 3.9 上源码本身就是语法错。
_NEEDS_312 = frozenset(('fstring_multiline',))

def selftest(verbose=True, containers=CONTAINERS):
    """打包器自检：往返保真 + 产物真的能跑（与原生 stdout/退出码逐字节比）。"""

    import subprocess
    import tempfile

    failures = []
    skipped = 0
    checked = 0
    for name, source, expected in SELFTEST:
        if name in _NEEDS_312 and sys.version_info < (3, 12):
            skipped += 1
            continue
        for container in containers:
            stats = {}
            try:
                packed, _, _ = pack(source, stats, container=container)
            except BaseException as exc:  # noqa: BLE001
                failures.append('%s/%s: pack 异常 %s: %s'
                                % (name, container, type(exc).__name__, exc))
                continue
            # 关键断言：重排必须**真的生效**。只看往返保真会漏掉"重排失败->静默回退原文"
            # 这个 bug（回退后原文当然保真，但压缩等于没做）。
            if not stats.get('compacted'):
                failures.append('%s/%s: 重排回退原文（压缩失效），源 %d 字节'
                                % (name, container, stats.get('source_bytes', -1)))
                continue
            try:
                restored = unpack(packed)
            except BaseException as exc:  # noqa: BLE001
                failures.append('%s/%s: unpack 异常 %s: %s'
                                % (name, container, type(exc).__name__, exc))
                continue
            if _signature(restored, newline_blind=True) != _signature(source, newline_blind=True):
                failures.append('%s/%s: 往返 token 流不一致（忽略注释/空行/行尾）'
                                % (name, container))
                continue
            if _structure_signature(restored) != _structure_signature(source):
                failures.append('%s/%s: 往返块结构（INDENT/DEDENT）不一致' % (name, container))
                continue
            checked += 1
            if expected is None:
                continue
            with tempfile.TemporaryDirectory() as folder:
                path = os.path.join(folder, 'packed.py')
                with open(path, 'w', encoding='latin-1', newline='\n') as handle:
                    handle.write(packed)
                got = subprocess.run([sys.executable, '-u', path], capture_output=True,
                                     text=True, stdin=subprocess.DEVNULL, timeout=300)
            if (got.returncode, got.stdout) != (0, expected):
                tail = (got.stderr.strip().splitlines() or [''])[-1][:110]
                failures.append('%s/%s: 产物跑错 rc=%d stdout=%r 期望 %r %s'
                                % (name, container, got.returncode, got.stdout[:40],
                                   expected[:40], tail))
    if verbose:
        print('  containers=%s  用例 %d，实际校验 %d 次，跳过 %d'
              % (','.join(containers), len(SELFTEST), checked, skipped))

    # 多流：合成一份"字面量又多又长"的源码（分流在这种输入上才划算），强制走一次。
    # 实测这份合成源码分流省 ~13%（见 <PROJECT_ROOT>\zako_stream_case.py）。
    synthetic = ''.join('x%d=%d;' % (index, 10 ** 30 + index * 7919) for index in range(2000))
    stats = {}
    try:
        packed, _, _ = pack(synthetic, stats, streams=True)
        restored = unpack(packed)
        adopted = bool(stats.get('streams'))
        if restored != synthetic:
            failures.append('streams: 重组后与原文不一致')
        elif not adopted:
            failures.append('streams: 该用例本应更省却没被采用（分流逻辑没生效）')
        else:
            checked += 1
            with tempfile.TemporaryDirectory() as folder:
                path = os.path.join(folder, 'streams.py')
                with open(path, 'w', encoding='latin-1', newline='\n') as handle:
                    handle.write(packed)
                got = subprocess.run([sys.executable, '-u', path], capture_output=True,
                                     text=True, stdin=subprocess.DEVNULL, timeout=300)
            if got.returncode != 0:
                tail = (got.stderr.strip().splitlines() or [''])[-1][:110]
                failures.append('streams: 产物 rc=%d %s' % (got.returncode, tail))
            elif verbose:
                print('  streams 采用=True，省 %d 字节（%.2f%%），产物 rc=0'
                      % (stats['stream_gain'],
                         100.0 * stats['stream_gain']
                         / max(1, stats['blob_bytes'] + stats['stream_gain'])))
    except BaseException as exc:  # noqa: BLE001
        failures.append('streams: 异常 %s: %s' % (type(exc).__name__, exc))

    if failures:
        print('SELFTEST FAIL: %d 项（%d/%d 通过）'
              % (len(failures), checked, len(SELFTEST) * len(containers)))
        for item in failures[:20]:
            print('  FAIL %s' % item)
        return 1
    print('SELFTEST PASS: %d 用例 × %d 容器 = %d 次校验（跳过 %d 个版本不适用）'
          % (len(SELFTEST) - skipped, len(containers), checked, skipped))
    return 0

def search(paths, sample=SAMPLE_CAP):
    """对给定文件跑 lzma 参数网格，报每个文件的最省组合与全语料最优组合。"""

    totals = {}
    for (lc, lp, pb) in LZMA_GRID:
        totals[(lc, lp, pb)] = 0
    for path in paths:
        text = _read(path)
        small, _ = compact(_fix_cookie(text))
        raw = small.encode('utf-8')
        if len(raw) > sample:
            half = sample // 2
            raw = raw[:half] + raw[-half:]
        row = []
        for key in LZMA_GRID:
            size = len(lzma.compress(raw, format=lzma.FORMAT_RAW,
                                     filters=_lzma_filters(*key)))
            totals[key] += size
            row.append((size, key))
        row.sort()
        print('%-46s %8d 最优 %s %d  次优 %s %d'
              % (os.path.basename(path), len(raw), row[0][1], row[0][0], row[1][1], row[1][0]))
    print()
    print('全语料累计（越小越好）：')
    for key, size in sorted(totals.items(), key=lambda item: item[1]):
        print('  lc=%d lp=%d pb=%d  %d' % (key[0], key[1], key[2], size))
    return 0

def main(argv):
    args = [item for item in argv[1:] if not item.startswith('--')]
    flags = [item for item in argv[1:] if item.startswith('--')]
    container = DEFAULT_CONTAINER
    do_search = False
    do_streams = False
    normalize_indent = True
    for flag in flags:
        if flag.startswith('--container='):
            container = flag.split('=', 1)[1]
        elif flag == '--search':
            do_search = True
        elif flag == '--streams':
            do_streams = True
        elif flag == '--no-indent-norm':
            normalize_indent = False
        else:
            print('未知参数 %s' % flag)
            return 2

    if args and args[0] == 'selftest':
        return selftest()
    if args and args[0] == 'search':
        if len(args) < 2:
            print(__doc__)
            return 2
        return search(args[1:])
    if len(args) != 3 or args[0] not in ('pack', 'unpack', 'verify'):
        print(__doc__)
        return 2
    mode, a, b = args
    if mode == 'pack':
        src = _read(a)
        stats = {}
        out, small, blob = pack(src, stats, container=container, search=do_search,
                                streams=do_streams, normalize_indent=normalize_indent)
        with open(b, 'w', encoding='latin-1', newline='\n') as f:
            f.write(out)
        n = stats['source_bytes']
        packed_bytes = stats['packed_bytes']
        note = '' if stats['compacted'] else '  [重排未保真，回退原文]'
        if not stats['worthwhile']:
            note += '  [比原文还大，别用打包]'
        if stats['streams']:
            note += '  [多流：省 %d 字节]' % stats['stream_gain']
        print('原 %d -> 中间源码 %d -> lzma %d -> 成品 %d  (%.2f%%)  容器=%s%s'
              % (n, small, blob, packed_bytes, packed_bytes / max(1, n) * 100,
                 stats['container'], note))
        return 0
    if mode == 'unpack':
        got = unpack(_read(a))
        with open(b, 'w', encoding='utf-8', newline='') as f:
            f.write(got)
        print('还原 %d 字节（容器 %s）' % (len(got.encode('utf-8')), detect_container(_read(a))))
        return 0
    other = _read(b)
    same = (_signature(_read(a), newline_blind=True) == _signature(other, newline_blind=True)
            and _structure_signature(_read(a)) == _structure_signature(other))
    print('token 流 + 块结构等价（忽略注释/空行/行尾/缩进宽度）->', same)
    return 0 if same else 1

if __name__ == '__main__':
    sys.exit(main(sys.argv))
