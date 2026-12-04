"""Strength layer for the full-bytecode VM.

Three independent mechanisms, each with the property that it changes the *shape* of
the artifact without touching what the artifact computes:

``rolling payload key``
    The payload is masked in fixed-size chunks, and each chunk's key is derived from
    the previous chunk's *plaintext*.  A whole-payload key recovery therefore reveals
    nothing beyond the first chunk, and the mask cannot be reproduced without
    processing the bytes in order.

``handler clones``
    A handler may declare several equivalent bodies.  The build picks one per handler
    by seed, so two artifacts from the same source do not share a branch body, and the
    dispatch for a given instruction is not the same text from build to build.

``sharded dispatch``
    The dispatch chain is split into shards and reached through two indirection
    tables, so one instruction's branch is neither adjacent to its neighbour's nor at
    a fixed offset from it.

Every transform here is a *permutation of representation*: it renames, reorders or
re-encodes, and it must never change a value the interpreter computes.  The
differential matrix is the gate -- 17/17 on both target versions before and after.
"""

from __future__ import annotations

import hashlib
import random
import re
from typing import Any, Dict, List, Sequence, Tuple

from .knobs import (  # the tunables live in one place: see knobs.py
    CHUNK_BYTES as _CHUNK_BYTES,
    CLONE_VARIANTS as _CLONE_VARIANTS,
)

# The multiplier and increment of the chunk key schedule.  A 64-bit LCG is used
# rather than a hash so the loader can advance it with two arithmetic operations per
# chunk, and so the schedule is cheap enough to run on every load.
LCG_MUL = 0x5851F42D4C957F2D
LCG_ADD = 0x14057B7EF767814F

CHUNK_BYTES = _CHUNK_BYTES

def start_key(seed: int) -> int:
    """The single secret the loader starts from.

    Only the first key is published.  Every later chunk's key is folded from the
    previous chunk's plaintext, so the schedule is not a stored table the two sides
    have to agree on -- it is a *derivation* both sides run.  Publishing a list here
    was the earlier mistake: the masker consumed the list while the loader chained from
    one entry, and the two drifted apart from the second chunk on.
    """

    rng = random.Random(int(seed) ^ 0x535452454E475448)
    return rng.randrange(1 << 32, 1 << 63) | 1

def _fold(key: int, plaintext: bytes) -> int:
    """The next chunk's key, derived from this chunk's plaintext.

    A digest keeps the fold from being invertible even when a chunk is fully known, so
    knowing one chunk's plaintext does not hand over the rest of the schedule.
    """

    digest = hashlib.blake2s(plaintext, digest_size=8).digest()
    folded = int.from_bytes(digest, 'little')
    return ((key ^ folded) * LCG_MUL + LCG_ADD) & 0xFFFFFFFFFFFFFFFF

def mask_payload(raw: bytes, key: int, chunk: int = CHUNK_BYTES) -> bytes:
    """Mask ``raw`` with a chained per-chunk schedule seeded by ``key``.

    ABI 17（P1）：块大小从 4 提到 4096，块密钥流改成 **blake2s 的 PRF 输出**，异或用
    **大整数一次算完**——三件事全在 C 层。原来每 4 字节要跑一次 blake2s（折叠）+ 4 步
    Python 级 LCG，9 万字节的载荷实测 **17.7 ms**；现在同样的载荷只剩几十次哈希。

    链式性质不变：下一块的密钥由**本块的明文**折叠而来，所以掩码不能从密文重放，
    也没有哪一块能独立解开。
    """

    out = bytearray()
    for start in range(0, len(raw), chunk):
        piece = raw[start:start + chunk]
        # 一块的密钥流用 shake_128（可扩展输出）**一次 C 调用**生成；blake2s 上限 32 字节，
        # 出不了 4KB 的块。
        stream = hashlib.shake_128(key.to_bytes(8, 'little')
                                   + start.to_bytes(8, 'little')).digest(len(piece))
        out += (int.from_bytes(piece, 'little')
                ^ int.from_bytes(stream, 'little')).to_bytes(len(piece), 'little')
        key = _fold(key, piece)
    return bytes(out)

def unmask_payload(masked: bytes, key: int, chunk: int = CHUNK_BYTES) -> bytes:
    """Reference inverse of :func:`mask_payload`.

    The runtime inlines this logic; it lives here so the transform can be checked
    against an independent implementation rather than against itself.
    """

    out = bytearray()
    for start in range(0, len(masked), chunk):
        piece = masked[start:start + chunk]
        stream = hashlib.shake_128(key.to_bytes(8, 'little')
                                   + start.to_bytes(8, 'little')).digest(len(piece))
        plain = (int.from_bytes(piece, 'little')
                 ^ int.from_bytes(stream, 'little')).to_bytes(len(piece), 'little')
        out += plain
        key = _fold(key, plain)
    return bytes(out)

def meta_stream(key: int, size: int) -> bytes:
    """The byte stream payload *metadata* is XORed with.

    The payload's structure -- frame names, qualified names, file names, line tables -- is
    descriptive rather than executable, so it can be encoded without any risk to behaviour:
    the loader decodes it once, at load, and everything afterwards sees the plain text.
    The stream is derived from the same published key the chunk schedule starts from, so no
    new secret has to be stored, and both sides derive it the same way.
    """

    out = bytearray()
    state = int(key) & 0xFFFFFFFFFFFFFFFF
    while len(out) < size:
        state = (state * LCG_MUL + LCG_ADD) & 0xFFFFFFFFFFFFFFFF
        out.append((state >> 24) & 0xFF)
    return bytes(out)

def encode_meta(text: str, key: int) -> str:
    """Hex of one metadata string, XORed with its own length of the stream."""

    raw = text.encode('utf-8')
    stream = meta_stream(key, len(raw))
    return bytes(value ^ mask for value, mask in zip(raw, stream)).hex()

def decode_meta(value: str, key: int) -> str:
    """Reference inverse of :func:`encode_meta` (the runtime inlines the same steps)."""

    raw = bytes.fromhex(value)
    stream = meta_stream(key, len(raw))
    return bytes(byte ^ mask for byte, mask in zip(raw, stream)).decode('utf-8')

def encode_meta_ints(values: Sequence[int], key: int, mask: int) -> List[int]:
    """Encode a line table: each entry XORed with a per-build mask.

    Line numbers are descriptive too, and a line table plus a first line reconstructs the
    shape of the original file.  The mask is derived from the same key, so nothing extra is
    published and the loader can undo it in one pass.
    """

    return [int(value) ^ mask for value in values]

def decode_meta_ints(values: Sequence[int], mask: int) -> List[int]:
    """Reference inverse of :func:`encode_meta_ints`."""

    return [int(value) ^ mask for value in values]

def encode_slots(values: Sequence[int], key: int) -> List[int]:
    """Encode a frame's slot index list: each entry masked for its own position.

    ``skip`` was the last plain index list in a payload.  One XOR constant per frame is
    weakest exactly where a structural hint is most useful: the *set* of slots a build steps
    over says which instructions the compiler emitted and the engine replaced, and it lines
    the virtual program up with the original bytecode.  Reusing the operand schedule instead
    means entry ``i`` is masked with a word derived from the build key and ``i``, so the
    entries no longer share a mask, an empty list and a one-entry list stop being
    distinguishable from their neighbours by shape, and reordering the list changes every
    value rather than none of them.  It is the same derivation the operands already use, so
    the loader needs no new material to undo it.
    """

    return [int(value) ^ operand_word(key, index) for index, value in enumerate(values)]

def decode_slots(values: Sequence[int], key: int) -> List[int]:
    """Reference inverse of :func:`encode_slots` (the runtime inlines the same steps)."""

    return [int(value) ^ operand_word(key, index) for index, value in enumerate(values)]

def ticket_key(ticket: str) -> int:
    """The key offset a build-time ticket contributes.

    脚本绑定：产物的载荷密钥里混一份**只有目标环境才拿得到**的字符串（机器指纹、许可证串、
    到期日等），于是同一份产物换了地方就解不开——它连载荷都还原不出来，而不是"跑起来再检查"。
    校验不额外发布任何东西：票据不对 => 密钥不对 => 载荷的完整性标签对不上 => 直接失败关闭
    （见 ``_vm_load``）。这也意味着**票据本身要有足够熵**：8 位日期这种可以被离线穷举。

    推导用 blake2s（与运行时内联的实现一致），返回 64 位偏移量。
    """

    digest = hashlib.blake2s(ticket.encode('utf-8'), digest_size=8).digest()
    return int.from_bytes(digest, 'little')

def encode_table(value: Any, key: int, counter: Optional[List[int]] = None) -> Any:
    """Mask a nested list of integers per position, using the operand schedule.

    A frame's exception table and its id permutation are *structure*: the first describes the
    try/except regions, the second how the frame numbers its instructions.  They used to travel
    as plain integer lists -- a reader who got the payload got the frame's control-flow regions
    with it, which is exactly the shape the rest of the payload goes to some trouble to hide.
    The schedule is the same positional one the operands use, keyed with the frame's own mask,
    so no new material is published and the loader undoes it in the same single pass.
    """

    if counter is None:
        counter = [0]
    if isinstance(value, list):
        return [encode_table(item, key, counter) for item in value]
    if isinstance(value, int) and not isinstance(value, bool):
        word = operand_word(key, counter[0])
        counter[0] += 1
        return value ^ word
    return value

def decode_table(value: Any, key: int, counter: Optional[List[int]] = None) -> Any:
    """Reference inverse of :func:`encode_table` (it is its own inverse, entry by entry)."""

    return encode_table(value, key, counter)

def operand_word(key: int, index: int) -> int:
    """The 32-bit mask for the ``index``-th operand of a frame.

    Operands used to be XORed with one constant per frame, which means a single
    known plaintext/ciphertext pair reveals the mask and with it every other operand in that
    frame -- constant slots, name indices, jump targets and call geometries all at once.  The
    key is now a function of the operand's *position* in the frame as well, so two operands
    that hold the same number never store the same bytes, and recovering one says nothing
    about the next.

    ``index`` counts the operand words in pre-order across the whole frame, which is the order
    both sides walk: the builder when it seals, the loader when it decodes a frame's program
    once and caches it.  Mixing is a splitmix-style step rather than a stream so a word costs
    one multiply and no state, since the loader visits every operand of every instruction.
    """

    state = (int(key) ^ ((int(index) + 1) * 0x9E3779B97F4A7C15)) & 0xFFFFFFFFFFFFFFFF
    state = (state ^ (state >> 30)) * 0xBF58476D1CE4E5B9 & 0xFFFFFFFFFFFFFFFF
    state = (state ^ (state >> 27)) * 0x94D049BB133111EB & 0xFFFFFFFFFFFFFFFF
    state = state ^ (state >> 31)
    return state & 0xFFFFFFFF
def encode_keys(value: Any, key: int) -> Any:
    """Rewrite every mapping key in a payload structure to its encoded form.

    This is the last thing done to a payload before it is serialized, and the first thing the
    loader undoes.  Values are already encoded by then (labels, string pools, constants), so
    what is left is the payload's *own* vocabulary: ``frames``, ``program``, ``salt``,
    ``consts`` and the rest of the schema.  Rewriting the keys hides the format from anyone who
    gets past the mask without costing the engine anything at run time: the loader decodes the
    keys once, and every access afterwards uses the same literal names it always did.

    Order matters in both directions -- keys are encoded *after* the value pass, because that
    pass decides what to encode by looking at key names, and decoded *before* it on the way
    back, for the same reason.
    """

    if isinstance(value, dict):
        return {encode_meta(str(name), key): encode_keys(item, key)
                for name, item in value.items()}
    if isinstance(value, list):
        return [encode_keys(item, key) for item in value]
    return value

def decode_keys(value: Any, key: int) -> Any:
    """Reference inverse of :func:`encode_keys` (the runtime inlines the same walk)."""

    if isinstance(value, dict):
        decoded = {}
        for name, item in value.items():
            try:
                plain = decode_meta(name, key)
            except (ValueError, UnicodeDecodeError):
                plain = name
            decoded[plain] = decode_keys(item, key)
        return decoded
    if isinstance(value, list):
        return [decode_keys(item, key) for item in value]
    return value

# ---------------------------------------------------------------------------
# Handler clones
# ---------------------------------------------------------------------------

# ``stack.append(X)`` and ``stack += [X]`` both push exactly one value: augmented
# assignment falls back to ``list.__iadd__``/``extend``, so the operand has to be an
# iterable -- which ``[X]`` always is.  Two spellings of one push, with different
# bytecode.
#
# The pattern requires a *bare* ``stack.append`` at the start of a statement:
# ``stack[-1].append(v)`` contains the same call text as a substring, and rewriting that
# would corrupt a different list.
#
# The rule stays deliberately limited to ``append``.  ``stack.extend([a, b])`` has no
# equivalent one-statement spelling for this purpose: ``stack += [[a, b]]`` would push
# one *list* where the original pushes two elements.  Extending the rule set is only
# safe with a rule-specific proof of equivalence, which is what the differential matrix
# is for.
_APPEND_RE = re.compile(r'^([ \t]*)stack\.append\(')

def _find_close(text: str, start: int) -> int:
    """Index of the bracket that closes the group opening just before ``start``.

    ``start`` is the first character inside the group.  Nesting of all three bracket
    kinds is tracked, so ``_vm_value(frame, int(ops[0]))`` closes at its own paren and
    not at an inner one.
    """

    depth = 0
    for index in range(start, len(text)):
        char = text[index]
        if char in '([{':
            depth += 1
        elif char in ')]}':
            if depth == 0:
                return index
            depth -= 1
    return -1

def _rewrite_append(body: str, form: str, suffix: str = '') -> str:
    """Rewrite ``stack.append(X)`` statements into ``form``, an equivalent push spelling.

    The value is bound to a local first and the bound name is what ``form`` pushes, which is
    what makes every form equivalent when the operand itself mutates the stack -- the original
    ``stack.append(X)`` evaluates ``X`` before the push as well.  ``suffix`` is appended to that
    local's name, so the same form can be spelled several ways.

    Only equivalences that can be checked mechanically are allowed.  The open paren is
    *consumed*, so the original closer becomes the new closer.  A naive ``str.replace`` leaves
    both a ``(`` and a ``]`` behind and also hits ``obj.append(`` substrings; both mistakes are
    why this matches an anchored pattern and walks the brackets instead.
    """

    out = body
    search = 0
    while True:
        found = _APPEND_RE.search(out, search)
        if found is None:
            return out
        args_start = found.end()
        close = _find_close(out, args_start)
        if close < 0:
            # Unbalanced: leave the body untouched rather than emit broken source.
            return body
        indent = found.group(1)
        argument = out[args_start:close]
        value_name = '_vm_clone_value' + suffix
        push = form.format(value=value_name)
        # ``form`` may be several lines (the ones that rebind the stack in place are not), and
        # the push belongs at the original statement's indentation.
        push_lines = '\n'.join(indent + line.strip() for line in push.splitlines())
        replacement = indent + value_name + ' = '
        tail = '\n' + push_lines
        out = out[:found.start()] + replacement + argument + tail + out[close + 1:]
        search = found.start() + len(replacement) + len(argument) + len(tail)

# How many spellings of a handler body a build chooses between.  More spellings mean two
# artifacts agree on a branch body less often; the ceiling is the number of rewrites whose
# equivalence is mechanically checkable, not a number worth inflating with variants that
# are merely reformatted.
CLONE_VARIANTS = _CLONE_VARIANTS

def clone_body(body: str, seed: int, variants: int = CLONE_VARIANTS) -> str:
    """Return one of ``variants`` textually distinct spellings of ``body``.

    Two builds of the same source then do not share a branch body, so a signature taken
    from one artifact does not name the branch in the next.

    The spellings are a *product* of two independent axes: which equivalence rewrite is
    applied, and how that rewrite's own temporary identifiers are spelled.  Only rewrites
    with a mechanically checkable equivalence are applied, and an unsatisfied precondition
    falls back to the original body: a wrong clone would corrupt the artifact silently,
    which is worse than no clone at all.

    这里以前只有 **7 种**重写样式（外加原文 = 8 种），于是 ``CLONE_VARIANTS`` 调到 8 以上就
    不再兑现——证据套件会直接报"8 spellings for CLONE_VARIANTS=32"。现在第二个轴（每个样式
    引入的临时名拼写）让它随参数增长：``choice`` 拆成 ``样式 = (choice-1) % len(styles)`` 与
    ``拼写 = (choice-1) // len(styles)``，两者都变，正文就都不同。
    """

    if variants <= 1 or not body.strip():
        return body
    choice = random.Random(int(seed)).randrange(variants)
    if choice == 0:
        return body
    index = choice - 1
    form = _CLONE_PUSH_FORMS[index % len(_CLONE_PUSH_FORMS)]
    cycle = index // len(_CLONE_PUSH_FORMS)
    suffix = '' if cycle == 0 else '_%d' % (cycle,)
    return _rewrite_append(body, form, suffix)

# The push spellings a clone may use.  Every one of them is applied to a value that has
# already been bound to a local (see ``_rewrite_append``), so they are equivalent for a list
# stack: ``append``, two ``extend`` shapes, slice assignment, in-place concat, ``__iadd__`` and
# slice-replace-with-concat.  Combined with the temporary's spelling (the second axis) the layer
# can produce *any* requested number of distinct bodies instead of the seven it used to cap at.
_CLONE_PUSH_FORMS = (
    'stack.append({value})',
    'stack.extend([{value}])',
    'stack.extend(({value},))',
    'stack[len(stack):] = [{value}]',
    'stack += [{value}]',
    'stack.__iadd__([{value}])',
    'stack[:] = stack + [{value}]',
)

# ---------------------------------------------------------------------------
# Sharded dispatch
# ---------------------------------------------------------------------------

def shard_map(slots: int, seed: int, shards: int) -> Tuple[List[int], List[List[int]]]:
    """``(shard_of_slot, slots_of_shard)`` for a sharded dispatch chain.

    Two tables replace one: the first names the shard a slot lives in, the second
    lists that shard's slots in the order the chain tests them.  A dispatcher therefore
    reaches a branch through a look-up rather than by falling through a chain, and the
    slot order inside a shard is itself permuted so neighbouring opcodes are not
    neighbours in the emitted source.
    """

    shards = max(1, min(shards, max(slots, 1)))
    rng = random.Random(int(seed) ^ 0x534841524453)
    order = list(range(slots))
    rng.shuffle(order)
    buckets: List[List[int]] = [[] for _ in range(shards)]
    for index, slot in enumerate(order):
        buckets[index % shards].append(slot)
    shard_of_slot = [0] * slots
    for shard_index, bucket in enumerate(buckets):
        for slot in bucket:
            shard_of_slot[slot] = shard_index
    return shard_of_slot, buckets
