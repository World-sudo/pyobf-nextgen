"""Encode CPython code objects into version-neutral VM frame records.

The encoder is the only place that knows about a specific CPython bytecode
shape.  It emits a flat, JSON-safe frame record plus the exact handler keys the
runtime must implement, so an unsupported opcode becomes a build error instead
of a runtime guess.
"""

from __future__ import annotations

import dis
import inspect
import opcode as _opcode_module
import random
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import handlers as _handlers
from . import opcodes as op

SCHEMA_VERSION = 1

# CPython code flags that change how a frame must be executed.
CO_GENERATOR = 0x20
CO_COROUTINE = 0x80
CO_ASYNC_GENERATOR = 0x200

_SKIP_OPS = frozenset({
    'CACHE', 'RESERVED', 'EXTENDED_ARG',
    # ``RETURN_GENERATOR`` is the prologue the compiler emits in a generator's
    # body: the runtime creates the generator itself (``_vm_make_generator``), so
    # executing it would end the frame before its first instruction.
    'RETURN_GENERATOR',
})

# Instructions that end a call's own expression region; a NULL marker for this
# call cannot appear before one of these.  ``PUSH_NULL`` is here rather than among
# the openers because the ``NULL`` it pushes is the call's ``self_or_null`` slot --
# an opaque marker, never an operand of a nested expression.  Counting it as an
# opener made a region walk run straight past it and lose the enclosing call's
# marker, which is how ``total([1, 2, 3])`` ended up encoded without one.
_REGION_BOUNDARY = frozenset({
    'RESUME', 'RETURN_VALUE', 'RETURN_CONST', 'YIELD_VALUE', 'POP_TOP',
    'STORE_NAME', 'STORE_FAST', 'STORE_GLOBAL', 'STORE_DEREF', 'STORE_ATTR',
    'STORE_SUBSCR', 'JUMP_FORWARD', 'JUMP_BACKWARD', 'JUMP_ABSOLUTE',
    'POP_JUMP_IF_FALSE', 'POP_JUMP_IF_TRUE', 'RERAISE', 'RAISE_VARARGS',
    'JUMP_BACKWARD_NO_INTERRUPT', 'POP_JUMP_IF_NONE', 'POP_JUMP_IF_NOT_NONE',
    'JUMP_IF_FALSE_OR_POP', 'JUMP_IF_TRUE_OR_POP', 'FOR_ITER', 'SETUP_FINALLY',
    'SETUP_WITH', 'SETUP_ASYNC_WITH', 'SETUP_LOOP', 'WITH_CLEANUP_START',
    'WITH_CLEANUP_FINISH', 'BEGIN_FINALLY', 'END_FINALLY', 'POP_BLOCK',
    'IMPORT_STAR', 'END_ASYNC_FOR', 'SEND', 'GET_AWAITABLE', 'GET_AITER',
    'GET_ANEXT', 'BEFORE_ASYNC_WITH', 'BEFORE_WITH', 'PUSH_NULL',
})

# An instruction that consumes a nested call's result: everything from it back to
# its opening operand instruction is that nested call's own region.
_BRACKET_CLOSERS = frozenset({
    'CALL', 'CALL_KW', 'CALL_FUNCTION', 'CALL_FUNCTION_KW', 'CALL_FUNCTION_EX',
    'CALL_METHOD', 'LOAD_METHOD_CALL', 'LOAD_SUPER_ATTR', 'FOR_ITER', 'SEND',
    'YIELD_FROM', 'GET_AWAITABLE', 'GET_AITER', 'GET_ANEXT', 'BEFORE_WITH',
    'BEFORE_ASYNC_WITH', 'WITH_EXCEPT_START', 'END_ASYNC_FOR',
    'BINARY_SUBSCR', 'STORE_SUBSCR', 'DELETE_SUBSCR', 'BINARY_SLICE',
    'STORE_SLICE', 'COMPARE_OP', 'IS_OP', 'CONTAINS_OP', 'UNARY_NOT',
    'UNARY_NEGATIVE', 'UNARY_INVERT', 'UNARY_POSITIVE', 'TO_BOOL', 'FORMAT_VALUE',
    'IMPORT_FROM', 'MATCH_CLASS', 'MATCH_KEYS', 'CHECK_EXC_MATCH',
    'CHECK_EG_MATCH',
    'MAKE_FUNCTION', 'BUILD_STRING', 'BUILD_SLICE', 'BUILD_TUPLE', 'BUILD_LIST',
    'BUILD_SET', 'BUILD_MAP', 'BUILD_CONST_KEY_MAP', 'BUILD_MAP_UNPACK',
    'UNPACK_SEQUENCE', 'UNPACK_EX', 'RAISE_VARARGS', 'RETURN_VALUE',
    'RETURN_CONST', 'YIELD_VALUE', 'POP_TOP', 'STORE_FAST', 'STORE_NAME',
    'STORE_GLOBAL', 'STORE_DEREF', 'STORE_ATTR', 'STORE_FAST_STORE_FAST',
    'STORE_FAST_LOAD_FAST',
})

# Instructions that pop exactly one value and fold it into something already on the
# stack, leaving nothing of their own behind:
#
#     BUILD_LIST 0; LOAD_CONST (1, 2, 3); LIST_EXTEND 1
#
# They are not *bracket closers*.  A closer ends a nested expression whose entire
# operand region belongs to it, but ``LIST_EXTEND`` only consumes the value above
# it and then reaches down for the container, so the operand above it is a region
# of exactly one instruction.  Treating them as closers made the backward scan jump
# straight past a ``PUSH_NULL`` -- the region it believed in reached back to the
# ``BUILD_LIST`` -- and the enclosing call was then encoded as if it had no marker,
# reading its callee one slot too high.
_IN_PLACE_BUILDERS = frozenset({
    'LIST_APPEND', 'SET_ADD', 'MAP_ADD', 'LIST_EXTEND', 'SET_UPDATE',
    'DICT_UPDATE', 'DICT_MERGE', 'LIST_TO_TUPLE',
})

# Values a nested expression can push without itself being a call result.
_BRACKET_OPENERS = frozenset({
    'LOAD_CONST', 'LOAD_NAME', 'LOAD_FAST', 'LOAD_FAST_CHECK', 'LOAD_GLOBAL',
    'LOAD_ATTR', 'LOAD_DEREF', 'LOAD_CLASSDEREF', 'LOAD_CLOSURE',
    'COPY', 'DUP_TOP', 'DUP_TOP_TWO', 'SWAP', 'MAKE_CELL',
    'KW_NAMES', 'LOAD_FAST_LOAD_FAST', 'LOAD_FAST_AND_CLEAR',
    'LOAD_FROM_DICT_OR_DEREF', 'LOAD_FROM_DICT_OR_GLOBALS', 'LOAD_LOCALS',
    'LOAD_BUILD_CLASS', 'LOAD_ASSERTION_ERROR', 'GET_LEN', 'GEN_START',
    'IMPORT_NAME', 'SETUP_ANNOTATIONS',
})

class EncodeError(RuntimeError):
    """Raised when a code object cannot be represented faithfully."""

def _intrinsic_names(arity: int) -> Tuple[str, ...]:
    """The running interpreter's own intrinsic-name table for ``arity`` 1 or 2.

    ``dis`` spells the operand through this table, and 3.12 and 3.13 number their
    entries differently, so the name -- not the number -- is what has to travel.
    Interpreters without ``CALL_INTRINSIC_*`` simply have an empty table.
    """

    if arity == 1:
        return tuple(getattr(_opcode_module, '_intrinsic_1_descs', ()) or ())
    return tuple(getattr(_opcode_module, '_intrinsic_2_descs', ()) or ())

def _encode_const(value: Any) -> Any:
    """Return one constant in a form the JSON payload can carry.

    Constants that are already JSON scalars pass through untouched.  Everything
    else has to survive a round trip through text, because the payload is JSON and
    a wrong constant silently changes what the virtualized program computes.

    Only ``bytes`` and ``complex`` need special handling in practice; the rest are
    either JSON scalars or objects CPython never puts in ``co_consts``.
    """

    kind = type(value)
    if value is None or kind in (bool, int, str):
        return value
    if kind is float:
        # ``nan``/``inf`` are not JSON numbers, so they travel as text.
        if value != value or value in (float('inf'), float('-inf')):
            return {'__const__': 'float', 'text': repr(value)}
        return value
    if kind is tuple:
        # ``BUILD_TUPLE`` pops values from the stack, so CPython stores a tuple
        # constant in reverse order; keeping that order means the runtime can
        # rebuild it with a single ``tuple()`` and no reversal.
        return {'__const__': 'tuple',
                'items': [_encode_const(item) for item in value]}
    if kind is bytes:
        return {'__const__': 'bytes', 'hex': value.hex()}
    if kind is bytearray:
        return {'__const__': 'bytes', 'hex': bytes(value).hex()}
    if kind is frozenset:
        return {'__const__': 'frozenset',
                'items': [_encode_const(item) for item in sorted(value, key=repr)]}
    if kind is complex:
        return {'__const__': 'complex',
                'real': repr(value.real), 'imag': repr(value.imag)}
    if kind is slice:
        return {'__const__': 'slice',
                'items': [value.start, value.stop, value.step]}
    raise EncodeError(
        'constant of type {} has no payload representation'.format(kind.__name__))

def _offset_index(instructions: Sequence[dis.Instruction]) -> Dict[int, int]:
    return {item.offset: index for index, item in enumerate(instructions)}

def _source_line(ins: dis.Instruction) -> int:
    """The source line of one instruction, across the shapes ``dis`` has used.

    3.13 turned ``starts_line`` into a *boolean* and moved the number to ``line_number``
    (with ``positions`` beside it); 3.11/3.12 have ``positions`` and an integer
    ``starts_line``; 3.9/3.10 only have ``starts_line``, which is 0 for an instruction that
    continues the previous line.  Reading the boolean as a number is why every entry in the
    line table was 1 or 0: a traceback built from it pointed at line 1 or nowhere, and since
    nothing else consumed the table the mistake went unnoticed until tracebacks were made to
    report the program's own lines.
    """

    number = getattr(ins, 'line_number', None)
    if number is None:
        positions = getattr(ins, 'positions', None)
        number = getattr(positions, 'lineno', None) if positions is not None else None
    if number is None:
        number = ins.starts_line
    return int(number or 0)

def _same_range(ranges: Sequence[Tuple[int, int]], first: int, second: int) -> bool:
    """Whether two program indices fall in the same exception-table range everywhere.

    Both must be inside the same range, or both outside every range: then the engine's
    ``lasti``-based lookup picks the same handler for either half of a fused pair.
    """

    for start, end in ranges:
        if (start <= first < end) != (start <= second < end):
            return False
    return True

def _line_at(lines: Sequence[int], index: int) -> int:
    """The source line in effect at one program slot (0 means "same as the previous")."""

    position = int(index)
    while position > 0 and not lines[position]:
        position -= 1
    return int(lines[position]) if lines else 0

def _same_line(lines: Sequence[int], first: int, second: int) -> bool:
    """Whether two slots report the same source line.

    A fused group runs every part at its first slot, so an exception raised by a later part
    is reported at the first part's line.  Requiring the group to sit inside one source line
    keeps the traceback pointing at the statement that ran -- without it a function whose
    prologue fused into its first body instruction reported the ``def`` line instead, and
    every traceback from that frame was off by one.
    """

    return _line_at(lines, first) == _line_at(lines, second)

# The origin of one live operand-stack slot: ``('null', index)`` when the
# instruction at ``index`` pushed a ``NULL|self`` marker, ``('value', index)`` for
# anything else, and ``('mixed', -1)`` where two paths disagree.
_TAG_VALUE = 'value'
_TAG_NULL = 'null'
_TAG_MIXED = 'mixed'

# The interpreter's stack effects for the ``SETUP_*`` family describe *its own* layout, in
# which a block contributes placeholder slots to the operand stack (``SETUP_FINALLY``
# reports ``+6``, ``SETUP_ASYNC_WITH`` ``+5``).  This runtime keeps blocks in
# ``frame.blocks`` and synthesises the handler state when an exception is routed, so the
# simulated stack has to advance by the effect the emitted handler actually has.  Without
# the override every instruction after a ``SETUP_*`` was simulated several slots too deep,
# and a call whose geometry depends on the simulation was classified wrongly -- which is
# what made 3.9's ``async with`` misread its own stack.
_STACK_EFFECT_OVERRIDES = {
}

def _stack_effect(ins: dis.Instruction, jump: Optional[bool] = None) -> int:
    """The stack effect this runtime's handler for ``ins`` has."""

    override = _STACK_EFFECT_OVERRIDES.get(ins.opname)
    if override is not None:
        return override
    if jump is None:
        return dis.stack_effect(ins.opcode, ins.arg)
    return dis.stack_effect(ins.opcode, ins.arg, jump=jump)

_UNCONDITIONAL_JUMPS = frozenset({
    'JUMP_FORWARD', 'JUMP_BACKWARD', 'JUMP_BACKWARD_NO_INTERRUPT', 'JUMP_ABSOLUTE',
    'CONTINUE_LOOP',
})
_TERMINATORS = frozenset({
    'RETURN_VALUE', 'RETURN_CONST', 'RERAISE', 'RAISE_VARARGS', 'END_ASYNC_FOR',
    # ``RETURN_GENERATOR`` ends that *pass* of the frame: it hands the generator back to the
    # caller, and execution resumes at the ``POP_TOP`` after it once somebody calls ``next``.
    # Leaving it as an ordinary instruction walked into the prologue with an empty stack, the
    # ``POP_TOP`` underflowed, and every point in a generator body became opaque -- so all of a
    # generator's call geometry was decided by the backward scan instead.
    'RETURN_GENERATOR',
})
# Opcodes whose pushed values are a marker plus (or minus) a payload, so neither
# the count nor the tag of each pushed slot can be read off the stack effect alone.
_MARKER_PUSHERS = frozenset({'PUSH_NULL', 'LOAD_GLOBAL', 'LOAD_ATTR', 'LOAD_METHOD'})
# Opcodes that consume operands and leave exactly one result.  Everything else with
# a non-positive effect is a pure consumer, and the difference decides which live
# slots keep their tag: a result has to be tagged as a plain value or a consumed
# marker's tag would survive past the instruction that destroyed it.
_POP_PUSH = frozenset({
    'BINARY_OP', 'COMPARE_OP', 'IS_OP', 'CONTAINS_OP', 'BINARY_SUBSCR',
    'BINARY_SLICE', 'UNARY_POSITIVE', 'UNARY_NEGATIVE', 'UNARY_NOT',
    'UNARY_INVERT', 'TO_BOOL', 'MAKE_FUNCTION', 'SET_FUNCTION_ATTRIBUTE',
    'CALL', 'CALL_KW', 'CALL_FUNCTION', 'CALL_FUNCTION_KW',
    'CALL_FUNCTION_EX', 'CALL_METHOD', 'LOAD_METHOD_CALL', 'LOAD_SUPER_ATTR',
    'BUILD_TUPLE', 'BUILD_LIST', 'BUILD_SET', 'BUILD_MAP', 'BUILD_CONST_KEY_MAP',
    'BUILD_STRING', 'BUILD_SLICE', 'FORMAT_VALUE', 'FORMAT_SIMPLE',
    'FORMAT_WITH_SPEC', 'CONVERT_VALUE', 'GET_ITER', 'GET_YIELD_FROM_ITER',
    'IMPORT_NAME', 'LOAD_ATTR', 'LOAD_METHOD', 'CHECK_EXC_MATCH',
    'GET_AWAITABLE', 'GET_AITER', 'GET_ANEXT',
})

def _push_pop(
    ins: dis.Instruction,
    index: int,
    version: Tuple[int, ...],
    names: Sequence[str],
    net: int,
) -> Optional[Tuple[int, Tuple[Tuple[str, int], ...]]]:
    """``(pops, pushed_tags)`` for one instruction, or ``None`` when undescribable.

    ``net`` -- the interpreter's own stack effect -- is the source of truth for the
    *depth*; this split only says which of the live slots the instruction replaced,
    which is what the tags are made of.  ``_MARKER_PUSHERS`` are spelled out because
    their push count is not visible in the effect at all: 3.13's flagged ``LOAD_ATTR``
    pops one value and pushes two while reporting a net effect of one.
    """

    name = ins.opname
    if name == 'PUSH_NULL':
        return 0, ((_TAG_NULL, index),)
    if name in ('MAKE_CELL', 'COPY_FREE_VARS'):
        # Neither touches the operand stack: ``MAKE_CELL`` turns a local *slot* into a
        # cell (3.11+ passes the slot as its operand, not a stack value) and
        # ``COPY_FREE_VARS`` copies the closure into the frame.  Reading ``MAKE_CELL`` as
        # a pop-and-push made the simulated stack undescribable from the first
        # instruction of every frame that owns a cell -- a class body whose methods use
        # ``super()``, for one -- and the call geometry then fell back to the backward
        # scan, which cannot see through the closure-building sequence that precedes a
        # decorated method.  The result was a decorator call encoded as *undecided*.
        return 0, ()
    if name == 'LOAD_GLOBAL':
        if version >= (3, 11) and int(ins.arg or 0) & 1:
            # The runtime pushes the value and then the marker *above* it --
            # ``[global, NULL]`` -- which is the layout ``_vm_frame_slot`` reads for a
            # marked call.  Reversing the two here made every global call inside a
            # function body look like it had no marker.
            return 0, ((_TAG_VALUE, index), (_TAG_NULL, index))
        return 0, ((_TAG_VALUE, index),)
    if name == 'LOAD_ATTR':
        if version >= (3, 12):
            _name, flagged = _split_attr_argument(int(ins.arg or 0), names, ins.argval)
            if flagged:
                return 1, ((_TAG_VALUE, index), (_TAG_NULL, index))
        return 1, ((_TAG_VALUE, index),)
    if name == 'LOAD_METHOD':
        # Pre-3.12 only: the bound method and its receiver.
        return 1, ((_TAG_VALUE, index), (_TAG_VALUE, index))
    if name == 'LOAD_SUPER_ATTR':
        # ``LOAD_SUPER_ATTR`` consumes the super object, the class and the instance, and
        # leaves the attribute with the same call marker ``LOAD_ATTR`` leaves: the value
        # first, then ``NULL`` above it when the low flag bit is set.  Emitting two plain
        # values here made the following ``CALL`` read the marker as an argument, so a
        # second-level ``super().method()`` received ``self=None`` and raised
        # "'super' object has no attribute ..." one frame deeper.
        _name, flagged = _split_attr_argument(int(ins.arg or 0), names, ins.argval)
        if flagged:
            return 3, ((_TAG_VALUE, index), (_TAG_NULL, index))
        return 3, ((_TAG_VALUE, index),)
    if net > 0:
        return 0, ((_TAG_VALUE, index),) * net
    if name in _POP_PUSH:
        return 1 - net, ((_TAG_VALUE, index),)
    return -net, ()

def _merge_tags(
    left: Optional[Tuple[Tuple[str, int], ...]],
    right: Tuple[Tuple[str, int], ...],
) -> Optional[Tuple[Tuple[str, int], ...]]:
    """Merge two paths' stacks at a join, or ``None`` when they cannot be merged."""

    if left is None:
        return right
    if len(left) != len(right):
        return None
    merged = []
    for first, second in zip(left, right):
        merged.append(first if first == second else (_TAG_MIXED, -1))
    return tuple(merged)

def _stack_provenance(
    instructions: Sequence[dis.Instruction],
    offsets: Dict[int, int],
    version: Tuple[int, ...] = (),
    names: Sequence[str] = (),
    handlers: Sequence[Sequence[int]] = (),
    resume_index: Optional[int] = None,
) -> Dict[int, Tuple[Tuple[str, int], ...]]:
    """Origin of every live stack slot, at every reachable instruction.

    A call's ``NULL|self`` slot cannot be found by scanning backwards through the
    *bytecode*, because the compiler is free to lay a conditional expression out so
    that a jump sits between the marker and the call, or so that two branches share
    one call instruction.  ``print('OUT', 'big' if a > 3 else 'small')`` does both:
    the scan stopped at the ``POP_JUMP_IF_FALSE`` and read the call as the
    markerless decorator form, which made the runtime pass the marker itself as the
    first argument -- the program printed ``None OUT big``.

    So the stack is simulated *forward* over the control-flow graph instead, with
    each live slot tagged by the instruction that produced it.  A join keeps a tag
    only when both paths agree.  Opcodes whose effect is unknown are simply absent,
    and the caller falls back to the backward scan.

    **Handler entries are seeded, not skipped.**  A handler is reachable only through
    the unwinder, so the simulation used to leave it undescribed and the backward scan
    took over inside every ``except`` body -- where it reads the wrong slot.  The
    unwinder's stack effect is known exactly (``depth`` slots survive, then ``lasti``
    when the entry asks for it, then the exception), so each handler is queued with
    that many slots tagged *unknown*.  What matters downstream is not what those slots
    hold but that the slots pushed *inside* the handler keep their own tags: without
    the seed, ``out.extend(str(item) for item in [...])`` inside an ``except`` body was
    read as a method call carrying a marker instead of the promoted-argument form, and
    the generator expression was then called with no arguments at all.
    """

    jump_ops = set(getattr(_opcode_module, 'hasjrel', ())) | \
        set(getattr(_opcode_module, 'hasjabs', ())) | \
        set(getattr(_opcode_module, 'hasjump', ()))
    known: Dict[int, Tuple[Tuple[str, int], ...]] = {}
    opaque = set()
    work = [(0, ())]
    for entry in handlers:
        # ``[start, end, target, depth, lasti]`` in program indices, as the encoder
        # decoded them; seed the handler with the stack the unwinder leaves it.
        if len(entry) < 5:
            continue
        target, depth, lasti = int(entry[2]), int(entry[3]), int(entry[4])
        if not 0 <= target < len(instructions):
            continue
        slots = depth + (1 if lasti else 0) + 1
        work.append((target, (_TAG_MIXED, -1) * slots))
    if resume_index is not None and 0 <= resume_index < len(instructions):
        # A generator's body starts at the ``POP_TOP`` after ``RETURN_GENERATOR`` with the
        # value the caller sent (``None`` for a plain ``next``) on the stack.  Without this the
        # first ``POP_TOP`` underflowed and the whole body was undescribed.
        work.append((resume_index, ((_TAG_VALUE, -1),)))
    while work:
        index, stack = work.pop()
        if not 0 <= index < len(instructions) or index in opaque:
            continue
        merged = _merge_tags(known.get(index), stack)
        if merged is None:
            # Two paths disagree about the depth: nothing here can be trusted.
            opaque.add(index)
            known.pop(index, None)
            continue
        if known.get(index) == merged and index in known:
            continue
        known[index] = merged
        ins = instructions[index]
        name = ins.opname
        edges = []
        try:
            if ins.opcode in jump_ops and name not in _UNCONDITIONAL_JUMPS:
                target = offsets.get(ins.argval)
                if target is not None:
                    edges.append((target, _stack_effect(ins, True)))
                edges.append((index + 1, _stack_effect(ins, False)))
            elif ins.opcode in jump_ops:
                target = offsets.get(ins.argval)
                if target is not None:
                    edges.append((target, _stack_effect(ins, True)))
            elif name in _TERMINATORS:
                edges.append((-1, 0))
            else:
                edges.append((index + 1, _stack_effect(ins)))
        except (ValueError, TypeError):
            opaque.add(index)
            known.pop(index, None)
            continue
        for successor, effect in edges:
            if successor < 0:
                continue
            described = _push_pop(ins, index, version, names, effect)
            if described is None:
                opaque.add(index)
                known.pop(index, None)
                break
            pops, pushed = described
            depth = len(merged) + effect
            if depth < 0 or pops > len(merged) or len(pushed) - pops != effect:
                # The split contradicts the interpreter's own effect: drop the point
                # rather than describe a stack that cannot exist.
                opaque.add(index)
                known.pop(index, None)
                break
            out = list(merged[:len(merged) - pops])
            out.extend(pushed)
            work.append((successor, tuple(out)))
    return known

def _next_boundary(offsets: Dict[int, int], offset: int) -> Optional[int]:
    """Program index of the first kept instruction at or after ``offset``."""

    if offset < 0:
        return None
    for candidate in sorted(offsets):
        if candidate >= offset:
            return offsets[candidate]
    return None

def _flags_int(value: Any) -> int:
    """A flag operand as this runtime spells it.

    ``dis`` does not hand back the raw integer on every version: 3.9 resolves
    ``FORMAT_VALUE``'s operand to ``(conversion, have_spec)``, where the conversion is the
    *function* to apply (``str``/``repr``/``ascii``) or ``None``.  Reading that as "not an
    int, so zero" dropped every conversion and every format spec, and ``f'{n:03d}'`` then
    joined the bare integer with the literal text -- "sequence item 1: expected str
    instance, int found".  The runtime's spelling is the conversion in bits 0-1 and the
    spec flag in bit 2, which is what the two-argument form is translated to here.
    """

    if isinstance(value, dis.Instruction):
        value = value.argval
    if isinstance(value, int):
        return value
    if isinstance(value, tuple) and len(value) == 2:
        conversion, have_spec = value
        code = 0
        if conversion is str:
            code = 1
        elif conversion is repr:
            code = 2
        elif conversion is ascii:
            code = 3
        return code | (0x04 if have_spec else 0)
    return 0

# Set once per process from the running interpreter's opcode metadata.  CPython
# changes this layout between feature releases (3.13 widened LOAD_ATTR's name
# field from 8 to 12 bits and moved its call flag from bit 0 to bit 4), so it is
# derived rather than hard-coded.
_ATTR_SPLIT_CACHE: Dict[int, Tuple[int, int]] = {}

def _split_attr_argument(
    argument: int, names: Sequence[str], expected: Any
) -> Tuple[int, int]:
    """Split ``LOAD_ATTR``'s argument into ``(name_index, call_flag)``.

    Verified the only way that cannot silently be wrong: the name the disassembler
    resolved must be the name the decoded index selects.  An unverified split can
    land on a plausible-looking index into ``co_names`` and corrupt the operand
    stack with no error at all, which is exactly how a nested call silently turns
    into "call the argument before it".

    The cache is keyed by the *name pool's size* as well as the operand: the split
    depends on which index in this code object's ``co_names`` holds the name, so a
    key of the operand alone let the first file built in a process pin the answer for
    every later one -- the same source obfuscated twice gave different results, and
    ``super()`` failed only when some earlier build happened to use the same operand.
    """

    key = (argument, len(names), expected)
    cached = _ATTR_SPLIT_CACHE.get(key)
    if cached is not None:
        return cached
    result = (argument, 0)
    for shift in range(1, 9):
        index = argument >> shift
        if index < len(names) and (expected is None or names[index] == expected):
            # The flag word is everything below the name index.  Only its *lowest* bit is a
            # flag (``NULL``), and it is bit 0 of the argument itself: reading it as
            # ``argument >> (shift - 1)`` took bit 1 instead whenever the name index sat
            # higher, which is exactly ``LOAD_SUPER_ATTR``'s layout (its flags occupy the
            # bottom two bits, so the name index is at shift 2).  The marker was then
            # dropped, and the ``CALL`` that follows resolved its callee one slot too low:
            # ``'child+' + super().greet()`` called the string ("'str' object is not
            # callable") while every other arrangement of a ``super()`` call worked.
            result = (index, argument & 1)
            break
    _ATTR_SPLIT_CACHE[key] = result
    return result

def _compare_code(ins: 'dis.Instruction') -> int:
    """Map a comparison operand to a stable small integer.

    CPython keeps the operator itself in ``argval``; ``argrepr`` gained
    annotations such as ``bool(==)`` in 3.13, so ``argval`` is authoritative.
    """
    table = {
        '<': 0, '<=': 1, '==': 2, '!=': 3, '>': 4, '>=': 5,
        'in': 6, 'not in': 7, 'is': 8, 'is not': 9,
        'exception match': 10, 'exc match': 10, 'BAD': 11,
    }
    candidates = []
    value = getattr(ins, 'argval', None)
    if isinstance(value, str):
        candidates.append(value)
    repr_text = (getattr(ins, 'argrepr', '') or '').strip()
    if repr_text:
        candidates.append(repr_text)
        if repr_text.startswith('bool(') and repr_text.endswith(')'):
            candidates.append(repr_text[5:-1].strip())
    for candidate in candidates:
        if candidate in table:
            return table[candidate]
    raise EncodeError('unsupported comparison operand {!r}'.format(candidates))

class _FrameBuilder:
    """Encode one code object."""

    def __init__(self, encoder: 'BytecodeEncoder', code: Any) -> None:
        self.encoder = encoder
        self.code = code
        self.names = list(code.co_names)
        self.consts = list(code.co_consts)
        self.varnames = list(code.co_varnames)
        self.freevars = list(code.co_freevars)
        self.cellvars = list(code.co_cellvars)
        # A local operand indexes the frame's whole slot array: parameters and
        # locals, then cells and free variables.  ``co_localsplusnames`` describes
        # it exactly but was removed in 3.11, and its documented reconstruction is
        # these three tuples concatenated.
        self.localsplus = self.varnames + self.cellvars + self.freevars
        # The runtime addresses cells and free variables through one flat
        # closure list, exactly like CPython's ``co_freevars + co_cellvars``.
        self.closure_names = list(self.freevars) + list(self.cellvars)

    def _looks_like_class_body(self) -> bool:
        """A class body is a zero-argument code object that names ``__qualname__``."""

        return (
            self.code.co_name != '<module>'
            and self.code.co_argcount == 0
            and '__qualname__' in self.code.co_names
        )

    # -- pools ---------------------------------------------------------------
    def _local_index(self, name: str) -> int:
        try:
            return self.varnames.index(name)
        except ValueError:
            raise EncodeError(
                'local {!r} is not in co_varnames of {}'.format(name, self.code.co_name)
            ) from None

    def _local_index_at(self, slot: int) -> int:
        """Payload slot number for a raw local operand.

        The payload's slot space is ``varnames + freevars + cellvars`` -- the local
        names, then the runtime's flat closure list -- because CPython's own
        ``co_localsplusnames`` order cannot be reconstructed from the code object's
        tuples, and 3.11+ *addresses cells through it*: a closure is built by
        ``MAKE_CELL``-ing a slot and then ``LOAD_FAST``-ing it, which pushes the cell
        rather than its value.  ``dis`` resolves the name for us, so the slot is
        translated by name here instead of being decoded arithmetically.
        """

        if 0 <= slot < len(self.varnames):
            limit = len(self.localsplus)
            if not 0 <= slot < limit:
                raise EncodeError(
                    'local slot {} is out of range for {}'.format(
                        slot, self.code.co_name))
            return slot
        raise EncodeError(
            'local slot {} is out of range for {} (has {} slots)'.format(
                slot, self.code.co_name, len(self.localsplus))
        )

    def _local_slot(self, ins: dis.Instruction) -> int:
        """Payload slot for a fast-local instruction, resolving cells by name.

        A slot inside ``co_varnames`` is a plain local, *unless* the running
        interpreter is 3.11 or newer and the name is also a cell variable: there the
        slot itself holds the cell, and the compiler reads that cell with
        ``LOAD_FAST`` while it builds a closure.  Everything above the locals is a
        cell or free variable, which the payload addresses in the runtime's own flat
        closure order.
        """

        slot = int(ins.arg or 0)
        name = ins.argval if isinstance(ins.argval, str) else None
        if 0 <= slot < len(self.varnames):
            local = self.varnames[slot]
            if self.encoder.version >= (3, 11) and local in self.cellvars:
                return len(self.varnames) + self._closure_index(local)
            return slot
        if name is None:
            raise EncodeError(
                'local operand {} of {} has no resolvable name'.format(
                    slot, ins.opname))
        return len(self.varnames) + self._closure_index(name)

    def _local_slot_for_name(self, name: str, opname: str) -> int:
        """Payload slot for a fused instruction's named local."""

        if name in self.varnames:
            index = self.varnames.index(name)
            if self.encoder.version >= (3, 11) and name in self.cellvars:
                return len(self.varnames) + self._closure_index(name)
            return index
        try:
            return len(self.varnames) + self._closure_index(name)
        except EncodeError:
            raise EncodeError(
                '{} names {!r}, which is neither a local nor a closure of {}'.format(
                    opname, name, self.code.co_name)) from None

    def _closure_index(self, name: str) -> int:
        try:
            return self.closure_names.index(name)
        except ValueError:
            raise EncodeError(
                'closure name {!r} is missing from {}'.format(name, self.code.co_name)
            ) from None

    # -- operand normalisation ----------------------------------------------
    def _operand(
        self,
        ins: dis.Instruction,
        kind: str,
        offsets: Dict[int, int],
        canonical: Optional[str] = None,
    ):
        operands: List[Any] = []
        if kind == op.JUMP_TARGET or kind == op.SEND_TARGET:
            # ``dis`` resolves a jump's ``argval`` to a byte offset, which is what
            # the program's index map is keyed by.  Two things need care:
            #
            # * CPython marks a few non-jump opcodes as jump-like in its tables and
            #   ``dis`` then resolves their *payload* as an offset, so a value that
            #   is not an instruction boundary is not treated as one.
            # * A resolved offset can name an instruction the program dropped (a
            #   cache slot, or a ``RESUME`` that runs no code).  A jump to it means
            #   "continue at the next instruction the program kept", so the target
            #   snaps forward to the next boundary instead of failing.
            boundary = ins.argval if isinstance(ins.argval, int) else -1
            target = offsets.get(boundary)
            if target is None:
                target = _next_boundary(offsets, boundary)
            if target is None:
                # Name the instruction as well as the target: ``argval`` is ``None`` for
                # the jump-like opcodes whose payload ``dis`` cannot resolve (3.9's
                # ``SETUP_FINALLY`` inside a coroutine, for one), and without the opcode
                # there is nothing to look up.
                raise EncodeError(
                    'jump target {!r} of {} at offset {} is not an instruction '
                    'offset in {}'.format(
                        ins.argval, ins.opname, ins.offset, self.code.co_name
                    )
                )
            operands.append(target)
            if kind == op.SEND_TARGET:
                operands.append(int(ins.arg or 0) & 1)
            return operands
        if kind == op.CONST_INDEX:
            # The operand *is* the index into ``co_consts``; there is nothing to
            # look up.  Searching by identity instead is actively wrong, because
            # CPython shares small interned constants (``0``, ``1``, ``''``,
            # ``None``, short strings) between code objects, so a value can match an
            # entry that belongs to a different frame's pool.
            slot = int(ins.arg or 0)
            if not 0 <= slot < len(self.consts):
                raise EncodeError(
                    'constant slot {} is out of range for {} (has {} constants)'.format(
                        slot, self.code.co_name, len(self.consts))
                )
            operands.append(slot)
            return operands
        if kind == op.NAME_INDEX:
            operands.append(int(ins.arg or 0))
            return operands
        if kind == op.LOCAL_INDEX:
            # Locals are addressed by ``arg``, but a cell or free variable shares the
            # slot array, so the operand is resolved to the payload's own slot space
            # instead of being passed through.
            operands.append(self._local_slot(ins))
            return operands
        if kind == op.FREE_INDEX:
            operands.append(self._closure_index(ins.argval))
            return operands
        if kind == op.CELL_INDEX:
            operands.append(self._closure_index(ins.argval))
            return operands
        if kind == op.COMPARE_CODE:
            operands.append(_compare_code(ins))
            return operands
        if kind == op.CONST_FLAGS:
            operands.append(_flags_int(ins.argval))
            return operands
        if kind == op.GLOBAL_INDEX:
            # 3.11+ packs a flag into the low bit of LOAD_GLOBAL's argument and
            # pushes NULL before a callable when it is set.  The bit is
            # authoritative; ``argrepr`` text is not stable across micro
            # releases.
            argument = int(ins.arg or 0)
            if self.encoder.version >= (3, 11):
                operands.append(argument >> 1)
                operands.append(argument & 1)
            else:
                operands.append(argument)
                operands.append(0)
            return operands
        if kind == op.ATTR_NAME and canonical in ('LOAD_ATTR', 'LOAD_SUPER_ATTR'):
            # 3.12+ packs a "this attribute is called immediately" flag alongside
            # the name index, exactly like LOAD_GLOBAL -- and ``LOAD_SUPER_ATTR``
            # shares the encoding, so its operand is not a plain name index either
            # (indexing ``names`` with it raised IndexError for every ``super()``).
            # The split is recovered from the disassembler instead of assumed:
            # CPython moved the flag from bit 0 to bit 4 in 3.13, and guessing wrong
            # silently drops a NULL marker from the operand stack, which turns a
            # call into "call the argument before it".
            argument = int(ins.arg or 0)
            if self.encoder.version >= (3, 12):
                index, flag = _split_attr_argument(argument, self.names, ins.argval)
                operands.append(index)
                operands.append(flag)
                return operands
            operands.append(argument)
            operands.append(0)
            return operands
        if kind == op.ATTR_NAME:
            operands.append(int(ins.arg or 0))
            return operands
        if ins.opname == 'BINARY_OP':
            # ``arg`` indexes CPython's nb_* table, not our instruction ids, so
            # the operator spelling is resolved and then mapped to its stored id.
            verb = op.binary_verb(ins.argrepr)
            if verb is None:
                raise EncodeError('unsupported BINARY_OP {!r}'.format(ins.argrepr))
            return [self.encoder.instruction_ids[verb]]
        if ins.opname in ('LOAD_FAST_LOAD_FAST', 'STORE_FAST_LOAD_FAST', 'STORE_FAST_STORE_FAST'):
            names = ins.argval
            if not isinstance(names, tuple):
                packed = int(ins.arg or 0)
                names = (
                    self.varnames[packed >> 4],
                    self.varnames[packed & 0x0F],
                )
            operands.extend(
                self._local_slot_for_name(name, ins.opname) for name in names)
            return operands
        operands.append(int(ins.arg) if ins.arg is not None else 0)
        return operands

    def _null_pushed(self, position: int, instructions: Sequence[dis.Instruction]) -> int:
        """Whether this call has a ``NULL`` marker under its callable.

        CPython pushes that marker either as an explicit ``PUSH_NULL`` or as a flag
        bit on ``LOAD_GLOBAL`` (3.11+) or ``LOAD_ATTR`` (3.12+).  Finding *the right*
        marker is what matters, and a plain backward scan gets it wrong whenever
        the call has nested calls in its arguments: then a marker belonging to an
        inner call sits closer, and an inner call is followed by the outer call's
        remaining arguments.

        ``MAKE_FUNCTION`` does **not** contribute a marker in any version.  Its own
        stack effect is exactly ``codeobj -- func`` (``_PyOpcode_num_popped`` and
        ``_PyOpcode_num_pushed`` both return 1 for it), so a function literal leaves
        the ``NULL|self`` slot holding whatever the compiler pushed before it.  That
        is what makes the decorator form work: ``LOAD_NAME dec; MAKE_FUNCTION;
        CALL 0`` leaves ``[dec, f]``, and ``_CALL`` reads ``dec`` as the callable
        with ``f`` in its ``self_or_null`` slot.  The scan therefore steps over a
        ``MAKE_FUNCTION`` rather than claiming it as this call's marker.

        The scan therefore walks the enclosing expression inward-out, skipping over
        each nested call's own operand region (``_BRACKET_CLOSERS``),
        innermost-last, and stops at the first instruction that cannot be part of
        this expression.  The result is cross-checked against the operand stack:
        anything between the marker and the call is this call's arguments, so the
        stack just above the callable can never hold fewer items than the call
        consumes.  A mismatch means the region is not what the scan assumed -- a
        jump target or a merged tail -- and the flag is left clear rather than
        guessed.
        """

        count = int(instructions[position].arg or 0)
        index = position - 1
        while index >= 0:
            item = instructions[index]
            name = item.opname
            if name == 'PUSH_NULL':
                return 1
            if name == 'LOAD_METHOD':
                return 1
            if name == 'MAKE_FUNCTION':
                # A function literal is pushed with no marker at all; the slot the
                # call reads belongs to whatever preceded it (see the docstring).
                index -= 1
                continue
            if name == 'LOAD_GLOBAL' or name == 'LOAD_ATTR':
                if self.encoder.version < (3, 11):
                    # Before 3.11 a global's call marker is an explicit
                    # PUSH_NULL, which the scan reaches on its own.
                    index -= 1
                    continue
                if name == 'LOAD_ATTR' and self.encoder.version >= (3, 12):
                    # 3.12+ always pushes NULL|self under a LOAD_ATTR result, so
                    # this is the marker whether or not the attribute is called
                    # immediately.
                    return 1
                if name == 'LOAD_ATTR':
                    index -= 1
                    continue
                if int(item.arg or 0) & 1:
                    return self._null_confirmed(instructions, index, position, count)
                index -= 1
                continue
            if name in _IN_PLACE_BUILDERS:
                # One operand was pushed and folded into a container below, so the
                # scan resumes at whatever produced that operand -- and that may be
                # this call's own ``PUSH_NULL``.
                index = self._region_start(instructions, index)
                continue
            if name in _BRACKET_CLOSERS:
                # This operand region contains a nested call; its marker was
                # already consumed, so step over the whole region.
                index = self._region_start(instructions, index)
                continue
            if name in _REGION_BOUNDARY:
                return 0
            index -= 1
        return 0

    def _call_kind(self, position: int, instructions: Sequence[dis.Instruction]) -> list:
        """Classify the call at ``position`` for the runtime.

        Returns ``[kind, slot, marker, extra]``.  ``kind`` records what pushed the slot
        between the callable and its arguments, because since 3.12 a plain call and an
        attributed call carry the *same* marker and only its origin says whether the
        callee's owner must be bound to it:
        ``0``
            no marker at all -- the decorator form, and ``WITH_EXCEPT_START``.
        ``1``
            ``PUSH_NULL`` or a ``LOAD_GLOBAL`` call flag: a plain call, ``f(x)``.
        ``2``
            ``LOAD_ATTR``: ``obj.attr(x)``.
        ``3``
            ``LOAD_ATTR`` with the call flag, or ``LOAD_METHOD``: ``obj.method(x)``,
            where the runtime must bind ``obj`` to a remapped callable.

        ``slot`` describes the call region, and it is the one thing the runtime cannot
        work out for itself because a ``NULL`` marker is stored as ``None``:

        ``0``
            no marker -- the callable is ``len - args - 1`` slots down.
        ``1``
            a marker sits between the callable and its arguments -- ``len - args - 2``.
        ``2``
            like ``0`` but the count operand excludes the callable, so the callable is
            ``len - count - 1``.

        ``marker`` says whether the slot holds a ``NULL``, and ``extra`` is the
        argument-count correction for a form whose compiled operand omits the argument
        that occupied the slot.

        ``slot`` describes the call region, which is the one thing the runtime cannot work
        out for itself, because a ``NULL`` marker is stored as ``None``:

        ``0``
            no marker -- the callable is ``len - args - 1`` slots down.
        ``1``
            a marker sits between the callable and its arguments -- ``len - args - 2``.
        ``2``
            like ``0`` but the count operand excludes the callable, so the callable is
            ``len - count - 1``.

        ``marker`` says whether the slot holds a ``NULL``, and ``extra`` is the
        argument-count correction for a form whose compiled operand omits the argument
        that occupied the slot.

        The classification is taken from the *simulated* operand stack whenever it is
        available (see ``_stack_provenance``), because the slot's identity is a
        property of the value sitting there, not of the bytecode that happens to
        precede the call.  The backward scan below is the fallback for a point the
        simulation could not describe, such as an exception handler's entry.
        """

        counted = int(instructions[position].arg or 0)
        provenance = getattr(self, '_provenance', None)
        if provenance is not None:
            decided = self._call_kind_from_stack(
                provenance.get(position), position, counted, instructions)
            if decided is not None:
                return decided

        source = self._null_source(position, instructions)
        if source is not None and source[0] == 'unknown':
            # Neither the simulated stack nor the backward scan can say whether this
            # call is marked, so the runtime is told to read the slot's own value.
            return [5, 3, 0, 0]
        if source is None:
            if self.encoder.version >= (3, 11):
                # The decorator form: the slot holds the function being decorated, and
                # the compiled count omits it.
                return [0, 0, 0, 1]
            # 3.9's ``CALL_FUNCTION`` family: arguments come off the stack with no marker
            # at all, so the count is exact and the callable sits below them.
            return [4, 2, 0, 0]
        kind, index = source
        item = instructions[index]
        flagged = bool(int(item.arg or 0) & 1) if item.arg is not None else False
        if kind == 'attr' and self.encoder.version >= (3, 12):
            _name, flagged = _split_attr_argument(
                int(item.arg or 0), self.names, item.argval)
        if kind == 'method':
            # ``LOAD_METHOD``'s operand counts the arguments and the bound method sits
            # *below* them, with nothing in between -- the pre-3.11 call convention, in
            # which the count excludes the callable.  From 3.12 the opcode was folded
            # into ``LOAD_ATTR``, whose call flag pushes a ``NULL`` between the receiver
            # and the bound method, which is ``slot`` 1.
            return [3, 1 if self.encoder.version >= (3, 12) else 2, 0, 0]
        if kind == 'attr':
            # ``LOAD_ATTR`` consumes the owner and pushes the attribute, then the ``NULL``
            # marker for the pending call.  Measured: the marker is there whether or not
            # the opcode's call flag is set, so the call is always marked; the flag only
            # decides whether it is a method call (``kind`` 3) or an explicit descriptor
            # call (``kind`` 2).
            return [3 if flagged else 2, 1, 1, 0]
        # A plain call: ``PUSH_NULL`` or ``LOAD_GLOBAL``'s call flag pushed the marker
        # above the callee.
        return [1, 1, 1, 0]

    def _dropped(self, position: int, instructions: Sequence[dis.Instruction]) -> bool:
        """Whether this instruction is compiler scaffolding the engine replaces.

        A generator's body opens with ``RETURN_GENERATOR`` followed by a ``POP_TOP``,
        which discards the generator object the interpreter would have handed back.  The
        engine creates the generator itself, so executing them would end the frame
        before its first real instruction -- both are dropped.

        They are *not* always the first two instructions: a generator with free
        variables opens with ``COPY_FREE_VARS``, which put the ``POP_TOP`` second and
        made it pop an empty operand stack.  The position is therefore taken from the
        raw stream (see ``_prologue_offsets``) rather than assumed.

        Everything else runs.  In particular the ``POP_TOP`` after a resume must
        run: ``YIELD_VALUE`` leaves whatever the caller sent on the stack, exactly as
        CPython does, and that ``POP_TOP`` is the instruction the compiler emitted
        to discard it.
        """

        return position in self._prologue

    def _prologue_offsets(self) -> set:
        """Program positions of a generator's ``RETURN_GENERATOR; POP_TOP`` prologue."""

        flags = int(self.code.co_flags)
        if not flags & (CO_GENERATOR | CO_COROUTINE | CO_ASYNC_GENERATOR):
            return set()
        raw = list(dis.get_instructions(self.code))
        wanted = set()
        for index, item in enumerate(raw):
            if item.opname != 'RETURN_GENERATOR':
                continue
            following = raw[index + 1] if index + 1 < len(raw) else None
            if following is not None and following.opname == 'POP_TOP':
                wanted.add(following.offset)
        if not wanted:
            return set()
        kept = [item for item in raw if item.opname not in _SKIP_OPS]
        return {position for position, item in enumerate(kept)
                if item.offset in wanted or item.opname == 'RETURN_GENERATOR'}

    def _call_kind_from_stack(
        self,
        stack: Optional[Sequence[Tuple[str, int]]],
        position: int,
        count: int,
        instructions: Sequence[dis.Instruction],
    ) -> Optional[list]:
        """``[kind, slot, marker, extra]`` read off the simulated stack, or ``None``.

        The slot above the callee is either the ``NULL`` marker -- whose *producer*
        says whether the callee's owner has to be bound -- or a real value, which is
        the markerless decorator form where that value is the call's first argument.
        """

        if stack is None:
            return None
        depth = len(stack)
        if instructions[position].opname in ('CALL_KW', 'CALL_FUNCTION_KW') and depth:
            # The keyword-names tuple rides above the arguments -- 3.9 pushes it as a
            # constant and 3.12+ pushes it from ``KW_NAMES`` -- and the runtime pops it
            # before it reads the call's geometry.  Counting it here put the slot one
            # place too high, which read an argument as the marker and turned it into
            # ``f(None, 1, 9, ...)``.
            depth -= 1
        # A call's slot sits *above* its callee, so a stack that is only ``count + 1``
        # deep has no slot at all -- that is 3.9's ``CALL_FUNCTION`` convention, which
        # the caller resolves itself.
        if depth < count + 2:
            return None
        slot_index = depth - count - 1
        tag, producer = stack[slot_index]
        if tag == _TAG_MIXED:
            return None
        if tag != _TAG_NULL:
            # The slot holds a real value: the markerless form, where that value is
            # this call's first argument and the compiled count omits it.  It is how
            # the compiler applies a decorator (``MAKE_FUNCTION``) and how it hands a
            # generator expression its iterator (``GET_ITER`` + ``CALL 0``).  From
            # 3.11 that form carries its argument in the slot; 3.9's ``CALL_FUNCTION``
            # has no slot at all, which is the depth guard above.
            if self.encoder.version >= (3, 11):
                return [0, 0, 0, 1]
            return None
        item = instructions[producer]
        name = item.opname
        if name == 'LOAD_METHOD':
            return [3, 1 if self.encoder.version >= (3, 12) else 2, 0, 0]
        if name == 'LOAD_ATTR':
            _name, flagged = _split_attr_argument(
                int(item.arg or 0), self.names, item.argval)
            return [3 if flagged else 2, 1, 1, 0]
        # ``PUSH_NULL``, or ``LOAD_GLOBAL``'s call flag: a plain call.
        return [1, 1, 1, 0]

    def _null_source(
        self, position: int, instructions: Sequence[dis.Instruction]
    ) -> Optional[Tuple[str, int]]:
        """``(kind, index)`` of the instruction that pushed this call's marker.

        ``kind`` is ``'null'``, ``'global'``, ``'attr'`` or ``'method'``; there is
        no marker when the call is direct.  The scan mirrors ``_null_pushed``
        exactly, and the two are kept in step deliberately: the marker's *presence*
        decides the stack layout, and its *source* decides descriptor binding.
        """

        count = int(instructions[position].arg or 0)
        index = position - 1
        while index >= 0:
            item = instructions[index]
            name = item.opname
            if name == 'PUSH_NULL':
                return ('null', index)
            if name == 'LOAD_METHOD':
                return ('method', index)
            if name == 'MAKE_FUNCTION':
                # A function literal pushes no marker of its own, so this call's
                # slot belongs to whatever came before it.  Claiming it here is what
                # made the decorator form read its callee one slot off.
                index -= 1
                continue
            if name == 'LOAD_GLOBAL' or name == 'LOAD_ATTR':
                if self.encoder.version < (3, 11):
                    index -= 1
                    continue
                if name == 'LOAD_ATTR' and self.encoder.version >= (3, 12):
                    return ('attr', index)
                if name == 'LOAD_ATTR':
                    index -= 1
                    continue
                if int(item.arg or 0) & 1:
                    # A call flag on ``LOAD_GLOBAL`` means the instruction itself pushed
                    # the NULL marker, so it *is* the marker for this call.  Missing it
                    # leaves the marker on the stack for the rest of the frame, which
                    # then reads it as an argument.  The flag is authoritative -- the
                    # compiler sets it exactly when the value is about to be called --
                    # so it is trusted directly rather than cross-checked; the depth
                    # heuristic that used to gate it rejected every call with two or
                    # more arguments, which silently dropped the marker for the common
                    # `Type(a, b)` form.
                    return ('null', index)
                index -= 1
                continue
            if name in _IN_PLACE_BUILDERS:
                index = self._region_start(instructions, index)
                continue
            if name in _BRACKET_CLOSERS:
                index = self._region_start(instructions, index)
                continue
            if name in _REGION_BOUNDARY:
                # The scan cannot see past this, so it has no evidence either way --
                # which is not the same as "there is no marker".  Reporting the
                # difference lets the runtime decide from the value itself, instead of
                # silently reading a marker as this call's first argument.
                return ('unknown', index)
            index -= 1
        return ('unknown', 0)

    def _null_confirmed(
        self,
        instructions: Sequence[dis.Instruction],
        marker: int,
        call: int,
        count: int,
    ) -> int:
        """Accept a marker only if the operand stack is consistent with it.

        ``_lowest_stack`` measures depth relative to the marker's own result, so a
        region that dips to ``lowest`` still has that many items plus the marker on
        the stack.  A call consuming ``count`` arguments therefore needs
        ``lowest + 1 >= count``; anything less means the arguments alone would have
        emptied the stack, so the marker belongs to some other call.
        """

        lowest = self._lowest_stack(instructions, marker + 1, call)
        if lowest is not None and lowest + 1 < count:
            return 0
        return 1

    def _region_start(
        self, instructions: Sequence[dis.Instruction], closer: int
    ) -> int:
        """Index to resume a backward scan at, for the region ending at ``closer``.

        The region holds exactly one argument of the enclosing expression, so the scan
        resumes just before that argument's own operand instructions -- and therefore
        *on* whatever the enclosing call pushed there, which may be its ``NULL``
        marker.  The two instructions that can open an operand are handled like this::

            PUSH_NULL; LOAD_CONST 'a'; BUILD_LIST 1; CALL_KW 1

        ``BUILD_LIST`` here consumes exactly the one value above it, so the scan resumes
        *at* that value's opener rather than below it -- resuming below would step over
        the ``PUSH_NULL`` and lose the call's marker.  An in-place builder such as
        ``LIST_EXTEND`` additionally reaches down for the container, so it is stepped
        over once, and the container then gets the same treatment as any other operand.
        """

        inside = self._skip_operand_region(instructions, closer)
        if inside < 0:
            return -1
        if instructions[closer].opname in _IN_PLACE_BUILDERS:
            # One extra operand: the container it folds into.
            return max(inside - 1, 0)
        return max(inside, 0)

    def _skip_operand_region(
        self, instructions: Sequence[dis.Instruction], closer: int
    ) -> int:
        """Index of the instruction that opened the region ending at ``closer``.

        The region holds exactly one argument of the enclosing expression, so the
        scan resumes just before that argument's own operand instructions.
        """

        depth = 0
        index = closer
        while index >= 0:
            name = instructions[index].opname
            if name in _BRACKET_CLOSERS:
                depth += 1
            elif name in _BRACKET_OPENERS:
                depth -= 1
                if depth <= 0:
                    return index - 1
            elif name in _REGION_BOUNDARY:
                return closer - 1
            index -= 1
        return -1

    def _lowest_stack(
        self,
        instructions: Sequence[dis.Instruction],
        start: int,
        end: int,
    ) -> Optional[int]:
        """Lowest operand-stack depth inside ``[start, end)``.

        Depth is measured relative to the region's own entry, so it says how far
        above the marker the region ever dips: a value pushed and consumed inside
        it returns to zero.  A call consuming ``count`` arguments can only be
        explained if the region never dips below the arguments already on the
        stack, which is what makes this a usable cross-check on a marker.

        ``None`` means the depth could not be computed, which is treated as "no
        evidence either way".
        """

        lowest = 0
        depth = 0
        for index in range(start, end):
            item = instructions[index]
            try:
                effect = dis.stack_effect(item.opcode, item.arg, jump=False)
            except (ValueError, TypeError):
                return None
            depth += int(effect)
            if depth < lowest:
                lowest = depth
        return lowest

    # -- handler key ---------------------------------------------------------
    def _handler(self, ins: dis.Instruction) -> Tuple[Optional[str], List[Any]]:
        name = ins.opname
        canonical = self.encoder.canonical_name(name)
        if canonical is None:
            return None, []
        if canonical == 'BINARY_OP':
            verb = op.binary_verb(ins.argrepr)
            if verb is None:
                raise EncodeError('unsupported BINARY_OP {!r}'.format(ins.argrepr))
            return verb, []
        if canonical == 'COMPARE_OP':
            return 'COMPARE_OP', []
        return canonical, []

    # -- build ---------------------------------------------------------------
    def build(self) -> Dict[str, Any]:
        instructions = [
            item for item in dis.get_instructions(self.code)
            if item.opname not in _SKIP_OPS
        ]
        offsets = _offset_index(instructions)
        self._prologue = self._prologue_offsets()
        # A generator (or coroutine) frame is entered twice: once to hand out the generator, and
        # again at the instruction after the prologue when it is first driven.  The second entry
        # carries the value the caller sent -- ``None`` for a plain ``next`` -- which is what the
        # simulation has to be told, or its first ``POP_TOP`` underflows and the whole body ends
        # up undescribed.  ``RETURN_GENERATOR`` itself is skipped from the instruction stream, so
        # the prologue's position *is* the resume point.
        resume_index = min(self._prologue) if self._prologue else None
        self._provenance = _stack_provenance(
            instructions, offsets, self.encoder.version, self.names,
            self.encoder.decode_exception_table(self.code, offsets),
            resume_index)
        program: List[List[Any]] = []
        line_table: List[int] = []
        skipped: List[int] = []
        masks: List[Any] = []
        for position, ins in enumerate(instructions):
            if self._dropped(position, instructions):
                # Keep the slot so jump targets and exception-table ranges stay
                # aligned, but tell the engine to step over it.
                skipped.append(len(program))
                program.append(['NOP', [0]])
                masks.append(None)
                line_table.append(_source_line(ins))
                continue
            canonical, _ = self._handler(ins)
            if canonical is None:
                raise EncodeError(
                    'unsupported opcode {} in {}'.format(ins.opname, self.code.co_name)
                )
            kind = self.encoder.operand_kind(canonical, ins)
            operands = self._operand(ins, kind, offsets, canonical)
            if canonical in ('CALL_INTRINSIC_1', 'CALL_INTRINSIC_2'):
                operands = [self.encoder.intrinsic_operand(canonical, operands[0])]
            if canonical in ('CALL', 'CALL_KW', 'CALL_FUNCTION', 'CALL_METHOD'):
                operands.append(self._call_kind(position, instructions))
            program.append([canonical, operands])
            # Which operands are *slot indices* rather than data.  Only a jump (and a ``SEND``,
            # whose target is its first operand too) carries one, and the build has to know
            # exactly where they are: ABI 16 permutes the program's storage order, and every
            # index -- jump targets here, the exception table and the line table elsewhere --
            # has to move with it.  The mask mirrors the operand tree, so a fused entry can
            # carry the union of its members' masks without anything having to know which
            # member a jump ended up in.
            masks.append(_index_mask(operands, kind))
            line_table.append(_source_line(ins))

        const_pool: List[Any] = []
        for value in self.consts:
            if inspect.iscode(value):
                nested = self.encoder.register(value)
                const_pool.append({'frame': nested})
            else:
                const_pool.append(_encode_const(value))

        frame = {
            'name': self.code.co_name,
            'qualname': self.code.co_qualname if hasattr(self.code, 'co_qualname')
            else self.code.co_name,
            'filename': self.code.co_filename,
            'first_line': int(self.code.co_firstlineno),
            'is_module': self.code.co_name == '<module>',
            'is_class_body': self._looks_like_class_body(),
            'argcount': int(self.code.co_argcount),
            'posonly': int(getattr(self.code, 'co_posonlyargcount', 0)),
            'kwonly': int(self.code.co_kwonlyargcount),
            'flags': int(self.code.co_flags),
            'stacksize': int(getattr(self.code, 'co_stacksize', 8) or 8),
            'program': program,
            'skip': skipped,
            'lines': line_table,
            'consts': const_pool,
            'names': self.names,
            'varnames': self.varnames,
            'freevars': self.freevars,
            'cellvars': self.cellvars,
        }
        if self.encoder.exception_mode == 'table':
            frame['exctable'] = self.encoder.decode_exception_table(self.code, offsets)
        else:
            frame['exctable'] = []
        frame['_fusion'] = self._fusion_candidates(
            program, skipped, frame['exctable'], line_table)
        # Internal: which operands are slot indices, parallel to ``program`` (``None`` for a
        # step-over slot).  The builder consumes it for ABI 16 and removes it before the payload
        # is serialized, like ``_fusion``.
        frame['_index_mask'] = masks
        return frame

    def _fusion_candidates(
        self,
        program: List[List[Any]],
        skipped: Sequence[int],
        exctable: Sequence[Sequence[int]],
        lines: Sequence[int] = (),
    ) -> List[Tuple[int, Tuple[str, ...]]]:
        """Instruction groups a fused handler could replace, pairs and triples alike.

        A group is only usable when nothing can enter it in the middle, because the
        fused instruction executes every part at the first slot:

        * the later slots must not be jump targets, exception-handler entries or
          step-over slots, or a path entering there would skip those parts;
        * the whole group must fall in the *same* exception-table range, or an
          exception raised by a later part would be routed by the first part's
          ``lasti``;
        * and the whole group must sit inside one source line, or the traceback for an
          exception raised by a later part would name the first part's line.

        Every part must also be in ``FUSABLE_KEYS``: a body that moves the instruction
        pointer or ends the frame cannot be inlined next to another, because the engine
        would no longer know which part did it.
        """

        from . import handlers as _handlers

        targets = set(int(index) for index in skipped)
        jump_kinds = (op.JUMP_TARGET, op.SEND_TARGET)
        jump_keys = {name for name, kind in self.encoder.operand_table.items()
                     if kind in jump_kinds}
        for key, operands in program:
            if key in jump_keys and operands:
                targets.add(int(operands[0]))
        ranges = []
        for entry in exctable:
            start, end, handler = int(entry[0]), int(entry[1]), int(entry[2])
            ranges.append((start, end))
            targets.add(handler)
            targets.add(start)
        candidates: List[Tuple[int, Tuple[str, ...]]] = []
        # ``SUPEROP_MAX_GROUP`` is the group ceiling; the older boolean still decides
        # between pairs and triples when a caller sets only that.
        longest = int(getattr(_handlers, 'SUPEROP_MAX_GROUP', 0) or 0)
        if longest < 2:
            longest = 3 if _handlers.SUPEROP_TRIPLES else 2
        for index in range(len(program)):
            group: List[str] = []
            for offset in range(longest):
                position = index + offset
                if position >= len(program):
                    break
                key = program[position][0]
                if key not in _handlers.FUSABLE_KEYS:
                    break
                if offset and position in targets:
                    break
                if offset and not _same_range(ranges, index, position):
                    break
                if offset and lines and not _same_line(lines, index, position):
                    break
                group.append(key)
            if len(group) >= 2:
                candidates.append((index, tuple(group)))
        return candidates

class BytecodeEncoder:
    """Encode a module plus every nested code object into frame records."""

    def __init__(
        self,
        version: Optional[Tuple[int, int]] = None,
        *,
        seed: int = 0,
    ) -> None:
        from . import isa

        self.version = tuple(version or sys.version_info[:2])  # type: ignore[assignment]
        self.seed = int(seed)
        self.operand_table = op.operands_for(self.version)
        self.exception_mode = op.exception_mode(self.version)
        self.instruction_ids = isa.instruction_ids(seed)
        self._frames: List[Dict[str, Any]] = []
        self._seen: Dict[int, int] = {}
        self.handler_keys: List[str] = []

    # -- opcode knowledge ----------------------------------------------------
    def canonical_name(self, name: str) -> Optional[str]:
        if name in self.operand_table:
            return name
        # Opcodes with no operand still need a handler (RETURN_VALUE, ...).
        from . import handlers as _handlers

        if name in _handlers.IMPLEMENTED_OPS:
            return name
        # 3.9 has dedicated binary opcodes; 3.13 folds them into BINARY_OP.
        if name in op.BINARY_VERBS.values():
            return name
        return None

    def operand_kind(self, canonical: str, ins: dis.Instruction) -> str:
        if canonical in op.BINARY_VERBS.values():
            return op.RAW_INT
        if canonical == 'COMPARE_OP':
            return op.COMPARE_CODE
        kind = self.operand_table.get(ins.opname)
        if kind is None:
            return op.RAW_INT
        return kind

    def intrinsic_operand(self, canonical: str, raw: int) -> int:
        """Translate an interpreter intrinsic number into the VM's stable slot.

        The operand CPython writes is an index into its *own* table, which changed
        between 3.12 and 3.13, so the name is resolved through the running
        interpreter's table and then looked up in the VM's.  A name with no
        implementation is refused here: the alternative is a handler that leaves the
        value alone, which is a wrong answer with no diagnostic.
        """

        arity = 1 if canonical == 'CALL_INTRINSIC_1' else 2
        names = _intrinsic_names(arity)
        if not 0 <= int(raw) < len(names):
            raise EncodeError(
                '{} has operand {} outside the interpreter intrinsic table'.format(
                    canonical, raw))
        name = names[int(raw)]
        slot = _handlers.intrinsic_slot(arity, name)
        if slot is None:
            raise EncodeError(
                'unsupported intrinsic {}: this build implements {}'.format(
                    name, ', '.join(sorted(_handlers.IMPLEMENTED_INTRINSICS))))
        return slot

    # -- frames --------------------------------------------------------------
    def register(self, code: Any) -> int:
        key = id(code)
        existing = self._seen.get(key)
        if existing is not None:
            return existing
        index = len(self._frames)
        self._seen[key] = index
        self._frames.append({})  # reserve the slot so recursion terminates
        frame = _FrameBuilder(self, code).build()
        self._frames[index] = frame
        self._collect_handlers(frame)
        return index

    def _collect_handlers(self, frame: Dict[str, Any]) -> None:
        for key, _operands in frame['program']:
            if key not in self.handler_keys:
                self.handler_keys.append(key)

    def decode_exception_table(self, code: Any, offsets: Dict[int, int]) -> List[List[int]]:
        """Decode ``co_exceptiontable`` into ``[start, end, target, depth, lasti]``.

        ``start``/``end``/``target`` are instruction indices in the emitted
        program so the runtime never works with raw byte offsets.

        **边界（实测踩到过）**：异常表里的偏移是**原始字节码**的偏移，它可以落在一条被本编码器
        丢掉的指令上——`EXTENDED_ARG`（操作数已归一化成完整宽度，宽参数指令不再需要）、`CACHE`、
        `RESERVED`、`RETURN_GENERATOR` 都在 ``_SKIP_OPS`` 里，因此不在 ``offsets`` 中。真实例子：
        `examples/photo_stats_flat.py` 里那个 70k 条指令的 `_post`，异常区间正好从一条
        `EXTENDED_ARG`（offset 199002）开始，于是"199002 is not an instruction boundary"把整份
        7.7MB 源文件拒了。

        处理办法与跳转目标一致：**向前吸附到下一条保留下来的指令**——被丢掉的指令自己不执行，
        "从它开始"与"从它后面那条真正执行的开始"对异常路由是同一件事。吸附后为空的区间丢弃
        （进不去任何指令，等价于没有这条）；吸附之后仍找不到才报错（仍然失败关闭）。
        """
        table = getattr(code, 'co_exceptiontable', b'')
        if not table:
            return []
        entries: List[List[int]] = []
        for start, end, target, depth, lasti in _iter_exception_entries(table):
            start_index = offsets.get(start)
            if start_index is None:
                start_index = _next_boundary(offsets, start)
            end_index = offsets.get(end)
            if end_index is None:
                # ``end`` is exclusive, so snapping forward is the right direction: a range
                # ending inside a dropped instruction covers up to the next one that runs.
                end_index = _next_boundary(offsets, end)
            target_index = offsets.get(target)
            if target_index is None:
                target_index = _next_boundary(offsets, target)
            if start_index is None or target_index is None:
                missing = ('start {}'.format(start) if start_index is None
                           else 'target {}'.format(target))
                raise EncodeError(
                    'exception range {} is not an instruction boundary in {}'.format(
                        missing, getattr(code, 'co_name', '?')))
            if end_index is None:
                end_index = len(offsets)
            if start_index >= end_index:
                continue
            entries.append([start_index, end_index, target_index, int(depth), int(lasti)])
        return entries

    # -- entry point ---------------------------------------------------------
    def encode(self, code: Any, entry_name: str = '__main__') -> Dict[str, Any]:
        root = self.register(code)
        # Fusion happens last, once every frame's program is complete: the pairs are
        # chosen from the whole payload so the vocabulary follows what this build
        # actually contains, and the rewrite needs the final jump targets.
        superops = self._select_superops()
        superops = self._landed_superops(superops)
        self._apply_superops(superops)
        # Fusion happens after the frames were collected, so the vocabulary list has to
        # be completed here -- otherwise the payload claims a key set that its own
        # program no longer matches, and anything reading it (a second interpreter, the
        # ABI checker) sees ids it cannot account for.
        for index in range(len(superops)):
            key = 'SUPEROP_{}'.format(index)
            if key not in self.handler_keys:
                self.handler_keys.append(key)
        return {
            'schema': SCHEMA_VERSION,
            'version': list(self.version),
            'exception_mode': self.exception_mode,
            'entry': root,
            'entry_name': entry_name,
            'handler_keys': list(self.handler_keys),
            'superops': [list(pair) for pair in superops],
            'frames': self._frames,
        }

    def _select_superops(self) -> List[Tuple[str, ...]]:
        """The fused instruction groups this build will use, most valuable first.

        Value is the number of dispatches the group removes: a triple is worth two, so
        a shape that repeats half as often as a pair still outranks it.  Only groups
        the payload really contains are considered, so a build's vocabulary reflects
        its own code -- and the seed breaks ties, so two builds of the same source do
        not share an assignment.
        """

        counts: Dict[Tuple[str, ...], int] = {}
        for frame in self._frames:
            for _index, group in frame.get('_fusion') or ():
                counts[group] = counts.get(group, 0) + 1
        rng = random.Random(int(self.seed) ^ 0x53555045524F50)
        ranked = sorted(counts.items(),
                        key=lambda item: (-(len(item[0]) - 1) * item[1], rng.random()))
        chosen = [group for group, _count in ranked[:_handlers.SUPEROP_COUNT]]
        # Which *slot* a fused shape occupies is arbitrary (each slot gets its own emitted
        # body), so the order is shuffled per build.  Without this, a small program -- whose
        # candidate pool is smaller than ``SUPEROP_COUNT``, so every group is chosen -- got
        # the identical value-ordered assignment for every seed: the vocabulary was the same
        # in every artifact, and a table lifted from one build named the same shapes in the
        # next.  Saturation is not a defect (there is nothing left to choose), but a
        # seed-independent *layout* is.
        rng.shuffle(chosen)
        return chosen

    def _landed_superops(self, chosen: Sequence[Sequence[str]]) -> List[Tuple[str, ...]]:
        """The subset of ``chosen`` that actually takes a program slot.

        Candidates overlap -- fusing ``(a, b, c)`` rules out ``(b, c)`` and ``(c, d)`` --
        so a group can be selected and then lose every slot to a neighbour that was
        applied first.  Declaring a group that no instruction uses would leave a fused
        body in the artifact that nothing reaches: wasted vocabulary, and one more
        branch for a reader to explain.  The walk mirrors ``_apply_superops`` exactly.
        """

        chosen_set = set(map(tuple, chosen))
        landed = []
        for frame in self._frames:
            consumed = set()
            for index, group in frame.get('_fusion') or ():
                if any(index + offset in consumed for offset in range(len(group))):
                    continue
                if group not in chosen_set:
                    continue
                if group not in landed:
                    landed.append(group)
                for offset in range(len(group)):
                    consumed.add(index + offset)
        # The declared order is the *slot* order, not the order candidates were found in: the
        # slot names are assigned from ``chosen`` (which ``_select_superops`` shuffles per
        # build), so ordering by slot is what makes the declared vocabulary a per-build layout.
        # Walking the candidates instead made a small program -- whose pool is smaller than
        # ``SUPEROP_COUNT``, so every group is chosen -- declare the same list for every seed.
        rank = {tuple(group): position for position, group in enumerate(chosen)}
        landed.sort(key=lambda group: rank.get(tuple(group), len(rank)))
        return landed

    def _apply_superops(self, groups: Sequence[Sequence[str]]) -> None:
        """Rewrite each frame's program so a chosen group becomes one instruction.

        The fused instruction takes the group's first slot and the rest become
        step-over slots, which keeps every program index -- and therefore every jump
        target and exception-table range -- exactly where it was.  ``_fusion`` only
        ever offers a group whose later slots are not jump targets and which does not
        straddle an exception-table boundary, so nothing can enter it in the middle.
        """

        stored = {'SUPEROP_{}'.format(index): tuple(group)
                  for index, group in enumerate(groups)}
        pair_of = {tuple(group): 'SUPEROP_{}'.format(index)
                   for index, group in enumerate(groups)}
        for frame in self._frames:
            candidates = frame.pop('_fusion', None) or []
            if not candidates or not groups:
                continue
            program = frame['program']
            masks = frame.get('_index_mask') or [None] * len(program)
            skip = set(frame.get('skip') or ())
            consumed = set()
            for index, group in candidates:
                if any(index + offset in consumed for offset in range(len(group))):
                    continue
                key = pair_of.get(group)
                if key is None:
                    continue
                program[index] = [key, [program[index + offset][1]
                                        for offset in range(len(group))]]
                # The masks are combined exactly like the operands they describe: one tree per
                # member, in the same order, so a jump inside any member stays marked.
                masks[index] = [masks[index + offset] for offset in range(len(group))]
                for offset in range(1, len(group)):
                    program[index + offset] = ['NOP', [0]]
                    masks[index + offset] = None
                    skip.add(index + offset)
                    consumed.add(index + offset)
                consumed.add(index)
            frame['skip'] = sorted(skip)
            frame['_index_mask'] = masks

def _index_mask(operands: List[Any], kind: str) -> Any:
    """A tree shaped like ``operands`` with ``True`` at every slot index.

    Only a jump target is an index: ``JUMP_TARGET`` puts it at operand 0, and ``SEND_TARGET``
    puts it there with a flag beside it.  Everything else in an operand tree is data -- a
    constant slot, a name index, an argument count, a call geometry -- and must not be moved
    when the program's storage order is permuted.  Nested lists are mirrored so that a fused
    entry's masks can be combined member by member.
    """

    is_jump = kind in (op.JUMP_TARGET, op.SEND_TARGET)
    mask: List[Any] = []
    for position, value in enumerate(operands):
        if isinstance(value, list):
            mask.append(_index_mask(value, kind if position == 0 else ''))
        else:
            mask.append(bool(is_jump and position == 0))
    return mask

def _iter_exception_entries(table: bytes):
    """Yield ``(start, end, target, depth, lasti)`` from a 3.11+ exception table.

    Prefers CPython's own parser so the bit layout can never drift from the
    interpreter that produced the table.
    """
    parser = getattr(dis, '_parse_exception_table', None)
    if parser is not None:
        placeholder = _CodePlaceholder(table)
        for entry in parser(placeholder):
            yield (
                int(entry.start), int(entry.end), int(entry.target),
                int(entry.depth), 1 if entry.lasti else 0,
            )
        return
    yield from _iter_exception_entries_fallback(table)

class _CodePlaceholder:
    """Minimal stand-in exposing ``co_exceptiontable`` to ``dis``'s parser."""

    __slots__ = ('co_exceptiontable',)

    def __init__(self, table: bytes) -> None:
        self.co_exceptiontable = table

def _iter_exception_entries_fallback(table: bytes):
    """Bit-level decoder used only when ``dis`` exposes no parser."""
    index = 0
    length = len(table)
    while index < length:
        first = table[index]
        index += 1
        if not (first & 0x80):
            raise EncodeError('exception table entry is missing its start bit')
        start = (first & 0x3F) << 3
        if first & 0x40:
            start |= table[index] << 11
            index += 1
        length_bits = table[index]
        index += 1
        entry_length = ((length_bits & 0x3F) << 3) | (length_bits >> 6 & 0x01)
        if length_bits & 0x40:
            entry_length |= table[index] << 11
            index += 1
        target_bits = table[index]
        index += 1
        target = ((target_bits & 0x3F) << 3) | (target_bits >> 6 & 0x01)
        if target_bits & 0x40:
            target |= table[index] << 11
            index += 1
        depth_bits = table[index]
        index += 1
        depth = depth_bits >> 4
        lasti = depth_bits & 0x0F
        yield start, start + entry_length, start + target, depth, lasti
