"""Runtime ABI constants shared by the encoder, the builder, and the runtime.

The payload is a data format, not a pickle: an independent interpreter -- a C
implementation compiled into a ``.so``, say -- can consume it as long as it accepts
this ABI and implements the handler vocabulary.  This module is that contract's
single source of truth.
"""

from __future__ import annotations

from typing import Dict, Tuple

from .opcodes import BINARY_VERBS

# Bump whenever the payload shape or the handler vocabulary changes.  The encoder
# writes this number into the payload and the emitted runtime refuses a mismatch,
# so a stale runtime can never silently misinterpret a new payload.  A second
# interpreter written against this ABI reads the same field and does the same check.
#
# History
# -------
# 1  initial payload: frames, program, consts/names/varnames/freevars/cellvars,
#    exctable, and the handler vocabulary.
# 2  a ``CALL`` operand gained a call *kind* (0 none, 1 ``PUSH_NULL``, 2 explicit
#    ``LOAD_ATTR``, 3 method call) because CPython 3.12+ encodes a plain call and
#    an attributed call identically; constants became plain values indexed by slot,
#    with ``{'__const__': ...}`` only for values JSON cannot carry; frame records
#    gained ``skip`` (instruction slots the engine steps over) and ``__vm_defaults__``.
# 3  the ``CALL`` operand became ``[kind, slot, marker, extra]``.  ``slot`` is where
#    the ``NULL`` marker sits relative to the callable -- 0 none, 1 above, 2 below --
#    which the runtime cannot infer because a marker is stored as ``None`` and looks
#    like a genuine ``None`` argument.  ``extra`` is the argument-count correction for
#    the markerless decorator form.  ``kind`` gained 4 for 3.9's ``CALL_FUNCTION``
#    family, which pushes no marker at all and must not be read as the decorator.
# 4  ``CALL_INTRINSIC_1``/``CALL_INTRINSIC_2`` operands became a *stable* slot into
#    ``handlers.INTRINSIC_1_NAMES``/``INTRINSIC_2_NAMES`` instead of the interpreter's
#    own number, which differs between 3.12 and 3.13.  The encoder resolves the name
#    through the running interpreter's table and refuses an intrinsic the VM does not
#    implement, because treating one as a no-op is a wrong answer with no diagnostic.
# 5  fused instruction pairs (superoperators).  The payload gained ``superops``: the
#    list of ``(first, second)`` handler keys this build fuses, most frequent first.
#    A fused instruction carries ``[operands of the first, operands of the second]``
#    in one program slot and the second slot becomes a step-over, so every index --
#    and therefore every jump target and exception-table range -- keeps its meaning.
# 6  ``CALL`` gained slot ``3`` with kind ``5``: *undecided*.  The runtime reads the
#    slot above the callee and treats ``None`` there as the marker.  It is emitted when
#    neither the simulated stack nor the backward scan can tell -- paths that join at a
#    call disagree -- and guessing "no marker" turned ``append(x)`` into
#    ``append(None, x)``.  The value is unambiguous: the markerless form's slot holds
#    the callable a decorator is applied to, which is never ``None``.
# 7  structural hardening of the artifact itself, all of it transparent to a conforming
#    reader once undone:
#    * ``selector``/``shard`` tables are stored XORed with a per-build ``seal`` and
#      materialised by the loader, which then checks their invariants and fails closed;
#    * every frame carries a ``salt`` (its own rotation of the id space) and an
#      ``opmask`` (operands are stored XORed with it, recursively);
#    * the payload is stored as shuffled ``parts`` plus a decoy, and ``order`` is what
#      says how to reassemble them;
#    * an optional guard refuses to run under an active tracer or profiler.
# 8  the emitted runtime's *own* identifiers are chosen per build (``mangle.py``):
#    comments and docstrings are dropped, every name the runtime binds is renamed from
#    a seeded map, and only the constants listed in ``ABI_CONSTANT_NAMES`` keep their
#    spelling.  Those are the declared interface, so the payload format is unchanged --
#    what changed is that a consumer can no longer find the runtime's parts by name.
#    Two tables a checker used to locate by spelling are now resolved structurally:
#    ``_VM_SHARDS`` is a list of the shard functions themselves rather than of their
#    names, and ``_VM_SUPEROP_BODIES`` is the tuple of fused-instruction bodies.
# 9  the payload's descriptive fields are encoded rather than stored as text, and the
#    instruction vocabulary stops being listed at all:
#    * ``name``/``qualname``/``filename``/``entry_name`` are XORed hex, decoded once by the
#      loader (``meta_stream`` in ``strength.py`` derives the stream from ``_VM_KEY``);
#    * each frame's line table is masked with a payload-level ``meta_mask``;
#    * ``handler_keys`` -- every handler name the build uses -- is replaced by
#      ``handler_count``, and ``superops`` by the *lengths* of its groups, so a reader who
#      dumps the payload does not get the instruction vocabulary with it.  The runtime
#      consumed neither field: dispatch is by numeric id and the fused bodies are emitted
#      into ``_VM_SUPEROP_BODIES``.
# 10 the payload's *vocabulary* is encoded too, not only its labels: ``names``/``varnames``/
#    ``freevars``/``cellvars`` are encoded entry by entry and every string constant with them,
#    so a decoded payload no longer lists the program's identifiers and literals.  The loader
#    undoes it once, at load, which leaves every hot path reading a plain list.  Keys that hold
#    an encoding of themselves (``__const__``/``text``/``real``/``imag``/``hex``) are skipped
#    on both sides by the same rule, since decoding a tag would lose the constant.
# 11 the payload's *schema* is encoded as well: every mapping key in the structure goes through
#    the same stream (``strength.encode_keys``), so a decoded payload no longer spells out
#    ``frames``/``program``/``salt``/``consts`` and the rest of the format.  The loader decodes
#    the keys first -- the ABI check reads ``abi``, after all -- and the value pass second,
#    because that pass decides what to decode by looking at key names.
# 12 each operand carries the mask for its own *position* rather than one constant per frame
#    (``strength.operand_word``).  With a single frame-wide mask, one known
#    plaintext/ciphertext pair revealed every operand in that frame -- constant slots, name
#    indices, jump targets and call geometries at once.  The position counts in pre-order
#    through the whole frame, which is the order the loader walks when it decodes a frame's
#    program once and caches it.
# 13 each frame numbers its instructions through a keyed *permutation* of the shared id space
#    instead of a rotation ``(id + salt) % n``.  A rotation preserves differences -- adjacent
#    instructions stay adjacent in every frame -- and one known pair recovers the salt and with
#    it every other id in the frame.  The payload carries the permutation, the selector it maps
#    onto stays sealed, and the frame's dispatch table is built so the stored id *is* the index,
#    which keeps the hot path a plain list lookup.
# 14 the last plain index list in a payload -- each frame's ``skip`` (the slots the engine
#    steps over) -- is masked per *position* with the same schedule the operands use
#    (``strength.encode_slots``), instead of travelling as an ascending run of small integers.
#    That run said which instructions the compiler emitted and the engine replaced, and it
#    aligned the virtual program with the original bytecode; one XOR constant per frame would
#    have leaked it back from any single known entry, so the mask is derived per position from
#    the same build key and no new material is published.
# 15 the frame's *structure* tables are masked the same way, keyed with the frame's own operand
#    mask (``strength.encode_table``): ``exctable`` (which slots are inside a ``try`` region and
#    where each region's handler is) and ``perm`` (how the frame numbers its instructions).  Both
#    are control flow, not data -- the exception table in particular draws the frame's whole
#    try/except skeleton -- and both are integers, so the positional schedule that already
#    protects the operands protects them at no extra cost.  The loader decodes both once, so
#    ``_vm_raise`` and the dispatch-table build still read plain lists.
# 16 the program table's *storage order* stops being its execution order.  Each entry becomes
#    ``[id, operands, next]``, where ``next`` is the slot that runs after it (``-1`` on a
#    terminator), the table itself is permuted per frame, and the engine follows the chain
#    instead of advancing a pointer.  Reading the payload top to bottom used to hand over the
#    instruction stream in execution order, one line per instruction; now the chain has to be
#    followed through jumps and into handlers to recover it.  Everything absolute moves with the
#    slots -- jump targets (the operand mask trees record exactly which operands are indices),
#    the exception table's regions and handler entries, and the line table -- and the placeholder
#    slots for dropped instructions are gone, so ``skip`` disappears with them (an index that
#    named one snaps forward to the next instruction the frame actually has, which is what the
#    engine used to do by stepping over them).  The ID space stays permuted as well (ABI 13),
#    which is what keeps a slot's stored id from saying anything about its position.
RUNTIME_ABI_VERSION = 17

# The module-level names an artifact must expose under their documented spelling: the
# declared interface a second interpreter reads and the conformance checker verifies by
# name.  Everything else in the emitted runtime is renamed per build, so this list is
# also what ``mangle.plan`` refuses to touch -- growing it makes an artifact more
# readable, shrinking it makes the checker weaker, and both sides read it from here.
ABI_CONSTANT_NAMES: Tuple[str, ...] = (
    '_VM_ABI',
    '_VM_VERSION',
    '_VM_EXC_MODE',
    '_VM_SELECTOR',
    '_VM_SHARD_OF',
    '_VM_SHARDS',
    '_VM_ENTRY',
    '_VM_PAYLOAD_PARTS',
    '_VM_PAYLOAD_ORDER',
    '_VM_KEY',
    '_VM_CHUNKS',
    '_VM_PAYLOAD_TAG',
    '_VM_SEAL',
    # 载荷布局标志（ABI 17）：True 时载荷是 [json 长度(8)][json][引擎源码]，False 是回退布局
    # （引擎内联在外壳里、载荷只有 JSON）。装载期按它分流，所以它必须拼写稳定。
    '_VM_ENGINE_IN_PAYLOAD',
    # 脚本绑定：非空时是票据所在的环境变量名（空串 = 未绑定）。名字必须稳定，否则装载期
    # 就找不到该读哪个变量。
    '_VM_TICKET_ENV',
    # Not a literal: a tuple of the fused-instruction bodies themselves, which is how a
    # reader resolves them now that their names are chosen per build.
    '_VM_SUPEROP_BODIES',
    # The artifact's entry point, bound to the same function the ``__main__`` guard calls.
    # Without it a host could only run an artifact as a script, because the runtime's own
    # spelling of its entry is per build.
    '_VM_RUN',
)

# The subset a checker can read with ``ast.literal_eval``.  ``_VM_SUPEROP_BODIES`` is
# absent because it holds references; it is resolved from the syntax tree instead.
ABI_LITERAL_CONSTANTS: Tuple[str, ...] = tuple(
    name for name in ABI_CONSTANT_NAMES
    if name not in ('_VM_SUPEROP_BODIES', '_VM_RUN'))

# ``{'add': 'BINARY_ADD', ...}`` from the opcode table, exposed here so the
# builder and the runtime agree on operator spellings.
BINARY_VERB_MAP: Dict[str, str] = dict(BINARY_VERBS)

BINARY_VERBS: Tuple[str, ...] = tuple(sorted(set(BINARY_VERBS.values())))

__all__ = [
    'RUNTIME_ABI_VERSION', 'ABI_CONSTANT_NAMES', 'ABI_LITERAL_CONSTANTS',
    'BINARY_VERB_MAP', 'BINARY_VERBS',
]
