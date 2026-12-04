"""Per-version opcode semantics for the full-bytecode VM.

The encoder reads a code object with :mod:`dis` and emits *handler keys*.  A
handler key names one VM verb; the runtime maps keys to behaviour once at
import time.  Keeping the table explicit (instead of deriving it from ``dis``)
is deliberate: a missing or mis-mapped opcode must be a build error, never a
silent semantic drift.

Two exception-control shapes exist:

``block``
    CPython 3.9/3.10 style.  The frame keeps an explicit block stack built by
    ``SETUP_FINALLY`` / ``SETUP_WITH`` and unwound by ``POP_BLOCK`` /
    ``END_FINALLY``.

``table``
    CPython 3.11+ style.  ``co_exceptiontable`` maps instruction ranges to
    handler targets, and ``PUSH_EXC_INFO`` / ``CHECK_EXC_MATCH`` / ``RERAISE``
    / ``POP_EXCEPT`` implement the handler bodies.
"""

from __future__ import annotations

from typing import Dict, FrozenSet, Tuple

JUMP_TARGET = 'jump'
LABEL_TARGET = 'label'
CONST_INDEX = 'const'
NAME_INDEX = 'name'
LOCAL_INDEX = 'local'
FREE_INDEX = 'free'
CELL_INDEX = 'cell'
ATTR_NAME = 'attr'
GLOBAL_INDEX = 'global'
COMPARE_CODE = 'cmp'
RAW_INT = 'int'
CONST_FLAGS = 'flags'
SEND_TARGET = 'send'

# Shared stop condition for the generated dispatch loop.
STOP = '__vm_stop__'
RAISE = '__vm_raise__'

# Verbs the runtime must implement.  ``None`` marks an opcode the encoder must
# reject loudly instead of guessing.
RUNTIME_VERBS: Tuple[str, ...] = (
    'NOP', 'RESUME', 'CACHE',
    # stack and simple values
    'POP_TOP', 'PUSH_NULL', 'COPY', 'SWAP',
    'LOAD_CONST', 'RETURN_VALUE', 'RETURN_CONST', 'YIELD_VALUE', 'YIELD_FROM',
    'GEN_START', 'END_FOR', 'END_SEND',
    # names, locals, globals
    'LOAD_NAME', 'STORE_NAME', 'DELETE_NAME',
    'LOAD_GLOBAL', 'STORE_GLOBAL', 'DELETE_GLOBAL',
    'LOAD_FAST', 'LOAD_FAST_CHECK', 'LOAD_FAST_AND_CLEAR',
    'STORE_FAST', 'STORE_FAST_LOAD_FAST', 'DELETE_FAST',
    'LOAD_DEREF', 'STORE_DEREF', 'DELETE_DEREF', 'LOAD_CLASSDEREF',
    'MAKE_CELL', 'COPY_FREE_VARS', 'LOAD_CLOSURE',
    'LOAD_LOCALS', 'LOAD_BUILD_CLASS', 'LOAD_FROM_DICT_OR_DEREF',
    'LOAD_FROM_DICT_OR_GLOBALS', 'SETUP_ANNOTATIONS',
    # attributes, subscripts, slices
    'LOAD_ATTR', 'LOAD_METHOD', 'STORE_ATTR', 'DELETE_ATTR',
    'LOAD_SUPER_ATTR', 'BINARY_SUBSCR', 'STORE_SUBSCR', 'DELETE_SUBSCR',
    'BINARY_SLICE', 'STORE_SLICE',
    # operators
    'BINARY_OP', 'UNARY_POSITIVE', 'UNARY_NEGATIVE', 'UNARY_NOT',
    'UNARY_INVERT', 'COMPARE_OP', 'IS_OP', 'CONTAINS_OP',
    # containers
    'BUILD_TUPLE', 'BUILD_LIST', 'BUILD_SET', 'BUILD_MAP',
    'BUILD_CONST_KEY_MAP', 'BUILD_STRING', 'BUILD_SLICE',
    'LIST_APPEND', 'SET_ADD', 'MAP_ADD', 'LIST_EXTEND', 'SET_UPDATE',
    'DICT_UPDATE', 'DICT_MERGE', 'LIST_TO_TUPLE', 'UNPACK_SEQUENCE',
    'UNPACK_EX', 'FORMAT_VALUE', 'FORMAT_SIMPLE', 'FORMAT_WITH_SPEC',
    'CONVERT_VALUE',
    # calls
    'CALL', 'CALL_FUNCTION', 'CALL_FUNCTION_EX', 'CALL_INTRINSIC_1',
    'CALL_INTRINSIC_2', 'KW_NAMES', 'CALL_KW', 'LOAD_METHOD_CALL',
    # control flow
    'JUMP_FORWARD', 'JUMP_BACKWARD', 'JUMP_BACKWARD_NO_INTERRUPT',
    'JUMP_ABSOLUTE', 'POP_JUMP_IF_FALSE', 'POP_JUMP_IF_TRUE',
    'POP_JUMP_IF_NONE', 'POP_JUMP_IF_NOT_NONE',
    'JUMP_IF_FALSE_OR_POP', 'JUMP_IF_TRUE_OR_POP',
    'POP_JUMP_FORWARD_IF_FALSE', 'POP_JUMP_FORWARD_IF_TRUE',
    'POP_JUMP_BACKWARD_IF_FALSE', 'POP_JUMP_BACKWARD_IF_TRUE',
    'POP_JUMP_FORWARD_IF_NONE', 'POP_JUMP_FORWARD_IF_NOT_NONE',
    'POP_JUMP_BACKWARD_IF_NONE', 'POP_JUMP_BACKWARD_IF_NOT_NONE',
    'GET_ITER', 'GET_YIELD_FROM_ITER', 'FOR_ITER', 'SEND', 'GET_AWAITABLE',
    'GET_AITER', 'GET_ANEXT', 'BEFORE_ASYNC_WITH', 'END_ASYNC_FOR',
    'MATCH_MAPPING', 'MATCH_SEQUENCE', 'MATCH_KEYS', 'MATCH_CLASS',
    'GET_LEN', 'JUMP_IF_NOT_EXC_MATCH', 'CHECK_EXC_MATCH', 'CHECK_EG_MATCH',
    # functions, classes, closures
    'MAKE_FUNCTION', 'SET_FUNCTION_ATTRIBUTE', 'MAKE_CLOSURE',
    'RETURN_GENERATOR', 'BUILD_MAP_UNPACK', 'IMPORT_NAME', 'IMPORT_FROM',
    'IMPORT_STAR', 'PRINT_EXPR', 'DELETE_SUBSCR',
    # exceptions: block-stack shape (3.9/3.10)
    'SETUP_FINALLY', 'SETUP_WITH', 'SETUP_ASYNC_WITH', 'SETUP_LOOP',
    'POP_BLOCK', 'POP_EXCEPT', 'BEGIN_FINALLY', 'END_FINALLY', 'WITH_CLEANUP',
    'WITH_CLEANUP_START', 'WITH_CLEANUP_FINISH', 'CALL_FINALLY', 'POP_FINALLY',
    'RAISE_VARARGS', 'RERAISE',
    # exceptions: table shape (3.11+)
    'PUSH_EXC_INFO', 'POP_EXCEPT_AND_RERAISE', 'CLEANUP_THROW',
    'LOAD_ASSERTION_ERROR', 'END_ASYNC_FOR',
    # misc
    'EXTENDED_ARG', 'BEFORE_WITH', 'EXIT_INIT_CHECK', 'ASYNC_GEN_WRAP',
    'RETURN_GENERATOR_', 'RERAISE_',
)

# --- CPython 3.13 -----------------------------------------------------------
# Instruction operand kind per opcode.  Keys are opcode names; values select how
# the encoder normalises ``argval``.
PY313_OPERANDS: Dict[str, str] = {
    'LOAD_CONST': CONST_INDEX,
    'RETURN_CONST': CONST_INDEX,
    'KW_NAMES': CONST_INDEX,
    'LOAD_NAME': NAME_INDEX,
    'STORE_NAME': NAME_INDEX,
    'DELETE_NAME': NAME_INDEX,
    'LOAD_GLOBAL': GLOBAL_INDEX,
    'STORE_GLOBAL': GLOBAL_INDEX,
    'IMPORT_NAME': NAME_INDEX,
    'IMPORT_FROM': NAME_INDEX,
    'LOAD_ATTR': ATTR_NAME,
    'STORE_ATTR': ATTR_NAME,
    'DELETE_ATTR': ATTR_NAME,
    'LOAD_METHOD': ATTR_NAME,
    'LOAD_SUPER_ATTR': ATTR_NAME,
    'LOAD_FAST': LOCAL_INDEX,
    'LOAD_FAST_CHECK': LOCAL_INDEX,
    'LOAD_FAST_AND_CLEAR': LOCAL_INDEX,
    'STORE_FAST': LOCAL_INDEX,
    'DELETE_FAST': LOCAL_INDEX,
    'LOAD_DEREF': FREE_INDEX,
    'STORE_DEREF': FREE_INDEX,
    'DELETE_DEREF': FREE_INDEX,
    'LOAD_CLASSDEREF': FREE_INDEX,
    'MAKE_CELL': FREE_INDEX,
    'LOAD_FROM_DICT_OR_DEREF': FREE_INDEX,
    'BINARY_OP': RAW_INT,
    'COMPARE_OP': COMPARE_CODE,
    'IS_OP': RAW_INT,
    'CONTAINS_OP': RAW_INT,
    'CALL': RAW_INT,
    'CALL_KW': RAW_INT,
    'CALL_INTRINSIC_1': RAW_INT,
    'CALL_INTRINSIC_2': RAW_INT,
    'BUILD_TUPLE': RAW_INT,
    'BUILD_LIST': RAW_INT,
    'BUILD_SET': RAW_INT,
    'BUILD_MAP': RAW_INT,
    'BUILD_CONST_KEY_MAP': RAW_INT,
    'BUILD_SLICE': RAW_INT,
    'BUILD_STRING': RAW_INT,
    'UNPACK_SEQUENCE': RAW_INT,
    'UNPACK_EX': RAW_INT,
    'COPY': RAW_INT,
    'SWAP': RAW_INT,
    'MAKE_FUNCTION': CONST_FLAGS,
    'SET_FUNCTION_ATTRIBUTE': RAW_INT,
    'FORMAT_VALUE': CONST_FLAGS,
    'FORMAT_SIMPLE': RAW_INT,
    'FORMAT_WITH_SPEC': RAW_INT,
    'CONVERT_VALUE': RAW_INT,
    'RAISE_VARARGS': RAW_INT,
    'RERAISE': RAW_INT,
    'GET_AWAITABLE': RAW_INT,
    'GET_AITER': RAW_INT,
    'GET_ANEXT': RAW_INT,
    'MATCH_CLASS': RAW_INT,
    'LIST_APPEND': RAW_INT,
    'SET_ADD': RAW_INT,
    'MAP_ADD': RAW_INT,
    'LIST_EXTEND': RAW_INT,
    'SET_UPDATE': RAW_INT,
    'DICT_UPDATE': RAW_INT,
    'DICT_MERGE': RAW_INT,
    'COPY_FREE_VARS': RAW_INT,
    'RESUME': RAW_INT,
    'YIELD_VALUE': RAW_INT,
    'SEND': SEND_TARGET,
    'FOR_ITER': JUMP_TARGET,
    'JUMP_FORWARD': JUMP_TARGET,
    'JUMP_BACKWARD': JUMP_TARGET,
    'JUMP_BACKWARD_NO_INTERRUPT': JUMP_TARGET,
    'POP_JUMP_IF_FALSE': JUMP_TARGET,
    'POP_JUMP_IF_TRUE': JUMP_TARGET,
    'POP_JUMP_IF_NONE': JUMP_TARGET,
    'POP_JUMP_IF_NOT_NONE': JUMP_TARGET,
    'TO_BOOL': RAW_INT,
    'BINARY_SLICE': RAW_INT,
    'STORE_SLICE': RAW_INT,
    'STORE_FAST_LOAD_FAST': RAW_INT,
    'STORE_FAST_STORE_FAST': RAW_INT,
    'LOAD_FAST_LOAD_FAST': RAW_INT,
    'LOAD_FROM_DICT_OR_GLOBALS': NAME_INDEX,
    'CALL_FUNCTION_EX': CONST_FLAGS,
    'END_FOR': RAW_INT,
    'END_SEND': RAW_INT,
    'GEN_START': RAW_INT,
    'EXIT_INIT_CHECK': RAW_INT,
    'END_ASYNC_FOR': RAW_INT,
    'BEFORE_WITH': RAW_INT,
    'BEFORE_ASYNC_WITH': RAW_INT,
    'CHECK_EG_MATCH': RAW_INT,
    'CLEANUP_THROW': RAW_INT,
    'WITH_EXCEPT_START': RAW_INT,
    'PUSH_EXC_INFO': RAW_INT,
    'POP_EXCEPT': RAW_INT,
    'CHECK_EXC_MATCH': RAW_INT,
    'LOAD_ASSERTION_ERROR': RAW_INT,
    'RERAISE': RAW_INT,
    'GET_ITER': RAW_INT,
    'GET_YIELD_FROM_ITER': RAW_INT,
    'LOAD_LOCALS': RAW_INT,
    'LOAD_BUILD_CLASS': RAW_INT,
    'SETUP_ANNOTATIONS': RAW_INT,
    'IMPORT_STAR': RAW_INT,
    'PRINT_EXPR': RAW_INT,
    'MATCH_MAPPING': RAW_INT,
    'MATCH_SEQUENCE': RAW_INT,
    'MATCH_KEYS': RAW_INT,
    'GET_LEN': RAW_INT,
    'BINARY_SUBSCR': RAW_INT,
    'STORE_SUBSCR': RAW_INT,
    'DELETE_SUBSCR': RAW_INT,
    'LIST_TO_TUPLE': RAW_INT,
    'ASYNC_GEN_WRAP': RAW_INT,
    'NOP': RAW_INT,
    'PUSH_NULL': RAW_INT,
    'POP_TOP': RAW_INT,
    'UNARY_POSITIVE': RAW_INT,
    'UNARY_NEGATIVE': RAW_INT,
    'UNARY_NOT': RAW_INT,
    'UNARY_INVERT': RAW_INT,
    'GET_LEN_': RAW_INT,
}

# --- CPython 3.9 ------------------------------------------------------------
PY39_OPERANDS: Dict[str, str] = {
    'LOAD_CONST': CONST_INDEX,
    'LOAD_NAME': NAME_INDEX,
    'STORE_NAME': NAME_INDEX,
    'DELETE_NAME': NAME_INDEX,
    'LOAD_GLOBAL': GLOBAL_INDEX,
    'STORE_GLOBAL': GLOBAL_INDEX,
    'DELETE_GLOBAL': GLOBAL_INDEX,
    'IMPORT_NAME': NAME_INDEX,
    'IMPORT_FROM': NAME_INDEX,
    'LOAD_ATTR': ATTR_NAME,
    'STORE_ATTR': ATTR_NAME,
    'DELETE_ATTR': ATTR_NAME,
    'LOAD_METHOD': ATTR_NAME,
    'LOAD_FAST': LOCAL_INDEX,
    'STORE_FAST': LOCAL_INDEX,
    'DELETE_FAST': LOCAL_INDEX,
    'LOAD_DEREF': FREE_INDEX,
    'STORE_DEREF': FREE_INDEX,
    'DELETE_DEREF': FREE_INDEX,
    'LOAD_CLASSDEREF': FREE_INDEX,
    'LOAD_CLOSURE': FREE_INDEX,
    'MAKE_CELL': FREE_INDEX,
    'RAISE_VARARGS': RAW_INT,
    'RERAISE': RAW_INT,
    'CALL_FUNCTION': RAW_INT,
    'CALL_FUNCTION_KW': RAW_INT,
    'CALL_FUNCTION_EX': CONST_FLAGS,
    'CALL_METHOD': RAW_INT,
    'BUILD_TUPLE': RAW_INT,
    'BUILD_LIST': RAW_INT,
    'BUILD_SET': RAW_INT,
    'BUILD_MAP': RAW_INT,
    'BUILD_CONST_KEY_MAP': RAW_INT,
    'BUILD_STRING': RAW_INT,
    'BUILD_SLICE': RAW_INT,
    'UNPACK_SEQUENCE': RAW_INT,
    'UNPACK_EX': RAW_INT,
    'DUP_TOP': RAW_INT,
    'DUP_TOP_TWO': RAW_INT,
    'ROT_TWO': RAW_INT,
    'ROT_THREE': RAW_INT,
    'ROT_FOUR': RAW_INT,
    'COPY_FREE_VARS': RAW_INT,
    'MAKE_FUNCTION': CONST_FLAGS,
    'FORMAT_VALUE': CONST_FLAGS,
    'LIST_APPEND': RAW_INT,
    'SET_ADD': RAW_INT,
    'MAP_ADD': RAW_INT,
    'LIST_EXTEND': RAW_INT,
    'SET_UPDATE': RAW_INT,
    'DICT_UPDATE': RAW_INT,
    'DICT_MERGE': RAW_INT,
    'COMPARE_OP': COMPARE_CODE,
    'IS_OP': RAW_INT,
    'CONTAINS_OP': RAW_INT,
    'JUMP_FORWARD': JUMP_TARGET,
    'JUMP_ABSOLUTE': JUMP_TARGET,
    'POP_JUMP_IF_FALSE': JUMP_TARGET,
    'POP_JUMP_IF_TRUE': JUMP_TARGET,
    'JUMP_IF_FALSE_OR_POP': JUMP_TARGET,
    'JUMP_IF_TRUE_OR_POP': JUMP_TARGET,
    'JUMP_IF_NOT_EXC_MATCH': JUMP_TARGET,
    'FOR_ITER': JUMP_TARGET,
    'SETUP_FINALLY': JUMP_TARGET,
    'SETUP_WITH': JUMP_TARGET,
    'SETUP_ASYNC_WITH': JUMP_TARGET,
    'SETUP_LOOP': JUMP_TARGET,
    'POP_BLOCK': RAW_INT,
    'POP_EXCEPT': RAW_INT,
    'BEGIN_FINALLY': RAW_INT,
    'END_FINALLY': RAW_INT,
    'WITH_CLEANUP_START': RAW_INT,
    'WITH_CLEANUP_FINISH': RAW_INT,
    'CALL_FINALLY': JUMP_TARGET,
    'POP_FINALLY': RAW_INT,
    'GET_ITER': RAW_INT,
    'GET_YIELD_FROM_ITER': RAW_INT,
    'YIELD_VALUE': RAW_INT,
    # Not a jump, whatever ``dis.hasjrel`` says.  Up to 3.7 the compiler emitted an operand
    # naming the instruction itself, and the interpreter jumped back to it after each
    # delegation; from 3.8 on there is no operand at all (``arg is None``) and the re-entry
    # is implicit -- which is exactly what the runtime's handler reproduces by leaving the
    # frame's own index in place.  Classifying it as a jump made every ``await`` and
    # ``yield from`` on 3.9 fail at build time with "jump target None".
    'YIELD_FROM': RAW_INT,
    'GEN_START': RAW_INT,
    'LOAD_ASSERTION_ERROR': RAW_INT,
    'SETUP_ANNOTATIONS': RAW_INT,
    'LOAD_BUILD_CLASS': RAW_INT,
    'IMPORT_STAR': RAW_INT,
    'PRINT_EXPR': RAW_INT,
    'NOP': RAW_INT,
    'POP_TOP': RAW_INT,
    'ROT_N': RAW_INT,
    'UNARY_POSITIVE': RAW_INT,
    'UNARY_NEGATIVE': RAW_INT,
    'UNARY_NOT': RAW_INT,
    'UNARY_INVERT': RAW_INT,
    'BINARY_SUBSCR': RAW_INT,
    'STORE_SUBSCR': RAW_INT,
    'DELETE_SUBSCR': RAW_INT,
    'LIST_TO_TUPLE': RAW_INT,
    'WITH_CLEANUP': RAW_INT,
    'RERAISE': RAW_INT,
}

# Binary operator spellings shared by both versions.  The encoder resolves
# ``BINARY_OP``'s nb_* argument and 3.9's dedicated opcodes into these keys.
BINARY_VERBS: Dict[str, str] = {
    'add': 'BINARY_ADD', 'sub': 'BINARY_SUBTRACT', 'mul': 'BINARY_MULTIPLY',
    'matmul': 'BINARY_MATRIX_MULTIPLY', 'truediv': 'BINARY_TRUE_DIVIDE',
    'floordiv': 'BINARY_FLOOR_DIVIDE', 'mod': 'BINARY_MODULO',
    'pow': 'BINARY_POWER', 'lshift': 'BINARY_LSHIFT', 'rshift': 'BINARY_RSHIFT',
    'and': 'BINARY_AND', 'or': 'BINARY_OR', 'xor': 'BINARY_XOR',
    'iadd': 'INPLACE_ADD', 'isub': 'INPLACE_SUBTRACT',
    'imul': 'INPLACE_MULTIPLY', 'imatmul': 'INPLACE_MATRIX_MULTIPLY',
    'itruediv': 'INPLACE_TRUE_DIVIDE', 'ifloordiv': 'INPLACE_FLOOR_DIVIDE',
    'imod': 'INPLACE_MODULO', 'ipow': 'INPLACE_POWER',
    'ilshift': 'INPLACE_LSHIFT', 'irshift': 'INPLACE_RSHIFT',
    'iand': 'INPLACE_AND', 'ior': 'INPLACE_OR', 'ixor': 'INPLACE_XOR',
}

INPLACE_VERBS: FrozenSet[str] = frozenset(
    verb for key, verb in BINARY_VERBS.items() if key.startswith('i')
)

# CPython 3.11+ renders BINARY_OP's operand as the operator symbol, including
# the in-place spellings.
BINARY_SYMBOLS: Dict[str, str] = {
    '+': 'BINARY_ADD', '-': 'BINARY_SUBTRACT', '*': 'BINARY_MULTIPLY',
    '@': 'BINARY_MATRIX_MULTIPLY', '/': 'BINARY_TRUE_DIVIDE',
    '//': 'BINARY_FLOOR_DIVIDE', '%': 'BINARY_MODULO', '**': 'BINARY_POWER',
    '<<': 'BINARY_LSHIFT', '>>': 'BINARY_RSHIFT', '&': 'BINARY_AND',
    '|': 'BINARY_OR', '^': 'BINARY_XOR',
    '+=': 'INPLACE_ADD', '-=': 'INPLACE_SUBTRACT', '*=': 'INPLACE_MULTIPLY',
    '@=': 'INPLACE_MATRIX_MULTIPLY', '/=': 'INPLACE_TRUE_DIVIDE',
    '//=': 'INPLACE_FLOOR_DIVIDE', '%=': 'INPLACE_MODULO', '**=': 'INPLACE_POWER',
    '<<=': 'INPLACE_LSHIFT', '>>=': 'INPLACE_RSHIFT', '&=': 'INPLACE_AND',
    '|=': 'INPLACE_OR', '^=': 'INPLACE_XOR',
}

def binary_verb(text: str) -> Optional[str]:
    """Resolve a BINARY_OP rendering (symbol or nb_* name) to a verb."""

    if text in BINARY_SYMBOLS:
        return BINARY_SYMBOLS[text]
    return BINARY_VERBS.get(text)

COMPARE_VERBS: Dict[str, str] = {
    '<': 'COMPARE_LT', '<=': 'COMPARE_LE', '==': 'COMPARE_EQ',
    '!=': 'COMPARE_NE', '>': 'COMPARE_GT', '>=': 'COMPARE_GE',
    'in': 'COMPARE_IN', 'not in': 'COMPARE_NOT_IN',
    'is': 'COMPARE_IS', 'is not': 'COMPARE_IS_NOT',
    'exception match': 'COMPARE_EXC_MATCH',
    'BAD': 'COMPARE_BAD',
    # Python 3.13 spells the exception-match comparison this way.
    'exc match': 'COMPARE_EXC_MATCH',
}

def operands_for(version: Tuple[int, int]) -> Dict[str, str]:
    """Return the operand table for a ``(major, minor)`` interpreter version."""

    if version >= (3, 11):
        return PY313_OPERANDS
    return PY39_OPERANDS

def exception_mode(version: Tuple[int, int]) -> str:
    """Return ``'table'`` for 3.11+ and ``'block'`` for 3.9/3.10."""

    return 'table' if version >= (3, 11) else 'block'
