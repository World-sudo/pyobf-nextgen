"""Python reference executor for the Native Function IR v2 bridges.

Lowering rewrites an eligible module-level function into a facade that calls a per-module
bridge::

    def _pyo_native_tx_<digest>(route_name, arguments):
        ...                       # forty hex characters of BLAKE2s over module name and seed

Every lowered function of one module calls the *same* bridge name, passing its own 24-byte
route and a tuple of its positional arguments; the IR blob stays in the
:class:`~pyobfuscator.packaging.native_function_ir.NativeFunctionRecord` that produced it.
Nothing in the plain-CPython path ever installs those bridges -- only the sealed native
loader does, and only when ``pyo_sector``/``libpyo_sector.so`` is present -- so a lowered
module executed by ordinary CPython fails with::

    NameError: name '_pyo_native_tx_45405b26ed8fe42ee21c' is not defined

This module supplies the missing executor.  It is deliberately a *reference* backend: it
uses Python's own operators, so arbitrary-precision integers, Python's floor division and
modulo, two's-complement bit operations and UTF-8 text behave exactly as the native reader
specifies (``native/sector_ir.c``), and it fails the way the native reader fails -- a bare
``RuntimeError()`` with no arguments, never a silent fall back to the Python body, because
the lowered module no longer has one.

Binding it is what makes a lowered module runnable::

    from pyobfuscator.packaging.native_function_ir import lower_native_functions
    from pyobfuscator.packaging.native_executor import install_bridge

    lowering = lower_native_functions(source, filename=path, module_name='demo', seed=7)
    namespace = {'__name__': 'demo', '__file__': str(path), '__builtins__': __builtins__}
    install_bridge(namespace, lowering.bridge_name, lowering.records)
    exec(compile(lowering.source, str(path), 'exec'), namespace)

Only the contracts the IR can actually express are implemented.  There is no attribute
lookup, no container, no import and no general call: the opcode vocabulary has none of them
and lowering rejects every source construct that would need one, so a call outside the four
fixed capabilities cannot reach the executor at all.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Sequence, Tuple

from .android_aot import (
    AndroidAotConstant,
    AndroidAotProgram,
    parse_native_ir_v2,
)
from .native_function_ir import (
    CAP_BLAKE2S,
    CAP_COMPARE_DIGEST,
    CAP_FROM_BYTES,
    CAP_TO_BYTES,
    NATIVE_FUNCTION_IR_V2_MAGIC,
    NATIVE_FUNCTION_IR_V2_VERSION,
    OP_BINARY_ADD,
    OP_BINARY_AND,
    OP_BINARY_FLOORDIV,
    OP_BINARY_LSHIFT,
    OP_BINARY_MOD,
    OP_BINARY_MUL,
    OP_BINARY_OR,
    OP_BINARY_RSHIFT,
    OP_BINARY_SUB,
    OP_BINARY_XOR,
    OP_CALL_CAPABILITY,
    OP_COMPARE_EQ,
    OP_COMPARE_GE,
    OP_COMPARE_GT,
    OP_COMPARE_LE,
    OP_COMPARE_LT,
    OP_COMPARE_NE,
    OP_FAIL,
    OP_JUMP,
    OP_JUMP_IF_FALSE_OR_POP,
    OP_JUMP_IF_TRUE_OR_POP,
    OP_LOAD_ARG,
    OP_LOAD_CONST,
    OP_LOAD_LOCAL,
    OP_NOP,
    OP_POP_JUMP_IF_FALSE,
    OP_POP_TOP,
    OP_RETURN,
    OP_STORE_LOCAL,
    OP_UNARY_INV,
    OP_UNARY_NEG,
    OP_UNARY_NOT,
    OP_UNARY_POS,
    VALUE_BOOL,
    VALUE_BYTES,
    VALUE_INT64,
    VALUE_NONE,
    VALUE_TEXT,
)

__all__ = [
    'NativeIrExecutor',
    'decode_ir_value',
    'encode_ir_value',
    'encode_result_envelope',
    'executor_source',
    'insert_executor',
    'install_bridge',
    'make_bridge',
    'materialize_constant',
    'records_by_route',
    'run_ir',
    'value_tag',
]

# The block :func:`executor_source` emits: a self-contained interpreter for the records a module
# was lowered to.  It is deliberately a *second* implementation -- an artifact cannot import this
# package, and it must not need the native reader either -- so the two are kept honest by a
# differential test that runs the same programs through both and compares the results.
#
# ``__OPS__`` maps the six opcode groups to their instruction numbers, ``__RECORDS__`` carries
# one tuple per route, and ``__BRIDGE__`` is the name the lowered functions call.  Records are
# emitted *parsed* (the build already has them that way): a table of instructions, a constant
# pool and the type tags, so the emitted code needs no PYOFIR2 reader at all.
EXECUTOR_TEMPLATE = '''\
# --- pyobfuscator native IR: Python execution of the lowered functions ---
_PYOFIR = __RECORDS__

def _pyofir_constant(_tag, _payload):
    if _tag == 0:
        return None
    if _tag == 1:
        return _payload == b'\\x01'
    if _tag == 2:
        _sign = _payload[0]
        _size = len(_payload) - 1
        _value = int.from_bytes(_payload[1:], 'big')
        return -_value if _sign else _value
    if _tag == 3:
        return _payload.decode('utf-8')
    return _payload

def _pyofir_run(_record, _arguments):
    _args, _ret, _consts, _code, _locals = _record
    if len(_arguments) != len(_args):
        raise RuntimeError()
    for _value, _tag in zip(_arguments, _args):
        if _pyofir_type(_value) != _tag:
            raise RuntimeError()
    _stack = []
    _slots = [None] * _locals
    _pc = 0
    while True:
        _op, _arg = _code[_pc]
        _pc += 1
        if _op == __OP_LOAD_ARG__:
            _stack.append(_arguments[_arg])
        elif _op == __OP_LOAD_CONST__:
            _stack.append(_consts[_arg])
        elif _op == __OP_LOAD_LOCAL__:
            _stack.append(_slots[_arg])
        elif _op == __OP_STORE_LOCAL__:
            _slots[_arg] = _stack.pop()
        elif _op == __OP_POP_TOP__:
            _stack.pop()
        elif _op == __OP_NOP__:
            pass
        elif _op == __OP_UNARY_NOT__:
            _stack.append(not _stack.pop())
        elif _op == __OP_UNARY_POS__:
            _v = _stack.pop()
            if type(_v) is not int: raise RuntimeError()
            _stack.append(+_v)
        elif _op == __OP_UNARY_NEG__:
            _v = _stack.pop()
            if type(_v) is not int: raise RuntimeError()
            _stack.append(-_v)
        elif _op == __OP_UNARY_INV__:
            _v = _stack.pop()
            if type(_v) is not int: raise RuntimeError()
            _stack.append(~_v)
        elif _op == __OP_BINARY_ADD__:
            _r = _stack.pop(); _l = _stack.pop()
            if type(_l) is not type(_r) or isinstance(_l, bool) \\
                    or not isinstance(_l, (int, str, bytes)):
                raise RuntimeError()
            _stack.append(_l + _r)
        elif _op == __OP_BINARY_SUB__:
            _r = _pyofir_int(_stack.pop()); _l = _pyofir_int(_stack.pop())
            _stack.append(_l - _r)
        elif _op == __OP_BINARY_MUL__:
            _r = _stack.pop(); _l = _stack.pop()
            if isinstance(_l, bool) or isinstance(_r, bool):
                raise RuntimeError()
            if isinstance(_l, int) and isinstance(_r, int):
                _stack.append(_l * _r)
            elif isinstance(_r, int) and isinstance(_l, (str, bytes)):
                _stack.append(_l * _r if _r > 0 else type(_l)())
            elif isinstance(_l, int) and isinstance(_r, (str, bytes)):
                _stack.append(_r * _l if _l > 0 else type(_r)())
            else:
                raise RuntimeError()
        elif _op == __OP_BINARY_FLOORDIV__:
            _r = _pyofir_int(_stack.pop()); _l = _pyofir_int(_stack.pop())
            if not _r: raise RuntimeError()
            _stack.append(_l // _r)
        elif _op == __OP_BINARY_MOD__:
            _r = _pyofir_int(_stack.pop()); _l = _pyofir_int(_stack.pop())
            if not _r: raise RuntimeError()
            _stack.append(_l % _r)
        elif _op == __OP_BINARY_AND__:
            _r = _pyofir_int(_stack.pop()); _l = _pyofir_int(_stack.pop())
            _stack.append(_l & _r)
        elif _op == __OP_BINARY_OR__:
            _r = _pyofir_int(_stack.pop()); _l = _pyofir_int(_stack.pop())
            _stack.append(_l | _r)
        elif _op == __OP_BINARY_XOR__:
            _r = _pyofir_int(_stack.pop()); _l = _pyofir_int(_stack.pop())
            _stack.append(_l ^ _r)
        elif _op == __OP_BINARY_LSHIFT__:
            _r = _pyofir_int(_stack.pop()); _l = _pyofir_int(_stack.pop())
            _stack.append(_pyofir_shift(_l, _r, True))
        elif _op == __OP_BINARY_RSHIFT__:
            _r = _pyofir_int(_stack.pop()); _l = _pyofir_int(_stack.pop())
            _stack.append(_pyofir_shift(_l, _r, False))
        elif _op == __OP_COMPARE_EQ__:
            _r = _stack.pop(); _l = _stack.pop()
            if type(_l) is not type(_r): raise RuntimeError()
            _stack.append(_l == _r)
        elif _op == __OP_COMPARE_NE__:
            _r = _stack.pop(); _l = _stack.pop()
            if type(_l) is not type(_r): raise RuntimeError()
            _stack.append(_l != _r)
        elif _op in (__OP_COMPARE_LT__, __OP_COMPARE_LE__,
                     __OP_COMPARE_GT__, __OP_COMPARE_GE__):
            _r = _stack.pop(); _l = _stack.pop()
            if type(_l) is not type(_r) or isinstance(_l, bool) \\
                    or not isinstance(_l, (int, str, bytes)):
                raise RuntimeError()
            if _op == __OP_COMPARE_LT__: _stack.append(_l < _r)
            elif _op == __OP_COMPARE_LE__: _stack.append(_l <= _r)
            elif _op == __OP_COMPARE_GT__: _stack.append(_l > _r)
            else: _stack.append(_l >= _r)
        elif _op == __OP_JUMP_IF_FALSE_OR_POP__:
            if not _stack[-1]:
                _pc = _arg
            else:
                _stack.pop()
        elif _op == __OP_JUMP_IF_TRUE_OR_POP__:
            if _stack[-1]:
                _pc = _arg
            else:
                _stack.pop()
        elif _op == __OP_POP_JUMP_IF_FALSE__:
            if not _stack.pop():
                _pc = _arg
        elif _op == __OP_JUMP__:
            _pc = _arg
        elif _op == __OP_RETURN__:
            _value = _stack.pop()
            if _stack or _pyofir_type(_value) != _ret:
                raise RuntimeError()
            return _value
        elif _op == __OP_CALL_CAPABILITY__:
            _pyofir_capability(_stack, _arg)
        elif _op == __OP_FAIL__:
            raise RuntimeError()
        else:
            raise RuntimeError()

def _pyofir_type(_value):
    if _value is None: return 0
    if type(_value) is bool: return 1
    if type(_value) is int: return 2
    if type(_value) is str: return 3
    if type(_value) is bytes: return 4
    return -1

def _pyofir_int(_value):
    if type(_value) is not int: raise RuntimeError()
    return _value

def _pyofir_shift(_value, _count, _left):
    if _count < 0: raise RuntimeError()
    if _left and _value == 0: return 0
    return _value << _count if _left else _value >> _count

def _pyofir_capability(_stack, _operand):
    _capability = _operand >> 16
    _count = _operand & 0xFFFF
    if _count > len(_stack): raise RuntimeError()
    _arguments = [_stack.pop() for _ in range(_count)]
    _arguments.reverse()
    if _capability == __CAP_COMPARE_DIGEST__:
        _left, _right = _arguments
        if type(_left) is not type(_right) or not isinstance(_left, (str, bytes)):
            raise RuntimeError()
        if isinstance(_left, str):
            try:
                _left.encode('ascii'); _right.encode('ascii')
            except UnicodeEncodeError:
                raise RuntimeError() from None
        _stack.append(__compare_digest__(_left, _right))
    elif _capability == __CAP_BLAKE2S__:
        _data, _key = _arguments if len(_arguments) == 2 else (_arguments[0], None)
        if not isinstance(_data, bytes): raise RuntimeError()
        if _key is not None and (not isinstance(_key, bytes) or len(_key) > 32):
            raise RuntimeError()
        _stack.append(__blake2s__(_data, key=_key, digest_size=32).digest())
    elif _capability == __CAP_FROM_BYTES__:
        _data = _arguments[0]
        if not isinstance(_data, bytes) or len(_data) not in (2, 4, 8):
            raise RuntimeError()
        _stack.append(int.from_bytes(_data, 'big'))
    elif _capability == __CAP_TO_BYTES__:
        _value, _width = _arguments
        if type(_value) is not int or type(_width) is not int \\
                or _width not in (2, 4, 8):
            raise RuntimeError()
        if _value < 0 or (_value.bit_length() + 7) // 8 > _width:
            raise RuntimeError()
        _stack.append(_value.to_bytes(_width, 'big'))
    else:
        raise RuntimeError()

def _pyofir_bridge(_route, _arguments=()):
    _record = _PYOFIR.get(_route)
    if _record is None or type(_arguments) is not tuple:
        raise RuntimeError()
    return _pyofir_run(_record, _arguments)

__BRIDGE__ = _pyofir_bridge
'''

# One strategy: every IR failure, and every disagreement between a value and the type the
# program declared for it, is a *bare* ``RuntimeError`` -- the exact type, with no arguments.
# The native reader clears the exception and raises ``PyExc_RuntimeError`` with no value
# (``native/sector_win.c``), and the contract tests assert ``exc.args == ()``; a subclass
# would be caught by ``except RuntimeError`` but would not be the same exception object type,
# and "never silently switch to Python" applies to the failure type as much as to the
# behaviour.  Diagnostics therefore never travel in the exception: ``last_error`` keeps the
# most recent explanation for a debugger, and the optional environment hook below prints it
# while a harness is being written.
FAILURE = 'native IR execution failed'

_DEBUG_ENV = 'PYO_NATIVE_EXECUTOR_DEBUG'

def _fail(message: str) -> RuntimeError:
    """Build the failure, keeping the reason outside the exception's arguments."""

    NativeIrExecutor.last_error = message
    if _debug_enabled():
        import sys

        sys.stderr.write('native-ir-executor: %s\n' % (message,))
    return RuntimeError()

def _debug_enabled() -> bool:
    import os

    return bool(os.environ.get(_DEBUG_ENV))

_VALUE_TAG_OF_TYPE = {
    type(None): VALUE_NONE,
    bool: VALUE_BOOL,
    int: VALUE_INT64,
    str: VALUE_TEXT,
    bytes: VALUE_BYTES,
}

def value_tag(value: Any) -> Optional[int]:
    """The IR tag of a Python value, or ``None`` when the IR cannot carry it.

    ``bool`` is checked before ``int``: the IR keeps them apart, so ``True`` and ``1`` are
    different values and neither is accepted where the other is declared.
    """

    return _VALUE_TAG_OF_TYPE.get(type(value))

def decode_ir_value(value_type: int, payload: bytes) -> Any:
    """Turn one canonical PYOFIR2 value payload back into a Python value.

    Integers are *not* int64 in v2 despite keeping the historical tag: the payload is
    canonical signed magnitude, big-endian, without leading zeros and with exactly one
    encoding of zero.  The checks are the ones the generated Cython helper performs, so a
    non-canonical payload is refused here too rather than silently accepted.
    """

    if value_type == VALUE_NONE:
        if payload:
            raise _fail('a none value carries a payload')
        return None
    if value_type == VALUE_BOOL:
        if len(payload) != 1 or payload[0] > 1:
            raise _fail('a boolean value is not 0 or 1')
        return payload == b'\1'
    if value_type == VALUE_INT64:
        if len(payload) < 2 or payload[0] > 1:
            raise _fail('an integer value is not canonical signed magnitude')
        magnitude = payload[1:]
        if len(magnitude) > 1 and magnitude[0] == 0:
            raise _fail('an integer value has a leading zero')
        integer = int.from_bytes(magnitude, 'big')
        if integer == 0:
            if payload[0] != 0 or payload != b'\0\0':
                raise _fail('an integer value is a negative or non-canonical zero')
            return 0
        return -integer if payload[0] else integer
    if value_type == VALUE_TEXT:
        try:
            return payload.decode('utf-8', 'strict')
        except UnicodeDecodeError:
            raise _fail('a text value is not valid UTF-8') from None
    if value_type == VALUE_BYTES:
        return payload
    raise _fail('a value has an unknown type tag')

def materialize_constant(constant: AndroidAotConstant) -> Any:
    """Materialize one validated ``AndroidAotConstant``."""

    return decode_ir_value(constant.value_type, constant.payload)

def encode_ir_value(value: Any, value_type: Optional[int] = None) -> bytes:
    """The canonical wire payload of ``value`` (the inverse of :func:`decode_ir_value`)."""

    tag = value_tag(value)
    if tag is None:
        raise _fail('a value has no IR representation')
    if value_type is not None and tag != value_type:
        raise _fail('a value does not match its declared type')
    if tag == VALUE_NONE:
        return b''
    if tag == VALUE_BOOL:
        return b'\1' if value else b'\0'
    if tag == VALUE_INT64:
        magnitude_value = -value if value < 0 else value
        size = max(1, (magnitude_value.bit_length() + 7) // 8)
        magnitude = magnitude_value.to_bytes(size, 'big')
        return (b'\1' if value < 0 else b'\0') + magnitude
    if tag == VALUE_TEXT:
        return value.encode('utf-8')
    return value

# The result envelope the loader decodes (``decode_result_envelope``): its version, a
# reserved zero, the tag and the payload.  Writing it is what lets a caller treat the
# Python executor exactly like the native one, envelope and all.
_RESULT_MAGIC = b'PYORES2\0'

def encode_result_envelope(value: Any) -> bytes:
    """The PYORES2 envelope of one return value."""

    payload = encode_ir_value(value)
    return (_RESULT_MAGIC + (2).to_bytes(2, 'big') + b'\0\0'
            + bytes((value_tag(value), 0, 0, 0)) + len(payload).to_bytes(4, 'big')
            + payload)

def _type_name(value_type: int) -> str:
    for python_type, tag in _VALUE_TAG_OF_TYPE.items():
        if tag == value_type:
            return python_type.__name__
    return 'tag %d' % (value_type,)

class NativeIrExecutor:
    """A stack machine over one validated PYOFIR2 program.

    The program has already been checked by :func:`parse_native_ir_v2`, which proves the
    control flow, the stack shape at every instruction and the definite assignment of every
    local.  This class therefore does not re-validate: it executes, and turns anything the
    static pass could not decide -- a value that does not match its declared type, division
    by zero, a shift by a negative count -- into the same bare ``RuntimeError``.
    """

    last_error = ''

    def __init__(self, program: AndroidAotProgram, instruction_limit: Optional[int] = None):
        self.program = program
        self.constants = tuple(materialize_constant(item) for item in program.constants)
        self.instruction_limit = instruction_limit

    def run(self, arguments: Sequence[Any]) -> Any:
        program = self.program
        if len(arguments) != len(program.argument_types):
            raise _fail('argument count does not match the program')
        for value, declared in zip(arguments, program.argument_types):
            tag = value_tag(value)
            if tag is None or tag != declared:
                raise _fail('argument is not a %s' % (_type_name(declared),))

        stack: list = []
        locals_: list = [None] * len(program.local_types)
        instructions = program.instructions
        pc = 0
        steps = 0
        limit = self.instruction_limit
        while True:
            if not 0 <= pc < len(instructions):
                raise _fail('instruction pointer left the program')
            if limit is not None:
                steps += 1
                if steps > limit:
                    raise _fail('instruction limit exceeded')
            instruction = instructions[pc]
            opcode = instruction.opcode
            operand = instruction.operand
            pc += 1

            if opcode == OP_LOAD_ARG:
                stack.append(arguments[operand])
            elif opcode == OP_LOAD_CONST:
                stack.append(self.constants[operand])
            elif opcode == OP_LOAD_LOCAL:
                stack.append(locals_[operand])
            elif opcode == OP_STORE_LOCAL:
                locals_[operand] = stack.pop()
            elif opcode == OP_POP_TOP:
                stack.pop()
            elif opcode == OP_NOP:
                pass
            elif opcode == OP_UNARY_NOT:
                stack.append(not stack.pop())
            elif opcode == OP_UNARY_POS:
                stack.append(+self._integer(stack.pop()))
            elif opcode == OP_UNARY_NEG:
                stack.append(-self._integer(stack.pop()))
            elif opcode == OP_UNARY_INV:
                stack.append(~self._integer(stack.pop()))
            elif opcode == OP_BINARY_ADD:
                right = stack.pop()
                left = stack.pop()
                if type(left) is not type(right):
                    raise _fail('addition operands have different types')
                if not isinstance(left, (int, str, bytes)) or isinstance(left, bool):
                    raise _fail('addition is not defined for these values')
                stack.append(left + right)
            elif opcode == OP_BINARY_SUB:
                right = self._integer(stack.pop())
                stack.append(self._integer(stack.pop()) - right)
            elif opcode == OP_BINARY_MUL:
                right = stack.pop()
                left = stack.pop()
                if isinstance(left, bool) or isinstance(right, bool):
                    raise _fail('multiplication is not defined for booleans')
                if isinstance(left, int) and isinstance(right, int):
                    stack.append(left * right)
                elif isinstance(right, int) and isinstance(left, (str, bytes)):
                    # A negative repetition is empty, and it is *not* an error: a source
                    # ``text * count`` with a negative count has always behaved that way.
                    stack.append(left * right if right > 0 else type(left)())
                elif isinstance(left, int) and isinstance(right, (str, bytes)):
                    stack.append(right * left if left > 0 else type(right)())
                else:
                    raise _fail('multiplication is not defined for these values')
            elif opcode == OP_BINARY_FLOORDIV:
                right = self._integer(stack.pop())
                left = self._integer(stack.pop())
                if right == 0:
                    raise _fail('integer division by zero')
                stack.append(left // right)
            elif opcode == OP_BINARY_MOD:
                right = self._integer(stack.pop())
                left = self._integer(stack.pop())
                if right == 0:
                    raise _fail('integer modulo by zero')
                stack.append(left % right)
            elif opcode == OP_BINARY_AND:
                right = self._integer(stack.pop())
                stack.append(self._integer(stack.pop()) & right)
            elif opcode == OP_BINARY_OR:
                right = self._integer(stack.pop())
                stack.append(self._integer(stack.pop()) | right)
            elif opcode == OP_BINARY_XOR:
                right = self._integer(stack.pop())
                stack.append(self._integer(stack.pop()) ^ right)
            elif opcode == OP_BINARY_LSHIFT:
                right = self._integer(stack.pop())
                stack.append(self._shift(self._integer(stack.pop()), right, left=True))
            elif opcode == OP_BINARY_RSHIFT:
                right = self._integer(stack.pop())
                stack.append(self._shift(self._integer(stack.pop()), right, left=False))
            elif opcode == OP_COMPARE_EQ:
                right = stack.pop()
                left = stack.pop()
                self._comparable(left, right)
                stack.append(left == right)
            elif opcode == OP_COMPARE_NE:
                right = stack.pop()
                left = stack.pop()
                self._comparable(left, right)
                stack.append(left != right)
            elif opcode in (OP_COMPARE_LT, OP_COMPARE_LE, OP_COMPARE_GT, OP_COMPARE_GE):
                right = stack.pop()
                left = stack.pop()
                self._ordered(left, right)
                if opcode == OP_COMPARE_LT:
                    stack.append(left < right)
                elif opcode == OP_COMPARE_LE:
                    stack.append(left <= right)
                elif opcode == OP_COMPARE_GT:
                    stack.append(left > right)
                else:
                    stack.append(left >= right)
            elif opcode == OP_JUMP_IF_FALSE_OR_POP:
                if not stack[-1]:
                    pc = operand
                else:
                    stack.pop()
            elif opcode == OP_JUMP_IF_TRUE_OR_POP:
                if stack[-1]:
                    pc = operand
                else:
                    stack.pop()
            elif opcode == OP_POP_JUMP_IF_FALSE:
                if not stack.pop():
                    pc = operand
            elif opcode == OP_JUMP:
                pc = operand
            elif opcode == OP_RETURN:
                value = stack.pop()
                if stack:
                    raise _fail('a return left values on the stack')
                return self._returned(value)
            elif opcode == OP_CALL_CAPABILITY:
                self._capability(stack, operand)
            elif opcode == OP_FAIL:
                raise _fail('the program reached a failing terminator')
            else:
                # Reserved (the range opcodes) or unknown: the validators refuse both, so
                # reaching one means the program was not the one that was validated.
                raise _fail('opcode %d is not executable' % (opcode,))

    # -- helpers ---------------------------------------------------------------

    def _returned(self, value: Any) -> Any:
        declared = self.program.return_type
        tag = value_tag(value)
        if tag is None or tag != declared:
            raise _fail('the returned value is not a %s' % (_type_name(declared),))
        return value

    @staticmethod
    def _integer(value: Any) -> int:
        # ``bool`` is an ``int`` to Python but a different IR type, and the static pass has
        # already rejected every program that could mix them; this is the runtime backstop.
        if type(value) is not int:
            raise _fail('an integer operand is not an int')
        return value

    @staticmethod
    def _shift(value: int, count: int, left: bool) -> int:
        if count < 0:
            raise _fail('a shift count is negative')
        # ``0 << huge`` is zero and must not try to allocate the result.
        if left and value == 0:
            return 0
        return value << count if left else value >> count

    @staticmethod
    def _comparable(left: Any, right: Any) -> None:
        if type(left) is not type(right):
            raise _fail('compared values have different types')

    @staticmethod
    def _ordered(left: Any, right: Any) -> None:
        if type(left) is not type(right):
            raise _fail('ordered values have different types')
        if isinstance(left, bool) or not isinstance(left, (int, str, bytes)):
            raise _fail('ordering is not defined for these values')

    def _capability(self, stack: list, operand: int) -> None:
        capability = operand >> 16
        count = operand & 0xFFFF
        if count > len(stack):
            raise _fail('a capability call is missing arguments')
        arguments = [stack.pop() for _ in range(count)]
        arguments.reverse()
        if capability == CAP_COMPARE_DIGEST:
            left, right = arguments
            if type(left) is not type(right) or not isinstance(left, (str, bytes)):
                raise _fail('compare_digest needs two values of one type')
            if isinstance(left, str):
                try:
                    left.encode('ascii')
                    right.encode('ascii')
                except UnicodeEncodeError:
                    # The native reader only accepts ASCII text here; a str holding other
                    # code points is refused rather than compared by a different rule.
                    raise _fail('compare_digest needs ASCII text') from None
            stack.append(hmac.compare_digest(left, right))
        elif capability == CAP_BLAKE2S:
            if len(arguments) == 1:
                data, key = arguments[0], None
            else:
                data, key = arguments
            if not isinstance(data, bytes):
                raise _fail('blake2s needs bytes data')
            if key is not None and not isinstance(key, bytes):
                raise _fail('blake2s needs a bytes key')
            if key is not None and len(key) > 32:
                raise _fail('blake2s key is longer than 32 bytes')
            stack.append(hashlib.blake2s(data, key=key, digest_size=32).digest())
        elif capability == CAP_FROM_BYTES:
            data = arguments[0]
            if not isinstance(data, bytes):
                raise _fail('from_bytes needs bytes')
            if len(data) not in (2, 4, 8):
                raise _fail('from_bytes needs 2, 4 or 8 bytes')
            stack.append(int.from_bytes(data, 'big'))
        elif capability == CAP_TO_BYTES:
            value, width = arguments
            if type(value) is not int or type(width) is not int:
                raise _fail('to_bytes needs an int value and width')
            if width not in (2, 4, 8):
                raise _fail('to_bytes needs a width of 2, 4 or 8')
            if value < 0 or (value.bit_length() + 7) // 8 > width:
                raise _fail('to_bytes cannot represent the value in that width')
            stack.append(value.to_bytes(width, 'big'))
        else:
            raise _fail('capability %d is not implemented' % (capability,))

def _program_of(record: Any) -> AndroidAotProgram:
    """The validated program of one record, or a bare failure."""

    ir = getattr(record, 'ir', None)
    if not isinstance(ir, bytes) or not ir.startswith(NATIVE_FUNCTION_IR_V2_MAGIC):
        raise _fail('a record does not carry PYOFIR2')
    if getattr(record, 'ir_version', NATIVE_FUNCTION_IR_V2_VERSION) != NATIVE_FUNCTION_IR_V2_VERSION:
        raise _fail('a record is not Native Function IR v2')
    try:
        return parse_native_ir_v2(ir)
    except Exception:
        # The parser explains itself with a typed error; the executor's contract is the
        # native reader's, so the explanation is recorded and a bare failure is raised.
        raise _fail('a record does not hold a valid PYOFIR2 program') from None

def run_ir(record: Any, arguments: Sequence[Any],
           instruction_limit: Optional[int] = None) -> Any:
    """Execute one record (or an already parsed program) against ``arguments``."""

    if isinstance(record, AndroidAotProgram):
        program = record
    else:
        program = _program_of(record)
    return NativeIrExecutor(program, instruction_limit).run(arguments)

def records_by_route(records: Iterable[Any]) -> Dict[bytes, Any]:
    """Index records by their 24-byte route, refusing a duplicate or malformed one."""

    table: Dict[bytes, Any] = {}
    for record in records:
        route = getattr(record, 'route_name', None)
        if not isinstance(route, bytes) or not route:
            raise _fail('a record has no route name')
        if route in table:
            raise _fail('two records share one route name')
        table[route] = record
    return table

def make_bridge(records: Iterable[Any], *, ticket: Optional[bytes] = None,
                instruction_limit: Optional[int] = None) -> Callable[[bytes, Tuple[Any, ...]], Any]:
    """Build the callable a lowered module's bridge name must be bound to.

    The signature is the one lowering emits for every function of a module: the route name
    as ``bytes`` and the arguments as a tuple.  ``ticket`` is accepted for parity with the
    bound native loader; ``None`` means the executor is unbound, which is all a plain
    CPython run can be.
    """

    table = records_by_route(records)
    expected_ticket = None if ticket is None else bytes(ticket)

    def bridge(route_name: bytes, arguments: Tuple[Any, ...] = ()) -> Any:
        if expected_ticket is not None:
            raise _fail('this executor is not bound to a module ticket')
        if not isinstance(route_name, bytes):
            raise _fail('a bridge call did not pass a route name')
        record = table.get(route_name)
        if record is None:
            raise _fail('no record answers this route')
        if type(arguments) is not tuple:
            raise _fail('a bridge call did not pass an argument tuple')
        return run_ir(record, arguments, instruction_limit)

    bridge.__name__ = 'native_ir_python_bridge'
    bridge.__doc__ = ('Python reference executor for Native Function IR v2 records, with the '
                      'signature lowering emits for a module bridge.')
    return bridge

def _record_literal(record: Any) -> str:
    """One record as the tuple the emitted executor reads: tags, constants, code, locals."""

    program = _program_of(record)
    constants = [materialize_constant(item) for item in program.constants]
    code = [(int(item.opcode), int(item.operand)) for item in program.instructions]
    return '(%r, %d, %r, %r, %d)' % (
        tuple(int(item) for item in program.argument_types),
        int(program.return_type),
        tuple(constants),
        tuple(code),
        len(program.local_types),
    )

def executor_source(records: Iterable[Any], bridge_name: str) -> str:
    """A self-contained Python executor for ``records``, bound to ``bridge_name``.

    Lowering replaces a function's body with a call to ``bridge_name``, and the only thing that
    can answer it is the native reader -- so an artifact built without the shared object fails
    with ``NameError`` the moment a lowered function runs.  This emits an executor *into the
    artifact*, so a build that wants a runnable Python fallback can have one: the records travel
    as parsed tables (the build already parsed them), the four capabilities are the fixed forms
    the IR allows, and every failure is the bare ``RuntimeError`` the native reader raises.

    It is a second implementation on purpose -- an artifact cannot import this package, and must
    not need the reader either -- so ``test_native_executor_emitted.py`` runs the same programs
    through both and compares results, capability by capability and failure by failure.
    """

    if not isinstance(bridge_name, str) or not bridge_name.isidentifier():
        raise ValueError('a bridge name must be a valid identifier')

    table = {}
    for record in records:
        route = getattr(record, 'route_name', None)
        if not isinstance(route, bytes) or not route:
            raise ValueError('a record has no route name')
        if route in table:
            raise ValueError('two records share one route name')
        table[route] = _record_literal(record)
    lines = ['{']
    for route, literal in table.items():
        lines.append('    %r: %s,' % (route, literal))
    lines.append('}')
    body = EXECUTOR_TEMPLATE
    replacements = (
        ('__RECORDS__', '\n'.join(lines)),
        ('__OP_LOAD_ARG__', str(OP_LOAD_ARG)),
        ('__OP_LOAD_CONST__', str(OP_LOAD_CONST)),
        ('__OP_LOAD_LOCAL__', str(OP_LOAD_LOCAL)),
        ('__OP_STORE_LOCAL__', str(OP_STORE_LOCAL)),
        ('__OP_POP_TOP__', str(OP_POP_TOP)),
        ('__OP_NOP__', str(OP_NOP)),
        ('__OP_UNARY_NOT__', str(OP_UNARY_NOT)),
        ('__OP_UNARY_POS__', str(OP_UNARY_POS)),
        ('__OP_UNARY_NEG__', str(OP_UNARY_NEG)),
        ('__OP_UNARY_INV__', str(OP_UNARY_INV)),
        ('__OP_BINARY_ADD__', str(OP_BINARY_ADD)),
        ('__OP_BINARY_SUB__', str(OP_BINARY_SUB)),
        ('__OP_BINARY_MUL__', str(OP_BINARY_MUL)),
        ('__OP_BINARY_FLOORDIV__', str(OP_BINARY_FLOORDIV)),
        ('__OP_BINARY_MOD__', str(OP_BINARY_MOD)),
        ('__OP_BINARY_AND__', str(OP_BINARY_AND)),
        ('__OP_BINARY_OR__', str(OP_BINARY_OR)),
        ('__OP_BINARY_XOR__', str(OP_BINARY_XOR)),
        ('__OP_BINARY_LSHIFT__', str(OP_BINARY_LSHIFT)),
        ('__OP_BINARY_RSHIFT__', str(OP_BINARY_RSHIFT)),
        ('__OP_COMPARE_EQ__', str(OP_COMPARE_EQ)),
        ('__OP_COMPARE_NE__', str(OP_COMPARE_NE)),
        ('__OP_COMPARE_LT__', str(OP_COMPARE_LT)),
        ('__OP_COMPARE_LE__', str(OP_COMPARE_LE)),
        ('__OP_COMPARE_GT__', str(OP_COMPARE_GT)),
        ('__OP_COMPARE_GE__', str(OP_COMPARE_GE)),
        ('__OP_JUMP_IF_FALSE_OR_POP__', str(OP_JUMP_IF_FALSE_OR_POP)),
        ('__OP_JUMP_IF_TRUE_OR_POP__', str(OP_JUMP_IF_TRUE_OR_POP)),
        ('__OP_POP_JUMP_IF_FALSE__', str(OP_POP_JUMP_IF_FALSE)),
        ('__OP_JUMP__', str(OP_JUMP)),
        ('__OP_RETURN__', str(OP_RETURN)),
        ('__OP_CALL_CAPABILITY__', str(OP_CALL_CAPABILITY)),
        ('__OP_FAIL__', str(OP_FAIL)),
        ('__CAP_COMPARE_DIGEST__', str(CAP_COMPARE_DIGEST)),
        ('__CAP_BLAKE2S__', str(CAP_BLAKE2S)),
        ('__CAP_FROM_BYTES__', str(CAP_FROM_BYTES)),
        ('__CAP_TO_BYTES__', str(CAP_TO_BYTES)),
        # The two library calls the capabilities are defined as, taken from the names the
        # emitted module already has (they are plain module-level imports in the artifact).
        ('__compare_digest__', '_pyofir_hmac.compare_digest'),
        ('__blake2s__', '_pyofir_hashlib.blake2s'),
    )
    for marker, value in replacements:
        body = body.replace(marker, value)
    body = body.replace('__BRIDGE__', bridge_name)
    return ('import hashlib as _pyofir_hashlib\n'
            'import hmac as _pyofir_hmac\n\n' + body)

def insert_executor(source: str, block: str) -> str:
    """Place an emitted block in ``source`` where it cannot break the module's prologue.

    A module may open with a docstring and ``from __future__`` imports, and both have to stay
    where they are -- splicing the block in front of them is a ``SyntaxError`` ("from __future__
    imports must occur at the beginning of the file"), which is exactly what the first version of
    the wiring did.  The block goes after the last of them, before the first real statement.
    """

    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    body = list(tree.body)
    insert_at = 0
    if (body and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)):
        insert_at = int(body[0].end_lineno or 0)
        body = body[1:]
    for node in body:
        if isinstance(node, ast.ImportFrom) and node.module == '__future__':
            insert_at = int(node.end_lineno or insert_at)
        else:
            break
    return ''.join(lines[:insert_at]) + block + '\n' + ''.join(lines[insert_at:])

def install_bridge(namespace: Mapping[str, Any], bridge_name: str,
                   records: Iterable[Any], *, ticket: Optional[bytes] = None,
                   instruction_limit: Optional[int] = None) -> Callable[..., Any]:
    """Bind ``bridge_name`` in ``namespace`` to the executor for ``records``.

    This mirrors what the sealed native loader does before a lowered module body runs, and is
    the only step the plain-CPython path was missing.
    """

    if not isinstance(bridge_name, str) or not bridge_name:
        raise _fail('a bridge name is required')
    if not hasattr(namespace, '__setitem__'):
        raise _fail('a namespace mapping is required')
    bridge = make_bridge(records, ticket=ticket, instruction_limit=instruction_limit)
    namespace[bridge_name] = bridge  # type: ignore[index]
    return bridge
