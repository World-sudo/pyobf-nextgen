from __future__ import annotations

import ast
import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

NATIVE_FUNCTION_RECORD_KIND = 2
NATIVE_FUNCTION_IR_MAGIC = b"PYOFIR1\0"
NATIVE_FUNCTION_IR_V2_MAGIC = b"PYOFIR2\0"
NATIVE_FUNCTION_IR_VERSION = 1
NATIVE_FUNCTION_IR_V2_VERSION = 2
NATIVE_FUNCTION_IR_HEADER_SIZE = 32
NATIVE_FUNCTION_IR_V2_HEADER_SIZE = 48
NATIVE_FUNCTION_IR_INSTRUCTION_SIZE = 8
NATIVE_FUNCTION_MAX_ARGS = 32
NATIVE_FUNCTION_MAX_CONSTANTS = 4096
NATIVE_FUNCTION_MAX_INSTRUCTIONS = 65535
NATIVE_FUNCTION_MAX_STACK = 256
# PYOFIR1/PYOARG1/PYORES1 are retained for already published records.  Their
# C reader deliberately keeps these historical limits, so v1 emitters must
# continue to reject values the legacy reader cannot consume.
NATIVE_FUNCTION_V1_MAX_VALUE = 1024 * 1024
NATIVE_FUNCTION_V1_MAX_BLOB = 8 * 1024 * 1024
# PYOFIR2 uses u16 counts for arguments, locals, and stack depth, and u32
# counts for constants and instructions.  These are wire-format limits, not
# execution budgets: new records intentionally carry zero step/value budgets
# and rely on checked size_t arithmetic plus allocator/OS failure boundaries.
NATIVE_FUNCTION_V2_MAX_ARGS = 0xffff
NATIVE_FUNCTION_V2_MAX_LOCALS = 0xffff
NATIVE_FUNCTION_V2_MAX_STACK = 0xffff
NATIVE_FUNCTION_V2_MAX_CONSTANTS = 0xffffffff
NATIVE_FUNCTION_V2_MAX_INSTRUCTIONS = 0xffffffff
# PYOFIR2/PYOARG2/PYORES2 encode individual payload lengths as u32.  New v2
# records intentionally use zero for their former policy-budget fields: the
# authenticated framing, checked native size_t arithmetic, allocator, and OS
# are the remaining boundaries.  Keep this wire bound explicit rather than
# silently relying on struct.pack() failures for oversized host values.
NATIVE_FUNCTION_MAX_WIRE_VALUE = 0xffffffff

VALUE_NONE = 0
VALUE_BOOL = 1
VALUE_INT64 = 2
VALUE_TEXT = 3
VALUE_BYTES = 4

# v2 keeps the public value tag for Python ``int``.  The envelope/program
# version determines whether the payload is fixed-width int64 (v1) or a
# signed-magnitude, big-endian integer (v2).

OP_LOAD_ARG = 1
OP_LOAD_CONST = 2
OP_UNARY_NOT = 3
OP_UNARY_POS = 4
OP_UNARY_NEG = 5
OP_UNARY_INV = 6
OP_BINARY_ADD = 7
OP_BINARY_SUB = 8
OP_BINARY_MUL = 9
OP_BINARY_FLOORDIV = 10
OP_BINARY_MOD = 11
OP_BINARY_AND = 12
OP_BINARY_OR = 13
OP_BINARY_XOR = 14
OP_BINARY_LSHIFT = 15
OP_BINARY_RSHIFT = 16
OP_COMPARE_EQ = 17
OP_COMPARE_NE = 18
OP_COMPARE_LT = 19
OP_COMPARE_LE = 20
OP_COMPARE_GT = 21
OP_COMPARE_GE = 22
OP_JUMP_IF_FALSE_OR_POP = 23
OP_JUMP_IF_TRUE_OR_POP = 24
OP_POP_JUMP_IF_FALSE = 25
OP_JUMP = 26
OP_RETURN = 27
OP_LOAD_LOCAL = 28
OP_STORE_LOCAL = 29
OP_POP_TOP = 30
OP_CALL_CAPABILITY = 31
OP_NOP = 32
OP_RANGE_INIT = 33
OP_RANGE_CHECK = 34
OP_RANGE_STEP = 35
OP_FAIL = 36

CAP_COMPARE_DIGEST = 1
CAP_BLAKE2S = 2
CAP_FROM_BYTES = 3
CAP_TO_BYTES = 4

_VALUE_TAGS = {
    'None': VALUE_NONE,
    'bool': VALUE_BOOL,
    'int': VALUE_INT64,
    'str': VALUE_TEXT,
    'bytes': VALUE_BYTES,
}

_FALLBACK_CLASSIFICATION_ALIASES = {
    # Keep the externally visible taxonomy small and stable.  Older internal
    # checks used more granular names; those names are still accepted by the
    # compiler, but are normalized at the boundary where a fallback is
    # reported.
    'decorator': 'body-shape',
    'type-comment': 'annotation',
    'defaults': 'signature',
    'argument-contract': 'annotation',
    'return-contract': 'annotation',
    'argument-budget': 'resource-budget',
    'integer-range': 'unbounded-value',
    'value-size': 'unbounded-value',
    'constant-type': 'body-shape',
    'constant-budget': 'resource-budget',
    'instruction-budget': 'resource-budget',
    'stack-budget': 'resource-budget',
    'ir-size': 'resource-budget',
    'local-budget': 'resource-budget',
    'call': 'dynamic-call',
    'method': 'body-shape',
    'lambda': 'closure',
    'mutation': 'body-shape',
}
_UNARY_OPS = {
    ast.Not: OP_UNARY_NOT,
    ast.UAdd: OP_UNARY_POS,
    ast.USub: OP_UNARY_NEG,
    ast.Invert: OP_UNARY_INV,
}
_BINARY_OPS = {
    ast.Add: OP_BINARY_ADD,
    ast.Sub: OP_BINARY_SUB,
    ast.Mult: OP_BINARY_MUL,
    ast.FloorDiv: OP_BINARY_FLOORDIV,
    ast.Mod: OP_BINARY_MOD,
    ast.BitAnd: OP_BINARY_AND,
    ast.BitOr: OP_BINARY_OR,
    ast.BitXor: OP_BINARY_XOR,
    ast.LShift: OP_BINARY_LSHIFT,
    ast.RShift: OP_BINARY_RSHIFT,
}
_COMPARE_OPS = {
    ast.Eq: OP_COMPARE_EQ,
    ast.NotEq: OP_COMPARE_NE,
    ast.Lt: OP_COMPARE_LT,
    ast.LtE: OP_COMPARE_LE,
    ast.Gt: OP_COMPARE_GT,
    ast.GtE: OP_COMPARE_GE,
}

class NativeFunctionUnsupported(ValueError):
    def __init__(self, classification: str, reason: str):
        super().__init__(reason)
        self.classification = _FALLBACK_CLASSIFICATION_ALIASES.get(
            classification, classification,
        )
        self.reason = reason

@dataclass(frozen=True)
class NativeFunctionRecord:
    module: str
    function: str
    line: int
    route_name: bytes
    ir: bytes
    argument_types: Tuple[int, ...]
    return_type: int
    ir_version: int = NATIVE_FUNCTION_IR_VERSION
    capability_ids: Tuple[int, ...] = ()
    max_steps: int = 0
    max_value_bytes: int = 0
    module_binding: bytes = b''
    maximum_loop_depth: int = 0

@dataclass(frozen=True)
class NativeFunctionFallback:
    module: str
    function: str
    line: int
    classification: str
    reason: str

@dataclass(frozen=True)
class NativeFunctionLowering:
    source: str
    records: Tuple[NativeFunctionRecord, ...]
    fallbacks: Tuple[NativeFunctionFallback, ...]
    bridge_name: str
    native_ir_version: int = NATIVE_FUNCTION_IR_VERSION
    capability_count: int = 0
    maximum_loop_depth: int = 0
    maximum_step_budget: int = 0
    maximum_value_budget: int = 0

@dataclass(frozen=True)
class NativeFunctionAnalysis:
    """Native IR candidates without modifying the supplied Python source."""

    records: Tuple[NativeFunctionRecord, ...]
    fallbacks: Tuple[NativeFunctionFallback, ...]
    bridge_name: str
    native_ir_version: int = NATIVE_FUNCTION_IR_VERSION
    capability_count: int = 0
    maximum_loop_depth: int = 0
    maximum_step_budget: int = 0
    maximum_value_budget: int = 0

@dataclass(frozen=True)
class NativeFunctionFacade:
    """One exact module-level function selected for native publication."""

    module: str
    function: str
    line: int
    route_name: bytes

@dataclass(frozen=True)
class _TypedExpression:
    value_type: int
    fixed_width: Optional[int] = None
    ascii_safe: Optional[bool] = None

@dataclass(frozen=True)
class _Flow:
    """Control-flow exits left by a compiled statement or block.

    ``normal`` means that execution can reach the next source statement.
    ``breaks`` and ``continues`` are only propagated while compiling the
    current loop body; the loop consumes them before returning to its caller.
    A return is represented by ``normal=False`` and does not need a separate
    bit because it never reaches an enclosing statement.
    """

    normal: bool = True
    breaks: bool = False
    continues: bool = False

@dataclass
class _Instruction:
    opcode: int
    operand: int = 0

def native_function_bridge_name(seed: int, module_name: str) -> str:
    digest = hashlib.blake2s(
        b'pyobfuscator-native-function-bridge-v1\0' +
        int(seed).to_bytes(16, 'big', signed=True) +
        module_name.encode('utf-8'),
        digest_size=10,
    ).hexdigest()
    return '_pyo_native_tx_' + digest

def _source_identifiers(tree: ast.AST) -> set[str]:
    identifiers: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            identifiers.add(node.id)
        elif isinstance(node, ast.arg):
            identifiers.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            identifiers.add(node.name)
        elif isinstance(node, ast.alias):
            if node.asname:
                identifiers.add(node.asname)
            elif node.name != '*':
                identifiers.add(node.name.split('.', 1)[0])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            identifiers.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            identifiers.update(node.names)
        elif type(node).__name__ == 'MatchAs' and node.name:
            identifiers.add(node.name)
        elif type(node).__name__ == 'MatchStar' and node.name:
            identifiers.add(node.name)
        elif type(node).__name__ == 'MatchMapping' and node.rest:
            identifiers.add(node.rest)
    return identifiers

def _available_bridge_name(
    seed: int,
    module_name: str,
    occupied: Iterable[str],
) -> str:
    occupied_names = frozenset(occupied)
    base = native_function_bridge_name(seed, module_name)
    if base not in occupied_names:
        return base
    attempt = 1
    while True:
        suffix = hashlib.blake2s(
            b'pyobfuscator-native-function-bridge-collision-v1\0' +
            base.encode('ascii') +
            attempt.to_bytes(4, 'big'),
            digest_size=6,
        ).hexdigest()
        candidate = '{}_{}'.format(base, suffix)
        if candidate not in occupied_names:
            return candidate
        attempt += 1

def _annotation_tag(annotation: Optional[ast.expr]) -> Optional[int]:
    if annotation is None:
        return None
    if isinstance(annotation, ast.Constant) and annotation.value is None:
        return VALUE_NONE
    if isinstance(annotation, ast.Name):
        return _VALUE_TAGS.get(annotation.id)
    if (
        isinstance(annotation, ast.Constant) and
        isinstance(annotation.value, str)
    ):
        return _VALUE_TAGS.get(annotation.value)
    return None

def _constant_value(node: ast.Constant) -> Tuple[int, object]:
    value = node.value
    if value is None:
        return VALUE_NONE, None
    if type(value) is bool:
        return VALUE_BOOL, value
    if type(value) is int:
        if value < -(1 << 63) or value > (1 << 63) - 1:
            raise NativeFunctionUnsupported(
                'integer-range', 'integer constant is outside signed int64',
            )
        return VALUE_INT64, value
    if type(value) is str:
        encoded = value.encode('utf-8')
        if len(encoded) > NATIVE_FUNCTION_V1_MAX_VALUE:
            raise NativeFunctionUnsupported(
                'value-size', 'string constant exceeds the legacy native value limit',
            )
        return VALUE_TEXT, value
    if type(value) is bytes:
        if len(value) > NATIVE_FUNCTION_V1_MAX_VALUE:
            raise NativeFunctionUnsupported(
                'value-size', 'bytes constant exceeds the legacy native value limit',
            )
        return VALUE_BYTES, value
    raise NativeFunctionUnsupported(
        'constant-type', 'constant type is outside the native IR subset',
    )

def _constant_key(tag: int, value: object) -> Tuple[int, object]:
    return tag, value

def _encode_constant(tag: int, value: object) -> bytes:
    if tag == VALUE_NONE:
        payload = b''
    elif tag == VALUE_BOOL:
        payload = b'\x01' if value else b'\x00'
    elif tag == VALUE_INT64:
        payload = struct.pack('>q', int(value))
    elif tag == VALUE_TEXT:
        payload = str(value).encode('utf-8')
    elif tag == VALUE_BYTES:
        payload = bytes(value)
    else:
        raise AssertionError('unknown native constant tag')
    if len(payload) > NATIVE_FUNCTION_V1_MAX_VALUE:
        raise NativeFunctionUnsupported(
            'value-size', 'native value exceeds the legacy native value limit',
        )
    return bytes((tag, 0, 0, 0)) + struct.pack('>I', len(payload)) + payload

def _bigint_payload(value: int) -> bytes:
    """Encode a Python integer as signed-magnitude, big-endian bytes."""
    integer = int(value)
    if integer == 0:
        # The v2 envelope always contains a sign byte and at least one
        # magnitude byte.  Zero therefore has exactly one representation:
        # sign=positive, magnitude=0.
        return b'\0\0'
    sign = b'\1' if integer < 0 else b'\0'
    magnitude = abs(integer)
    size = max(1, (magnitude.bit_length() + 7) // 8)
    payload = magnitude.to_bytes(size, 'big')
    payload = payload.lstrip(b'\0') or b'\0'
    output = sign + payload
    if len(output) > NATIVE_FUNCTION_MAX_WIRE_VALUE:
        raise NativeFunctionUnsupported(
            'value-size', 'integer exceeds the native u32 wire format',
        )
    return output

def _encode_constant_v2(tag: int, value: object) -> bytes:
    if tag == VALUE_NONE:
        payload = b''
    elif tag == VALUE_BOOL:
        payload = b'\1' if value else b'\0'
    elif tag == VALUE_INT64:
        payload = _bigint_payload(int(value))
    elif tag == VALUE_TEXT:
        payload = str(value).encode('utf-8')
    elif tag == VALUE_BYTES:
        payload = bytes(value)
    else:
        raise AssertionError('unknown native constant tag')
    if len(payload) > NATIVE_FUNCTION_MAX_WIRE_VALUE:
        raise NativeFunctionUnsupported(
            'value-size', 'native value exceeds the native u32 wire format',
        )
    return bytes((tag, 0, 0, 0)) + struct.pack('>I', len(payload)) + payload

def encode_argument_envelope_v2(values: Sequence[object]) -> bytes:
    if len(values) > NATIVE_FUNCTION_V2_MAX_ARGS:
        raise ValueError('too many native function arguments')
    output = bytearray(b'PYOARG2\0' + struct.pack('>HH', 2, len(values)))
    for value in values:
        tag, normalized = _constant_value_v2(ast.Constant(value=value))
        output.extend(_encode_constant_v2(tag, normalized))
    return bytes(output)

def encode_argument_envelope(values: Sequence[object]) -> bytes:
    if len(values) > NATIVE_FUNCTION_MAX_ARGS:
        raise ValueError('too many native function arguments')
    output = bytearray(b'PYOARG1\0' + struct.pack('>HH', 1, len(values)))
    for value in values:
        tag, normalized = _constant_value(ast.Constant(value=value))
        output.extend(_encode_constant(tag, normalized))
    if len(output) > NATIVE_FUNCTION_V1_MAX_BLOB:
        raise ValueError('native argument envelope exceeds the legacy native blob limit')
    return bytes(output)

def decode_result_envelope(data: bytes) -> object:
    if not isinstance(data, bytes) or len(data) < 20 or data[:8] not in (b'PYORES1\0', b'PYORES2\0'):
        raise ValueError('invalid native result envelope')
    version, reserved = struct.unpack('>HH', data[8:12])
    tag = data[12]
    is_v2 = data[:8] == b'PYORES2\0'
    if version != (2 if is_v2 else 1) or reserved != 0 or data[13:16] != b'\0\0\0':
        raise ValueError('invalid native result envelope')
    size = struct.unpack('>I', data[16:20])[0] if len(data) >= 20 else -1
    if 20 + size != len(data):
        raise ValueError('invalid native result envelope')
    payload = data[20:]
    if tag == VALUE_NONE and size == 0:
        return None
    if tag == VALUE_BOOL and size == 1 and payload in (b'\0', b'\1'):
        return payload == b'\1'
    if tag == VALUE_INT64:
        if not is_v2 and size == 8:
            return struct.unpack('>q', payload)[0]
        if is_v2 and size >= 2 and payload[0] in (0, 1):
            magnitude_bytes = payload[1:]
            # Signed-magnitude is deliberately canonical.  This rejects
            # negative zero and alternate encodings with leading zero limbs.
            if len(magnitude_bytes) > 1 and magnitude_bytes[0] == 0:
                raise ValueError('non-canonical native bigint envelope')
            if magnitude_bytes == b'\0':
                if payload[0] != 0:
                    raise ValueError('negative zero in native bigint envelope')
                return 0
            magnitude = int.from_bytes(magnitude_bytes, 'big')
            return -magnitude if payload[0] else magnitude
    if tag == VALUE_TEXT:
        return payload.decode('utf-8')
    if tag == VALUE_BYTES:
        return payload
    raise ValueError('invalid native result envelope')

def _constant_value_v2(node: ast.Constant) -> Tuple[int, object]:
    value = node.value
    if value is None:
        return VALUE_NONE, None
    if type(value) is bool:
        return VALUE_BOOL, value
    if type(value) is int:
        _bigint_payload(value)
        return VALUE_INT64, value
    if type(value) is str:
        encoded = value.encode('utf-8')
        if len(encoded) > NATIVE_FUNCTION_MAX_WIRE_VALUE:
            raise NativeFunctionUnsupported(
                'value-size', 'string constant exceeds the native u32 wire format',
            )
        return VALUE_TEXT, value
    if type(value) is bytes:
        if len(value) > NATIVE_FUNCTION_MAX_WIRE_VALUE:
            raise NativeFunctionUnsupported(
                'value-size', 'bytes constant exceeds the native u32 wire format',
            )
        return VALUE_BYTES, value
    raise NativeFunctionUnsupported(
        'constant-type', 'constant type is outside the native IR subset',
    )

def _annotation_tag_v2(annotation: Optional[ast.expr]) -> Optional[int]:
    return _annotation_tag(annotation)

def _v2_needs_lowering(node: ast.FunctionDef) -> bool:
    if len(node.body) != 1 or not isinstance(node.body[0], ast.Return):
        return True
    for item in ast.walk(node.body[0].value):
        if isinstance(item, ast.Call):
            return True
        if isinstance(item, ast.Constant) and type(item.value) is int:
            if item.value < -(1 << 63) or item.value > (1 << 63) - 1:
                return True
    return False

class _V2Compiler:
    """Deterministic compiler for the deliberately small v2 statement subset."""

    def __init__(self, argument_types: Mapping[str, Tuple[int, int]]):
        self.argument_types = dict(argument_types)
        # A local may be present in the static local table without being
        # definitely assigned on the current source path.  Keeping that
        # distinction is required for Python's UnboundLocalError semantics:
        # do not lower a function when we cannot prove that every local read
        # has a preceding assignment on every reachable path.
        self.initialized = set(argument_types)
        self.locals: Dict[str, int] = {}
        self.local_types: List[int] = []
        self.local_widths: List[Optional[int]] = []
        self.local_ascii: List[Optional[bool]] = []
        self.constants: List[Tuple[int, object]] = []
        self.constant_indexes: Dict[Tuple[int, object], int] = {}
        self.instructions: List[_Instruction] = []
        self.loop_stack: List[dict] = []
        self.capabilities: List[int] = []
        self.loop_depth = 0
        self.maximum_loop_depth = 0
        self.synthetic_counter = 0
        self.return_types: List[int] = []

    def emit(self, opcode: int, operand: int = 0) -> int:
        if len(self.instructions) >= NATIVE_FUNCTION_V2_MAX_INSTRUCTIONS:
            raise NativeFunctionUnsupported('resource-budget', 'native IR instruction count exceeds u32')
        if not 0 <= operand <= 0xffffffff:
            raise NativeFunctionUnsupported('resource-budget', 'native IR operand is outside uint32 range')
        self.instructions.append(_Instruction(opcode, operand))
        return len(self.instructions) - 1

    def patch(self, index: int, target: int) -> None:
        if not 0 <= index < len(self.instructions):
            raise NativeFunctionUnsupported('body-shape', 'invalid basic-block patch')
        self.instructions[index].operand = target

    def add_constant(self, tag: int, value: object) -> int:
        key = (tag, value)
        if key in self.constant_indexes:
            return self.constant_indexes[key]
        if len(self.constants) >= NATIVE_FUNCTION_V2_MAX_CONSTANTS:
            raise NativeFunctionUnsupported('resource-budget', 'native IR constant count exceeds u32')
        index = len(self.constants)
        self.constants.append((tag, value))
        self.constant_indexes[key] = index
        return index

    def local(
        self,
        name: str,
        value_type: Optional[int] = None,
        *,
        fixed_width: Optional[int] = None,
        ascii_safe: Optional[bool] = None,
    ) -> int:
        index = self.locals.get(name)
        if index is None:
            if len(self.local_types) >= NATIVE_FUNCTION_V2_MAX_LOCALS:
                raise NativeFunctionUnsupported('resource-budget', 'native IR local count exceeds u16')
            index = len(self.local_types)
            self.locals[name] = index
            self.local_types.append(value_type or VALUE_NONE)
            self.local_widths.append(fixed_width)
            self.local_ascii.append(ascii_safe)
            return index
        if value_type is not None:
            previous = self.local_types[index]
            if previous not in (VALUE_NONE, value_type):
                raise NativeFunctionUnsupported('body-shape', 'local variable changes static type')
            self.local_types[index] = value_type
        if fixed_width is not None:
            previous_width = self.local_widths[index]
            self.local_widths[index] = fixed_width if previous_width in (None, fixed_width) else None
        if ascii_safe is not None:
            previous_ascii = self.local_ascii[index]
            self.local_ascii[index] = ascii_safe if previous_ascii in (None, True) else False
        return index

    def emit_const(self, value: object) -> _TypedExpression:
        tag, normalized = _constant_value_v2(ast.Constant(value=value))
        self.emit(OP_LOAD_CONST, self.add_constant(tag, normalized))
        fixed_width = len(normalized) if tag == VALUE_BYTES else None
        ascii_safe = normalized.isascii() if tag == VALUE_TEXT else None
        return _TypedExpression(tag, fixed_width, ascii_safe)

    def _load_name(self, node: ast.Name) -> _TypedExpression:
        if not isinstance(node.ctx, ast.Load):
            raise NativeFunctionUnsupported('body-shape', 'name is not read-only in this expression')
        index = self.locals.get(node.id)
        if index is not None:
            if self.local_types[index] == VALUE_NONE or node.id not in self.initialized:
                raise NativeFunctionUnsupported('external-read', 'expression reads a global or uninitialized local')
            self.emit(OP_LOAD_LOCAL, index)
            return _TypedExpression(
                self.local_types[index], self.local_widths[index], self.local_ascii[index],
            )
        argument = self.argument_types.get(node.id)
        if argument is not None:
            index, tag = argument
            self.emit(OP_LOAD_ARG, index)
            return _TypedExpression(tag)
        raise NativeFunctionUnsupported('external-read', 'expression reads a global or uninitialized local')

    def initialize_shadowed_arguments(self, names: Iterable[str]) -> None:
        """Copy only written parameters into locals before compiling the body.

        Python function parameters are local bindings.  An assignment such as
        ``limit -= 1`` must therefore update the value seen by a later loop
        test, rather than leaving the test to reload the immutable argument
        slot.  We only allocate a local for parameters that are written by the
        source function, preserving the compact direct-argument form for
        ordinary expression-only functions.
        """
        written = set(names)
        for name, (argument_index, tag) in sorted(
            self.argument_types.items(), key=lambda item: item[1][0],
        ):
            if name not in written:
                continue
            self.emit(OP_LOAD_ARG, argument_index)
            self.store(name, _TypedExpression(tag))

    def _capability(self, node: ast.Call) -> Optional[_TypedExpression]:
        """Lower the deliberately fixed native capability ABI.

        These are syntax contracts rather than general Python-call support.
        Keeping the shapes narrow means the C executor never needs a Python
        callable bridge, dynamic attribute lookup, or an implicit default
        whose semantics may change across Python versions.
        """
        function = node.func

        # hmac.compare_digest(left, right)
        if (
            isinstance(function, ast.Attribute) and function.attr == 'compare_digest' and
            isinstance(function.value, ast.Name) and function.value.id == 'hmac'
        ):
            if len(node.args) != 2 or node.keywords:
                raise NativeFunctionUnsupported(
                    'dynamic-call', 'hmac.compare_digest requires exactly two positional arguments',
                )
            left = self.compile_expr(node.args[0])
            right = self.compile_expr(node.args[1])
            if left.value_type != right.value_type or left.value_type not in (VALUE_TEXT, VALUE_BYTES):
                raise NativeFunctionUnsupported(
                    'dynamic-call', 'hmac.compare_digest requires matching str or bytes arguments',
                )
            self.emit(OP_CALL_CAPABILITY, (CAP_COMPARE_DIGEST << 16) | 2)
            self.capabilities.append(CAP_COMPARE_DIGEST)
            return _TypedExpression(VALUE_BOOL)

        # hashlib.blake2s(data, [key=key], digest_size=32).digest()
        if (
            isinstance(function, ast.Attribute) and function.attr == 'digest' and
            not node.args and not node.keywords and isinstance(function.value, ast.Call)
        ):
            constructor = function.value
            if (
                isinstance(constructor.func, ast.Attribute) and constructor.func.attr == 'blake2s' and
                isinstance(constructor.func.value, ast.Name) and constructor.func.value.id == 'hashlib'
            ):
                if len(constructor.args) != 1:
                    raise NativeFunctionUnsupported(
                        'dynamic-call', 'hashlib.blake2s native capability accepts one data argument',
                    )
                key_node: Optional[ast.expr] = None
                digest_size_seen = False
                for keyword in constructor.keywords:
                    if keyword.arg == 'digest_size':
                        if (
                            digest_size_seen or not isinstance(keyword.value, ast.Constant) or
                            type(keyword.value.value) is not int or keyword.value.value != 32
                        ):
                            raise NativeFunctionUnsupported(
                                'dynamic-call', 'hashlib.blake2s native capability requires digest_size=32',
                            )
                        digest_size_seen = True
                    elif keyword.arg == 'key':
                        if key_node is not None:
                            raise NativeFunctionUnsupported(
                                'dynamic-call', 'hashlib.blake2s native capability has duplicate key',
                            )
                        key_node = keyword.value
                    else:
                        raise NativeFunctionUnsupported(
                            'dynamic-call', 'hashlib.blake2s native capability has an unsupported keyword',
                        )
                if not digest_size_seen:
                    raise NativeFunctionUnsupported(
                        'dynamic-call', 'hashlib.blake2s native capability requires digest_size=32',
                    )
                data = self.compile_expr(constructor.args[0])
                if data.value_type != VALUE_BYTES:
                    raise NativeFunctionUnsupported(
                        'dynamic-call', 'hashlib.blake2s native capability requires bytes data',
                    )
                argument_count = 1
                if key_node is not None:
                    key = self.compile_expr(key_node)
                    if key.value_type != VALUE_BYTES:
                        raise NativeFunctionUnsupported(
                            'dynamic-call', 'hashlib.blake2s native capability requires bytes key',
                        )
                    argument_count = 2
                self.emit(OP_CALL_CAPABILITY, (CAP_BLAKE2S << 16) | argument_count)
                self.capabilities.append(CAP_BLAKE2S)
                return _TypedExpression(VALUE_BYTES, 32)

        # int.from_bytes(data, "big", signed=False)
        if (
            isinstance(function, ast.Attribute) and function.attr == 'from_bytes' and
            isinstance(function.value, ast.Name) and function.value.id == 'int'
        ):
            if (
                len(node.args) != 2 or not isinstance(node.args[1], ast.Constant) or
                node.args[1].value != 'big' or len(node.keywords) != 1 or
                node.keywords[0].arg != 'signed' or not isinstance(node.keywords[0].value, ast.Constant) or
                node.keywords[0].value.value is not False
            ):
                raise NativeFunctionUnsupported(
                    'dynamic-call', 'int.from_bytes native capability requires "big" and signed=False',
                )
            data = self.compile_expr(node.args[0])
            if data.value_type != VALUE_BYTES:
                raise NativeFunctionUnsupported(
                    'dynamic-call', 'int.from_bytes native capability requires bytes data',
                )
            self.emit(OP_CALL_CAPABILITY, (CAP_FROM_BYTES << 16) | 1)
            self.capabilities.append(CAP_FROM_BYTES)
            return _TypedExpression(VALUE_INT64)

        # value.to_bytes(width, "big", signed=False), where width is fixed.
        if isinstance(function, ast.Attribute) and function.attr == 'to_bytes':
            if (
                len(node.args) != 2 or not isinstance(node.args[0], ast.Constant) or
                type(node.args[0].value) is not int or node.args[0].value not in (2, 4, 8) or
                not isinstance(node.args[1], ast.Constant) or node.args[1].value != 'big' or
                len(node.keywords) != 1 or node.keywords[0].arg != 'signed' or
                not isinstance(node.keywords[0].value, ast.Constant) or
                node.keywords[0].value.value is not False
            ):
                raise NativeFunctionUnsupported(
                    'dynamic-call', 'int.to_bytes native capability requires fixed 2/4/8 big-endian unsigned width',
                )
            value = self.compile_expr(function.value)
            if value.value_type != VALUE_INT64:
                raise NativeFunctionUnsupported(
                    'dynamic-call', 'int.to_bytes native capability requires an int receiver',
                )
            width = int(node.args[0].value)
            self.emit_const(width)
            self.emit(OP_CALL_CAPABILITY, (CAP_TO_BYTES << 16) | 2)
            self.capabilities.append(CAP_TO_BYTES)
            return _TypedExpression(VALUE_BYTES, width)

        raise NativeFunctionUnsupported(
            'dynamic-call', 'call is outside the fixed native capability allowlist',
        )

    def compile_expr(self, node: ast.expr) -> _TypedExpression:
        if isinstance(node, ast.Constant):
            return self.emit_const(node.value)
        if isinstance(node, ast.Name):
            return self._load_name(node)
        if isinstance(node, ast.UnaryOp):
            opcode = _UNARY_OPS.get(type(node.op))
            if opcode is None:
                raise NativeFunctionUnsupported('body-shape', 'unary operator is outside the native IR subset')
            operand = self.compile_expr(node.operand)
            if opcode == OP_UNARY_NOT:
                self.emit(opcode)
                return _TypedExpression(VALUE_BOOL)
            if operand.value_type != VALUE_INT64:
                raise NativeFunctionUnsupported('body-shape', 'numeric unary operator requires int arguments')
            self.emit(opcode)
            return _TypedExpression(VALUE_INT64)
        if isinstance(node, ast.BinOp):
            opcode = _BINARY_OPS.get(type(node.op))
            if opcode is None:
                raise NativeFunctionUnsupported('body-shape', 'binary operator is outside the native IR subset')
            left = self.compile_expr(node.left)
            right = self.compile_expr(node.right)
            if opcode == OP_BINARY_ADD and left.value_type == right.value_type and left.value_type in (VALUE_INT64, VALUE_TEXT, VALUE_BYTES):
                result = _TypedExpression(left.value_type)
                if left.value_type == VALUE_BYTES and left.fixed_width is not None and right.fixed_width is not None:
                    result = _TypedExpression(VALUE_BYTES, left.fixed_width + right.fixed_width)
                if left.value_type == VALUE_TEXT:
                    result = _TypedExpression(VALUE_TEXT, None, left.ascii_safe is True and right.ascii_safe is True)
            elif opcode == OP_BINARY_MUL and left.value_type in (VALUE_TEXT, VALUE_BYTES) and right.value_type == VALUE_INT64:
                result = _TypedExpression(left.value_type)
            elif left.value_type == right.value_type == VALUE_INT64:
                result = _TypedExpression(VALUE_INT64)
            else:
                raise NativeFunctionUnsupported('body-shape', 'binary operand types are outside the native IR subset')
            self.emit(opcode)
            return result
        if isinstance(node, ast.BoolOp) and len(node.values) >= 2:
            first = self.compile_expr(node.values[0])
            result_type = first.value_type
            opcode = OP_JUMP_IF_FALSE_OR_POP if isinstance(node.op, ast.And) else OP_JUMP_IF_TRUE_OR_POP if isinstance(node.op, ast.Or) else None
            if opcode is None:
                raise NativeFunctionUnsupported('body-shape', 'boolean operator is outside the native IR subset')
            jumps = []
            for value in node.values[1:]:
                jumps.append(self.emit(opcode))
                current = self.compile_expr(value)
                if current.value_type != result_type:
                    raise NativeFunctionUnsupported('body-shape', 'and/or branches must have one statically known result type')
            target = len(self.instructions)
            for jump in jumps:
                self.patch(jump, target)
            return _TypedExpression(result_type)
        if isinstance(node, ast.IfExp):
            self.compile_expr(node.test)
            false_jump = self.emit(OP_POP_JUMP_IF_FALSE)
            body_type = self.compile_expr(node.body)
            end_jump = self.emit(OP_JUMP)
            self.patch(false_jump, len(self.instructions))
            else_type = self.compile_expr(node.orelse)
            self.patch(end_jump, len(self.instructions))
            if body_type.value_type != else_type.value_type:
                raise NativeFunctionUnsupported('body-shape', 'conditional branches must have one statically known result type')
            return body_type
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            opcode = _COMPARE_OPS.get(type(node.ops[0]))
            if opcode is None:
                raise NativeFunctionUnsupported('body-shape', 'comparison is outside the native IR subset')
            left = self.compile_expr(node.left)
            right = self.compile_expr(node.comparators[0])
            if left.value_type != right.value_type or (opcode >= OP_COMPARE_LT and left.value_type not in (VALUE_INT64, VALUE_TEXT, VALUE_BYTES)):
                raise NativeFunctionUnsupported('body-shape', 'comparison operands are outside the native subset')
            self.emit(opcode)
            return _TypedExpression(VALUE_BOOL)
        if isinstance(node, ast.Call):
            capability = self._capability(node)
            if capability is not None:
                return capability
        classification = {
            ast.Call: 'dynamic-call', ast.Attribute: 'attribute', ast.Subscript: 'subscript',
            ast.Lambda: 'closure', ast.Await: 'async', ast.Yield: 'generator',
            ast.YieldFrom: 'generator', ast.Dict: 'container', ast.List: 'container',
            ast.Set: 'container', ast.Tuple: 'container',
        }.get(type(node), 'body-shape')
        raise NativeFunctionUnsupported(classification, 'expression node is outside the native IR v2 subset')

    def store(self, name: str, value: _TypedExpression) -> None:
        index = self.local(name, value.value_type, fixed_width=value.fixed_width, ascii_safe=value.ascii_safe)
        self.emit(OP_STORE_LOCAL, index)
        self.initialized.add(name)

    def _compile_block(self, statements: Sequence[ast.stmt]) -> _Flow:
        flow = _Flow()
        for position, child in enumerate(statements):
            if not flow.normal:
                raise NativeFunctionUnsupported('body-shape', 'statement follows a terminating statement')
            flow = self.compile_statement(child)
        return flow

    def compile_statement(self, node: ast.stmt) -> _Flow:
        if isinstance(node, ast.Pass):
            self.emit(OP_NOP)
            return _Flow()
        if isinstance(node, ast.Return):
            value = self.emit_const(None) if node.value is None else self.compile_expr(node.value)
            self.return_types.append(value.value_type)
            self.emit(OP_RETURN)
            return _Flow(False)
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value_node = node.value
            if value_node is None:
                raise NativeFunctionUnsupported('body-shape', 'assignment without a value is unsupported')
            targets = [node.target] if isinstance(node, ast.AnnAssign) else node.targets
            if len(targets) != 1 or not isinstance(targets[0], ast.Name) or not isinstance(targets[0].ctx, ast.Store):
                raise NativeFunctionUnsupported('body-shape', 'only one local name assignment is supported')
            value = self.compile_expr(value_node)
            self.store(targets[0].id, value)
            return _Flow()
        if isinstance(node, ast.AugAssign):
            if not isinstance(node.target, ast.Name):
                raise NativeFunctionUnsupported('body-shape', 'augmented assignment target must be a local name')
            left = self._load_name(ast.copy_location(ast.Name(id=node.target.id, ctx=ast.Load()), node.target))
            right = self.compile_expr(node.value)
            opcode = _BINARY_OPS.get(type(node.op))
            if opcode is None or left.value_type != right.value_type:
                raise NativeFunctionUnsupported('body-shape', 'augmented assignment types are unsupported')
            if left.value_type == VALUE_INT64:
                pass
            elif opcode == OP_BINARY_ADD and left.value_type in (VALUE_TEXT, VALUE_BYTES):
                pass
            elif opcode == OP_BINARY_MUL and left.value_type in (VALUE_TEXT, VALUE_BYTES) and right.value_type == VALUE_INT64:
                pass
            else:
                raise NativeFunctionUnsupported('body-shape', 'augmented operator is unsupported for this type')
            self.emit(opcode)
            self.store(node.target.id, _TypedExpression(left.value_type, left.fixed_width, left.ascii_safe))
            return _Flow()
        if isinstance(node, ast.Expr):
            if isinstance(node.value, ast.Constant):
                self.emit(OP_NOP)
                return _Flow()
            raise NativeFunctionUnsupported('body-shape', 'only pass and literal expression statements are supported')
        if isinstance(node, ast.If):
            initialized_before = set(self.initialized)
            self.compile_expr(node.test)
            false_jump = self.emit(OP_POP_JUMP_IF_FALSE)
            body_flow = self._compile_block(node.body)
            body_initialized = set(self.initialized)
            end_jump = self.emit(OP_JUMP) if node.orelse and body_flow.normal else None
            self.patch(false_jump, len(self.instructions))
            self.initialized = set(initialized_before)
            else_flow = self._compile_block(node.orelse) if node.orelse else _Flow()
            else_initialized = set(self.initialized)
            if end_jump is not None:
                self.patch(end_jump, len(self.instructions))
            if body_flow.normal and else_flow.normal:
                self.initialized = body_initialized & else_initialized
            elif body_flow.normal:
                self.initialized = body_initialized
            elif else_flow.normal:
                self.initialized = else_initialized
            else:
                self.initialized = initialized_before
            return _Flow(
                body_flow.normal or else_flow.normal,
                body_flow.breaks or else_flow.breaks,
                body_flow.continues or else_flow.continues,
            )
        if isinstance(node, (ast.While, ast.For)):
            return self._compile_loop(node)
        if isinstance(node, ast.Break):
            if not self.loop_stack:
                raise NativeFunctionUnsupported('unsupported-loop', 'break outside a native loop')
            jump = self.emit(OP_JUMP)
            self.loop_stack[-1]['breaks'].append(jump)
            return _Flow(False, breaks=True)
        if isinstance(node, ast.Continue):
            if not self.loop_stack:
                raise NativeFunctionUnsupported('unsupported-loop', 'continue outside a native loop')
            jump = self.emit(OP_JUMP)
            self.loop_stack[-1]['continues'].append(jump)
            return _Flow(False, continues=True)
        raise NativeFunctionUnsupported('body-shape', 'statement is outside the native IR v2 subset')

    def _compile_loop(self, node: ast.stmt) -> _Flow:
        is_for = isinstance(node, ast.For)
        context = {'breaks': [], 'continues': []}
        initialized_before = set(self.initialized)
        if is_for:
            if (not isinstance(node.target, ast.Name) or not isinstance(node.iter, ast.Call) or
                    not isinstance(node.iter.func, ast.Name) or node.iter.func.id != 'range' or
                    node.iter.keywords or not 1 <= len(node.iter.args) <= 3):
                raise NativeFunctionUnsupported('unsupported-loop', 'only for name in range(...) is supported')
            args = list(node.iter.args)
            if len(args) == 1:
                args = [ast.Constant(value=0), args[0], ast.Constant(value=1)]
            elif len(args) == 2:
                args = [args[0], args[1], ast.Constant(value=1)]
            suffix = self.synthetic_counter
            self.synthetic_counter += 1
            names = [f'__pyo_v2_start_{suffix}', f'__pyo_v2_stop_{suffix}', f'__pyo_v2_step_{suffix}', f'__pyo_v2_current_{suffix}']
            for name, expr in zip(names[:3], args):
                value = self.compile_expr(expr)
                if value.value_type != VALUE_INT64:
                    raise NativeFunctionUnsupported('unsupported-loop', 'range arguments must be integers')
                self.store(name, value)
            start_value = self._load_name(ast.Name(id=names[0], ctx=ast.Load()))
            self.store(names[3], start_value)
            loop_entry_initialized = set(self.initialized)
            check = len(self.instructions)
            self._load_name(ast.Name(id=names[2], ctx=ast.Load())); self.emit_const(0); self.emit(OP_COMPARE_EQ)
            zero_nonzero = self.emit(OP_POP_JUMP_IF_FALSE)
            self.emit(OP_FAIL)
            self.patch(zero_nonzero, len(self.instructions))
            self._load_name(ast.Name(id=names[2], ctx=ast.Load())); self.emit_const(0); self.emit(OP_COMPARE_GT)
            negative_check = self.emit(OP_POP_JUMP_IF_FALSE)
            self._load_name(ast.Name(id=names[3], ctx=ast.Load())); self._load_name(ast.Name(id=names[1], ctx=ast.Load())); self.emit(OP_COMPARE_LT)
            positive_body = self.emit(OP_POP_JUMP_IF_FALSE)
            positive_jump = self.emit(OP_JUMP)
            self.patch(negative_check, len(self.instructions))
            self._load_name(ast.Name(id=names[3], ctx=ast.Load())); self._load_name(ast.Name(id=names[1], ctx=ast.Load())); self.emit(OP_COMPARE_GT)
            negative_body = self.emit(OP_POP_JUMP_IF_FALSE)
            negative_jump = self.emit(OP_JUMP)
            exhaustion = len(self.instructions)
            self.patch(positive_body, exhaustion); self.patch(negative_body, exhaustion)
            # Python executes a loop's ``else`` after normal exhaustion, not
            # inside its body.  Compile it before pushing the current loop
            # context so break/continue there can never target this loop.
            self.initialized = set(initialized_before)
            else_flow = self._compile_block(node.orelse) if node.orelse else _Flow()
            # The normal-exhaustion path must never fall into the body.  This
            # jump is required even when there is no explicit loop ``else``.
            after_else_jump = self.emit(OP_JUMP) if else_flow.normal else None
            body_start = len(self.instructions)
            self.patch(positive_jump, body_start); self.patch(negative_jump, body_start)
            self.initialized = loop_entry_initialized
            self.loop_stack.append(context)
            self.loop_depth += 1
            self.maximum_loop_depth = max(self.maximum_loop_depth, self.loop_depth)
            self.store(node.target.id, self._load_name(ast.Name(id=names[3], ctx=ast.Load())))
            body_flow = self._compile_block(node.body)
            step_target = len(self.instructions)
            for jump in context['continues']:
                self.patch(jump, step_target)
            if body_flow.normal or body_flow.continues:
                self._load_name(ast.Name(id=names[3], ctx=ast.Load())); self._load_name(ast.Name(id=names[2], ctx=ast.Load())); self.emit(OP_BINARY_ADD); self.store(names[3], _TypedExpression(VALUE_INT64)); self.emit(OP_JUMP, check)
            after_loop = len(self.instructions)
            if after_else_jump is not None:
                self.patch(after_else_jump, after_loop)
            for jump in context['breaks']:
                self.patch(jump, after_loop)
            self.loop_stack.pop(); self.loop_depth -= 1
            # A range may be empty and a break path may skip the else block.
            # Preserve only assignments known before entering the loop.
            self.initialized = initialized_before
            exhaustion_normal = else_flow.normal if node.orelse else True
            return _Flow(context['breaks'] != [] or exhaustion_normal, else_flow.breaks, else_flow.continues)

        start = len(self.instructions)
        self.loop_stack.append(context)
        self.loop_depth += 1
        self.maximum_loop_depth = max(self.maximum_loop_depth, self.loop_depth)
        self.compile_expr(node.test)
        false_jump = self.emit(OP_POP_JUMP_IF_FALSE)
        body_flow = self._compile_block(node.body)
        for jump in context['continues']:
            self.patch(jump, start)
        if body_flow.normal or body_flow.continues:
            self.emit(OP_JUMP, start)
        self.loop_stack.pop(); self.loop_depth -= 1
        exhaustion = len(self.instructions)
        self.patch(false_jump, exhaustion)
        self.initialized = set(initialized_before)
        else_flow = self._compile_block(node.orelse) if node.orelse else _Flow()
        # Unlike ``for`` lowering, the while body was emitted before the
        # exhaustion/else block.  A normally completing else can therefore
        # fall through directly to the source statement after the loop.  An
        # explicit jump here would only target its immediate successor, which
        # the C validator correctly rejects as a malformed no-op jump.
        after_loop = len(self.instructions)
        for jump in context['breaks']:
            self.patch(jump, after_loop)
        self.initialized = initialized_before
        exhaustion_normal = else_flow.normal if node.orelse else True
        return _Flow(context['breaks'] != [] or exhaustion_normal, else_flow.breaks, else_flow.continues)

    def finalize(self, return_type: int, flow: _Flow) -> bytes:
        if flow.normal:
            raise NativeFunctionUnsupported('body-shape', 'native IR function has a fall-through path')
        if not self.return_types or any(item != return_type for item in self.return_types):
            raise NativeFunctionUnsupported('return-contract', 'all native return paths must match the declared type')
        if any(item.opcode == OP_JUMP and item.operand == 0xffffffff for item in self.instructions):
            raise NativeFunctionUnsupported('body-shape', 'unresolved native loop jump')
        constant_blob = b''.join(_encode_constant_v2(tag, value) for tag, value in self.constants)
        instruction_blob = b''.join(bytes((item.opcode, 0, 0, 0)) + struct.pack('>I', item.operand) for item in self.instructions)
        max_stack = _v2_stack_budget(
            self.instructions,
            argument_count=len(self.argument_types),
            constant_count=len(self.constants),
            local_count=len(self.local_types),
        )
        header = bytearray(NATIVE_FUNCTION_IR_V2_MAGIC)
        header.extend(struct.pack(
            '>HHHHHHHHIIIIII',
            NATIVE_FUNCTION_IR_V2_VERSION,
            len(self.argument_types), return_type, max_stack,
            len(self.local_types), len(set(self.capabilities)), 0, 0,
            len(self.constants), len(self.instructions), len(constant_blob),
            0, 0, 0,
        ))
        argument_blob = bytes(tag for _, tag in sorted(self.argument_types.values(), key=lambda item: item[0]))
        output = bytes(header) + argument_blob + bytes(self.local_types) + constant_blob + instruction_blob
        if len(header) != NATIVE_FUNCTION_IR_V2_HEADER_SIZE:
            raise AssertionError('invalid native IR v2 header layout')
        return output

def _v2_stack_budget(
    instructions: Sequence[_Instruction],
    *,
    argument_count: int,
    constant_count: int,
    local_count: int,
) -> int:
    """Validate v2 instruction CFG and return its exact stack bound.

    This is deliberately a structural validator rather than a best-effort
    counter.  The native parser independently validates the decoded record,
    but a malformed compiler output must never be packaged.  Each reachable
    block entry has one canonical stack depth; disagreement at a join is an
    unsafe IR shape rather than something to recover from at runtime.
    """
    if not instructions:
        raise NativeFunctionUnsupported('body-shape', 'native IR v2 contains no instructions')
    if not (0 <= argument_count <= NATIVE_FUNCTION_V2_MAX_ARGS):
        raise NativeFunctionUnsupported('resource-budget', 'native IR v2 argument count exceeds u16')
    if not (0 <= constant_count <= NATIVE_FUNCTION_V2_MAX_CONSTANTS):
        raise NativeFunctionUnsupported('resource-budget', 'native IR v2 constant count exceeds u32')
    if not (0 <= local_count <= NATIVE_FUNCTION_V2_MAX_LOCALS):
        raise NativeFunctionUnsupported('resource-budget', 'native IR v2 local count exceeds u16')

    reserved_opcodes = {OP_RANGE_INIT, OP_RANGE_CHECK, OP_RANGE_STEP}
    known_opcodes = {
        OP_LOAD_ARG, OP_LOAD_CONST, OP_UNARY_NOT, OP_UNARY_POS, OP_UNARY_NEG,
        OP_UNARY_INV, OP_BINARY_ADD, OP_BINARY_SUB, OP_BINARY_MUL,
        OP_BINARY_FLOORDIV, OP_BINARY_MOD, OP_BINARY_AND, OP_BINARY_OR,
        OP_BINARY_XOR, OP_BINARY_LSHIFT, OP_BINARY_RSHIFT, OP_COMPARE_EQ,
        OP_COMPARE_NE, OP_COMPARE_LT, OP_COMPARE_LE, OP_COMPARE_GT,
        OP_COMPARE_GE, OP_JUMP_IF_FALSE_OR_POP, OP_JUMP_IF_TRUE_OR_POP,
        OP_POP_JUMP_IF_FALSE, OP_JUMP, OP_RETURN, OP_LOAD_LOCAL,
        OP_STORE_LOCAL, OP_POP_TOP, OP_CALL_CAPABILITY, OP_NOP, OP_FAIL,
    }
    binary_opcodes = {
        OP_BINARY_ADD, OP_BINARY_SUB, OP_BINARY_MUL, OP_BINARY_FLOORDIV,
        OP_BINARY_MOD, OP_BINARY_AND, OP_BINARY_OR, OP_BINARY_XOR,
        OP_BINARY_LSHIFT, OP_BINARY_RSHIFT, OP_COMPARE_EQ, OP_COMPARE_NE,
        OP_COMPARE_LT, OP_COMPARE_LE, OP_COMPARE_GT, OP_COMPARE_GE,
    }
    unary_opcodes = {OP_UNARY_NOT, OP_UNARY_POS, OP_UNARY_NEG, OP_UNARY_INV}
    conditional_opcodes = {
        OP_JUMP_IF_FALSE_OR_POP, OP_JUMP_IF_TRUE_OR_POP,
        OP_POP_JUMP_IF_FALSE,
    }
    capability_arity = {1: (2,), 2: (1, 2), 3: (1,), 4: (2,)}

    count = len(instructions)
    entry_depths: Dict[int, int] = {0: 0}
    pending = [0]
    maximum = 0
    saw_return = False
    while pending:
        index = pending.pop()
        depth = entry_depths[index]
        item = instructions[index]
        opcode = item.opcode
        operand = item.operand
        if opcode in reserved_opcodes:
            raise NativeFunctionUnsupported(
                'body-shape', 'native IR v2 contains a reserved range opcode',
            )
        if opcode not in known_opcodes:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 contains an unknown opcode')
        if not 0 <= operand <= 0xffffffff:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 operand is outside uint32')
        has_operand = opcode in {
            OP_LOAD_ARG, OP_LOAD_CONST, OP_JUMP_IF_FALSE_OR_POP,
            OP_JUMP_IF_TRUE_OR_POP, OP_POP_JUMP_IF_FALSE, OP_JUMP,
            OP_LOAD_LOCAL, OP_STORE_LOCAL, OP_CALL_CAPABILITY,
        }
        if not has_operand and operand != 0:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 no-operand instruction has an operand')
        if opcode == OP_LOAD_ARG and operand >= argument_count:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 argument operand is invalid')
        if opcode == OP_LOAD_CONST and operand >= constant_count:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 constant operand is invalid')
        if opcode in (OP_LOAD_LOCAL, OP_STORE_LOCAL) and operand >= local_count:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 local operand is invalid')
        if opcode == OP_CALL_CAPABILITY:
            capability_id, capability_args = operand >> 16, operand & 0xffff
            if capability_id not in capability_arity or capability_args not in capability_arity[capability_id]:
                raise NativeFunctionUnsupported('body-shape', 'native IR v2 capability operand is invalid')
        if opcode in conditional_opcodes and not index < operand < count:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 conditional jump is not forward and in-range')
        if opcode == OP_JUMP and (
            operand >= count or operand == index or
            (operand > index and operand == index + 1)
        ):
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 jump is invalid')

        if opcode in unary_opcodes and depth < 1:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 stack underflow')
        if opcode in binary_opcodes and depth < 2:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 stack underflow')
        if opcode in (OP_STORE_LOCAL, OP_POP_TOP, OP_POP_JUMP_IF_FALSE, OP_RETURN) and depth < 1:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 stack underflow')
        if opcode == OP_CALL_CAPABILITY and depth < (operand & 0xffff):
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 capability stack underflow')
        if opcode in (OP_JUMP_IF_FALSE_OR_POP, OP_JUMP_IF_TRUE_OR_POP) and depth < 1:
            raise NativeFunctionUnsupported('body-shape', 'native IR v2 stack underflow')

        after = depth
        if opcode in (OP_LOAD_ARG, OP_LOAD_CONST, OP_LOAD_LOCAL):
            after += 1
        elif opcode in (OP_STORE_LOCAL, OP_POP_TOP, OP_POP_JUMP_IF_FALSE, OP_RETURN):
            after -= 1
        elif opcode in binary_opcodes:
            after -= 1
        elif opcode == OP_CALL_CAPABILITY:
            after = after - (operand & 0xffff) + 1
        if after < 0 or after > NATIVE_FUNCTION_V2_MAX_STACK:
            raise NativeFunctionUnsupported('resource-budget', 'native IR v2 stack depth exceeds u16')
        maximum = max(maximum, depth, after)

        successors: List[Tuple[int, int]] = []
        if opcode == OP_RETURN:
            saw_return = True
        elif opcode == OP_FAIL:
            # OP_FAIL is an intentional fail-closed terminal (for example a
            # zero range step).  It is not an implicit fall-through.
            pass
        elif opcode == OP_JUMP:
            successors.append((operand, after))
        elif opcode in (OP_JUMP_IF_FALSE_OR_POP, OP_JUMP_IF_TRUE_OR_POP):
            successors.append((operand, depth))
            successors.append((index + 1, depth - 1))
        elif opcode == OP_POP_JUMP_IF_FALSE:
            successors.append((operand, after))
            successors.append((index + 1, after))
        else:
            successors.append((index + 1, after))

        for successor, successor_depth in successors:
            if not 0 <= successor < count:
                raise NativeFunctionUnsupported('body-shape', 'native IR v2 jump reaches outside the program')
            earlier = entry_depths.get(successor)
            if earlier is None:
                entry_depths[successor] = successor_depth
                pending.append(successor)
            elif earlier != successor_depth:
                raise NativeFunctionUnsupported('body-shape', 'native IR v2 branch stack depths disagree')

    if not saw_return:
        raise NativeFunctionUnsupported('body-shape', 'native IR v2 has no reachable return')
    if len(entry_depths) != count:
        raise NativeFunctionUnsupported('body-shape', 'native IR v2 contains unreachable instructions')
    return max(1, maximum)

def _eligible_function_v2(
    node: ast.FunctionDef,
    module_name: str,
    seed: int,
    variant_id: Optional[str],
) -> NativeFunctionRecord:
    if node.decorator_list:
        raise NativeFunctionUnsupported('decorator', 'decorated functions retain Python semantics')
    if node.type_comment:
        raise NativeFunctionUnsupported('type-comment', 'type comments are not native IR contracts')
    arguments = node.args
    if arguments.posonlyargs or arguments.kwonlyargs or arguments.vararg or arguments.kwarg or arguments.defaults or arguments.kw_defaults:
        raise NativeFunctionUnsupported('signature', 'native IR v2 accepts ordinary positional parameters without defaults')
    if len(arguments.args) > NATIVE_FUNCTION_V2_MAX_ARGS:
        raise NativeFunctionUnsupported('argument-budget', 'native IR argument count exceeds u16')
    argument_types: List[int] = []
    argument_map: Dict[str, Tuple[int, int]] = {}
    for index, argument in enumerate(arguments.args):
        tag = _annotation_tag_v2(argument.annotation)
        if tag not in (VALUE_BOOL, VALUE_INT64, VALUE_TEXT, VALUE_BYTES):
            raise NativeFunctionUnsupported('argument-contract', 'each native IR v2 argument requires bool, int, str, or bytes annotation')
        argument_types.append(tag)
        argument_map[argument.arg] = (index, tag)
    declared_return = _annotation_tag_v2(node.returns)
    if declared_return is None:
        raise NativeFunctionUnsupported('return-contract', 'native IR v2 requires an explicit supported return annotation')
    compiler = _V2Compiler(argument_map)
    written_arguments = {
        item.id
        for item in ast.walk(node)
        if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store) and
        item.id in argument_map
    }
    compiler.initialize_shadowed_arguments(written_arguments)
    # Arguments are read directly; locals are created lazily.  Multiple return
    # paths are allowed, but a fall-through path is not.
    flow = compiler._compile_block(node.body)
    ir = compiler.finalize(declared_return, flow)
    route = _function_route_name(module_name, node.name, int(getattr(node, 'lineno', 0) or 0), seed, variant_id)
    return NativeFunctionRecord(
        module=module_name,
        function=node.name,
        line=int(getattr(node, 'lineno', 0) or 0),
        route_name=route,
        ir=ir,
        argument_types=tuple(argument_types),
        return_type=declared_return,
        ir_version=2,
        capability_ids=tuple(sorted(set(compiler.capabilities))),
        max_steps=0,
        max_value_bytes=0,
        module_binding=hashlib.blake2s(
            b'pyobfuscator-native-module-binding-v2\0' + module_name.encode('utf-8') + route,
            digest_size=32,
        ).digest(),
        maximum_loop_depth=compiler.maximum_loop_depth,
    )

class _ExpressionCompiler:
    def __init__(self, argument_types: Mapping[str, Tuple[int, int]]):
        self.argument_types = dict(argument_types)
        self.constants: List[Tuple[int, object]] = []
        self.constant_indexes: Dict[Tuple[int, object], int] = {}
        self.instructions: List[_Instruction] = []

    def emit(self, opcode: int, operand: int = 0) -> int:
        if len(self.instructions) >= NATIVE_FUNCTION_MAX_INSTRUCTIONS:
            raise NativeFunctionUnsupported(
                'instruction-budget', 'native IR instruction budget exceeded',
            )
        self.instructions.append(_Instruction(opcode, operand))
        return len(self.instructions) - 1

    def patch(self, index: int, target: int) -> None:
        if not (0 <= index < len(self.instructions)):
            raise AssertionError('invalid native IR patch index')
        self.instructions[index].operand = target

    def add_constant(self, tag: int, value: object) -> int:
        key = _constant_key(tag, value)
        index = self.constant_indexes.get(key)
        if index is not None:
            return index
        if len(self.constants) >= NATIVE_FUNCTION_MAX_CONSTANTS:
            raise NativeFunctionUnsupported(
                'constant-budget', 'native IR constant budget exceeded',
            )
        index = len(self.constants)
        self.constants.append((tag, value))
        self.constant_indexes[key] = index
        return index

    def compile(self, node: ast.expr) -> _TypedExpression:
        if isinstance(node, ast.Constant):
            tag, value = _constant_value(node)
            self.emit(OP_LOAD_CONST, self.add_constant(tag, value))
            return _TypedExpression(tag)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            argument = self.argument_types.get(node.id)
            if argument is None:
                raise NativeFunctionUnsupported(
                    'external-read', 'expression reads a global or builtin name',
                )
            index, tag = argument
            self.emit(OP_LOAD_ARG, index)
            return _TypedExpression(tag)
        if isinstance(node, ast.UnaryOp):
            opcode = _UNARY_OPS.get(type(node.op))
            if opcode is None:
                raise NativeFunctionUnsupported(
                    'unary-operator', 'unary operator is outside the native IR subset',
                )
            operand = self.compile(node.operand)
            if opcode == OP_UNARY_NOT:
                self.emit(opcode)
                return _TypedExpression(VALUE_BOOL)
            if operand.value_type != VALUE_INT64:
                raise NativeFunctionUnsupported(
                    'operator-types', 'numeric unary operator requires int arguments',
                )
            self.emit(opcode)
            return operand
        if isinstance(node, ast.BinOp):
            opcode = _BINARY_OPS.get(type(node.op))
            if opcode is None:
                raise NativeFunctionUnsupported(
                    'binary-operator', 'binary operator is outside the native IR subset',
                )
            left = self.compile(node.left)
            right = self.compile(node.right)
            if opcode == OP_BINARY_ADD and left.value_type == right.value_type and left.value_type in (
                VALUE_INT64, VALUE_TEXT, VALUE_BYTES,
            ):
                result_type = left.value_type
            elif opcode == OP_BINARY_MUL and left.value_type == VALUE_TEXT and right.value_type == VALUE_INT64:
                result_type = VALUE_TEXT
            elif opcode == OP_BINARY_MUL and left.value_type == VALUE_BYTES and right.value_type == VALUE_INT64:
                result_type = VALUE_BYTES
            elif left.value_type == right.value_type == VALUE_INT64:
                result_type = VALUE_INT64
            else:
                raise NativeFunctionUnsupported(
                    'operator-types', 'binary operand types are outside the native IR subset',
                )
            self.emit(opcode)
            return _TypedExpression(result_type)
        if isinstance(node, ast.BoolOp) and len(node.values) >= 2:
            first = self.compile(node.values[0])
            result_type = first.value_type
            jumps = []
            opcode = (
                OP_JUMP_IF_FALSE_OR_POP if isinstance(node.op, ast.And)
                else OP_JUMP_IF_TRUE_OR_POP if isinstance(node.op, ast.Or)
                else None
            )
            if opcode is None:
                raise NativeFunctionUnsupported(
                    'boolean-operator', 'boolean operator is outside the native IR subset',
                )
            for value in node.values[1:]:
                jumps.append(self.emit(opcode))
                current = self.compile(value)
                if current.value_type != result_type:
                    raise NativeFunctionUnsupported(
                        'boolean-result-types',
                        'and/or branches must have one statically known result type',
                    )
            target = len(self.instructions)
            for jump in jumps:
                self.patch(jump, target)
            return _TypedExpression(result_type)
        if isinstance(node, ast.IfExp):
            self.compile(node.test)
            false_jump = self.emit(OP_POP_JUMP_IF_FALSE)
            body_type = self.compile(node.body)
            end_jump = self.emit(OP_JUMP)
            self.patch(false_jump, len(self.instructions))
            else_type = self.compile(node.orelse)
            self.patch(end_jump, len(self.instructions))
            if body_type.value_type != else_type.value_type:
                raise NativeFunctionUnsupported(
                    'conditional-result-types',
                    'conditional branches must have one statically known result type',
                )
            return body_type
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            opcode = _COMPARE_OPS.get(type(node.ops[0]))
            if opcode is None:
                raise NativeFunctionUnsupported(
                    'comparison-operator', 'comparison is outside the native IR subset',
                )
            left = self.compile(node.left)
            right = self.compile(node.comparators[0])
            if opcode in (OP_COMPARE_EQ, OP_COMPARE_NE):
                if left.value_type != right.value_type:
                    raise NativeFunctionUnsupported(
                        'comparison-types',
                        'equality operands must have one statically known type',
                    )
            elif left.value_type != right.value_type or left.value_type not in (
                VALUE_INT64, VALUE_TEXT, VALUE_BYTES,
            ):
                raise NativeFunctionUnsupported(
                    'comparison-types', 'ordered comparison types are unsupported',
                )
            self.emit(opcode)
            return _TypedExpression(VALUE_BOOL)
        classification = {
            ast.Call: 'call',
            ast.Attribute: 'attribute',
            ast.Subscript: 'subscript',
            ast.Lambda: 'lambda',
            ast.NamedExpr: 'mutation',
            ast.Await: 'async',
            ast.Yield: 'generator',
            ast.YieldFrom: 'generator',
            ast.Dict: 'container',
            ast.List: 'container',
            ast.Set: 'container',
            ast.Tuple: 'container',
        }.get(type(node), 'expression')
        raise NativeFunctionUnsupported(
            classification, 'expression node is outside the native IR subset',
        )

def _stack_effect(opcode: int) -> int:
    if opcode in (OP_LOAD_ARG, OP_LOAD_CONST):
        return 1
    if opcode in (
        OP_BINARY_ADD, OP_BINARY_SUB, OP_BINARY_MUL, OP_BINARY_FLOORDIV,
        OP_BINARY_MOD, OP_BINARY_AND, OP_BINARY_OR, OP_BINARY_XOR,
        OP_BINARY_LSHIFT, OP_BINARY_RSHIFT, OP_COMPARE_EQ, OP_COMPARE_NE,
        OP_COMPARE_LT, OP_COMPARE_LE, OP_COMPARE_GT, OP_COMPARE_GE,
    ):
        return -1
    if opcode == OP_POP_JUMP_IF_FALSE:
        return -1
    if opcode == OP_RETURN:
        return -1
    return 0

def _verified_stack_depth(instructions: Sequence[_Instruction]) -> int:
    if not instructions:
        raise NativeFunctionUnsupported('empty-ir', 'native IR contains no instructions')
    depths: Dict[int, int] = {0: 0}
    pending = [0]
    maximum = 0
    count = len(instructions)
    while pending:
        index = pending.pop()
        depth = depths[index]
        instruction = instructions[index]
        before = depth
        if instruction.opcode in (
            OP_UNARY_NOT, OP_UNARY_POS, OP_UNARY_NEG, OP_UNARY_INV,
            OP_JUMP_IF_FALSE_OR_POP, OP_JUMP_IF_TRUE_OR_POP,
        ) and before < 1:
            raise NativeFunctionUnsupported('stack-shape', 'native IR stack underflow')
        if instruction.opcode in (
            OP_BINARY_ADD, OP_BINARY_SUB, OP_BINARY_MUL, OP_BINARY_FLOORDIV,
            OP_BINARY_MOD, OP_BINARY_AND, OP_BINARY_OR, OP_BINARY_XOR,
            OP_BINARY_LSHIFT, OP_BINARY_RSHIFT, OP_COMPARE_EQ, OP_COMPARE_NE,
            OP_COMPARE_LT, OP_COMPARE_LE, OP_COMPARE_GT, OP_COMPARE_GE,
        ) and before < 2:
            raise NativeFunctionUnsupported('stack-shape', 'native IR stack underflow')
        if instruction.opcode in (OP_POP_JUMP_IF_FALSE, OP_RETURN) and before < 1:
            raise NativeFunctionUnsupported('stack-shape', 'native IR stack underflow')
        after = before + _stack_effect(instruction.opcode)
        if after < 0 or after > NATIVE_FUNCTION_MAX_STACK:
            raise NativeFunctionUnsupported('stack-budget', 'native IR stack budget exceeded')
        maximum = max(maximum, before, after)
        successors: List[Tuple[int, int]] = []
        if instruction.opcode == OP_RETURN:
            if after != 0:
                raise NativeFunctionUnsupported('stack-shape', 'return does not consume the stack')
        elif instruction.opcode == OP_JUMP:
            successors.append((instruction.operand, after))
        elif instruction.opcode in (OP_JUMP_IF_FALSE_OR_POP, OP_JUMP_IF_TRUE_OR_POP):
            successors.append((instruction.operand, before))
            successors.append((index + 1, before - 1))
        elif instruction.opcode == OP_POP_JUMP_IF_FALSE:
            successors.append((instruction.operand, after))
            successors.append((index + 1, after))
        else:
            successors.append((index + 1, after))
        for successor, successor_depth in successors:
            if successor < 0 or successor >= count:
                raise NativeFunctionUnsupported('jump-target', 'native IR jump target is invalid')
            earlier = depths.get(successor)
            if earlier is None:
                depths[successor] = successor_depth
                pending.append(successor)
            elif earlier != successor_depth:
                raise NativeFunctionUnsupported('stack-shape', 'native IR branches disagree on stack depth')
    if any(instruction.opcode == OP_RETURN and index not in depths
           for index, instruction in enumerate(instructions)):
        raise NativeFunctionUnsupported('unreachable-ir', 'native IR contains unreachable instructions')
    if not any(instruction.opcode == OP_RETURN and index in depths
               for index, instruction in enumerate(instructions)):
        raise NativeFunctionUnsupported('missing-return', 'native IR has no reachable return')
    if len(depths) != count:
        raise NativeFunctionUnsupported('unreachable-ir', 'native IR contains unreachable instructions')
    return maximum

def _encode_ir(
    argument_types: Sequence[int],
    return_type: int,
    constants: Sequence[Tuple[int, object]],
    instructions: Sequence[_Instruction],
) -> bytes:
    max_stack = _verified_stack_depth(instructions)
    constant_blob = b''.join(_encode_constant(tag, value) for tag, value in constants)
    instruction_blob = b''.join(
        bytes((instruction.opcode, 0, 0, 0)) + struct.pack('>I', instruction.operand)
        for instruction in instructions
    )
    header = bytearray(NATIVE_FUNCTION_IR_MAGIC)
    header.extend(struct.pack(
        '>HHHHIIII',
        NATIVE_FUNCTION_IR_VERSION,
        len(argument_types),
        return_type,
        max_stack,
        len(constants),
        len(instructions),
        len(constant_blob),
        0,
    ))
    if len(header) != NATIVE_FUNCTION_IR_HEADER_SIZE:
        raise AssertionError('invalid native IR header layout')
    output = bytes(header) + bytes(argument_types) + constant_blob + instruction_blob
    return output

def _function_route_name(
    module_name: str,
    function_name: str,
    line: int,
    seed: int,
    variant_id: Optional[str],
) -> bytes:
    material = (
        b'pyobfuscator-native-function-route-v1\0' +
        module_name.encode('utf-8') + b'\0' +
        function_name.encode('utf-8') + b'\0' +
        int(line).to_bytes(4, 'big') +
        int(seed).to_bytes(16, 'big', signed=True) +
        (variant_id or '').encode('utf-8')
    )
    return hashlib.blake2s(material, digest_size=24).digest()

def _eligible_function(
    node: ast.FunctionDef,
    module_name: str,
    seed: int,
    variant_id: Optional[str],
) -> NativeFunctionRecord:
    if node.decorator_list:
        raise NativeFunctionUnsupported('decorator', 'decorated functions retain Python semantics')
    if node.type_comment:
        raise NativeFunctionUnsupported('type-comment', 'type comments are not native IR contracts')
    arguments = node.args
    if arguments.posonlyargs or arguments.kwonlyargs or arguments.vararg or arguments.kwarg:
        raise NativeFunctionUnsupported(
            'signature', 'native IR currently accepts ordinary positional parameters only',
        )
    if arguments.defaults or arguments.kw_defaults:
        raise NativeFunctionUnsupported('defaults', 'default arguments retain Python definition semantics')
    if len(arguments.args) > NATIVE_FUNCTION_MAX_ARGS:
        raise NativeFunctionUnsupported('argument-budget', 'native IR argument budget exceeded')
    if len(node.body) != 1 or not isinstance(node.body[0], ast.Return) or node.body[0].value is None:
        raise NativeFunctionUnsupported(
            'body-shape', 'native IR requires exactly one explicit return expression',
        )
    argument_types = []
    argument_map = {}
    for index, argument in enumerate(arguments.args):
        tag = _annotation_tag(argument.annotation)
        if tag not in (VALUE_BOOL, VALUE_INT64, VALUE_TEXT, VALUE_BYTES):
            raise NativeFunctionUnsupported(
                'argument-contract',
                'each native IR argument requires bool, int, str, or bytes annotation',
            )
        argument_types.append(tag)
        argument_map[argument.arg] = (index, tag)
    declared_return = _annotation_tag(node.returns)
    if declared_return is None:
        raise NativeFunctionUnsupported(
            'return-contract', 'native IR functions require an explicit supported return annotation',
        )
    compiler = _ExpressionCompiler(argument_map)
    inferred = compiler.compile(node.body[0].value)
    if inferred.value_type != declared_return:
        raise NativeFunctionUnsupported(
            'return-contract', 'declared and statically inferred return types differ',
        )
    compiler.emit(OP_RETURN)
    ir = _encode_ir(argument_types, declared_return, compiler.constants, compiler.instructions)
    return NativeFunctionRecord(
        module=module_name,
        function=node.name,
        line=int(getattr(node, 'lineno', 0) or 0),
        route_name=_function_route_name(
            module_name, node.name, int(getattr(node, 'lineno', 0) or 0), seed, variant_id,
        ),
        ir=ir,
        argument_types=tuple(argument_types),
        return_type=declared_return,
    )

class _NativeFunctionAnalyzer(ast.NodeVisitor):
    def __init__(
        self,
        module_name: str,
        bridge_name: str,
        seed: int,
        variant_id: Optional[str],
    ):
        self.module_name = module_name
        self.bridge_name = bridge_name
        self.seed = int(seed)
        self.variant_id = variant_id
        self.records: List[NativeFunctionRecord] = []
        self.fallbacks: List[NativeFunctionFallback] = []

    def visit_ClassDef(self, node: ast.ClassDef):
        for child in node.body:
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.fallbacks.append(NativeFunctionFallback(
                    self.module_name,
                    child.name,
                    int(getattr(child, 'lineno', 0) or 0),
                    'body-shape',
                    'methods retain Python descriptor and class semantics',
                ))
        return None

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self.fallbacks.append(NativeFunctionFallback(
            self.module_name,
            node.name,
            int(getattr(node, 'lineno', 0) or 0),
            'async',
            'async functions retain Python coroutine semantics',
        ))
        return None

    def visit_FunctionDef(self, node: ast.FunctionDef):
        try:
            # v1 is retained only for reading existing artifacts.  Every new
            # safe candidate uses the canonical v2 program and envelopes.
            record = _eligible_function_v2(
                node, self.module_name, self.seed, self.variant_id,
            )
        except NativeFunctionUnsupported as exc:
            self.fallbacks.append(NativeFunctionFallback(
                self.module_name,
                node.name,
                int(getattr(node, 'lineno', 0) or 0),
                exc.classification,
                exc.reason,
            ))
            return None
        self.records.append(record)
        return None

class _NativeFunctionFacadeTransformer(ast.NodeTransformer):
    def __init__(
        self,
        module_name: str,
        bridge_name: str,
        facades: Sequence[NativeFunctionFacade],
    ):
        self.module_name = module_name
        self.bridge_name = bridge_name
        self.facades = {
            (item.module, item.function, int(item.line)): item
            for item in facades
        }
        if len(self.facades) != len(tuple(facades)):
            raise ValueError('native facade locations must be unique')
        self.rewritten = set()

    def visit_ClassDef(self, node: ast.ClassDef):
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef):
        location = (
            self.module_name,
            node.name,
            int(getattr(node, 'lineno', 0) or 0),
        )
        facade = self.facades.get(location)
        if facade is None:
            return node
        if (
            node.decorator_list or node.args.posonlyargs or node.args.vararg or
            node.args.kwonlyargs or node.args.kwarg or node.args.defaults or
            node.args.kw_defaults
        ):
            raise ValueError(
                'selected native facade no longer has a supported signature',
            )
        facade_call = ast.Call(
            func=ast.Name(id=self.bridge_name, ctx=ast.Load()),
            args=[
                ast.Constant(value=facade.route_name),
                ast.Tuple(
                    elts=[
                        ast.Name(id=argument.arg, ctx=ast.Load())
                        for argument in node.args.args
                    ],
                    ctx=ast.Load(),
                ),
            ],
            keywords=[],
        )
        anchor = node.body[0] if node.body else node
        node.body = [ast.copy_location(ast.Return(value=facade_call), anchor)]
        self.rewritten.add(location)
        return node

def analyze_native_functions(
    source: str,
    *,
    filename: Path,
    module_name: str,
    seed: int,
    variant_id: Optional[str] = None,
) -> NativeFunctionAnalysis:
    """Analyze Native IR candidates while preserving the original source."""

    tree = ast.parse(source, filename=str(filename))
    bridge_name = _available_bridge_name(
        seed, module_name, _source_identifiers(tree),
    )
    analyzer = _NativeFunctionAnalyzer(
        module_name, bridge_name, seed, variant_id,
    )
    analyzer.visit(tree)
    return NativeFunctionAnalysis(
        records=tuple(analyzer.records),
        fallbacks=tuple(analyzer.fallbacks),
        bridge_name=bridge_name,
        native_ir_version=max(
            (record.ir_version for record in analyzer.records), default=1,
        ),
        capability_count=sum(
            len(record.capability_ids) for record in analyzer.records
        ),
        maximum_loop_depth=max(
            (record.maximum_loop_depth for record in analyzer.records),
            default=0,
        ),
        maximum_step_budget=max(
            (record.max_steps for record in analyzer.records), default=0,
        ),
        maximum_value_budget=max(
            (record.max_value_bytes for record in analyzer.records),
            default=0,
        ),
    )

def rewrite_native_function_facades(
    source: str,
    *,
    filename: Path,
    module_name: str,
    bridge_name: str,
    facades: Sequence[NativeFunctionFacade],
) -> str:
    """Replace only the explicitly selected functions with native bridges."""

    selected = tuple(facades)
    if not selected:
        return source
    if not isinstance(bridge_name, str) or not bridge_name.isidentifier():
        raise ValueError('native facade bridge name must be an identifier')
    if any(
        not isinstance(item, NativeFunctionFacade) or
        item.module != module_name or not item.function.isidentifier() or
        item.line <= 0 or not isinstance(item.route_name, bytes) or
        not item.route_name or len(item.route_name) > 65535
        for item in selected
    ):
        raise ValueError('native facade selection is invalid')
    tree = ast.parse(source, filename=str(filename))
    transformer = _NativeFunctionFacadeTransformer(
        module_name, bridge_name, selected,
    )
    tree = transformer.visit(tree)
    expected = {
        (item.module, item.function, int(item.line)) for item in selected
    }
    if transformer.rewritten != expected:
        raise ValueError('native facade selection no longer matches source')
    ast.fix_missing_locations(tree)
    rewritten = ast.unparse(tree) + '\n'
    compile(rewritten, str(filename), 'exec')
    return rewritten

def lower_native_functions(
    source: str,
    *,
    filename: Path,
    module_name: str,
    seed: int,
    variant_id: Optional[str] = None,
) -> NativeFunctionLowering:
    analysis = analyze_native_functions(
        source,
        filename=filename,
        module_name=module_name,
        seed=seed,
        variant_id=variant_id,
    )
    rewritten = rewrite_native_function_facades(
        source,
        filename=filename,
        module_name=module_name,
        bridge_name=analysis.bridge_name,
        facades=tuple(
            NativeFunctionFacade(
                module=record.module,
                function=record.function,
                line=record.line,
                route_name=record.route_name,
            )
            for record in analysis.records
        ),
    )
    if not analysis.records:
        tree = ast.parse(source, filename=str(filename))
        rewritten = ast.unparse(tree) + '\n'
        compile(rewritten, str(filename), 'exec')
    return NativeFunctionLowering(
        source=rewritten,
        records=analysis.records,
        fallbacks=analysis.fallbacks,
        bridge_name=analysis.bridge_name,
        native_ir_version=analysis.native_ir_version,
        capability_count=analysis.capability_count,
        maximum_loop_depth=analysis.maximum_loop_depth,
        maximum_step_budget=analysis.maximum_step_budget,
        maximum_value_budget=analysis.maximum_value_budget,
    )
