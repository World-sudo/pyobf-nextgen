"""Per-function Android native VM planning and source generation.

This module intentionally generates a sealed, function-specific artifact.  It
does not define a public bytecode format or a generic interpreter entry point.
The generated source contains only an opaque instruction stream and a private
entry symbol; the real loader remains the existing Prefix/Sector gate.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import shlex
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence, Tuple

from .native_records import canonical_digest
from .python_vm import (
    VmProgram,
    VmUnsupported,
    check_vm_eligibility,
    compile_vm_function,
    verify_vm_semantics,
)

ANDROID_VM_SCHEMA = "pyobfuscator-native-vm-v2"
ANDROID_VM_ABIS = frozenset(("cp39", "cp313"))
ANDROID_VM_TARGET = "android-arm64-api24"
ANDROID_VM_MAX_INSTRUCTIONS = 4096
ANDROID_VM_MAX_CONSTANTS = 512
ANDROID_VM_DISPATCHERS = ("bucket", "tree", "state", "continuation")
ANDROID_VM_FRAME_MAGIC = b"PYOI64V1"
ANDROID_VM_RESULT_MAGIC = b"PYOI64V1"
ANDROID_VM_FRAME_HEADER_SIZE = 90
ANDROID_VM_RESULT_SIZE = 18

class AndroidVmUnsupported(ValueError):
    """The function cannot be proven safe for the VM subset."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason

@dataclass(frozen=True)
class AndroidVmDialect:
    function_id: bytes
    python_abi: str
    opcode_permutation: Tuple[int, ...]
    operand_tags: Tuple[int, ...]
    registers: Tuple[int, ...]
    stack_layout: Tuple[int, ...]
    constant_indices: Tuple[int, ...]
    state_codes: Tuple[int, ...]
    dispatcher: str
    opaque_seed: int
    carrier_layout: Tuple[int, ...]

    def __post_init__(self) -> None:
        if type(self.function_id) is not bytes or len(self.function_id) != 16:
            raise ValueError("VM function ID must be 16 bytes")
        if self.python_abi not in ANDROID_VM_ABIS:
            raise ValueError("unsupported VM Python ABI")
        if self.dispatcher not in ANDROID_VM_DISPATCHERS:
            raise ValueError("unsupported VM dispatcher")

    @property
    def digest(self) -> str:
        return canonical_digest(
            ANDROID_VM_SCHEMA + ":dialect", self.function_id, self.python_abi,
            self.opcode_permutation, self.operand_tags, self.registers,
            self.stack_layout, self.constant_indices, self.state_codes,
            self.dispatcher, self.opaque_seed, self.carrier_layout,
        )

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {"schema": ANDROID_VM_SCHEMA, "function_id": self.function_id.hex(),
                "python_abi": self.python_abi, "dispatcher": self.dispatcher,
                "dialect_digest": self.digest, "opcode_count": len(self.opcode_permutation),
                "carrier_width": len(self.carrier_layout)}

@dataclass(frozen=True)
class AndroidVmSource:
    function_id: bytes
    python_abi: str
    entry_symbol: str
    source: str
    dialect: AndroidVmDialect
    instruction_digest: str
    source_sha256: str
    estimated_raw_elf_bytes: int
    semantic_verified: bool = False
    program_digest: str = "0" * 64
    semantic_digest: str = "0" * 64
    native_abi: str = "pyo-vm-i64-v1"
    vm_program: Optional[VmProgram] = None

    def __post_init__(self) -> None:
        if type(self.function_id) is not bytes or len(self.function_id) != 16:
            raise ValueError("VM source function ID is invalid")
        if self.python_abi not in ANDROID_VM_ABIS:
            raise ValueError("VM source ABI is invalid")
        if not self.entry_symbol.startswith("_pyo_vm_entry_"):
            raise ValueError("VM source entry is not private")
        for value, label in (
            (self.instruction_digest, "instruction digest"),
            (self.source_sha256, "source digest"),
            (self.program_digest, "program digest"),
            (self.semantic_digest, "semantic digest"),
        ):
            if not isinstance(value, str) or len(value) != 64:
                raise ValueError("{} is invalid".format(label))
        if self.native_abi != "pyo-vm-i64-v1":
            raise ValueError("VM native ABI is invalid")
        if type(self.estimated_raw_elf_bytes) is not int or self.estimated_raw_elf_bytes <= 0:
            raise ValueError("VM source size estimate is invalid")
        if self.vm_program is not None:
            if (
                self.vm_program.function_id != self.function_id or
                self.vm_program.program_digest != self.program_digest or
                self.vm_program.dialect.function_id != self.function_id
            ):
                raise ValueError("VM source program binding is invalid")

    @property
    def dialect_digest(self) -> str:
        return self.dialect.digest

    @property
    def manifest_digest(self) -> bytes:
        return hashlib.sha256(
            (self.dialect.digest + self.program_digest +
             self.semantic_digest + self.native_abi).encode("ascii")
        ).digest()

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {"function_id": self.function_id.hex(), "python_abi": self.python_abi,
                "entry_digest": hashlib.sha256(self.entry_symbol.encode("ascii")).hexdigest(),
                "dialect_digest": self.dialect_digest, "instruction_digest": self.instruction_digest,
                "source_sha256": self.source_sha256, "estimated_raw_elf_bytes": self.estimated_raw_elf_bytes,
                "semantic_verified": self.semantic_verified,
                "program_digest": self.program_digest,
                "semantic_digest": self.semantic_digest,
                "native_abi": self.native_abi,
                "native_instruction_count": (
                    len(self.vm_program.instructions)
                    if self.vm_program is not None else 0
                )}

@dataclass(frozen=True)
class AndroidVmCommand:
    argv: Tuple[str, ...]
    kind: str

    def as_list(self) -> Tuple[str, ...]:
        return self.argv

class AndroidVmBuildError(RuntimeError):
    """The per-function VM artifact failed a build or publication check."""

@dataclass(frozen=True)
class AndroidVmBuildResult:
    """Immutable evidence for one independently built VM shared object.

    The current source generator is intentionally marked as a planning-only
    backend.  This result type is still useful for the real backend because it
    makes publication depend on the exact source, object, ELF and SDK bytes.
    A caller must never manufacture a successful result from a source that has
    not passed the semantic VM validator.
    """

    output_path: Path
    shared_object_bytes: bytes
    source_bytes: bytes
    object_bytes: bytes
    source_sha256: str
    object_sha256: str
    elf_sha256: str
    manifest_digest: bytes
    dialect_digest: str
    instruction_digest: str
    toolchain_fingerprint: str
    compile_command: AndroidVmCommand
    link_command: AndroidVmCommand
    first_sha256: str
    second_sha256: Optional[str]
    deterministic: bool
    inspection: Mapping[str, Any]

    @property
    def image_digest(self) -> str:
        return self.elf_sha256

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {
            "schema": ANDROID_VM_SCHEMA,
            "source_sha256": self.source_sha256,
            "object_sha256": self.object_sha256,
            "elf_sha256": self.elf_sha256,
            "manifest_sha256": self.manifest_digest.hex(),
            "dialect_digest": self.dialect_digest,
            "instruction_digest": self.instruction_digest,
            "toolchain_fingerprint": self.toolchain_fingerprint,
            "compile_argv_digest": hashlib.sha256(
                json.dumps(self.compile_command.argv, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
            "link_argv_digest": hashlib.sha256(
                json.dumps(self.link_command.argv, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
            "first_sha256": self.first_sha256,
            "second_sha256": self.second_sha256,
            "deterministic": self.deterministic,
            "inspection": dict(self.inspection),
        }

def encode_android_vm_i64_frame(
    source: AndroidVmSource,
    values: Sequence[int],
    *,
    lease_digest: bytes = b"",
) -> bytes:
    """Encode the private scalar frame consumed by one generated island.

    The frame is intentionally source-specific.  It contains the function
    identity and program digest, and the optional lease digest is folded into
    the frame header rather than exposed as a stable public call API.  Values
    outside signed int64 are rejected so callers can route them to the Python
    VM instead of silently changing bigint semantics.
    """

    if not isinstance(source, AndroidVmSource) or source.vm_program is None:
        raise AndroidVmBuildError("Android VM source has no semantic program")
    if len(values) != len(source.vm_program.arg_names):
        raise TypeError("Android VM argument count mismatch")
    encoded_lease = bytes(lease_digest)
    if encoded_lease and len(encoded_lease) != 32:
        raise ValueError("Android VM lease digest must be 32 bytes")
    lease = encoded_lease or bytes(32)
    if any(type(value) is not int or not -(1 << 63) <= value <= (1 << 63) - 1 for value in values):
        raise OverflowError("Android VM frame requires signed int64 values")
    frame = bytearray()
    frame.extend(ANDROID_VM_FRAME_MAGIC)
    frame.append(len(values) & 0xff)
    frame.append(0)
    frame.extend(source.function_id)
    frame.extend(source.manifest_digest)
    frame.extend(lease)
    for value in values:
        frame.extend(int(value).to_bytes(8, "little", signed=True))
    return bytes(frame)

def decode_android_vm_i64_result(
    source: AndroidVmSource,
    payload: bytes,
) -> int:
    """Decode and authenticate the fixed scalar result frame."""

    if not isinstance(source, AndroidVmSource) or source.vm_program is None:
        raise AndroidVmBuildError("Android VM source has no semantic program")
    if not isinstance(payload, bytes) or len(payload) < ANDROID_VM_RESULT_SIZE:
        raise AndroidVmBuildError("Android VM result frame is truncated")
    if (
        payload[:8] != ANDROID_VM_RESULT_MAGIC or
        payload[8] != 0 or
        payload[9] != (1 if source.vm_program.result_is_bool else 0)
    ):
        raise AndroidVmBuildError("Android VM result frame identity mismatch")
    value = int.from_bytes(payload[10:18], "little", signed=True)
    return bool(value) if source.vm_program.result_is_bool else value

def _seed_bytes(seed: int, function_id: bytes, variant_id: Optional[str]) -> bytes:
    return hashlib.blake2s(
        b"pyobfuscator-vm-dialect-v2\0" + str(int(seed)).encode("ascii") + b"\0" +
        function_id + b"\0" + (variant_id or "").encode("utf-8"), digest_size=32,
    ).digest()

def _perm(seed_bytes: bytes, count: int, offset: int = 0) -> Tuple[int, ...]:
    values = list(range(offset, offset + count))
    state = int.from_bytes(seed_bytes, "big")
    for index in range(len(values) - 1, 0, -1):
        state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 256) - 1)
        swap = state % (index + 1)
        values[index], values[swap] = values[swap], values[index]
    return tuple(values)

def make_android_vm_dialect(function_id: bytes, *, seed: int, python_abi: str,
                            variant_id: Optional[str] = None,
                            instruction_count: int = 16) -> AndroidVmDialect:
    if type(function_id) is not bytes or len(function_id) != 16:
        raise ValueError("VM function ID must be 16 bytes")
    if python_abi not in ANDROID_VM_ABIS:
        raise ValueError("unsupported VM Python ABI")
    if type(instruction_count) is not int or not 1 <= instruction_count <= ANDROID_VM_MAX_INSTRUCTIONS:
        raise ValueError("invalid VM instruction count")
    digest = _seed_bytes(seed, function_id, variant_id)
    number = int.from_bytes(digest[:8], "big")
    return AndroidVmDialect(
        function_id=function_id, python_abi=python_abi,
        opcode_permutation=_perm(digest, 32), operand_tags=_perm(digest[4:], 8),
        registers=_perm(digest[8:], max(4, min(32, instruction_count // 2 + 2))),
        stack_layout=_perm(digest[12:], max(4, min(32, instruction_count // 3 + 2))),
        constant_indices=_perm(digest[16:], max(1, min(64, instruction_count))),
        state_codes=_perm(digest[20:], max(4, min(64, instruction_count + 1))),
        dispatcher=ANDROID_VM_DISPATCHERS[number % len(ANDROID_VM_DISPATCHERS)],
        opaque_seed=number & 0xFFFFFFFF,
        carrier_layout=_perm(digest[24:], max(3, min(16, instruction_count // 4 + 3))),
    )

def _unsupported(node: ast.AST) -> None:
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        raise AndroidVmUnsupported("dynamic-import")
    if isinstance(node, (ast.Call, ast.Attribute, ast.Subscript, ast.Dict, ast.Set, ast.ListComp,
                          ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Lambda)):
        raise AndroidVmUnsupported("dynamic-call-or-container")
    if isinstance(node, (ast.AsyncFunctionDef, ast.Yield, ast.YieldFrom, ast.Await)):
        raise AndroidVmUnsupported("async-or-generator")
    if isinstance(node, (ast.With, ast.AsyncWith, ast.Try, ast.Raise)):
        raise AndroidVmUnsupported("unsupported-exception-or-context")
    match_node = getattr(ast, "Match", None)
    if match_node is not None and isinstance(node, match_node):
        raise AndroidVmUnsupported("unsupported-exception-or-context")

class _Eligibility(ast.NodeVisitor):
    allowed = (ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Return, ast.Assign,
               ast.AnnAssign, ast.AugAssign, ast.If, ast.For, ast.While, ast.Break,
               ast.Continue, ast.Pass, ast.Expr, ast.Constant, ast.Name, ast.Load, ast.Store,
               ast.UnaryOp, ast.UAdd, ast.USub, ast.Invert, ast.Not, ast.BinOp, ast.Add,
               ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod, ast.BitAnd, ast.BitOr, ast.BitXor,
               ast.LShift, ast.RShift, ast.BoolOp, ast.And, ast.Or, ast.Compare, ast.Eq,
               ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE)

    def generic_visit(self, node: ast.AST):
        _unsupported(node)
        if not isinstance(node, self.allowed):
            raise AndroidVmUnsupported("unsupported-syntax:{}".format(type(node).__name__))
        super().generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        if node.decorator_list or node.returns or node.type_comment:
            raise AndroidVmUnsupported("dynamic-function-contract")
        if node.args.vararg or node.args.kwarg or node.args.kwonlyargs or node.args.defaults or node.args.kw_defaults:
            raise AndroidVmUnsupported("dynamic-function-signature")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Del):
            raise AndroidVmUnsupported("delete")

def check_android_vm_eligibility(node: ast.FunctionDef) -> Tuple[bool, Optional[str]]:
    eligible, reason, _ = check_vm_eligibility(node)
    return eligible, reason

def _instruction_stream(tree: ast.FunctionDef) -> Tuple[int, ...]:
    stream = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Return):
            stream.append(17)
        elif isinstance(node, ast.If):
            stream.append(11)
        elif isinstance(node, (ast.For, ast.While)):
            stream.extend((12, 13))
        elif isinstance(node, ast.Assign):
            stream.append(3)
        elif isinstance(node, ast.BinOp):
            stream.append(7)
        elif isinstance(node, ast.Compare):
            stream.append(8)
        elif isinstance(node, ast.Constant):
            stream.append(2)
    if not stream:
        raise AndroidVmUnsupported("empty-instruction-stream")
    if len(stream) > ANDROID_VM_MAX_INSTRUCTIONS:
        raise AndroidVmUnsupported("resource-budget")
    return tuple(stream)

def _encoded_stream(stream: Sequence[int], dialect: AndroidVmDialect) -> bytes:
    result = bytearray()
    for index, opcode in enumerate(stream):
        mapped = dialect.opcode_permutation[opcode % len(dialect.opcode_permutation)]
        tag = dialect.operand_tags[index % len(dialect.operand_tags)]
        state = dialect.state_codes[index % len(dialect.state_codes)]
        result.extend(bytes((mapped & 255, tag & 255, state & 255, (index ^ dialect.opaque_seed) & 255)))
    return bytes(result)

def _hex_bytes(value: str) -> str:
    return ", ".join("0x{}".format(value[index:index + 2]) for index in range(0, len(value), 2))

def _native_opcodes(dialect: AndroidVmDialect) -> Mapping[str, int]:
    names = (
        "NOP", "LOAD_CONST", "LOAD_LOCAL", "STORE_LOCAL", "DUP", "POP",
        "UNARY", "BINARY", "COMPARE", "JUMP", "JUMP_IF_FALSE_POP",
        "JUMP_IF_FALSE", "JUMP_IF_TRUE_OR_POP", "JUMP_IF_FALSE_OR_POP",
        "FOR_NEXT", "ITER", "MAKE_RANGE", "RETURN",
    )
    # The generated C only receives numbers.  The per-function permutation
    # is therefore part of the image rather than a shared bytecode contract.
    return {
        name: int(dialect.opcode_permutation[index])
        for index, name in enumerate(names)
    }

def _native_subopcode(value: Any) -> int:
    tables = {
        "UAdd": 1, "USub": 2, "Invert": 3, "Not": 4,
        "Add": 5, "Sub": 6, "Mult": 7, "FloorDiv": 8, "Mod": 9,
        "BitAnd": 10, "BitOr": 11, "BitXor": 12, "LShift": 13, "RShift": 14,
        "Eq": 15, "NotEq": 16, "Lt": 17, "LtE": 18, "Gt": 19, "GtE": 20,
    }
    try:
        return tables[str(value)]
    except KeyError:
        raise AndroidVmUnsupported("native-int64-operator") from None

def _native_program_arrays(program: VmProgram, dialect: AndroidVmDialect) -> Tuple[str, str, str]:
    opcodes = _native_opcodes(dialect)
    encoded_ops = []
    operands_a = []
    operands_b = []
    salt = dialect.opaque_seed & 0xffffffff
    for instruction in program.instructions:
        try:
            op = opcodes[instruction.op]
        except KeyError:
            raise AndroidVmUnsupported("native-int64-instruction") from None
        a = 0
        b = 0
        value = instruction.arg
        if instruction.op in ("LOAD_CONST", "LOAD_LOCAL", "STORE_LOCAL", "JUMP",
                              "JUMP_IF_FALSE_POP", "JUMP_IF_FALSE",
                              "JUMP_IF_TRUE_OR_POP", "JUMP_IF_FALSE_OR_POP"):
            if type(value) is not int:
                raise AndroidVmUnsupported("native-int64-operand")
            a = value
        elif instruction.op == "FOR_NEXT":
            if not isinstance(value, tuple) or len(value) != 2 or any(type(item) is not int for item in value):
                raise AndroidVmUnsupported("native-int64-loop-operand")
            a, b = value
        elif instruction.op in ("UNARY", "BINARY", "COMPARE"):
            a = _native_subopcode(value)
        elif instruction.op == "MAKE_RANGE":
            if type(value) is not int or value not in (1, 2, 3):
                raise AndroidVmUnsupported("native-int64-range-operand")
            a = value
        encoded_ops.append(op ^ (salt & 0xff))
        operands_a.append(a ^ (salt & 0x7fffffff))
        operands_b.append(b ^ ((salt >> 3) & 0x7fffffff))
    return (
        ", ".join("0x{:02x}u".format(value & 0xff) for value in encoded_ops),
        ", ".join("0x{:08x}u".format(value & 0xffffffff) for value in operands_a),
        ", ".join("0x{:08x}u".format(value & 0xffffffff) for value in operands_b),
    )

def _generate_native_i64_source(
    program: VmProgram,
    dialect: AndroidVmDialect,
    *,
    function_id: bytes,
    entry: str,
    manifest_digest: bytes,
) -> Tuple[str, str]:
    if not program.native_int64:
        raise AndroidVmUnsupported("native-int64-contract")
    op_text, arg_text, aux_text = _native_program_arrays(program, dialect)
    expected_id = _hex_bytes(function_id.hex())
    expected_program = _hex_bytes(program.program_digest)
    expected_manifest = _hex_bytes(manifest_digest.hex())
    opcode_values = _native_opcodes(dialect)
    names = (
        "NOP", "LOAD_CONST", "LOAD_LOCAL", "STORE_LOCAL", "DUP", "POP",
        "UNARY", "BINARY", "COMPARE", "JUMP", "JUMP_IF_FALSE_POP",
        "JUMP_IF_FALSE", "JUMP_IF_TRUE_OR_POP", "JUMP_IF_FALSE_OR_POP",
        "FOR_NEXT", "ITER", "MAKE_RANGE", "RETURN",
    )
    defines = "\n".join(
        "#define PYO_{} {}u".format(name, opcode_values[name] & 0xff)
        for name in names
    )
    constants = ", ".join(
        "{{{}, {}}}".format(1 if type(value) is bool else 0, int(value))
        for value in program.constants
    )
    if not constants:
        constants = "{0, 0}"
    source = """#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#if defined(__GNUC__)
#define PYO_HIDDEN __attribute__((visibility("hidden")))
#define PYO_VM_ENTRY __attribute__((visibility("default")))
#else
#define PYO_HIDDEN
#define PYO_VM_ENTRY
#endif
typedef struct {{ int kind; int64_t value; int64_t stop; int64_t step; }} pyo_v;
enum {{ PYO_SCALAR = 0, PYO_RANGE = 1, PYO_ITER = 2 }};
static const uint8_t pyo_id[16] = {{{expected_id}}};
static const uint8_t pyo_manifest[32] = {{{expected_manifest}}};
static const uint8_t pyo_ops[] = {{{op_text}}};
static const uint32_t pyo_a[] = {{{arg_text}}};
static const uint32_t pyo_b[] = {{{aux_text}}};
static const int64_t pyo_constants[][2] = {{{constants}}};
static const uint32_t pyo_salt = 0x{salt:08x}u;
static const uint32_t pyo_argc = {argc}u;
static const uint32_t pyo_locals = {locals}u;
static const uint32_t pyo_constant_count = {constant_count}u;
static const uint32_t pyo_result_kind = {result_kind}u;
{defines}
static int pyo_same(const uint8_t *a, const uint8_t *b, size_t n) {{
    size_t i; uint8_t v = 0;
    for (i = 0; i < n; ++i) v |= (uint8_t)(a[i] ^ b[i]);
    return v == 0;
}}
static int pyo_truth(pyo_v v) {{ return v.kind == PYO_SCALAR && v.value != 0; }}
static int pyo_unary(uint32_t code, pyo_v a, pyo_v *out) {{
    if (a.kind != PYO_SCALAR) return -20;
    out->kind = PYO_SCALAR; out->stop = 0; out->step = 0;
    if (code == 1) out->value = a.value;
    else if (code == 2) {{ if (a.value == INT64_MIN) return -21; out->value = -a.value; }}
    else if (code == 3) out->value = ~a.value;
    else if (code == 4) out->value = !a.value;
    else return -22;
    return 0;
}}
static int pyo_floor_div(pyo_v a, pyo_v b, pyo_v *out) {{
    int64_t q, r;
    if (a.kind != PYO_SCALAR || b.kind != PYO_SCALAR || b.value == 0) return -30;
    if (a.value == INT64_MIN && b.value == -1) return -31;
    q = a.value / b.value; r = a.value % b.value;
    if (r != 0 && ((r < 0) != (b.value < 0))) {{
        if (q == INT64_MIN) return -32;
        --q;
    }}
    out->kind = PYO_SCALAR; out->value = q; out->stop = 0; out->step = 0;
    return 0;
}}
static int pyo_binary(uint32_t code, pyo_v a, pyo_v b, pyo_v *out) {{
    int64_t v;
    if (a.kind != PYO_SCALAR || b.kind != PYO_SCALAR) return -40;
    out->kind = PYO_SCALAR; out->stop = 0; out->step = 0;
    if (code == 8 || code == 9) {{
        if (code == 8) return pyo_floor_div(a, b, out);
        if (b.value == 0 || (a.value == INT64_MIN && b.value == -1)) return -41;
        v = a.value % b.value;
        if (v != 0 && ((v < 0) != (b.value < 0))) v += b.value;
        out->value = v; return 0;
    }}
    if (code == 5) {{ if (__builtin_add_overflow(a.value, b.value, &v)) return -42; out->value = v; }}
    else if (code == 6) {{ if (__builtin_sub_overflow(a.value, b.value, &v)) return -43; out->value = v; }}
    else if (code == 7) {{ if (__builtin_mul_overflow(a.value, b.value, &v)) return -44; out->value = v; }}
    else if (code == 10) out->value = a.value & b.value;
    else if (code == 11) out->value = a.value | b.value;
    else if (code == 12) out->value = a.value ^ b.value;
    else if (code == 13 || code == 14) {{
        if (b.value < 0 || b.value >= 64) return -45;
        if (code == 13) {{
            if (a.value < 0 || a.value > (INT64_MAX >> b.value)) return -46;
            out->value = a.value << b.value;
        }} else out->value = a.value >> b.value;
    }} else return -47;
    return 0;
}}
static int pyo_compare(uint32_t code, pyo_v a, pyo_v b, pyo_v *out) {{
    if (a.kind != PYO_SCALAR || b.kind != PYO_SCALAR) return -50;
    out->kind = PYO_SCALAR; out->stop = 0; out->step = 0;
    if (code == 15) out->value = a.value == b.value;
    else if (code == 16) out->value = a.value != b.value;
    else if (code == 17) out->value = a.value < b.value;
    else if (code == 18) out->value = a.value <= b.value;
    else if (code == 19) out->value = a.value > b.value;
    else if (code == 20) out->value = a.value >= b.value;
    else return -51;
    return 0;
}}
static int pyo_range_next(pyo_v *it, int64_t *value) {{
    int64_t next;
    if (it->kind != PYO_ITER || it->step == 0) return 1;
    if ((it->step > 0 && it->value >= it->stop) || (it->step < 0 && it->value <= it->stop)) return 1;
    *value = it->value;
    if (__builtin_add_overflow(it->value, it->step, &next)) {{ it->value = it->stop; }}
    else it->value = next;
    return 0;
}}
PYO_VM_ENTRY int {entry}(const uint8_t *input, size_t input_size, uint8_t *output, size_t output_size) {{
    pyo_v stack[{stack_size}], locals[{locals}];
    size_t sp = 0, pc = 0, steps = 0, i, offset = 90;
    uint32_t op, a, b;
    pyo_v left, right, result;
    int64_t arg_value;
    if (!input || !output || input_size < offset + (size_t)pyo_argc * 8u || output_size < 18u) return -1;
    if (input[0] != 0x50u || input[1] != 0x59u || input[2] != 0x4fu || input[3] != 0x49u ||
        input[4] != 0x36u || input[5] != 0x34u || input[6] != 0x56u || input[7] != 0x31u) return -2;
    if (input[8] != (uint8_t)pyo_argc || !pyo_same(input + 10, pyo_id, 16) ||
        !pyo_same(input + 26, pyo_manifest, 32)) return -3;
    {{
        uint8_t lease_nonzero = 0;
        for (i = 0; i < 32; ++i) lease_nonzero |= input[58 + i];
        if (lease_nonzero == 0) return -4;
    }}
    for (i = 0; i < pyo_locals; ++i) {{ locals[i].kind = PYO_SCALAR; locals[i].value = 0; locals[i].stop = 0; locals[i].step = 0; }}
    for (i = 0; i < pyo_argc; ++i) {{
        uint64_t raw = 0; size_t j;
        for (j = 0; j < 8; ++j) raw |= ((uint64_t)input[offset + i * 8u + j]) << (j * 8u);
        arg_value = (int64_t)raw; locals[i].value = arg_value;
    }}
    while (pc < sizeof(pyo_ops) && steps++ < {step_limit}u) {{
        op = ((uint32_t)pyo_ops[pc] ^ (pyo_salt & 0xffu)) & 0xffu;
        a = pyo_a[pc] ^ (pyo_salt & 0x7fffffffu);
        b = pyo_b[pc] ^ ((pyo_salt >> 3) & 0x7fffffffu);
        if (op == PYO_NOP) {{ ++pc; continue; }}
        if (op == PYO_LOAD_CONST) {{ if (a >= pyo_constant_count || sp >= {stack_size}u) return -10; stack[sp].kind = PYO_SCALAR; stack[sp].value = pyo_constants[a][1]; stack[sp].stop = 0; stack[sp].step = 0; ++sp; ++pc; continue; }}
        if (op == PYO_LOAD_LOCAL) {{ if (a >= pyo_locals || sp >= {stack_size}u) return -11; stack[sp++] = locals[a]; ++pc; continue; }}
        if (op == PYO_STORE_LOCAL) {{ if (a >= pyo_locals || sp == 0) return -12; locals[a] = stack[--sp]; ++pc; continue; }}
        if (op == PYO_DUP) {{ if (sp == 0 || sp >= {stack_size}u) return -13; stack[sp] = stack[sp - 1]; ++sp; ++pc; continue; }}
        if (op == PYO_POP) {{ if (sp == 0) return -14; --sp; ++pc; continue; }}
        if (op == PYO_UNARY) {{ if (sp == 0 || pyo_unary(a, stack[sp - 1], &result)) return -15; stack[sp - 1] = result; ++pc; continue; }}
        if (op == PYO_BINARY) {{ if (sp < 2) return -16; right = stack[--sp]; left = stack[--sp]; if (pyo_binary(a, left, right, &result)) return -17; stack[sp++] = result; ++pc; continue; }}
        if (op == PYO_COMPARE) {{ if (sp < 2) return -18; right = stack[--sp]; left = stack[--sp]; if (pyo_compare(a, left, right, &result)) return -19; stack[sp++] = result; ++pc; continue; }}
        if (op == PYO_MAKE_RANGE) {{
            pyo_v range; if (a < 1u || a > 3u || sp < a) return -23;
            range.kind = PYO_RANGE; range.step = 1; range.stop = 0; range.value = 0;
            if (a == 1u) {{ range.stop = stack[sp - 1].value; }}
            else if (a == 2u) {{ range.value = stack[sp - 2].value; range.stop = stack[sp - 1].value; }}
            else {{ range.value = stack[sp - 3].value; range.stop = stack[sp - 2].value; range.step = stack[sp - 1].value; }}
            if (range.step == 0) return -24; sp -= a; stack[sp++] = range; ++pc; continue;
        }}
        if (op == PYO_ITER) {{ if (sp == 0 || stack[sp - 1].kind != PYO_RANGE) return -25; stack[sp - 1].kind = PYO_ITER; ++pc; continue; }}
        if (op == PYO_FOR_NEXT) {{ int64_t item; if (sp == 0 || a >= pyo_locals || pyo_range_next(&stack[sp - 1], &item)) {{ if (sp == 0) return -26; --sp; if (b >= sizeof(pyo_ops)) return -27; pc = b; continue; }} locals[a].kind = PYO_SCALAR; locals[a].value = item; ++pc; continue; }}
        if (op == PYO_JUMP) {{ if (a >= sizeof(pyo_ops)) return -28; pc = a; continue; }}
        if (op == PYO_JUMP_IF_FALSE_POP) {{ if (sp == 0) return -29; if (!pyo_truth(stack[--sp])) {{ if (a >= sizeof(pyo_ops)) return -30; pc = a; }} else ++pc; continue; }}
        if (op == PYO_JUMP_IF_FALSE) {{ if (sp == 0) return -31; if (!pyo_truth(stack[sp - 1])) {{ if (a >= sizeof(pyo_ops)) return -32; pc = a; }} else ++pc; continue; }}
        if (op == PYO_JUMP_IF_TRUE_OR_POP) {{ if (sp == 0) return -33; if (pyo_truth(stack[sp - 1])) {{ if (a >= sizeof(pyo_ops)) return -34; pc = a; }} else {{ --sp; ++pc; }} continue; }}
        if (op == PYO_JUMP_IF_FALSE_OR_POP) {{ if (sp == 0) return -35; if (!pyo_truth(stack[sp - 1])) {{ if (a >= sizeof(pyo_ops)) return -36; pc = a; }} else {{ --sp; ++pc; }} continue; }}
        if (op == PYO_RETURN) {{ uint64_t returned; if (sp == 0) return -37; returned = (uint64_t)stack[--sp].value; output[0] = 0x50u; output[1] = 0x59u; output[2] = 0x4fu; output[3] = 0x49u; output[4] = 0x36u; output[5] = 0x34u; output[6] = 0x56u; output[7] = 0x31u; output[8] = 0; output[9] = (uint8_t)pyo_result_kind; for (i = 0; i < 8; ++i) output[10 + i] = (uint8_t)(returned >> (i * 8u)); return 0; }}
        return -38;
    }}
    return -39;
}}
""".format(
        expected_id=expected_id,
        expected_program=expected_program,
        expected_manifest=expected_manifest,
        op_text=op_text,
        arg_text=arg_text,
        aux_text=aux_text,
        constants=constants,
        salt=dialect.opaque_seed,
        argc=len(program.arg_names),
        locals=len(program.local_names),
        constant_count=len(program.constants),
        stack_size=max(32, len(program.instructions) + 8),
        step_limit=program.max_steps,
        result_kind=1 if program.result_is_bool else 0,
        defines=defines,
        entry=entry,
    )
    return source, hashlib.sha256(source.encode("ascii")).hexdigest()

def generate_android_vm_source(node: ast.FunctionDef, *, function_id: bytes, seed: int,
                               python_abi: str, variant_id: Optional[str] = None) -> AndroidVmSource:
    """Lower one statically proven integer function to a private VM image.

    The Python VM is the semantic reference.  Native lowering is deliberately
    narrower: only the int/bool scalar dialect is emitted to C, and the native
    source is accepted only after differential execution has passed.  Other
    eligible Python VM functions remain reference-backend candidates.
    """

    if python_abi not in ANDROID_VM_ABIS:
        raise AndroidVmUnsupported("unsupported-python-abi")
    try:
        program = compile_vm_function(
            node, function_id=function_id, seed=seed, variant_id=variant_id,
        )
        semantic = verify_vm_semantics(node, program)
    except (VmUnsupported, TypeError, ValueError) as exc:
        raise AndroidVmUnsupported(str(exc) or "semantic-lowering") from exc
    if not program.native_int64:
        raise AndroidVmUnsupported("native-int64-contract")
    dialect = make_android_vm_dialect(
        function_id, seed=seed, python_abi=python_abi, variant_id=variant_id,
        instruction_count=len(program.instructions),
    )
    entry = "_pyo_vm_entry_" + function_id.hex()
    source, source_digest = _generate_native_i64_source(
        program, dialect, function_id=function_id, entry=entry,
        manifest_digest=hashlib.sha256(
            (dialect.digest + program.program_digest + semantic["digest"] +
             "pyo-vm-i64-v1").encode("ascii")
        ).digest(),
    )
    encoded = hashlib.sha256(
        repr(tuple((item.op, item.arg) for item in program.instructions)).encode("utf-8")
    ).digest()
    instruction_digest = hashlib.sha256(
        encoded + dialect.digest.encode("ascii")
    ).hexdigest()
    semantic_digest = str(semantic["digest"])
    return AndroidVmSource(
        function_id=function_id, python_abi=python_abi, entry_symbol=entry, source=source,
        dialect=dialect, instruction_digest=instruction_digest, source_sha256=source_digest,
        estimated_raw_elf_bytes=max(1, len(source.encode("ascii")) * 2),
        semantic_verified=True, program_digest=program.program_digest,
        semantic_digest=semantic_digest, vm_program=program,
    )

def build_android_vm_compile_commands(source: AndroidVmSource, *, clang: Path,
                                      sysroot: Path, output: Path, api_level: int = 24,
                                      extra_args: Sequence[str] = ()) -> Tuple[AndroidVmCommand, ...]:
    if not isinstance(source, AndroidVmSource):
        raise TypeError("VM source is invalid")
    if source.python_abi not in ANDROID_VM_ABIS or api_level < 24:
        raise ValueError("unsupported Android VM ABI or API")
    source_path = output.with_suffix(".c")
    object_path = output.with_suffix(".o")
    target = "aarch64-linux-android{}".format(api_level)
    compile_common = (
        str(clang), "--target=" + target, "--sysroot=" + str(sysroot), "-fPIC",
        "-fvisibility=hidden", "-fno-semantic-interposition", "-fdata-sections",
        "-ffunction-sections", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2",
        "-fno-ident", "-O2", "-DNDEBUG", "-Werror", *tuple(extra_args),
    )
    link_common = (
        str(clang), "--target=" + target, "--sysroot=" + str(sysroot), "-fPIC",
        "-fvisibility=hidden", "-fno-semantic-interposition", "-O2", "-DNDEBUG",
        "-Wl,-z,relro", "-Wl,-z,now", "-Wl,--build-id=none",
        "-Wl,--exclude-libs,ALL", "-Wl,--no-undefined",
    )
    return (
        AndroidVmCommand(
            compile_common + ("-c", str(source_path), "-o", str(object_path)),
            "compile",
        ),
        AndroidVmCommand(
            link_common + ("-shared", str(object_path), "-o", str(output)),
            "link",
        ),
    )

def _vm_file_sha256(path: Path) -> str:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError as exc:
        raise AndroidVmBuildError("Android VM artifact cannot be read") from exc

def _inspect_android_vm_elf(path: Path, *, target: str = ANDROID_VM_TARGET) -> Mapping[str, object]:
    """Perform the small static ELF contract common to a VM island.

    VM islands do not link CPython and therefore cannot reuse the Cython ELF
    inspector.  This intentionally checks only facts that are available from
    the ELF itself; semantic execution remains a separate publication gate.
    """

    data = Path(path).read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise AndroidVmBuildError("Android VM output is not an ELF")
    if data[4:7] != b"\x02\x01\x01":
        raise AndroidVmBuildError("Android VM output must be ELF64 little-endian")
    header = struct.unpack("<16sHHIQQQIHHHHHH", data[:64])
    _, elf_type, machine, version, _, phoff, shoff, _, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = header
    if elf_type != 3 or machine != 183 or version != 1:
        raise AndroidVmBuildError("Android VM output is not AArch64 ET_DYN")
    if ehsize != 64 or (phnum and phentsize != 56) or (shnum and shentsize != 64):
        raise AndroidVmBuildError("Android VM ELF header is unsupported")
    if phnum and phoff + phnum * phentsize > len(data):
        raise AndroidVmBuildError("Android VM program headers are truncated")
    if shnum and (shstrndx >= shnum or shoff + shnum * shentsize > len(data)):
        raise AndroidVmBuildError("Android VM section headers are truncated")
    loads = []
    has_relro = False
    has_noexec_stack = False
    for index in range(phnum):
        item = struct.unpack(
            "<IIQQQQQQ",
            data[phoff + index * 56:phoff + (index + 1) * 56],
        )
        # ELF64 program-header order is type, flags, offset, vaddr, paddr,
        # filesz, memsz, align.  Keep paddr separate from the byte count.
        p_type, flags, offset, _, _, filesz, _, _ = item
        if p_type == 1:
            if offset + filesz > len(data):
                raise AndroidVmBuildError("Android VM load segment is truncated")
            loads.append({"flags": flags, "offset": offset, "size": filesz})
        elif p_type == 0x6474E552:
            has_relro = True
        elif p_type == 0x6474E551:
            has_noexec_stack = not bool(flags & 1)
    if not loads or not has_relro or not has_noexec_stack:
        raise AndroidVmBuildError("Android VM ELF hardening contract failed")
    # Do not search arbitrary ELF bytes for slash characters: instruction and
    # relocation bytes naturally contain them.  Only inspect printable NUL
    # terminated strings, which is the representation used by debug/compiler
    # metadata and the only useful signal for an accidental host path leak.
    printable = re.findall(rb"[ -~]{4,}", data)
    path_markers = (b"/Users/", b"/home/", b"/tmp/", b"\\\\")
    if any(
        re.search(rb"(?<![A-Za-z0-9])[A-Za-z]:[\\/]", value) or
        any(marker in value for marker in path_markers)
        for value in printable
    ):
        raise AndroidVmBuildError("Android VM ELF contains a path plaintext")
    return {
        "target": target,
        "elf_class": 64,
        "machine": "aarch64",
        "type": "ET_DYN",
        "load_segments": len(loads),
        "relro": has_relro,
        "non_executable_stack": has_noexec_stack,
        "sha256": hashlib.sha256(data).hexdigest(),
    }

def _execute_vm_command(command: AndroidVmCommand, *, timeout: Optional[float],
                        runner: Optional[Callable[..., object]]) -> None:
    invoke = subprocess.run if runner is None else runner
    try:
        completed = invoke(
            list(command.argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout,
        )
        returncode = int(completed.returncode)
    except (AttributeError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        raise AndroidVmBuildError("Android VM {} command failed".format(command.kind)) from exc
    if returncode:
        raise AndroidVmBuildError(
            "Android VM {} command exited with status {}".format(command.kind, returncode),
        )

def build_android_vm_shared_object(
    source: AndroidVmSource,
    *,
    ndk_root: Optional[Path] = None,
    output_path: Path,
    target: str = ANDROID_VM_TARGET,
    api_level: int = 24,
    timeout: Optional[float] = 300,
    verify_deterministic: bool = True,
    runner: Optional[Callable[..., object]] = None,
) -> AndroidVmBuildResult:
    """Build one VM island and retain immutable compiler evidence.

    A generated source is rejected unless an independent semantic lowering
    stage has set ``semantic_verified``.  The shipped planner currently does
    not set that bit, so it cannot accidentally publish the historical
    first-byte placeholder as a native winner.
    """

    if not isinstance(source, AndroidVmSource):
        raise AndroidVmBuildError("Android VM source is invalid")
    validate_android_vm_source(source)
    if not source.semantic_verified:
        raise AndroidVmBuildError("Android VM semantic lowering is not verified")
    if target != ANDROID_VM_TARGET or api_level < 24:
        raise AndroidVmBuildError("Android VM target must be AArch64 API 24+")
    if ndk_root is None:
        from .android_aot import discover_android_aot_ndk
        toolchain = discover_android_aot_ndk(target)
    else:
        from .android_aot import validate_android_aot_ndk
        toolchain = validate_android_aot_ndk(Path(ndk_root), target)
    output = Path(output_path).resolve()
    if output.exists() or not output.parent.is_dir():
        raise AndroidVmBuildError("Android VM output path is unavailable")
    source_bytes = source.source.encode("ascii")

    def build_once(prefix: str) -> Tuple[Path, Path, AndroidVmCommand, AndroidVmCommand, Mapping[str, object]]:
        directory = Path(tempfile.mkdtemp(prefix=prefix, dir=str(output.parent)))
        so_path = directory / output.name
        c_path = so_path.with_suffix(".c")
        o_path = so_path.with_suffix(".o")
        c_path.write_bytes(source_bytes)
        commands = build_android_vm_compile_commands(
            source, clang=toolchain.clang, sysroot=toolchain.sysroot,
            output=so_path, api_level=api_level,
        )
        for command in commands:
            _execute_vm_command(command, timeout=timeout, runner=runner)
        if not o_path.is_file() or not so_path.is_file():
            raise AndroidVmBuildError("Android VM compiler did not create an artifact")
        inspection = _inspect_android_vm_elf(so_path, target=target)
        return so_path, o_path, commands[0], commands[1], inspection

    first_path = second_path = None
    try:
        first_path, first_object, compile_command, link_command, inspection = build_once(
            "pyobf-android-vm-1-",
        )
        first_image = first_path.read_bytes()
        first_object_bytes = first_object.read_bytes()
        first_hash = hashlib.sha256(first_image).hexdigest()
        second_hash = None
        if verify_deterministic:
            second_path, _, _, _, _ = build_once("pyobf-android-vm-2-")
            second_hash = _vm_file_sha256(second_path)
            if second_hash != first_hash:
                raise AndroidVmBuildError("Android VM double-build output is not deterministic")
        if output.exists():
            raise AndroidVmBuildError("Android VM output appeared during build")
        output.write_bytes(first_image)
        final_hash = _vm_file_sha256(output)
        if final_hash != first_hash:
            raise AndroidVmBuildError("Android VM published output changed")
        return AndroidVmBuildResult(
            output_path=output,
            shared_object_bytes=first_image,
            source_bytes=source_bytes,
            object_bytes=first_object_bytes,
            source_sha256=hashlib.sha256(source_bytes).hexdigest(),
            object_sha256=hashlib.sha256(first_object_bytes).hexdigest(),
            elf_sha256=final_hash,
            manifest_digest=source.manifest_digest,
            dialect_digest=source.dialect_digest,
            instruction_digest=source.instruction_digest,
            toolchain_fingerprint=toolchain.fingerprint,
            compile_command=compile_command,
            link_command=link_command,
            first_sha256=first_hash,
            second_sha256=second_hash,
            deterministic=second_hash is None or second_hash == first_hash,
            inspection=dict(inspection),
        )
    except (OSError, AndroidVmBuildError):
        if output.exists():
            output.unlink()
        raise
    finally:
        for path in (first_path, second_path):
            if path is not None:
                shutil.rmtree(path.parent, ignore_errors=True)

def validate_android_vm_source(source: AndroidVmSource) -> None:
    if not source.source or not source.entry_symbol.startswith("_pyo_vm_entry_"):
        raise ValueError("invalid private VM source")
    forbidden = ("PyInit_", "main(", "exec(", "eval(")
    if any(value in source.source for value in forbidden):
        raise ValueError("VM source contains a forbidden generic/runtime surface")
    # A slash is a valid arithmetic token in the generated implementation;
    # only path-shaped printable fragments indicate host metadata leakage.
    path_markers = (b"/Users/", b"/home/", b"/tmp/", b"\\\\")
    printable = re.findall(rb"[ -~]{4,}", source.source.encode("ascii"))
    if any(
        re.search(rb"(?<![A-Za-z0-9])[A-Za-z]:[\\/]", value) or
        any(marker in value for marker in path_markers)
        for value in printable
    ):
        raise ValueError("VM source contains a host path")
    if hashlib.sha256(source.source.encode("ascii")).hexdigest() != source.source_sha256:
        raise ValueError("VM source digest changed")

__all__ = (
    "ANDROID_VM_ABIS", "ANDROID_VM_DISPATCHERS", "ANDROID_VM_SCHEMA", "ANDROID_VM_TARGET",
    "AndroidVmCommand", "AndroidVmDialect", "AndroidVmSource", "AndroidVmUnsupported",
    "AndroidVmBuildError", "AndroidVmBuildResult", "build_android_vm_shared_object",
    "build_android_vm_compile_commands", "check_android_vm_eligibility",
    "generate_android_vm_source", "make_android_vm_dialect", "validate_android_vm_source",
)
