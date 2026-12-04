"""Function-private Python VM used by the maximum protection pipeline.

The VM is deliberately a compiler for a small, statically closed Python
subset.  It is not a public bytecode format: a program is bound to one
function digest and one dialect, and the interpreter rejects malformed or
foreign programs before execution.  Python's own operators are used for the
value operations so bigint, negative floor-division/modulo, bytes and string
semantics are preserved in the reference backend.
"""

from __future__ import annotations

import ast
import hashlib
import itertools
import operator
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .native_records import canonical_digest

VM_SCHEMA = "pyobfuscator-python-vm-v2"
VM_MAX_INSTRUCTIONS = 8192
VM_MAX_LOCALS = 512
VM_MAX_CONSTANTS = 1024
VM_MAX_STEPS = 2_000_000
_UNBOUND = object()

class VmUnsupported(ValueError):
    """The source is outside the closed VM subset."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason

class VmExecutionError(RuntimeError):
    """The authenticated VM program is malformed or exceeded its budget."""

@dataclass(frozen=True)
class VmInstruction:
    op: str
    arg: Any = None

@dataclass(frozen=True)
class VmDialect:
    function_id: bytes
    opcode_order: Tuple[str, ...]
    operand_salt: int
    state_codes: Tuple[int, ...]
    dispatcher: str
    carrier_layout: Tuple[int, ...]

    def __post_init__(self) -> None:
        if type(self.function_id) is not bytes or len(self.function_id) != 16:
            raise ValueError("VM function ID must be 16 bytes")
        if not self.opcode_order or len(set(self.opcode_order)) != len(self.opcode_order):
            raise ValueError("VM opcode layout is invalid")
        if type(self.operand_salt) is not int:
            raise ValueError("VM operand salt is invalid")
        if not self.state_codes or not self.carrier_layout:
            raise ValueError("VM layout is empty")

    @property
    def digest(self) -> str:
        return canonical_digest(
            VM_SCHEMA + ":dialect", self.function_id, self.opcode_order,
            self.operand_salt, self.state_codes, self.dispatcher,
            self.carrier_layout,
        )

@dataclass(frozen=True)
class VmProgram:
    function_id: bytes
    arg_names: Tuple[str, ...]
    local_names: Tuple[str, ...]
    constants: Tuple[Any, ...]
    instructions: Tuple[VmInstruction, ...]
    dialect: VmDialect
    source_digest: str
    program_digest: str
    max_steps: int
    native_int64: bool = False
    result_is_bool: bool = False

    def __post_init__(self) -> None:
        if self.function_id != self.dialect.function_id:
            raise ValueError("VM program and dialect are not bound")
        if len(self.arg_names) > len(self.local_names):
            raise ValueError("VM argument/local layout is invalid")
        if not self.instructions or len(self.instructions) > VM_MAX_INSTRUCTIONS:
            raise ValueError("VM instruction budget is invalid")
        if len(self.local_names) > VM_MAX_LOCALS:
            raise ValueError("VM local budget is invalid")
        if len(self.constants) > VM_MAX_CONSTANTS:
            raise ValueError("VM constant budget is invalid")
        if type(self.max_steps) is not int or self.max_steps <= 0:
            raise ValueError("VM step budget is invalid")
        if self.program_digest != self.authenticated_digest():
            raise ValueError("VM program digest does not authenticate the program")
        _validate_vm_program(self)

    def authenticated_digest(self) -> str:
        return canonical_digest(
            VM_SCHEMA + ":program", self.function_id, self.arg_names,
            self.local_names, self.constants,
            tuple((item.op, item.arg) for item in self.instructions),
            self.dialect.digest, self.source_digest, self.max_steps,
            self.native_int64, self.result_is_bool,
        )

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {
            "schema": VM_SCHEMA,
            "function_id": self.function_id.hex(),
            "source_digest": self.source_digest,
            "program_digest": self.program_digest,
            "dialect_digest": self.dialect.digest,
            "instruction_count": len(self.instructions),
            "constant_count": len(self.constants),
            "local_count": len(self.local_names),
            "max_steps": self.max_steps,
            "native_int64": self.native_int64,
            "result_is_bool": self.result_is_bool,
        }

    def run(self, *args: Any) -> Any:
        return execute_vm_program(self, args)

_BINARY = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
}
_UNARY = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
    ast.Not: operator.not_,
}
_COMPARE = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: operator.contains,
    ast.NotIn: lambda left, right: not operator.contains(left, right),
}

def _constant_allowed(value: Any) -> bool:
    if value is None or type(value) in (bool, int, float, complex, str, bytes):
        return True
    if isinstance(value, tuple):
        return all(_constant_allowed(item) for item in value)
    return False

def _annotation_is_int64(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Name) and node.id in ("int", "bool")

class _VmValidator(ast.NodeVisitor):
    """Reject dynamic operations before any VM lowering takes place."""

    def __init__(self) -> None:
        self.native_int64 = True
        self.arg_names: List[str] = []
        self.bound_names: set[str] = set()
        self._root: Optional[ast.FunctionDef] = None
        self._range_context = 0

    def fail(self, reason: str) -> None:
        raise VmUnsupported(reason)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if self._root is not None:
            self.fail("nested-function")
        self._root = node
        if node.decorator_list or node.type_comment:
            self.fail("dynamic-function-contract")
        args = node.args
        if args.vararg or args.kwarg or args.kwonlyargs or args.defaults or args.kw_defaults:
            self.fail("dynamic-function-signature")
        if args.posonlyargs:
            all_args = tuple(args.posonlyargs) + tuple(args.args)
        else:
            all_args = tuple(args.args)
        self.arg_names = [item.arg for item in all_args]
        self.bound_names.update(self.arg_names)
        self.bound_names.update(
            item.id for item in ast.walk(node)
            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store)
        )
        for item in all_args:
            if not _annotation_is_int64(item.annotation):
                self.native_int64 = False
        if node.returns is None or not _annotation_is_int64(node.returns):
            self.native_int64 = False
        for item in node.body:
            self.visit(item)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        del node
        self.fail("async-or-generator")

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        del node
        self.fail("class-definition")

    def visit_Lambda(self, node: ast.Lambda) -> None:
        del node
        self.fail("lambda")

    def visit_Import(self, node: ast.Import) -> None:
        del node
        self.fail("dynamic-import")

    visit_ImportFrom = visit_Import

    def visit_Call(self, node: ast.Call) -> None:
        if not (
            isinstance(node.func, ast.Name) and node.func.id == "range" and
            not node.keywords and 1 <= len(node.args) <= 3
        ):
            self.fail("unknown-call")
        if self._range_context == 0:
            self.native_int64 = False
        if len(node.args) == 3 and not (
            isinstance(node.args[2], ast.Constant) and
            type(node.args[2].value) is int and node.args[2].value != 0
        ):
            self.native_int64 = False
        for item in node.args:
            self.visit(item)
            if not isinstance(item, (ast.Constant, ast.Name, ast.BinOp, ast.UnaryOp)):
                self.native_int64 = False

    def visit_For(self, node: ast.For) -> None:
        if not isinstance(node.target, ast.Name):
            self.fail("for-target")
        if isinstance(node.iter, ast.Call):
            self._range_context += 1
            try:
                self.visit(node.iter)
            finally:
                self._range_context -= 1
        else:
            self.visit(node.iter)
        for item in node.body:
            self.visit(item)
        for item in node.orelse:
            self.visit(item)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Del):
            self.fail("delete")
        elif isinstance(node.ctx, ast.Load) and node.id not in self.bound_names:
            self.fail("unknown-global")

    def visit_Constant(self, node: ast.Constant) -> None:
        if not _constant_allowed(node.value):
            self.fail("unsupported-constant")
        if type(node.value) not in (bool, int):
            self.native_int64 = False
        elif type(node.value) is int and not -(1 << 63) <= node.value <= (1 << 63) - 1:
            self.native_int64 = False

    def visit_Attribute(self, node: ast.Attribute) -> None:
        del node
        self.fail("attribute-access")

    def visit_Dict(self, node: ast.Dict) -> None:
        del node
        self.fail("dynamic-container")

    def visit_Set(self, node: ast.Set) -> None:
        del node
        self.fail("dynamic-container")

    def visit_Try(self, node: ast.Try) -> None:
        del node
        self.fail("exception-control-flow")

    def visit_With(self, node: ast.With) -> None:
        del node
        self.fail("context-manager")

    visit_AsyncWith = visit_With

    def visit_Yield(self, node: ast.Yield) -> None:
        del node
        self.fail("generator")

    visit_YieldFrom = visit_Yield

    def visit_Await(self, node: ast.Await) -> None:
        del node
        self.fail("async-or-generator")

    def visit_List(self, node: ast.List) -> None:
        self.native_int64 = False
        self.generic_visit(node)

    def visit_Tuple(self, node: ast.Tuple) -> None:
        self.native_int64 = False
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        self.native_int64 = False
        self.generic_visit(node)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.generic_visit(node)

    def visit_Slice(self, node: ast.Slice) -> None:
        del node
        self.fail("slice")

    def generic_visit(self, node: ast.AST) -> None:
        unsupported = [
            ast.Raise, ast.Delete, ast.NamedExpr, ast.comprehension,
            ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
        ]
        # ``ast.Match`` was added in Python 3.10.  The Android CP39 build
        # must be able to classify ordinary functions without importing an
        # AST node class that does not exist on that interpreter.
        match_node = getattr(ast, "Match", None)
        if match_node is not None:
            unsupported.append(match_node)
        if isinstance(node, tuple(unsupported)):
            self.fail("unsupported-syntax:" + type(node).__name__)
        if isinstance(node, ast.BinOp) and type(node.op) not in _BINARY:
            self.fail("unsupported-binary-op")
        if isinstance(node, ast.BinOp) and type(node.op) in (ast.Div, ast.Pow):
            self.native_int64 = False
        if isinstance(node, ast.UnaryOp) and type(node.op) not in _UNARY:
            self.fail("unsupported-unary-op")
        if isinstance(node, ast.Compare):
            if any(type(item) not in _COMPARE for item in node.ops):
                self.fail("unsupported-comparison")
            if any(type(item) in (ast.In, ast.NotIn) for item in node.ops):
                self.native_int64 = False
        super().generic_visit(node)

def check_vm_eligibility(node: ast.FunctionDef) -> Tuple[bool, Optional[str], bool]:
    if not isinstance(node, ast.FunctionDef):
        return False, "not-function", False
    try:
        validator = _VmValidator()
        validator.visit(node)
    except VmUnsupported as exc:
        return False, exc.reason, False
    return True, None, validator.native_int64

class _Compiler:
    def __init__(self, node: ast.FunctionDef, function_id: bytes) -> None:
        self.node = node
        self.function_id = function_id
        args = tuple(node.args.posonlyargs) + tuple(node.args.args)
        self.arg_names = tuple(item.arg for item in args)
        self.locals: List[str] = list(self.arg_names)
        self.constants: List[Any] = []
        self.constant_keys: Dict[str, int] = {}
        self.code: List[VmInstruction] = []
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, str, Any]] = []
        self.loop_stack: List[Tuple[str, str, bool]] = []
        self.temp_counter = 0

    def local(self, name: str) -> int:
        if name not in self.locals:
            if len(self.locals) >= VM_MAX_LOCALS:
                raise VmUnsupported("local-budget")
            self.locals.append(name)
        return self.locals.index(name)

    def temp(self) -> int:
        name = "\x00" + str(self.temp_counter)
        self.temp_counter += 1
        return self.local(name)

    def add_constant(self, value: Any) -> int:
        key = repr((type(value).__name__, value))
        if key in self.constant_keys:
            return self.constant_keys[key]
        if len(self.constants) >= VM_MAX_CONSTANTS:
            raise VmUnsupported("constant-budget")
        index = len(self.constants)
        self.constants.append(value)
        self.constant_keys[key] = index
        return index

    def emit(self, op: str, arg: Any = None) -> int:
        if len(self.code) >= VM_MAX_INSTRUCTIONS:
            raise VmUnsupported("instruction-budget")
        self.code.append(VmInstruction(op, arg))
        return len(self.code) - 1

    def label(self, name: str) -> None:
        if name in self.labels:
            raise VmUnsupported("duplicate-label")
        self.labels[name] = len(self.code)

    def jump(self, op: str, label: str, extra: Any = None) -> None:
        index = self.emit(op, None)
        self.fixups.append((index, label, extra))

    def finish(self) -> Tuple[VmInstruction, ...]:
        code = list(self.code)
        for index, label, extra in self.fixups:
            if label not in self.labels:
                raise VmUnsupported("unresolved-label")
            target = self.labels[label]
            if extra is None:
                value = target
            else:
                value = (extra, target)
            code[index] = VmInstruction(code[index].op, value)
        return tuple(code)

    def compile(self) -> Tuple[Tuple[VmInstruction, ...], Tuple[str, ...], Tuple[Any, ...]]:
        for statement in self.node.body:
            self.statement(statement)
        if not _block_must_return(self.node.body):
            self.emit("LOAD_CONST", self.add_constant(None))
            self.emit("RETURN")
        return self.finish(), tuple(self.locals), tuple(self.constants)

    def statement(self, node: ast.stmt) -> None:
        if isinstance(node, ast.Pass):
            self.emit("NOP")
        elif isinstance(node, ast.Expr):
            self.expression(node.value)
            self.emit("POP")
        elif isinstance(node, ast.Return):
            if node.value is None:
                self.emit("LOAD_CONST", self.add_constant(None))
            else:
                self.expression(node.value)
            self.emit("RETURN")
        elif isinstance(node, ast.Assign):
            if any(not isinstance(target, ast.Name) for target in node.targets):
                raise VmUnsupported("assignment-target")
            self.expression(node.value)
            for target in node.targets[:-1]:
                self.emit("DUP")
                self.emit("STORE_LOCAL", self.local(target.id))
            self.emit("STORE_LOCAL", self.local(node.targets[-1].id))
        elif isinstance(node, ast.AnnAssign):
            if not isinstance(node.target, ast.Name) or node.value is None:
                raise VmUnsupported("assignment-target")
            self.expression(node.value)
            self.emit("STORE_LOCAL", self.local(node.target.id))
        elif isinstance(node, ast.AugAssign):
            if not isinstance(node.target, ast.Name) or type(node.op) not in _BINARY:
                raise VmUnsupported("augmented-assignment")
            self.emit("LOAD_LOCAL", self.local(node.target.id))
            self.expression(node.value)
            self.emit("BINARY", type(node.op).__name__)
            self.emit("STORE_LOCAL", self.local(node.target.id))
        elif isinstance(node, ast.If):
            other = self.new_label("if_else")
            end = self.new_label("if_end")
            self.expression(node.test)
            self.jump("JUMP_IF_FALSE_POP", other)
            for item in node.body:
                self.statement(item)
            self.jump("JUMP", end)
            self.label(other)
            for item in node.orelse:
                self.statement(item)
            self.label(end)
        elif isinstance(node, ast.While):
            head = self.new_label("while_head")
            other = self.new_label("while_else")
            break_target = self.new_label("while_break")
            self.label(head)
            self.expression(node.test)
            self.jump("JUMP_IF_FALSE_POP", other)
            self.loop_stack.append((break_target, head, False))
            for item in node.body:
                self.statement(item)
            self.loop_stack.pop()
            self.jump("JUMP", head)
            self.label(other)
            for item in node.orelse:
                self.statement(item)
            self.label(break_target)
        elif isinstance(node, ast.For):
            if not isinstance(node.target, ast.Name):
                raise VmUnsupported("for-target")
            head = self.new_label("for_head")
            other = self.new_label("for_else")
            break_target = self.new_label("for_break")
            self.expression(node.iter)
            self.emit("ITER")
            self.label(head)
            self.jump("FOR_NEXT", other, self.local(node.target.id))
            self.loop_stack.append((break_target, head, True))
            for item in node.body:
                self.statement(item)
            self.loop_stack.pop()
            self.jump("JUMP", head)
            self.label(other)
            for item in node.orelse:
                self.statement(item)
            self.label(break_target)
        elif isinstance(node, ast.Break):
            if not self.loop_stack:
                raise VmUnsupported("break-outside-loop")
            target, _, iterator = self.loop_stack[-1]
            if iterator:
                self.emit("POP")
            self.jump("JUMP", target)
        elif isinstance(node, ast.Continue):
            if not self.loop_stack:
                raise VmUnsupported("continue-outside-loop")
            self.jump("JUMP", self.loop_stack[-1][1])
        else:
            raise VmUnsupported("unsupported-statement:" + type(node).__name__)

    def new_label(self, prefix: str) -> str:
        return "\x00" + prefix + "_" + str(len(self.labels) + len(self.fixups))

    def expression(self, node: ast.expr) -> None:
        if isinstance(node, ast.Constant):
            self.emit("LOAD_CONST", self.add_constant(node.value))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            self.emit("LOAD_LOCAL", self.local(node.id))
        elif isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY:
            self.expression(node.operand)
            self.emit("UNARY", type(node.op).__name__)
        elif isinstance(node, ast.BinOp) and type(node.op) in _BINARY:
            self.expression(node.left)
            self.expression(node.right)
            self.emit("BINARY", type(node.op).__name__)
        elif isinstance(node, ast.BoolOp):
            if not node.values:
                raise VmUnsupported("empty-bool-expression")
            end = self.new_label("bool_end")
            short = "JUMP_IF_FALSE_OR_POP" if isinstance(node.op, ast.And) else "JUMP_IF_TRUE_OR_POP"
            for item in node.values[:-1]:
                self.expression(item)
                self.jump(short, end)
            self.expression(node.values[-1])
            self.label(end)
        elif isinstance(node, ast.Compare):
            self.compare(node)
        elif isinstance(node, ast.IfExp):
            other = self.new_label("expr_else")
            end = self.new_label("expr_end")
            self.expression(node.test)
            self.jump("JUMP_IF_FALSE_POP", other)
            self.expression(node.body)
            self.jump("JUMP", end)
            self.label(other)
            self.expression(node.orelse)
            self.label(end)
        elif isinstance(node, (ast.Tuple, ast.List)):
            for item in node.elts:
                self.expression(item)
            self.emit("BUILD_TUPLE" if isinstance(node, ast.Tuple) else "BUILD_LIST", len(node.elts))
        elif isinstance(node, ast.Subscript):
            self.expression(node.value)
            slice_node = node.slice
            if hasattr(ast, "Index") and isinstance(slice_node, ast.Index):
                slice_node = slice_node.value
            if isinstance(slice_node, ast.Slice):
                raise VmUnsupported("slice")
            self.expression(slice_node)
            self.emit("GET_ITEM")
        elif isinstance(node, ast.Call):
            if not (
                isinstance(node.func, ast.Name) and node.func.id == "range" and
                not node.keywords and 1 <= len(node.args) <= 3
            ):
                raise VmUnsupported("unknown-call")
            for item in node.args:
                self.expression(item)
            self.emit("MAKE_RANGE", len(node.args))
        else:
            raise VmUnsupported("unsupported-expression:" + type(node).__name__)

    def compare(self, node: ast.Compare) -> None:
        if not node.ops or len(node.ops) != len(node.comparators):
            raise VmUnsupported("comparison-shape")
        if len(node.ops) == 1:
            self.expression(node.left)
            self.expression(node.comparators[0])
            self.emit("COMPARE", type(node.ops[0]).__name__)
            return
        left_slot = self.temp()
        right_slot = self.temp()
        false_label = self.new_label("compare_false")
        end_label = self.new_label("compare_end")
        self.expression(node.left)
        self.emit("STORE_LOCAL", left_slot)
        for index, (op, right) in enumerate(zip(node.ops, node.comparators)):
            self.emit("LOAD_LOCAL", left_slot)
            self.expression(right)
            self.emit("DUP")
            self.emit("STORE_LOCAL", right_slot)
            self.emit("COMPARE", type(op).__name__)
            if index + 1 < len(node.ops):
                self.jump("JUMP_IF_FALSE_POP", false_label)
                self.emit("LOAD_LOCAL", right_slot)
                self.emit("STORE_LOCAL", left_slot)
            else:
                self.jump("JUMP_IF_FALSE_POP", false_label)
                self.emit("LOAD_CONST", self.add_constant(True))
                self.jump("JUMP", end_label)
        self.label(false_label)
        self.emit("LOAD_CONST", self.add_constant(False))
        self.label(end_label)

def _block_must_return(statements: Sequence[ast.stmt]) -> bool:
    """Conservatively prove that a statement block cannot fall through."""

    for statement in statements:
        if isinstance(statement, ast.Return):
            return True
        if isinstance(statement, ast.If):
            if statement.orelse and _block_must_return(statement.body) and _block_must_return(statement.orelse):
                return True
        # A loop is intentionally not treated as a guaranteed return.  Python
        # permits zero iterations and a break, so adding an implicit None
        # return remains the only semantics-preserving fallback.
    return False

def make_vm_dialect(function_id: bytes, *, seed: int, variant_id: Optional[str] = None) -> VmDialect:
    if type(function_id) is not bytes or len(function_id) != 16:
        raise ValueError("VM function ID must be 16 bytes")
    material = hashlib.blake2s(
        VM_SCHEMA.encode("ascii") + b"\0" + function_id + b"\0" +
        str(int(seed)).encode("ascii") + b"\0" + (variant_id or "").encode("utf-8"),
        digest_size=32,
    ).digest()
    ops = [
        "NOP", "LOAD_CONST", "LOAD_LOCAL", "STORE_LOCAL", "DUP", "POP",
        "UNARY", "BINARY", "COMPARE", "JUMP", "JUMP_IF_FALSE_POP",
        "JUMP_IF_FALSE", "JUMP_IF_TRUE_OR_POP", "JUMP_IF_FALSE_OR_POP",
        "FOR_NEXT", "ITER", "MAKE_RANGE", "BUILD_TUPLE", "BUILD_LIST",
        "GET_ITEM", "RETURN",
    ]
    state = int.from_bytes(material, "big")
    for index in range(len(ops) - 1, 0, -1):
        state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 256) - 1)
        swap = state % (index + 1)
        ops[index], ops[swap] = ops[swap], ops[index]
    return VmDialect(
        function_id=function_id,
        opcode_order=tuple(ops),
        operand_salt=int.from_bytes(material[:8], "big"),
        state_codes=tuple(material[index] for index in range(8, 24)),
        dispatcher=("bucket", "tree", "state", "continuation")[material[24] % 4],
        carrier_layout=tuple(material[index] & 15 for index in range(25, 32)),
    )

def compile_vm_function(
    node: ast.FunctionDef,
    *,
    function_id: bytes,
    seed: int,
    variant_id: Optional[str] = None,
    max_steps: int = VM_MAX_STEPS,
) -> VmProgram:
    eligible, reason, native_int64 = check_vm_eligibility(node)
    if not eligible:
        raise VmUnsupported(reason or "ineligible")
    if type(max_steps) is not int or not 1 <= max_steps <= VM_MAX_STEPS:
        raise VmUnsupported("step-budget")
    compiler = _Compiler(node, function_id)
    instructions, locals_, constants = compiler.compile()
    source_digest = hashlib.sha256(
        ast.dump(node, annotate_fields=True, include_attributes=False).encode("utf-8")
    ).hexdigest()
    dialect = make_vm_dialect(function_id, seed=seed, variant_id=variant_id)
    native_int64 = bool(
        native_int64 and
        _block_must_return(node.body) and
        all(
            isinstance(item, ast.Return) and item.value is not None
            for item in ast.walk(node)
            if isinstance(item, ast.Return)
        ) and
        all(type(value) in (bool, int) for value in constants)
    )
    program_digest = canonical_digest(
        VM_SCHEMA + ":program", function_id, compiler.arg_names, locals_, constants,
        tuple((item.op, item.arg) for item in instructions), dialect.digest,
        source_digest, max_steps, native_int64,
        isinstance(node.returns, ast.Name) and node.returns.id == "bool",
    )
    return VmProgram(
        function_id=function_id,
        arg_names=compiler.arg_names,
        local_names=locals_,
        constants=constants,
        instructions=instructions,
        dialect=dialect,
        source_digest=source_digest,
        program_digest=program_digest,
        max_steps=max_steps,
        native_int64=native_int64,
        result_is_bool=(
            isinstance(node.returns, ast.Name) and node.returns.id == "bool"
        ),
    )

def _binary(name: str, left: Any, right: Any) -> Any:
    functions = {
        "Add": operator.add, "Sub": operator.sub, "Mult": operator.mul,
        "Div": operator.truediv, "FloorDiv": operator.floordiv,
        "Mod": operator.mod, "Pow": operator.pow, "BitAnd": operator.and_,
        "BitOr": operator.or_, "BitXor": operator.xor,
        "LShift": operator.lshift, "RShift": operator.rshift,
    }
    try:
        return functions[name](left, right)
    except KeyError:
        raise VmExecutionError("unknown binary operation") from None

def _validate_vm_program(program: VmProgram) -> None:
    """Validate operands and stack depth before a program becomes executable.

    The compiler is trusted build input, but the program is also an
    authenticated artifact boundary.  This pass makes malformed hand-built
    programs fail before they can influence the interpreter and gives every
    branch one deterministic stack shape.
    """

    known = frozenset({
        "NOP", "LOAD_CONST", "LOAD_LOCAL", "STORE_LOCAL", "DUP", "POP",
        "UNARY", "BINARY", "COMPARE", "JUMP", "JUMP_IF_FALSE_POP",
        "JUMP_IF_FALSE", "JUMP_IF_TRUE_OR_POP", "JUMP_IF_FALSE_OR_POP",
        "FOR_NEXT", "ITER", "MAKE_RANGE", "BUILD_TUPLE", "BUILD_LIST",
        "GET_ITEM", "RETURN",
    })
    unary = frozenset(("UAdd", "USub", "Invert", "Not"))
    binary = frozenset((
        "Add", "Sub", "Mult", "Div", "FloorDiv", "Mod", "Pow",
        "BitAnd", "BitOr", "BitXor", "LShift", "RShift",
    ))
    compare = frozenset(("Eq", "NotEq", "Lt", "LtE", "Gt", "GtE", "In", "NotIn"))
    count = len(program.instructions)
    if any(not _constant_allowed(value) for value in program.constants):
        raise ValueError("VM constant value is invalid")

    def target(value: Any) -> int:
        if type(value) is not int or not 0 <= value < count:
            raise ValueError("VM jump target is invalid")
        return value

    def operand_index(value: Any, size: int, label: str) -> int:
        if type(value) is not int or not 0 <= value < size:
            raise ValueError("VM {} operand is invalid".format(label))
        return value

    # (instruction index, incoming stack depth); the work list may contain
    # the same program counter more than once, but all incoming depths must
    # agree at a join point.
    depths: Dict[int, int] = {0: 0}
    pending: List[int] = [0]
    saw_return = False
    while pending:
        pc = pending.pop()
        depth = depths[pc]
        instruction = program.instructions[pc]
        if not isinstance(instruction, VmInstruction) or instruction.op not in known:
            raise ValueError("VM opcode is invalid")
        op, arg = instruction.op, instruction.arg
        successors: List[Tuple[int, int]] = []
        if op == "NOP":
            successors.append((pc + 1, depth))
        elif op == "LOAD_CONST":
            operand_index(arg, len(program.constants), "constant")
            successors.append((pc + 1, depth + 1))
        elif op == "LOAD_LOCAL":
            operand_index(arg, len(program.local_names), "local")
            successors.append((pc + 1, depth + 1))
        elif op == "STORE_LOCAL":
            operand_index(arg, len(program.local_names), "local")
            if depth < 1:
                raise ValueError("VM stack underflow")
            successors.append((pc + 1, depth - 1))
        elif op == "DUP":
            if depth < 1:
                raise ValueError("VM stack underflow")
            successors.append((pc + 1, depth + 1))
        elif op == "POP":
            if depth < 1:
                raise ValueError("VM stack underflow")
            successors.append((pc + 1, depth - 1))
        elif op == "UNARY":
            if arg not in unary or depth < 1:
                raise ValueError("VM unary instruction is invalid")
            successors.append((pc + 1, depth))
        elif op == "BINARY":
            if arg not in binary or depth < 2:
                raise ValueError("VM binary instruction is invalid")
            successors.append((pc + 1, depth - 1))
        elif op == "COMPARE":
            if arg not in compare or depth < 2:
                raise ValueError("VM comparison instruction is invalid")
            successors.append((pc + 1, depth - 1))
        elif op == "JUMP":
            successors.append((target(arg), depth))
        elif op == "JUMP_IF_FALSE_POP":
            if depth < 1:
                raise ValueError("VM stack underflow")
            successors.extend(((target(arg), depth - 1), (pc + 1, depth - 1)))
        elif op == "JUMP_IF_FALSE":
            if depth < 1:
                raise ValueError("VM stack underflow")
            successors.extend(((target(arg), depth), (pc + 1, depth)))
        elif op == "JUMP_IF_TRUE_OR_POP":
            if depth < 1:
                raise ValueError("VM stack underflow")
            successors.extend(((target(arg), depth), (pc + 1, depth - 1)))
        elif op == "JUMP_IF_FALSE_OR_POP":
            if depth < 1:
                raise ValueError("VM stack underflow")
            successors.extend(((target(arg), depth), (pc + 1, depth - 1)))
        elif op == "FOR_NEXT":
            if (
                not isinstance(arg, tuple) or len(arg) != 2 or
                type(arg[0]) is not int or type(arg[1]) is not int
            ):
                raise ValueError("VM iterator instruction is invalid")
            operand_index(arg[0], len(program.local_names), "iterator local")
            successors.extend(((target(arg[1]), depth - 1), (pc + 1, depth)))
            if depth < 1:
                raise ValueError("VM stack underflow")
        elif op == "ITER":
            if depth < 1:
                raise ValueError("VM stack underflow")
            successors.append((pc + 1, depth))
        elif op == "MAKE_RANGE":
            if type(arg) is not int or arg not in (1, 2, 3) or depth < arg:
                raise ValueError("VM range instruction is invalid")
            successors.append((pc + 1, depth - arg + 1))
        elif op in ("BUILD_TUPLE", "BUILD_LIST"):
            if type(arg) is not int or arg < 0 or depth < arg:
                raise ValueError("VM container instruction is invalid")
            successors.append((pc + 1, depth - arg + 1))
        elif op == "GET_ITEM":
            if depth < 2:
                raise ValueError("VM stack underflow")
            successors.append((pc + 1, depth - 1))
        elif op == "RETURN":
            if depth < 1:
                raise ValueError("VM return stack underflow")
            saw_return = True
        if any(next_depth < 0 or next_depth > VM_MAX_LOCALS * 4 for _, next_depth in successors):
            raise ValueError("VM stack budget exceeded")
        for successor, successor_depth in successors:
            if successor == count:
                raise ValueError("VM program falls through without return")
            previous = depths.get(successor)
            if previous is None:
                depths[successor] = successor_depth
                pending.append(successor)
            elif previous != successor_depth:
                raise ValueError("VM branch stack depths disagree")
    if not saw_return:
        raise ValueError("VM program has no reachable return")

def _unary(name: str, value: Any) -> Any:
    functions = {"UAdd": operator.pos, "USub": operator.neg,
                 "Invert": operator.invert, "Not": operator.not_}
    try:
        return functions[name](value)
    except KeyError:
        raise VmExecutionError("unknown unary operation") from None

def _compare(name: str, left: Any, right: Any) -> bool:
    functions = {
        "Eq": operator.eq, "NotEq": operator.ne, "Lt": operator.lt,
        "LtE": operator.le, "Gt": operator.gt, "GtE": operator.ge,
        "In": lambda a, b: operator.contains(b, a),
        "NotIn": lambda a, b: not operator.contains(b, a),
    }
    try:
        return bool(functions[name](left, right))
    except KeyError:
        raise VmExecutionError("unknown comparison") from None

def execute_vm_program(program: VmProgram, args: Sequence[Any]) -> Any:
    if not isinstance(program, VmProgram):
        raise VmExecutionError("VM program type is invalid")
    if len(args) != len(program.arg_names):
        raise TypeError("VM function argument count mismatch")
    if program.program_digest != program.authenticated_digest():
        raise VmExecutionError("VM program authentication failed")
    locals_: List[Any] = [_UNBOUND] * len(program.local_names)
    locals_[:len(args)] = list(args)
    stack: List[Any] = []
    pc = 0
    steps = 0
    code = program.instructions
    while 0 <= pc < len(code):
        steps += 1
        if steps > program.max_steps:
            raise VmExecutionError("VM step budget exceeded")
        instruction = code[pc]
        op, arg = instruction.op, instruction.arg
        if op == "NOP":
            pc += 1
        elif op == "LOAD_CONST":
            if type(arg) is not int or not 0 <= arg < len(program.constants):
                raise VmExecutionError("VM constant operand is invalid")
            stack.append(program.constants[arg])
            pc += 1
        elif op == "LOAD_LOCAL":
            if type(arg) is not int or not 0 <= arg < len(locals_):
                raise VmExecutionError("VM local operand is invalid")
            if locals_[arg] is _UNBOUND:
                raise UnboundLocalError(
                    "local variable referenced before assignment",
                )
            stack.append(locals_[arg])
            pc += 1
        elif op == "STORE_LOCAL":
            if not stack or type(arg) is not int or not 0 <= arg < len(locals_):
                raise VmExecutionError("VM local store is invalid")
            locals_[arg] = stack.pop()
            pc += 1
        elif op == "DUP":
            if not stack:
                raise VmExecutionError("VM stack underflow")
            stack.append(stack[-1])
            pc += 1
        elif op == "POP":
            if not stack:
                raise VmExecutionError("VM stack underflow")
            stack.pop()
            pc += 1
        elif op == "UNARY":
            if not stack:
                raise VmExecutionError("VM stack underflow")
            stack.append(_unary(str(arg), stack.pop()))
            pc += 1
        elif op == "BINARY":
            if len(stack) < 2:
                raise VmExecutionError("VM stack underflow")
            right = stack.pop()
            left = stack.pop()
            stack.append(_binary(str(arg), left, right))
            pc += 1
        elif op == "COMPARE":
            if len(stack) < 2:
                raise VmExecutionError("VM stack underflow")
            right = stack.pop()
            left = stack.pop()
            stack.append(_compare(str(arg), left, right))
            pc += 1
        elif op == "JUMP":
            if type(arg) is not int or not 0 <= arg < len(code):
                raise VmExecutionError("VM jump is invalid")
            pc = arg
        elif op == "JUMP_IF_FALSE_POP":
            if not stack:
                raise VmExecutionError("VM stack underflow")
            value = stack.pop()
            pc = int(arg) if not value else pc + 1
        elif op == "JUMP_IF_FALSE":
            if not stack:
                raise VmExecutionError("VM stack underflow")
            pc = int(arg) if not stack[-1] else pc + 1
        elif op == "JUMP_IF_TRUE_OR_POP":
            if not stack:
                raise VmExecutionError("VM stack underflow")
            if stack[-1]:
                pc = int(arg)
            else:
                stack.pop()
                pc += 1
        elif op == "JUMP_IF_FALSE_OR_POP":
            if not stack:
                raise VmExecutionError("VM stack underflow")
            if not stack[-1]:
                pc = int(arg)
            else:
                stack.pop()
                pc += 1
        elif op == "ITER":
            if not stack:
                raise VmExecutionError("VM stack underflow")
            stack[-1] = iter(stack[-1])
            pc += 1
        elif op == "FOR_NEXT":
            if not stack or not isinstance(arg, tuple) or len(arg) != 2:
                raise VmExecutionError("VM iterator operand is invalid")
            local_index, target = arg
            if type(local_index) is not int or type(target) is not int:
                raise VmExecutionError("VM iterator target is invalid")
            try:
                value = next(stack[-1])
            except StopIteration:
                stack.pop()
                pc = target
            else:
                locals_[local_index] = value
                pc += 1
        elif op == "MAKE_RANGE":
            count = int(arg)
            if count not in (1, 2, 3) or len(stack) < count:
                raise VmExecutionError("VM range operand is invalid")
            values = stack[-count:]
            del stack[-count:]
            stack.append(range(*values))
            pc += 1
        elif op in ("BUILD_TUPLE", "BUILD_LIST"):
            count = int(arg)
            if count < 0 or len(stack) < count:
                raise VmExecutionError("VM container operand is invalid")
            values = stack[-count:] if count else []
            if count:
                del stack[-count:]
            stack.append(tuple(values) if op == "BUILD_TUPLE" else list(values))
            pc += 1
        elif op == "GET_ITEM":
            if len(stack) < 2:
                raise VmExecutionError("VM stack underflow")
            index = stack.pop()
            value = stack.pop()
            stack.append(value[index])
            pc += 1
        elif op == "RETURN":
            if not stack:
                raise VmExecutionError("VM return stack underflow")
            return stack.pop()
        else:
            raise VmExecutionError("VM opcode is invalid")
    raise VmExecutionError("VM program terminated without return")

def verify_vm_semantics(
    node: ast.FunctionDef,
    program: VmProgram,
    *,
    cases: Optional[Sequence[Sequence[Any]]] = None,
) -> Mapping[str, Any]:
    """Run reference and VM implementations over deterministic differential cases."""

    if cases is None:
        pools: List[Tuple[Any, ...]] = []
        has_while = any(isinstance(item, ast.While) for item in ast.walk(node))
        for argument in tuple(node.args.posonlyargs) + tuple(node.args.args):
            if isinstance(argument.annotation, ast.Name) and argument.annotation.id == "bytes":
                pools.append((b"", b"a", b"xyz"))
            elif isinstance(argument.annotation, ast.Name) and argument.annotation.id == "str":
                pools.append(("", "a", "xyz"))
            else:
                # Negative values remain important for arithmetic semantics.
                # A while-loop gets a non-negative probe set so the semantic
                # checker cannot spend unbounded time on a deliberately
                # non-convergent input pair.
                pools.append((0, 1, 7, 19) if has_while else (0, 1, -1, 7, 19))
        cases = tuple(itertools.product(*pools)) if pools else ((),)
        cases = tuple(cases[:64])
    namespace: Dict[str, Any] = {}
    module = ast.Module(body=[node], type_ignores=[])
    compiled = compile(ast.fix_missing_locations(module), "<vm-reference>", "exec")
    # Function annotations are evaluated while the definition executes.  The
    # reference environment therefore includes only the small set of names
    # needed by the closed VM subset; it never inherits the host globals.
    safe_builtins = {
        "range": range, "int": int, "bool": bool, "bytes": bytes,
        "str": str, "tuple": tuple, "list": list,
    }
    exec(compiled, {"__builtins__": safe_builtins}, namespace)
    reference = namespace[node.name]
    checked = 0
    for values in cases:
        checked += 1
        reference_error = vm_error = None
        reference_value = vm_value = None
        try:
            reference_value = reference(*values)
        except BaseException as exc:  # compare exception class, never text
            reference_error = type(exc)
        try:
            vm_value = program.run(*values)
        except BaseException as exc:
            vm_error = type(exc)
        if reference_error != vm_error or (
            reference_error is None and reference_value != vm_value
        ):
            raise VmUnsupported("semantic-difference")
    return {
        "schema": VM_SCHEMA + ":semantic-check-v1",
        "cases": checked,
        "verified": True,
        "digest": hashlib.sha256(
            canonical_digest(VM_SCHEMA + ":semantic-check", program.program_digest, checked).encode("ascii")
        ).hexdigest(),
    }

__all__ = (
    "VM_MAX_CONSTANTS", "VM_MAX_INSTRUCTIONS", "VM_MAX_LOCALS", "VM_MAX_STEPS",
    "VM_SCHEMA", "VmDialect", "VmExecutionError", "VmInstruction", "VmProgram",
    "VmUnsupported", "check_vm_eligibility", "compile_vm_function",
    "execute_vm_program", "make_vm_dialect", "verify_vm_semantics",
)
