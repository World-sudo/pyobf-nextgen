from __future__ import annotations

import ast
import hashlib
import json
import random
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ...core import config
from ...utils.names import private_name
from ..generated import mark_generated, mark_generated_tree

_WORD_MASK = (1 << 61) - 1

def _name(identifier: str, ctx=ast.Load) -> ast.Name:
    return ast.Name(id=identifier, ctx=ctx())

def _const(value: Any) -> ast.Constant:
    return ast.Constant(value=value)

def _assign(identifier: str, value: ast.expr) -> ast.Assign:
    return ast.Assign(targets=[_name(identifier, ast.Store)], value=value)

@dataclass(frozen=True)
class VMReport:
    name: str
    line: int
    status: str
    detail: str
    instructions: int = 0

class _Unsupported(Exception):
    pass

class _FeatureScan(ast.NodeVisitor):

    _DYNAMIC_NAMES = {
        'eval', 'exec', 'compile', 'inspect', 'locals', 'vars', 'dir',
        'globals', '__code__', '__closure__', '_getframe', 'currentframe',
    }

    def __init__(self) -> None:
        self.reasons: Set[str] = set()
        self.node_count = 0

    def generic_visit(self, node: ast.AST) -> None:
        self.node_count += 1
        super().generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.reasons.add('nested-definition')

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Yield(self, node: ast.Yield) -> None:
        self.reasons.add('generator')

    def visit_YieldFrom(self, node: ast.YieldFrom) -> None:
        self.reasons.add('generator')

    def visit_Await(self, node: ast.Await) -> None:
        self.reasons.add('async')

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.reasons.add('nonlocal')

    def visit_Try(self, node: ast.Try) -> None:
        self.reasons.add('try')

    def visit_With(self, node: ast.With) -> None:
        self.reasons.add('with')

    visit_AsyncWith = visit_With

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in self._DYNAMIC_NAMES:
            self.reasons.add('dynamic-introspection')

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in {'f_code', 'co_code', 'co_consts', '__code__', '__closure__'}:
            self.reasons.add('dynamic-introspection')
        self.generic_visit(node)

class _IRCompiler:

    _BINOPS = {
        ast.Add: '+', ast.Sub: '-', ast.Mult: '*', ast.Div: '/',
        ast.FloorDiv: '//', ast.Mod: '%', ast.Pow: '**', ast.LShift: '<<',
        ast.RShift: '>>', ast.BitOr: '|', ast.BitAnd: '&', ast.BitXor: '^',
        ast.MatMult: '@',
    }
    _UNARY = {ast.UAdd: '+', ast.USub: '-', ast.Not: 'not', ast.Invert: '~'}
    _COMPARE = {
        ast.Eq: '==', ast.NotEq: '!=', ast.Lt: '<', ast.LtE: '<=',
        ast.Gt: '>', ast.GtE: '>=', ast.In: 'in', ast.NotIn: 'not in',
        ast.Is: 'is', ast.IsNot: 'is not',
    }

    def __init__(self, allow_loops: bool) -> None:
        self.allow_loops = allow_loops
        self.instructions = 0
        self.global_names: Set[str] = set()

    @staticmethod
    def _json_constant(value: Any) -> bool:
        return value is None or isinstance(value, (bool, int, float, str))

    def compile(self, func: ast.FunctionDef) -> List[Any]:
        for statement in func.body:
            if isinstance(statement, ast.Global):
                self.global_names.update(statement.names)
        return self._block([item for item in func.body if not isinstance(item, ast.Global)])

    def _block(self, statements: Sequence[ast.stmt]) -> List[Any]:
        return [self._stmt(statement) for statement in statements]

    def _stmt(self, node: ast.stmt) -> Any:
        self.instructions += 1
        if isinstance(node, ast.Assign):
            if len(node.targets) != 1:
                raise _Unsupported('multi-target-assignment')
            return ['set', self._target(node.targets[0]), self._expr(node.value)]
        if isinstance(node, ast.AnnAssign):
            if node.value is None:
                raise _Unsupported('annotation-only')
            return ['set', self._target(node.target), self._expr(node.value)]
        if isinstance(node, ast.AugAssign):
            op = self._BINOPS.get(type(node.op))
            if op is None:
                raise _Unsupported('augassign-operator')
            return ['aug', self._target(node.target), op, self._expr(node.value)]
        if isinstance(node, ast.Expr):
            return ['expr', self._expr(node.value)]
        if isinstance(node, ast.Return):
            return ['return', self._expr(node.value) if node.value is not None else ['c', None]]
        if isinstance(node, ast.If):
            return ['if', self._expr(node.test), self._block(node.body), self._block(node.orelse)]
        if isinstance(node, ast.While):
            if not self.allow_loops:
                raise _Unsupported('loop-portable-budget')
            return ['while', self._expr(node.test), self._block(node.body), self._block(node.orelse)]
        if isinstance(node, ast.For):
            if not self.allow_loops:
                raise _Unsupported('loop-portable-budget')
            if getattr(node, 'type_comment', None):
                raise _Unsupported('type-comment')
            return ['for', self._target(node.target), self._expr(node.iter), self._block(node.body), self._block(node.orelse)]
        if isinstance(node, ast.Break):
            return ['break']
        if isinstance(node, ast.Continue):
            return ['continue']
        if isinstance(node, ast.Pass):
            return ['pass']
        if isinstance(node, ast.Raise):
            return ['raise', self._expr(node.exc) if node.exc is not None else None,
                    self._expr(node.cause) if node.cause is not None else None]
        raise _Unsupported(type(node).__name__.lower())

    def _target(self, node: ast.AST) -> Any:
        if isinstance(node, ast.Name):
            return ['g', node.id] if node.id in self.global_names else ['n', node.id]
        if isinstance(node, ast.Attribute):
            return ['a', self._expr(node.value), node.attr]
        if isinstance(node, ast.Subscript):
            return ['s', self._expr(node.value), self._expr(node.slice)]
        if isinstance(node, (ast.Tuple, ast.List)):
            if any(isinstance(item, ast.Starred) for item in node.elts):
                raise _Unsupported('starred-target')
            return ['u', [self._target(item) for item in node.elts]]
        raise _Unsupported('assignment-target')

    def _expr(self, node: ast.AST) -> Any:
        if isinstance(node, ast.Constant):
            if not self._json_constant(node.value):
                raise _Unsupported('constant-type')
            return ['c', node.value]
        if isinstance(node, ast.Name):
            return ['n', node.id]
        if isinstance(node, ast.BinOp):
            op = self._BINOPS.get(type(node.op))
            if op is None:
                raise _Unsupported('binary-operator')
            return ['b', op, self._expr(node.left), self._expr(node.right)]
        if isinstance(node, ast.UnaryOp):
            op = self._UNARY.get(type(node.op))
            if op is None:
                raise _Unsupported('unary-operator')
            return ['u', op, self._expr(node.operand)]
        if isinstance(node, ast.BoolOp):
            op = 'and' if isinstance(node.op, ast.And) else 'or' if isinstance(node.op, ast.Or) else None
            if op is None:
                raise _Unsupported('boolean-operator')
            return ['bool', op, [self._expr(item) for item in node.values]]
        if isinstance(node, ast.Compare):
            ops = []
            for op in node.ops:
                symbol = self._COMPARE.get(type(op))
                if symbol is None:
                    raise _Unsupported('comparison-operator')
                ops.append(symbol)
            return ['cmp', self._expr(node.left), ops, [self._expr(item) for item in node.comparators]]
        if isinstance(node, ast.IfExp):
            return ['ifx', self._expr(node.test), self._expr(node.body), self._expr(node.orelse)]
        if isinstance(node, ast.Call):
            if any(isinstance(arg, ast.Starred) for arg in node.args):
                raise _Unsupported('starred-call')
            if any(keyword.arg is None for keyword in node.keywords):
                raise _Unsupported('mapping-call')
            return ['call', self._expr(node.func), [self._expr(arg) for arg in node.args],
                    [[keyword.arg, self._expr(keyword.value)] for keyword in node.keywords]]
        if isinstance(node, ast.Attribute):
            return ['attr', self._expr(node.value), node.attr]
        if isinstance(node, ast.Subscript):
            return ['sub', self._expr(node.value), self._expr(node.slice)]
        if isinstance(node, ast.Slice):
            return ['slice', self._expr(node.lower) if node.lower else None,
                    self._expr(node.upper) if node.upper else None,
                    self._expr(node.step) if node.step else None]
        if isinstance(node, ast.List):
            return ['list', [self._expr(item) for item in node.elts]]
        if isinstance(node, ast.Tuple):
            return ['tuple', [self._expr(item) for item in node.elts]]
        if isinstance(node, ast.Set):
            return ['set', [self._expr(item) for item in node.elts]]
        if isinstance(node, ast.Dict):
            if any(key is None for key in node.keys):
                raise _Unsupported('mapping-unpack')
            return ['dict', [[self._expr(key), self._expr(value)] for key, value in zip(node.keys, node.values)]]
        if isinstance(node, ast.NamedExpr):
            return ['named', self._target(node.target), self._expr(node.value)]
        raise _Unsupported(type(node).__name__.lower())

class PortableVM(ast.NodeTransformer):

    def __init__(
        self,
        seed: Optional[int] = None,
        profile: str = config.DEFAULT_PROFILE,
        progress: Optional[Callable[[str], None]] = None,
        module_seal_name: Optional[str] = None,
        module_seal_secret: Optional[int] = None,
    ) -> None:
        if (module_seal_name is None) != (module_seal_secret is None):
            raise ValueError('portable VM seal name and secret must be supplied together')
        self.profile = config.get_portable_vm_profile(profile)
        self._rng = random.Random((0 if seed is None else int(seed)) ^ 0x56504D5F504F5254)
        self._progress = progress
        self._seal_name = module_seal_name
        self._seal_secret = int(module_seal_secret or 0)
        self._used: Set[str] = set()
        self._records: List[List[Any]] = []
        self.reports: List[VMReport] = []
        self._names: Dict[str, str] = {}
        self._module_depth = 0

    def _report(self, node: ast.FunctionDef, status: str, detail: str, instructions: int = 0) -> None:
        report = VMReport(node.name, getattr(node, 'lineno', 0), status, detail, instructions)
        self.reports.append(report)
        if self._progress is not None:
            self._progress('VM {} [line {}]: {} ({}){}'.format(
                node.name, report.line, status, detail,
                ', ir={}'.format(instructions) if instructions else '',
            ))

    def _fresh(self) -> str:
        while True:
            candidate = private_name(11, 19, self._rng)
            if candidate not in self._used:
                self._used.add(candidate)
                return candidate

    def _allocate(self, node: ast.Module) -> None:
        self._used = {
            child.id for child in ast.walk(node) if isinstance(child, ast.Name)
        }
        self._used.update(
            child.arg for child in ast.walk(node) if isinstance(child, ast.arg)
        )
        self._used.update(
            child.name for child in ast.walk(node)
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        for role in ('records', 'run', 'decode', 'encode', 'crypt', 'tag', 'expr', 'block', 'target', 'gettarget', 'binary', 'compare', 'namespace'):
            self._names[role] = self._fresh()

    def _eligible(self, node: ast.FunctionDef) -> Optional[str]:
        if getattr(node, '_pyobf_atomic_capability', False):
            return 'generated-capability'
        if getattr(node, '_pyobf_atomic_vm', False):
            return 'generated-vm'
        if node.decorator_list:
            return 'decorator'
        if node.returns is not None or any(
            item.annotation is not None
            for item in node.args.args + node.args.posonlyargs + node.args.kwonlyargs
        ):

            return 'annotation'
        scan = _FeatureScan()
        for statement in node.body:
            scan.visit(statement)
        if scan.reasons:
            return ','.join(sorted(scan.reasons))
        if scan.node_count > self.profile.max_function_nodes:
            return 'node-budget={}'.format(scan.node_count)
        if self.profile.name == 'portable' and any(
            isinstance(item, (ast.For, ast.While)) for item in ast.walk(ast.Module(body=node.body, type_ignores=[]))
        ):
            return 'loop-portable-budget'
        return None

    @staticmethod
    def _crypt(payload: bytes, secret: int, salt: int, token: int) -> bytes:
        state = (int(secret) ^ int(salt) ^ int(token)) & _WORD_MASK
        out = bytearray()
        for index, value in enumerate(payload):
            state = (state * 6364136223846793005 + 1442695040888963407 + index) & _WORD_MASK
            out.append(value ^ (state & 0xFF))
        return bytes(out)

    @staticmethod
    def _tag(payload: bytes, secret: int, salt: int, token: int) -> str:
        key = ((int(secret) ^ int(salt) ^ int(token)) & _WORD_MASK).to_bytes(8, 'big')
        return hashlib.blake2s(payload, key=key, digest_size=16).hexdigest()

    def _record(self, program: List[Any]) -> List[Any]:
        plain = json.dumps(program, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        salt = self._rng.randrange(1 << 53, 1 << 60) | 1
        token = self._rng.randrange(1 << 49, 1 << 60) | 1
        cipher = self._crypt(plain, self._seal_secret, salt, token)
        return [salt, token, list(cipher), self._tag(plain, self._seal_secret, salt, token)]

    def _facade(self, node: ast.FunctionDef, record_index: int) -> ast.FunctionDef:
        facade = ast.FunctionDef(
            name=node.name,
            args=node.args,
            body=[ast.Return(value=ast.Call(
                func=_name(self._names['run']),
                args=[_const(record_index), ast.Call(func=_name('locals'), args=[], keywords=[])],
                keywords=[],
            ))],
            decorator_list=list(node.decorator_list),
            returns=node.returns,
            type_comment=node.type_comment,
        )
        mark_generated_tree(
            facade,
            'portable_vm:facade',
            blocked_passes=(
                'portable_vm', 'rename', 'dataflow_shield',
                'string_vault', 'constant_pool',
            ),
        )
        facade._pyobf_atomic_vm = True
        return ast.copy_location(facade, node)

    def visit_FunctionDef(self, node: ast.FunctionDef):

        reason = self._eligible(node)
        if reason is not None:
            self._report(node, 'skipped', reason)
            return self.generic_visit(node)
        try:
            compiler = _IRCompiler(allow_loops=self.profile.allow_loops)
            program = compiler.compile(node)

            json.dumps(program, ensure_ascii=False, separators=(',', ':'))
        except _Unsupported as exc:
            self._report(node, 'skipped', str(exc))
            return self.generic_visit(node)
        record_index = len(self._records)
        self._records.append(self._record(program))
        self._report(node, 'lowered', self.profile.name, compiler.instructions)
        return self._facade(node, record_index)

    def _runtime_source(self) -> str:
        n = self._names
        seal = self._seal_name or '0'
        return r'''
def {crypt}({payload}, {secret}, {salt}, {token}):
    {state} = (int({secret}) ^ int({salt}) ^ int({token})) & {mask}
    {out} = bytearray()
    for {index}, {value} in enumerate({payload}):
        {state} = ({state} * 6364136223846793005 + 1442695040888963407 + {index}) & {mask}
        {out}.append({value} ^ ({state} & 255))
    return bytes({out})

def {tag}({payload}, {secret}, {salt}, {token}):
    {key} = ((int({secret}) ^ int({salt}) ^ int({token})) & {mask}).to_bytes(8, 'big')
    return __import__('hashlib').blake2s({payload}, key={key}, digest_size=16).hexdigest()

def {binary}({op}, {left}, {right}):
    if {op} == '+': return {left} + {right}
    if {op} == '-': return {left} - {right}
    if {op} == '*': return {left} * {right}
    if {op} == '/': return {left} / {right}
    if {op} == '//': return {left} // {right}
    if {op} == '%': return {left} % {right}
    if {op} == '**': return {left} ** {right}
    if {op} == '<<': return {left} << {right}
    if {op} == '>>': return {left} >> {right}
    if {op} == '|': return {left} | {right}
    if {op} == '&': return {left} & {right}
    if {op} == '^': return {left} ^ {right}
    if {op} == '@': return {left} @ {right}
    raise RuntimeError()

def {compare}({op}, {left}, {right}):
    if {op} == '==': return {left} == {right}
    if {op} == '!=': return {left} != {right}
    if {op} == '<': return {left} < {right}
    if {op} == '<=': return {left} <= {right}
    if {op} == '>': return {left} > {right}
    if {op} == '>=': return {left} >= {right}
    if {op} == 'in': return {left} in {right}
    if {op} == 'not in': return {left} not in {right}
    if {op} == 'is': return {left} is {right}
    if {op} == 'is not': return {left} is not {right}
    raise RuntimeError()

def {target}({spec}, {value}, {frame}, {space}):
    if {spec}[0] == 'n': {frame}[{spec}[1]] = {value}; return
    if {spec}[0] == 'g': {space}[{spec}[1]] = {value}; return
    if {spec}[0] == 'a': setattr({expr}({spec}[1], {frame}, {space}), {spec}[2], {value}); return
    if {spec}[0] == 's': {expr}({spec}[1], {frame}, {space})[{expr}({spec}[2], {frame}, {space})] = {value}; return
    if {spec}[0] == 'u':
        {items} = list({value})
        if len({items}) != len({spec}[1]): raise ValueError()
        for {subspec}, {item} in zip({spec}[1], {items}): {target}({subspec}, {item}, {frame}, {space})
        return
    raise RuntimeError()

def {gettarget}({spec}, {frame}, {space}):
    if {spec}[0] == 'n': return {frame}[{spec}[1]]
    if {spec}[0] == 'g': return {space}[{spec}[1]]
    if {spec}[0] == 'a': return getattr({expr}({spec}[1], {frame}, {space}), {spec}[2])
    if {spec}[0] == 's': return {expr}({spec}[1], {frame}, {space})[{expr}({spec}[2], {frame}, {space})]
    raise RuntimeError()

def {expr}({node}, {frame}, {space}):
    {kind} = {node}[0]
    if {kind} == 'c': return {node}[1]
    if {kind} == 'n':
        if {node}[1] in {frame}: return {frame}[{node}[1]]
        if {node}[1] in {space}: return {space}[{node}[1]]
        {builtins} = {space}.get('__builtins__', __import__('builtins'))
        return {builtins}[{node}[1]] if isinstance({builtins}, dict) else getattr({builtins}, {node}[1])
    if {kind} == 'b': return {binary}({node}[1], {expr}({node}[2], {frame}, {space}), {expr}({node}[3], {frame}, {space}))
    if {kind} == 'u':
        {value} = {expr}({node}[2], {frame}, {space})
        return +{value} if {node}[1] == '+' else -{value} if {node}[1] == '-' else not {value} if {node}[1] == 'not' else ~{value}
    if {kind} == 'bool':
        {value} = {expr}({node}[2][0], {frame}, {space})
        for {part} in {node}[2][1:]:
            if ({node}[1] == 'and' and not {value}) or ({node}[1] == 'or' and {value}): return {value}
            {value} = {expr}({part}, {frame}, {space})
        return {value}
    if {kind} == 'cmp':
        {left} = {expr}({node}[1], {frame}, {space})
        for {op}, {part} in zip({node}[2], {node}[3]):
            {right} = {expr}({part}, {frame}, {space})
            if not {compare}({op}, {left}, {right}): return False
            {left} = {right}
        return True
    if {kind} == 'ifx': return {expr}({node}[2], {frame}, {space}) if {expr}({node}[1], {frame}, {space}) else {expr}({node}[3], {frame}, {space})
    if {kind} == 'call': return {expr}({node}[1], {frame}, {space})(*[{expr}({part}, {frame}, {space}) for {part} in {node}[2]], **{{{pair}[0]: {expr}({pair}[1], {frame}, {space}) for {pair} in {node}[3]}})
    if {kind} == 'attr': return getattr({expr}({node}[1], {frame}, {space}), {node}[2])
    if {kind} == 'sub': return {expr}({node}[1], {frame}, {space})[{expr}({node}[2], {frame}, {space})]
    if {kind} == 'slice': return slice({expr}({node}[1], {frame}, {space}) if {node}[1] is not None else None, {expr}({node}[2], {frame}, {space}) if {node}[2] is not None else None, {expr}({node}[3], {frame}, {space}) if {node}[3] is not None else None)
    if {kind} == 'list': return [{expr}({part}, {frame}, {space}) for {part} in {node}[1]]
    if {kind} == 'tuple': return tuple({expr}({part}, {frame}, {space}) for {part} in {node}[1])
    if {kind} == 'set': return set({expr}({part}, {frame}, {space}) for {part} in {node}[1])
    if {kind} == 'dict': return {{{expr}({pair}[0], {frame}, {space}): {expr}({pair}[1], {frame}, {space}) for {pair} in {node}[1]}}
    if {kind} == 'named':
        {value} = {expr}({node}[2], {frame}, {space}); {target}({node}[1], {value}, {frame}, {space}); return {value}
    raise RuntimeError()

def {block}({program}, {frame}, {space}):
    for {statement} in {program}:
        {kind} = {statement}[0]
        if {kind} == 'set': {target}({statement}[1], {expr}({statement}[2], {frame}, {space}), {frame}, {space})
        elif {kind} == 'aug': {target}({statement}[1], {binary}({statement}[2], {gettarget}({statement}[1], {frame}, {space}), {expr}({statement}[3], {frame}, {space})), {frame}, {space})
        elif {kind} == 'expr': {expr}({statement}[1], {frame}, {space})
        elif {kind} == 'return': return (1, {expr}({statement}[1], {frame}, {space}))
        elif {kind} == 'break': return (2, None)
        elif {kind} == 'continue': return (3, None)
        elif {kind} == 'raise':
            if {statement}[1] is None: raise
            {exception} = {expr}({statement}[1], {frame}, {space})
            if {statement}[2] is None: raise {exception}
            raise {exception} from {expr}({statement}[2], {frame}, {space})
        elif {kind} == 'if':
            {signal} = {block}({statement}[2] if {expr}({statement}[1], {frame}, {space}) else {statement}[3], {frame}, {space})
            if {signal}[0]: return {signal}
        elif {kind} == 'while':
            {broken} = False
            while {expr}({statement}[1], {frame}, {space}):
                {signal} = {block}({statement}[2], {frame}, {space})
                if {signal}[0] == 1: return {signal}
                if {signal}[0] == 2: {broken} = True; break
                if {signal}[0] == 3: continue
            if not {broken}:
                {signal} = {block}({statement}[3], {frame}, {space})
                if {signal}[0]: return {signal}
        elif {kind} == 'for':
            {broken} = False
            for {item} in {expr}({statement}[2], {frame}, {space}):
                {target}({statement}[1], {item}, {frame}, {space})
                {signal} = {block}({statement}[3], {frame}, {space})
                if {signal}[0] == 1: return {signal}
                if {signal}[0] == 2: {broken} = True; break
                if {signal}[0] == 3: continue
            if not {broken}:
                {signal} = {block}({statement}[4], {frame}, {space})
                if {signal}[0]: return {signal}
        elif {kind} != 'pass': raise RuntimeError()
    return (0, None)

def {decode}({slot}):
    {record} = {records}[{slot}]
    {salt}, {token}, {cipher}, {digest} = {record}
    {cipher} = bytes({cipher})
    {plain} = {crypt}({cipher}, {seal}, {salt}, {token})
    if {tag}({plain}, {seal}, {salt}, {token}) != {digest}: raise RuntimeError()
    return __import__('json').loads({plain}.decode('utf-8'))

def {encode}({slot}, {program}, {frame_token}):
    {record} = {records}[{slot}]
    {salt}, {token} = {record}[0], {record}[1]
    {next_token} = (({token} * 1103515245) + {frame_token} + {salt} + 12345) & {mask}
    {plain} = __import__('json').dumps({program}, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    {cipher} = {crypt}({plain}, {seal}, {salt}, {next_token})
    {records}[{slot}] = [{salt}, {next_token}, list({cipher}), {tag}({plain}, {seal}, {salt}, {next_token})]

def {run}({slot}, {frame}):
    {space} = getattr((lambda: 0), '__globals__')
    {program} = {decode}({slot})
    {frame_token} = (({records}[{slot}][1] ^ len({frame}) ^ {slot}) * 6364136223846793005) & {mask}
    try:
        {signal} = {block}({program}, dict({frame}), {space})
    finally:
        {encode}({slot}, {program}, {frame_token})
    return {signal}[1] if {signal}[0] == 1 else None
'''.format(
            mask=_WORD_MASK, seal=seal,
            payload=self._fresh(), secret=self._fresh(), salt=self._fresh(), token=self._fresh(),
            state=self._fresh(), out=self._fresh(), index=self._fresh(), value=self._fresh(),
            key=self._fresh(), op=self._fresh(), left=self._fresh(), right=self._fresh(),
            spec=self._fresh(), frame=self._fresh(), space=self._fresh(), items=self._fresh(),
            subspec=self._fresh(), item=self._fresh(), node=self._fresh(), kind=self._fresh(),
            builtins=self._fresh(), part=self._fresh(), pair=self._fresh(), program=self._fresh(),
            statement=self._fresh(), signal=self._fresh(), exception=self._fresh(),
            broken=self._fresh(), record=self._fresh(), cipher=self._fresh(), digest=self._fresh(),
            plain=self._fresh(), slot=self._fresh(), frame_token=self._fresh(), next_token=self._fresh(),
            crypt=n['crypt'], tag=n['tag'], binary=n['binary'], compare=n['compare'],
            target=n['target'], gettarget=n['gettarget'], expr=n['expr'], block=n['block'],
            decode=n['decode'], encode=n['encode'], run=n['run'], records=n['records'],
        )

    def visit_Module(self, node: ast.Module) -> ast.Module:
        self._allocate(node)
        node = self.generic_visit(node)
        if not self._records:
            return node
        records = ast.Assign(
            targets=[_name(self._names['records'], ast.Store)],
            value=ast.parse(repr(self._records), mode='eval').body,
        )
        mark_generated_tree(
            records,
            'portable_vm:records',
            blocked_passes=(
                'portable_vm', 'rename', 'dataflow_shield',
                'string_vault', 'constant_pool',
            ),
        )
        runtime_nodes = ast.parse(self._runtime_source()).body
        for runtime in runtime_nodes:
            if isinstance(runtime, ast.FunctionDef):
                runtime._pyobf_atomic_vm = True
            mark_generated_tree(
                runtime,
                'portable_vm:runtime',
                blocked_passes=(
                    'portable_vm', 'rename', 'dataflow_shield',
                    'string_vault', 'constant_pool',
                ),
            )
        insert_at = 0
        if node.body and isinstance(node.body[0], ast.Expr) and isinstance(getattr(node.body[0], 'value', None), ast.Constant) and isinstance(node.body[0].value.value, str):
            insert_at = 1
        while insert_at < len(node.body) and isinstance(node.body[insert_at], ast.ImportFrom) and node.body[insert_at].module == '__future__':
            insert_at += 1
        node.body[insert_at:insert_at] = [records] + runtime_nodes
        return node
