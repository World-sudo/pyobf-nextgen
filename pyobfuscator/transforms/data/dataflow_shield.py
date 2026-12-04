# from __future__ import annotations

# import ast
# import random
# from typing import Callable, Iterable, List, Optional, Sequence, Set

# from ...utils.names import private_name
# from ..generated import mark_generated, mark_generated_tree

# _WORD_MASK = (1 << 61) - 1

# def _name(identifier: str, ctx=ast.Load) -> ast.Name:
#     return ast.Name(id=identifier, ctx=ctx())

# def _constant(value: int) -> ast.Constant:
#     node = ast.Constant(value=value)

#     node._pyobf_dataflow_token = True
#     return node

# def _assign(identifier: str, value: ast.expr) -> ast.Assign:
#     return ast.Assign(targets=[_name(identifier, ast.Store)], value=value)

# class _ScopeNames(ast.NodeVisitor):

#     def __init__(self) -> None:
#         self.names: Set[str] = set()

#     def visit_FunctionDef(self, node: ast.FunctionDef) -> None:

#         self.names.add(node.name)
#         return

#     visit_AsyncFunctionDef = visit_FunctionDef
#     visit_ClassDef = visit_FunctionDef

#     def visit_Lambda(self, node: ast.Lambda) -> None:

#         return

#     def visit_Name(self, node: ast.Name) -> None:
#         self.names.add(node.id)

#     def visit_arg(self, node: ast.arg) -> None:
#         self.names.add(node.arg)

# class _Declarations(ast.NodeVisitor):

#     def __init__(self) -> None:
#         self.names: Set[str] = set()

#     def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
#         return

#     visit_AsyncFunctionDef = visit_FunctionDef
#     visit_Lambda = visit_FunctionDef
#     visit_ClassDef = visit_FunctionDef

#     def visit_Global(self, node: ast.Global) -> None:
#         self.names.update(node.names)

#     def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
#         self.names.update(node.names)

# class DataflowShield(ast.NodeTransformer):

#     _ALLOWED_BINOPS = (
#         ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod,
#         ast.LShift, ast.RShift, ast.BitAnd, ast.BitOr, ast.BitXor,
#     )
#     _ALLOWED_UNARY = (ast.UAdd, ast.USub, ast.Invert)

#     def __init__(
#         self,
#         seed: Optional[int] = None,
#         profile: str = 'adaptive',
#         progress: Optional[Callable[[str], None]] = None,
#         module_seal_name: Optional[str] = None,
#         module_seal_secret: Optional[int] = None,
#         module_drift_names: Sequence[str] = (),
#     ) -> None:
#         if profile not in ('adaptive', 'maximum'):
#             raise ValueError('unknown dataflow profile {!r}'.format(profile))
#         if module_seal_name is None and module_drift_names:
#             raise ValueError('module drifts require an active seal name')
#         if module_seal_name is not None and not module_seal_name.isidentifier():
#             raise ValueError('module seal name must be a valid identifier')
#         if (module_seal_name is None) != (module_seal_secret is None):
#             raise ValueError('module seal name and secret must be supplied together')
#         if len(set(module_drift_names)) != len(tuple(module_drift_names)):
#             raise ValueError('module drift names must be unique')
#         if any(not name.isidentifier() for name in module_drift_names):
#             raise ValueError('module drift names must be valid identifiers')
#         self._rng = random.Random(seed)
#         self._profile = profile
#         self._progress = progress
#         self._module_seal_name = module_seal_name
#         self._module_seal_secret = module_seal_secret
#         self._module_drift_names = tuple(module_drift_names)
#         self._used: Set[str] = set()
#         self.stats = {
#             'functions': 0,
#             'regions': 0,
#             'assignments': 0,
#             'skipped': 0,
#         }

#     def _fresh(self) -> str:
#         while True:
#             candidate = private_name(11, 19, self._rng)
#             if candidate not in self._used:
#                 self._used.add(candidate)
#                 return candidate

#     @staticmethod
#     def _simple_target(statement: ast.stmt) -> Optional[str]:
#         if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
#             return None
#         target = statement.targets[0]
#         return target.id if isinstance(target, ast.Name) else None

#     @staticmethod
#     def _is_zero_initializer(statement: ast.Assign) -> bool:

#         return (
#             isinstance(statement.value, ast.Constant)
#             and statement.value.value == 0
#             and not isinstance(statement.value.value, bool)
#         )

#     def _is_proven_int(self, expression: ast.AST, known: Set[str]) -> bool:
#         if isinstance(expression, ast.Constant):
#             return isinstance(expression.value, int) and not isinstance(
#                 expression.value, bool
#             )
#         if isinstance(expression, ast.Name):
#             return isinstance(expression.ctx, ast.Load) and expression.id in known
#         if isinstance(expression, ast.UnaryOp):
#             return isinstance(expression.op, self._ALLOWED_UNARY) and self._is_proven_int(
#                 expression.operand, known
#             )
#         if isinstance(expression, ast.BinOp):
#             return isinstance(expression.op, self._ALLOWED_BINOPS) and self._is_proven_int(
#                 expression.left, known
#             ) and self._is_proven_int(expression.right, known)
#         return False

#     @staticmethod
#     def _written_names(statement: ast.stmt) -> Iterable[str]:
#         for node in ast.walk(statement):
#             if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
#                 yield node.id

#     def _initial_witness(self, seed: int) -> ast.expr:
#         if self._module_seal_name is None:
#             return _constant(seed)
#         value: ast.expr = ast.BinOp(
#             left=_constant(seed), op=ast.BitXor(), right=_name(self._module_seal_name),
#         )
#         for drift in self._module_drift_names:
#             value = ast.BinOp(left=value, op=ast.BitXor(), right=_name(drift))
#         return ast.BinOp(left=value, op=ast.BitAnd(), right=_constant(_WORD_MASK))

#     def _carrier_mask(self, witness: str, salt: int, multiplier: int) -> ast.expr:
#         return ast.BinOp(
#             left=ast.BinOp(
#                 left=ast.BinOp(
#                     left=_name(witness), op=ast.Mult(), right=_constant(multiplier),
#                 ),
#                 op=ast.Add(), right=_constant(salt),
#             ),
#             op=ast.BitAnd(), right=_constant(_WORD_MASK),
#         )

#     def _shield_assignment(
#         self,
#         statement: ast.Assign,
#         witness: str,
#         carrier: str,
#     ) -> List[ast.stmt]:
#         salt = self._rng.randrange(1 << 29, 1 << 51) | 1
#         mask_multiplier = self._rng.randrange(1 << 17, 1 << 33) | 1
#         witness_multiplier = self._rng.randrange(1 << 17, 1 << 33) | 1
#         witness_salt = self._rng.randrange(1 << 29, 1 << 51) | 1
#         mask_for_encode = self._carrier_mask(witness, salt, mask_multiplier)

#         encoded = ast.BinOp(
#             left=statement.value, op=ast.BitXor(), right=mask_for_encode,
#         )
#         target = statement.targets[0]
#         decoded = ast.BinOp(
#             left=_name(carrier), op=ast.BitXor(),
#             right=self._carrier_mask(witness, salt, mask_multiplier),
#         )
#         witness_update = ast.BinOp(
#             left=ast.BinOp(
#                 left=ast.BinOp(
#                     left=_name(witness), op=ast.Mult(),
#                     right=_constant(witness_multiplier),
#                 ),
#                 op=ast.BitXor(),
#                 right=ast.BinOp(
#                     left=_name(carrier), op=ast.BitAnd(), right=_constant(_WORD_MASK),
#                 ),
#             ),
#             op=ast.BitXor(), right=_constant(witness_salt),
#         )
#         statements = [
#             _assign(carrier, encoded),
#             ast.Assign(targets=[target], value=decoded),
#             _assign(
#                 witness,
#                 ast.BinOp(
#                     left=witness_update, op=ast.BitAnd(), right=_constant(_WORD_MASK),
#                 ),
#             ),
#         ]
#         for statement in statements:
#             mark_generated_tree(
#                 statement,
#                 'dataflow',
#                 blocked_passes=(
#                     'dataflow_shield', 'rename', 'string_vault',
#                     'constant_pool',
#                 ),
#             )
#         return statements

#     def _rewrite_function(self, function):
#         if getattr(function, '_pyobf_atomic_capability', False):
#             return function
#         body = list(function.body)
#         if not body:
#             return function
#         docstring: List[ast.stmt] = []
#         if (
#             isinstance(body[0], ast.Expr)
#             and isinstance(body[0].value, ast.Constant)
#             and isinstance(body[0].value.value, str)
#         ):
#             docstring.append(body.pop(0))

#         declarations = _Declarations()
#         for statement in body:
#             declarations.visit(statement)
#         known: Set[str] = set()
#         excluded = declarations.names
#         output: List[ast.stmt] = []
#         regions = 0
#         assignments = 0
#         local_names = _ScopeNames()
#         for statement in body:
#             local_names.visit(statement)
#         local_names.names.update(
#             argument.arg
#             for arguments in (
#                 function.args.posonlyargs,
#                 function.args.args,
#                 function.args.kwonlyargs,
#             )
#             for argument in arguments
#         )
#         if function.args.vararg is not None:
#             local_names.names.add(function.args.vararg.arg)
#         if function.args.kwarg is not None:
#             local_names.names.add(function.args.kwarg.arg)
#         self._used.update(local_names.names)
#         witness = self._fresh()
#         carrier = self._fresh()
#         witness_seed = self._rng.randrange(1 << 35, 1 << 60) | 1

#         for statement in body:
#             target_name = self._simple_target(statement)
#             if (
#                 target_name is not None
#                 and target_name not in excluded
#                 and not self._is_zero_initializer(statement)
#                 and self._is_proven_int(statement.value, known)
#             ):
#                 output.extend(self._shield_assignment(statement, witness, carrier))
#                 known.add(target_name)
#                 regions += 1
#                 assignments += 1
#                 continue
#             for written in self._written_names(statement):
#                 known.discard(written)
#             output.append(statement)

#         minimum = 2 if self._profile == 'adaptive' else 1
#         maximum = 10 if self._profile == 'adaptive' else 28
#         if assignments < minimum or assignments > maximum:
#             self.stats['skipped'] += 1
#             return function

#         initializer = _assign(witness, self._initial_witness(witness_seed))
#         mark_generated(
#             initializer,
#             'dataflow',
#             blocked_passes=('dataflow_shield', 'rename', 'string_vault', 'constant_pool'),
#         )
#         initializer._pyobf_dataflow_init = True
#         initializer._pyobf_dataflow_witness = witness
#         function._pyobf_dataflow_witness_name = witness
#         function._pyobf_dataflow_regions = assignments
#         function._pyobf_dataflow_initial_witness = (
#             (witness_seed ^ int(self._module_seal_secret)) & _WORD_MASK
#             if self._module_seal_secret is not None else witness_seed
#         )
#         function.body = docstring + [initializer] + output
#         self.stats['functions'] += 1
#         self.stats['regions'] += regions
#         self.stats['assignments'] += assignments
#         if self._progress is not None:
#             self._progress(
#                 '{} [line {}]: protected pure-int chain (assignments={})'.format(
#                     function.name, getattr(function, 'lineno', '?'), assignments,
#                 )
#             )
#         return function

#     def visit_Module(self, node: ast.Module):
#         self._used = set()
#         collector = _ScopeNames()
#         collector.visit(node)
#         self._used.update(collector.names)
#         if self._module_seal_name is not None:
#             self._used.add(self._module_seal_name)
#         self._used.update(self._module_drift_names)
#         self.stats = {'functions': 0, 'regions': 0, 'assignments': 0, 'skipped': 0}
#         node.body = [self.visit(statement) for statement in node.body]
#         if self._progress is not None:
#             self._progress(
#                 'profile={}, functions={}, assignments={}, skipped={}'.format(
#                     self._profile,
#                     self.stats['functions'],
#                     self.stats['assignments'],
#                     self.stats['skipped'],
#                 )
#             )
#         return node

#     def visit_FunctionDef(self, node: ast.FunctionDef):
#         if getattr(node, '_pyobf_structural_native_facade', False):
#             self.stats['skipped'] += 1
#             return node
#         node = self.generic_visit(node)
#         return self._rewrite_function(node)

#     def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):

#         return self.generic_visit(node)
from __future__ import annotations

import ast
import random
from typing import Callable, Iterable, List, Optional, Sequence, Set

from ...utils.names import private_name
from ..generated import mark_generated, mark_generated_tree

_WORD_MASK = (1 << 61) - 1
_SBOX_SIZE = 256
_LOW_BYTE = _SBOX_SIZE - 1

_BLOCKED = ('dataflow_shield', 'rename', 'string_vault', 'constant_pool')

def _name(identifier: str, ctx=ast.Load) -> ast.Name:
    return ast.Name(id=identifier, ctx=ctx())

def _constant(value: int) -> ast.Constant:
    node = ast.Constant(value=value)
    node._pyobf_dataflow_token = True
    return node

def _assign(identifier: str, value: ast.expr) -> ast.Assign:
    return ast.Assign(targets=[_name(identifier, ast.Store)], value=value)

def _prologue_index(body: Sequence[ast.stmt]) -> int:
    index = 0
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        index = 1
    while index < len(body):
        statement = body[index]
        if not isinstance(statement, ast.ImportFrom) or statement.module != '__future__':
            break
        index += 1
    return index

class _ScopeNames(ast.NodeVisitor):

    def __init__(self) -> None:
        self.names: Set[str] = set()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.names.add(node.name)
        return

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_Name(self, node: ast.Name) -> None:
        self.names.add(node.id)

    def visit_arg(self, node: ast.arg) -> None:
        self.names.add(node.arg)

class _Declarations(ast.NodeVisitor):

    def __init__(self) -> None:
        self.names: Set[str] = set()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Global(self, node: ast.Global) -> None:
        self.names.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.names.update(node.names)

class DataflowShield(ast.NodeTransformer):

    _ALLOWED_BINOPS = (
        ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod,
        ast.LShift, ast.RShift, ast.BitAnd, ast.BitOr, ast.BitXor,
    )
    _ALLOWED_UNARY = (ast.UAdd, ast.USub, ast.Invert)

    def __init__(
        self,
        seed: Optional[int] = None,
        profile: str = 'adaptive',
        progress: Optional[Callable[[str], None]] = None,
        module_seal_name: Optional[str] = None,
        module_seal_secret: Optional[int] = None,
        module_drift_names: Sequence[str] = (),
        require_deterministic_seed: bool = False,
    ) -> None:
        if require_deterministic_seed and seed is None:
            raise ValueError('dataflow shield requires an explicit seed')
        if profile not in ('adaptive', 'maximum'):
            raise ValueError('unknown dataflow profile {!r}'.format(profile))
        if module_seal_name is None and module_drift_names:
            raise ValueError('module drifts require an active seal name')
        if module_seal_name is not None and not module_seal_name.isidentifier():
            raise ValueError('module seal name must be a valid identifier')
        if (module_seal_name is None) != (module_seal_secret is None):
            raise ValueError('module seal name and secret must be supplied together')
        if len(set(module_drift_names)) != len(tuple(module_drift_names)):
            raise ValueError('module drift names must be unique')
        if any(not name.isidentifier() for name in module_drift_names):
            raise ValueError('module drift names must be valid identifiers')
        self._rng = random.Random(seed)
        self._profile = profile
        self._progress = progress
        self._module_seal_name = module_seal_name
        self._module_seal_secret = module_seal_secret
        self._module_drift_names = tuple(module_drift_names)
        self._used: Set[str] = set()
        self._mask_name = ''
        self._low_name = ''
        self._shift8_name = ''
        self._shift16_name = ''
        self._shift31_name = ''
        self._sbox_name = ''
        self._mul_a_name = ''
        self._mul_s_name = ''
        self._mul_a = 1
        self._mul_s = 1
        self._sbox: List[int] = []
        self.stats = {
            'functions': 0,
            'regions': 0,
            'assignments': 0,
            'skipped': 0,
        }

    def _fresh(self) -> str:
        while True:
            candidate = private_name(11, 19, self._rng)
            if candidate not in self._used:
                self._used.add(candidate)
                return candidate

    @staticmethod
    def _simple_target(statement: ast.stmt) -> Optional[str]:
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            return None
        target = statement.targets[0]
        return target.id if isinstance(target, ast.Name) else None

    @staticmethod
    def _is_zero_initializer(statement: ast.Assign) -> bool:
        return (
            isinstance(statement.value, ast.Constant)
            and statement.value.value == 0
            and not isinstance(statement.value.value, bool)
        )

    def _is_proven_int(self, expression: ast.AST, known: Set[str]) -> bool:
        if isinstance(expression, ast.Constant):
            return isinstance(expression.value, int) and not isinstance(
                expression.value, bool
            )
        if isinstance(expression, ast.Name):
            return isinstance(expression.ctx, ast.Load) and expression.id in known
        if isinstance(expression, ast.UnaryOp):
            return isinstance(expression.op, self._ALLOWED_UNARY) and self._is_proven_int(
                expression.operand, known
            )
        if isinstance(expression, ast.BinOp):
            return isinstance(expression.op, self._ALLOWED_BINOPS) and self._is_proven_int(
                expression.left, known
            ) and self._is_proven_int(expression.right, known)
        return False

    @staticmethod
    def _written_names(statement: ast.stmt) -> Iterable[str]:
        for node in ast.walk(statement):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                yield node.id

    def _initial_witness(self, seed: int) -> ast.expr:
        if self._module_seal_name is None:
            return _constant(seed)
        value: ast.expr = ast.BinOp(
            left=_constant(seed), op=ast.BitXor(), right=_name(self._module_seal_name),
        )
        for drift in self._module_drift_names:
            value = ast.BinOp(left=value, op=ast.BitXor(), right=_name(drift))
        return ast.BinOp(left=value, op=ast.BitAnd(), right=_constant(_WORD_MASK))

    def _sbox_read(self, source: str, shift: Optional[str]) -> ast.expr:
        if shift is None:
            index: ast.expr = ast.BinOp(
                left=_name(source), op=ast.BitAnd(), right=_name(self._low_name),
            )
        else:
            index = ast.BinOp(
                left=ast.BinOp(
                    left=_name(source), op=ast.RShift(), right=_name(shift),
                ),
                op=ast.BitAnd(),
                right=_name(self._low_name),
            )
        return ast.Subscript(
            value=_name(self._sbox_name), slice=index, ctx=ast.Load(),
        )

    def _mask_expression(self, witness: str) -> ast.expr:
        low = ast.BinOp(
            left=_name(witness), op=ast.BitAnd(), right=_name(self._low_name),
        )
        mixed = ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=self._sbox_read(witness, None), op=ast.Mult(),
                    right=_name(self._mul_a_name),
                ),
                op=ast.Add(),
                right=self._sbox_read(witness, self._shift8_name),
            ),
            op=ast.BitXor(),
            right=ast.BinOp(
                left=low, op=ast.Add(), right=_name(self._shift16_name),
            ),
        )
        rotation = ast.BinOp(
            left=ast.BinOp(
                left=_name(witness), op=ast.RShift(), right=_name(self._shift16_name),
            ),
            op=ast.BitAnd(),
            right=_name(self._shift31_name),
        )
        return ast.BinOp(
            left=ast.BinOp(
                left=mixed, op=ast.BitXor(),
                right=ast.BinOp(
                    left=_name(witness), op=ast.RShift(), right=rotation,
                ),
            ),
            op=ast.BitAnd(),
            right=_name(self._mask_name),
        )

    def _carrier_mask(self, witness: str, salt: int, multiplier: int) -> ast.expr:
        return ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(witness), op=ast.Mult(), right=_constant(multiplier),
                ),
                op=ast.Add(), right=_constant(salt),
            ),
            op=ast.BitAnd(), right=_constant(_WORD_MASK),
        )

    def _witness_expression(self, witness: str, carrier: str) -> ast.expr:
        return ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(witness), op=ast.Mult(),
                    right=_name(self._mul_s_name),
                ),
                op=ast.BitXor(),
                right=self._sbox_read(carrier, None),
            ),
            op=ast.BitAnd(),
            right=_name(self._mask_name),
        )

    def _shield_assignment(
        self,
        statement: ast.Assign,
        witness: str,
        carrier: str,
        mask_carrier: str,
    ) -> List[ast.stmt]:
        target = statement.targets[0]
        encoded = ast.BinOp(
            left=statement.value, op=ast.BitXor(), right=_name(mask_carrier),
        )
        decoded = ast.BinOp(
            left=_name(carrier), op=ast.BitXor(), right=_name(mask_carrier),
        )
        statements = [
            _assign(mask_carrier, self._mask_expression(witness)),
            _assign(carrier, encoded),
            ast.Assign(targets=[target], value=decoded),
            _assign(witness, self._witness_expression(witness, carrier)),
        ]
        for statement in statements:
            mark_generated_tree(
                statement,
                'dataflow',
                blocked_passes=_BLOCKED,
            )
        return statements

    def _rewrite_function(self, function):
        if getattr(function, '_pyobf_atomic_capability', False):
            return function
        body = list(function.body)
        if not body:
            return function
        docstring: List[ast.stmt] = []
        if (
            isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            docstring.append(body.pop(0))

        declarations = _Declarations()
        for statement in body:
            declarations.visit(statement)
        known: Set[str] = set()
        excluded = declarations.names
        output: List[ast.stmt] = []
        regions = 0
        assignments = 0
        local_names = _ScopeNames()
        for statement in body:
            local_names.visit(statement)
        local_names.names.update(
            argument.arg
            for arguments in (
                function.args.posonlyargs,
                function.args.args,
                function.args.kwonlyargs,
            )
            for argument in arguments
        )
        if function.args.vararg is not None:
            local_names.names.add(function.args.vararg.arg)
        if function.args.kwarg is not None:
            local_names.names.add(function.args.kwarg.arg)
        self._used.update(local_names.names)
        witness = self._fresh()
        carrier = self._fresh()
        mask_carrier = self._fresh()
        witness_seed = self._rng.randrange(1 << 35, 1 << 60) | 1

        for statement in body:
            target_name = self._simple_target(statement)
            if (
                target_name is not None
                and target_name not in excluded
                and not self._is_zero_initializer(statement)
                and self._is_proven_int(statement.value, known)
            ):
                output.extend(
                    self._shield_assignment(
                        statement, witness, carrier, mask_carrier,
                    )
                )
                known.add(target_name)
                regions += 1
                assignments += 1
                continue
            for written in self._written_names(statement):
                known.discard(written)
            output.append(statement)

        minimum = 2 if self._profile == 'adaptive' else 1
        maximum = 10 if self._profile == 'adaptive' else 28
        if assignments < minimum or assignments > maximum:
            self.stats['skipped'] += 1
            return function

        initializer = _assign(witness, self._initial_witness(witness_seed))
        mark_generated(
            initializer,
            'dataflow',
            blocked_passes=_BLOCKED,
        )
        initializer._pyobf_dataflow_init = True
        initializer._pyobf_dataflow_witness = witness
        function._pyobf_dataflow_witness_name = witness
        function._pyobf_dataflow_regions = assignments
        function._pyobf_dataflow_initial_witness = (
            (witness_seed ^ int(self._module_seal_secret)) & _WORD_MASK
            if self._module_seal_secret is not None else witness_seed
        )
        function.body = docstring + [initializer] + output
        self.stats['functions'] += 1
        self.stats['regions'] += regions
        self.stats['assignments'] += assignments
        if self._progress is not None:
            self._progress(
                '{} [line {}]: protected pure-int chain (assignments={})'.format(
                    function.name, getattr(function, 'lineno', '?'), assignments,
                )
            )
        return function

    def _allocate_shared(self) -> None:
        self._mask_name = self._fresh()
        self._low_name = self._fresh()
        self._shift8_name = self._fresh()
        self._shift16_name = self._fresh()
        self._shift31_name = self._fresh()
        self._sbox_name = self._fresh()
        self._mul_a_name = self._fresh()
        self._mul_s_name = self._fresh()
        self._mul_a = self._rng.randrange(1 << 15, 1 << 16) | 1
        self._mul_s = self._rng.randrange(1 << 15, 1 << 16) | 1
        self._sbox = [self._rng.randrange(_SBOX_SIZE) for _ in range(_SBOX_SIZE)]

    def _shared_prologue(self) -> List[ast.stmt]:
        statements = [
            _assign(self._mask_name, _constant(_WORD_MASK)),
            _assign(self._low_name, _constant(_LOW_BYTE)),
            _assign(self._shift8_name, _constant(8)),
            _assign(self._shift16_name, _constant(16)),
            _assign(self._shift31_name, _constant(31)),
            _assign(self._mul_a_name, _constant(self._mul_a)),
            _assign(self._mul_s_name, _constant(self._mul_s)),
            _assign(
                self._sbox_name,
                ast.Tuple(
                    elts=[_constant(value) for value in self._sbox],
                    ctx=ast.Load(),
                ),
            ),
        ]
        for statement in statements:
            mark_generated(statement, 'dataflow', blocked_passes=_BLOCKED)
        return statements

    def visit_Module(self, node: ast.Module):
        self._used = set()
        collector = _ScopeNames()
        collector.visit(node)
        self._used.update(collector.names)
        if self._module_seal_name is not None:
            self._used.add(self._module_seal_name)
        self._used.update(self._module_drift_names)
        self._allocate_shared()
        self.stats = {'functions': 0, 'regions': 0, 'assignments': 0, 'skipped': 0}
        node.body = [self.visit(statement) for statement in node.body]
        if self.stats['functions']:
            index = _prologue_index(node.body)
            node.body[index:index] = self._shared_prologue()
        if self._progress is not None:
            self._progress(
                'profile={}, functions={}, assignments={}, skipped={}'.format(
                    self._profile,
                    self.stats['functions'],
                    self.stats['assignments'],
                    self.stats['skipped'],
                )
            )
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef):
        if getattr(node, '_pyobf_structural_native_facade', False):
            self.stats['skipped'] += 1
            return node
        node = self.generic_visit(node)
        return self._rewrite_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        return self.generic_visit(node)
