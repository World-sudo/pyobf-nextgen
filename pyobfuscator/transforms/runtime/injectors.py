import ast
import builtins as _pyobf_builtins
import copy
import random
from typing import Optional, Callable
from ..control_flow.opaque import OpaquePredicateEngine
from ..generated import mark_generated, mark_generated_tree
from ...utils.names import arabic_short

def _n(id_: str, ctx: Callable = ast.Load) -> ast.Name:
    return ast.Name(id=id_, ctx=ctx())
def _c(v) -> ast.Constant:
    return ast.Constant(value=v)
def _assn(t: str, v) -> ast.Assign:
    return ast.Assign(targets=[_n(t, ast.Store)], value=v)
def _jn() -> str:
    return '_j_' + str(random.randint(10000, 99999))

class DocstringStripper(ast.NodeTransformer):
    def _strip(self, node):
        if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str):
            node.body.pop(0)
        return self.generic_visit(node)
    visit_FunctionDef = _strip; visit_AsyncFunctionDef = _strip; visit_ClassDef = _strip; visit_Module = _strip

class TypeHintStripper(ast.NodeTransformer):
    def visit_FunctionDef(self, node: ast.FunctionDef):
        node.returns = None
        for a in node.args.args + node.args.posonlyargs + node.args.kwonlyargs:
            a.annotation = None
        return self.generic_visit(node)
    visit_AsyncFunctionDef = visit_FunctionDef
    def visit_AnnAssign(self, node: ast.AnnAssign):
        return ast.Assign(targets=[node.target], value=self.visit(node.value)) if node.value else ast.Pass()

class SnippetPool:
    def __init__(self): self._pool: list = []
    def harvest(self, tree: ast.Module):
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.Expr, ast.AugAssign, ast.AnnAssign)):

                if any(isinstance(child, (ast.Await, ast.Yield, ast.YieldFrom, ast.AsyncFor, ast.AsyncWith)) for child in ast.walk(node)):
                    continue
                self._pool.append(node)
    @staticmethod
    def _str_to_chr(s: str) -> ast.expr:

        if len(s) == 0:
            return _c('')
        codes = [ord(c) for c in s]
        elt = ast.GeneratorExp(
            elt=ast.Call(func=_n('chr'), args=[_n('c')], keywords=[]),
            generators=[ast.comprehension(
                target=_n('c', ast.Store),
                iter=ast.List(elts=[_c(v) for v in codes], ctx=ast.Load()),
                ifs=[], is_async=0)])
        return ast.Call(
            func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
            args=[elt], keywords=[])
    def random_snippet(self, var_names: list) -> list:
        stmts = []
        for _ in range(random.randint(2, 6)):
            if self._pool:
                try:
                    orig = random.choice(self._pool)
                    m = copy.deepcopy(orig)

                    name_map = {}
                    for child in ast.walk(m):
                        if isinstance(child, ast.Name):
                            if child.id not in name_map:
                                name_map[child.id] = _jn()
                            child.id = name_map[child.id]
                        elif isinstance(child, ast.Constant):
                            if isinstance(child.value, int) and child.value != 0:
                                child.value = random.randint(-1000, 10000)
                            elif isinstance(child.value, str) and len(child.value) > 0:
                                child.value = random.choice(["debug","test","data","tmp","val","x","y","result"])
                    stmts.append(m)
                except: pass
        return stmts or [ast.Pass()]
    def _random_obfuscated_str(self) -> ast.expr:

        junk_str = random.choice(["debug","test","data","tmp","val","x","y","result"])
        return self._str_to_chr(junk_str)

class DeadCodeInjector(ast.NodeTransformer):
    def __init__(self, opaque: OpaquePredicateEngine, snippet_pool: SnippetPool = None, seed: Optional[int] = None):
        if seed is not None: random.seed(seed)
        self.opaque = opaque; self.snippets = snippet_pool or SnippetPool()
    def visit_FunctionDef(self, node: ast.FunctionDef):
        node = self.generic_visit(node)
        if any(isinstance(s, ast.Try) for s in node.body): return node
        args = [a.arg for a in node.args.args if a.arg != 'self']
        new_body = []
        for stmt in node.body:
            new_body.append(stmt)
            if random.random() < 0.5:
                fake = self._dead_block(args)
                if fake: new_body.append(fake)
        for _ in range(random.randint(1, 3)):
            fake = self._dead_block(args)
            if fake: new_body.append(fake)
        node.body = new_body; return node
    def _dead_block(self, args: list):
        if args:
            v = random.choice(args)
            intv = ast.Call(func=_n('len'), args=[ast.Call(func=_n('str'), args=[_n(v)], keywords=[])], keywords=[])
            test = self.opaque.always_false('__t__')
            self.opaque.replace_name(test, '__t__', intv)
            body = self.snippets.random_snippet(args)
        else:
            test = self.opaque.always_false('__t__')
            self.opaque.replace_name(test, '__t__', _c(random.randint(1, 9999)))
            body = [ast.Pass()]
        return mark_generated_tree(
            ast.If(test=test, body=body, orelse=[]),
            'injector:dead_code',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
            ),
        )

class CryptoFakeInjector(ast.NodeTransformer):
    def __init__(self, seed: Optional[int] = None):
        if seed is not None: random.seed(seed)
    def visit_FunctionDef(self, node: ast.FunctionDef):
        node = self.generic_visit(node)
        if any(isinstance(s, ast.Try) for s in node.body): return node
        node.body = self._preamble() + node.body
        return node
    def _preamble(self) -> list:
        s = []

        sbox_name = f'_fc_{random.randint(100000,999999)}'
        rk_name = f'_fc_{random.randint(100000,999999)}'
        mkn = f'_fc_{random.randint(100000,999999)}'
        iv_name = f'_fc_{random.randint(100000,999999)}'
        seed_name = f'_fc_{random.randint(100000,999999)}'
        dn = f'_fc_{random.randint(100000,999999)}'
        rn = f'_fc_{random.randint(100000,999999)}'
        exp_name = f'_fc_{random.randint(100000,999999)}'
        rm = f'_fc_{random.randint(100000,999999)}'
        da = f'_fc_{random.randint(100000,999999)}'
        db = f'_fc_{random.randint(100000,999999)}'

        sb = [random.randint(0, 255) for _ in range(256)]
        s.append(_assn(sbox_name, ast.List(elts=[_c(v) for v in sb], ctx=ast.Load())))
        nr = random.randint(8, 14)
        rks = [ast.List(elts=[_c(random.randint(0, 255)) for _ in range(16)], ctx=ast.Load()) for _ in range(nr)]
        s.append(_assn(rk_name, ast.List(elts=rks, ctx=ast.Load())))
        mk = [random.randint(0, 255) for _ in range(16)]
        s.append(_assn(mkn, ast.List(elts=[_c(b) for b in mk], ctx=ast.Load())))
        s.append(_assn(iv_name, ast.List(elts=[_c(random.randint(0, 255)) for _ in range(16)], ctx=ast.Load())))
        s.append(_assn(seed_name, _c(random.randint(0, 2 ** 32 - 1))))
        s.append(_assn(dn, _c(0)))
        for i in range(4):
            s.append(ast.AugAssign(target=_n(dn, ast.Store), op=ast.BitXor(),
                value=ast.BinOp(left=ast.Subscript(value=_n(mkn), slice=_c(i), ctx=ast.Load()), op=ast.LShift(), right=_c(i * 8))))

        rp = 0x10001 - random.randint(1, 100)
        rq = 0x10009 - random.randint(1, 100)
        s.append(_assn(rn, ast.BinOp(left=_c(rp), op=ast.Mult(), right=_c(rq))))
        s.append(_assn(exp_name, _c(65537)))
        s.append(_assn(rm, _c(random.randint(100, 9999))))
        s.append(ast.Expr(value=ast.Call(func=_n("pow"), args=[_n(rm), _n(exp_name), _n(rn)], keywords=[])))

        dp = 0x7FFFFFFF - random.randint(1, 9999)
        s.append(_assn(da, _c(random.randint(100, 999))))
        s.append(_assn(db, _c(random.randint(100, 999))))
        s.append(ast.Expr(value=ast.BinOp(
            left=ast.Call(func=_n("pow"), args=[_c(2), _n(da), _c(dp)], keywords=[]),
            op=ast.BitXor(),
            right=ast.Call(func=_n("pow"), args=[_c(2), _n(db), _c(dp)], keywords=[]))))
        for statement in s:
            mark_generated_tree(
                statement,
                'injector:crypto_fake',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'string_vault',
                    'constant_pool',
                ),
            )
        return s

class ExceptionInjector(ast.NodeTransformer):
    def __init__(self, opaque: OpaquePredicateEngine, seed: Optional[int] = None):
        if seed is not None: random.seed(seed)
        self._rng = random.Random(seed)
        self.opaque = opaque
        self._mask = (1 << 61) - 1

    def _update(self, trace: str, event: int, error: str = None) -> ast.Assign:
        mixed: ast.expr = ast.BinOp(
            left=_n(trace), op=ast.BitXor(), right=_c(event)
        )
        if error is not None:
            error_type = ast.Call(func=_n('type'), args=[_n(error)], keywords=[])
            error_identity = ast.Call(func=_n('id'), args=[error_type], keywords=[])
            mixed = ast.BinOp(left=mixed, op=ast.BitXor(), right=error_identity)
        value = ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=mixed,
                    op=ast.Mult(),
                    right=_c(self._rng.randrange(1 << 20, 1 << 35) | 1),
                ),
                op=ast.Add(),
                right=_c(self._rng.randrange(1 << 25, 1 << 45) | 1),
            ),
            op=ast.BitAnd(),
            right=_c(self._mask),
        )
        return mark_generated_tree(
            _assn(trace, value),
            'injector:exception_trace',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
            ),
        )

    @staticmethod
    def _safe_statement(statement: ast.stmt) -> bool:
        return not any(
            isinstance(child, (ast.Yield, ast.YieldFrom, ast.Await))
            for child in ast.walk(statement)
        )

    @staticmethod
    def _may_raise(statement: ast.stmt) -> bool:

        candidate = None
        if (
            isinstance(statement, ast.Assign)
            and all(isinstance(target, ast.Name) for target in statement.targets)
        ):
            candidate = statement.value
        elif isinstance(statement, ast.Expr):
            candidate = statement.value
        if candidate is not None and not any(
            isinstance(child, (ast.Name, ast.Call, ast.Attribute, ast.Subscript, ast.Pow))
            for child in ast.walk(candidate)
        ):
            try:
                expression = ast.Expression(body=copy.deepcopy(candidate))
                ast.fix_missing_locations(expression)
                eval(compile(expression, '<pyobfuscator-static>', 'eval'), {'__builtins__': {}})
                return False
            except Exception:
                pass
        risky = (
            ast.Call, ast.Attribute, ast.Subscript, ast.BinOp, ast.UnaryOp,
            ast.Compare, ast.BoolOp, ast.IfExp, ast.ListComp, ast.SetComp,
            ast.DictComp, ast.GeneratorExp,
        )
        return any(isinstance(child, risky) for child in ast.walk(statement))

    def visit_FunctionDef(self, node: ast.FunctionDef):
        node = self.generic_visit(node)
        trace = '_fc_trace_{:x}'.format(self._rng.getrandbits(48))
        initializer = _assn(trace, _c(self._rng.randrange(1 << 30, 1 << 50) | 1))
        mark_generated_tree(
            initializer,
            'injector:exception_trace',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
            ),
        )
        initializer._pyobf_trace_init = True
        new_body = []
        wrapped = False
        for stmt in node.body:
            if (
                isinstance(stmt, (ast.Assign, ast.Expr, ast.AugAssign))
                and self._safe_statement(stmt)
                and self._may_raise(stmt)
                and self._rng.random() < 0.65
                ):
                wrapped = True
                error_name = '_fc_error_{:x}'.format(self._rng.getrandbits(48))
                wrapper = ast.Try(
                    body=[stmt],
                    handlers=[ast.ExceptHandler(
                        type=_n('BaseException'),
                        name=error_name,
                        body=[
                            self._update(
                                trace,
                                self._rng.randrange(1 << 20, 1 << 40) | 1,
                                error_name,
                            ),
                            ast.Raise(exc=None, cause=None),
                        ],
                    )],
                    orelse=[self._update(
                        trace, self._rng.randrange(1 << 20, 1 << 40) | 1
                    )],
                    finalbody=[self._update(
                        trace, self._rng.randrange(1 << 20, 1 << 40) | 1
                    )],
                )
                mark_generated(
                    wrapper,
                    'injector:exception_trace',
                )
                for generated_part in (
                    *wrapper.handlers,
                    *wrapper.orelse,
                    *wrapper.finalbody,
                ):
                    mark_generated_tree(
                        generated_part,
                        'injector:exception_trace',
                        blocked_passes=(
                            'rename',
                            'dataflow_shield',
                            'string_vault',
                            'constant_pool',
                        ),
                    )
                new_body.append(wrapper)
            else: new_body.append(stmt)
        node.body = ([initializer] if wrapped else []) + new_body
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

class ForElseInjector(ast.NodeTransformer):
    def __init__(self, opaque: OpaquePredicateEngine, seed: Optional[int] = None):
        if seed is not None: random.seed(seed)
        self.opaque = opaque
    def _junk(self) -> list:
        dv = '_fe_' + str(random.randint(10000, 99999))
        result = [_assn(dv, _c(0))] + [
            _assn(
                _jn(),
                ast.BinOp(
                    ast.BinOp(_n(dv), ast.Mult(), _c(0)),
                    ast.Add(),
                    _c(random.randint(1, 999)),
                ),
            )
            for _ in range(random.randint(6, 15))
        ]
        for statement in result:
            mark_generated_tree(
                statement,
                'injector:for_else',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'string_vault',
                    'constant_pool',
                ),
            )
        return result
    def visit_For(self, node: ast.For):
        node = self.generic_visit(node)
        if not node.orelse and random.random() < 0.9: node.orelse = self._junk()
        return node
    def visit_While(self, node: ast.While):
        node = self.generic_visit(node)
        if not node.orelse and random.random() < 0.9: node.orelse = self._junk()
        return node

class MainDisguiser(ast.NodeTransformer):

    DEFAULT_BUILTINS = ('print', 'input', 'open')

    UNSAFE_CAPABILITIES = frozenset((
        'breakpoint', 'compile', 'dir', 'eval', 'exec', 'globals', 'help',
        'locals', 'super', 'vars', '__build_class__', '__import__',

        'getattr',
    ))

    PORTABLE_CAPABILITIES = frozenset((
        'abs', 'all', 'any', 'ascii', 'bin', 'bool', 'bytearray', 'bytes',
        'callable', 'chr', 'classmethod', 'complex', 'delattr', 'dict',
        'divmod', 'enumerate', 'filter', 'float', 'format', 'frozenset',
        'hasattr', 'hash', 'hex', 'id', 'input', 'int',
        'isinstance', 'issubclass', 'iter', 'len', 'list', 'map', 'max',
        'memoryview', 'min', 'next', 'object', 'oct', 'open', 'ord', 'pow',
        'print', 'property', 'range', 'repr', 'reversed', 'round', 'set',
        'setattr', 'slice', 'sorted', 'staticmethod', 'str', 'sum', 'tuple',
        'type', 'zip',
    ))

    @classmethod
    def normalize_builtin_names(cls, builtin_names=None) -> tuple:

        if builtin_names is None:
            values = cls.DEFAULT_BUILTINS
        elif isinstance(builtin_names, str):
            raise ValueError('builtin capability names must be an iterable of names, not one string')
        else:
            values = tuple(builtin_names)

        normalized = []
        seen = set()
        for name in values:
            if not isinstance(name, str) or not name.isidentifier():
                raise ValueError('builtin capability {!r} must be a valid identifier'.format(name))
            if name.startswith('__') or name in cls.UNSAFE_CAPABILITIES:
                raise ValueError(
                    'builtin capability {!r} is scope-sensitive or unsupported'.format(name)
                )
            if name not in cls.PORTABLE_CAPABILITIES:
                raise ValueError(
                    'builtin capability {!r} is not portable to Python 3.9+'.format(name)
                )
            target = getattr(_pyobf_builtins, name, None)
            if target is None or not callable(target):
                raise ValueError(
                    'builtin capability {!r} is not a callable standard builtin'.format(name)
                )
            if name not in seen:
                seen.add(name)
                normalized.append(name)
        return tuple(normalized)

    def __init__(
        self,
        opaque: OpaquePredicateEngine,
        seed: Optional[int] = None,
        builtin_names=None,
        profile: str = 'adaptive',
        module_drift_names=(),
    ):
        self.opaque = opaque
        self._rng = random.Random(seed)
        self._builtin_names = self.normalize_builtin_names(builtin_names)
        if profile not in ('adaptive', 'maximum'):
            raise ValueError('unknown capability profile {!r}'.format(profile))
        if len(set(module_drift_names)) != len(tuple(module_drift_names)):
            raise ValueError('module drift names must be unique')
        if any(not name.isidentifier() for name in module_drift_names):
            raise ValueError('module drift names must be valid identifiers')
        self._profile = profile
        self._module_drift_names = tuple(module_drift_names)
        self._used = set()
        self._sites = []
        self.stats = {
            'sites': 0,
            'shards': 0,
            'drift_consumers': 0,
            'descriptor_slots': 0,
            'descriptor_rings': 0,
            'descriptor_rewrites': 0,
            'key_shares': 0,
        }

    def _drift_or_ast(self) -> ast.expr:

        if not self._module_drift_names:
            return _c(0)
        value: ast.expr = _n(self._module_drift_names[0])
        for name in self._module_drift_names[1:]:
            value = ast.BinOp(left=value, op=ast.BitOr(), right=_n(name))
        return value

    def _drift_or_source(self) -> str:
        if not self._module_drift_names:
            return '0'
        return ' | '.join(self._module_drift_names)

    @staticmethod
    def _bound_names(node: ast.AST) -> set:
        bound = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                bound.add(child.id)
            elif isinstance(child, ast.arg):
                bound.add(child.arg)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bound.add(child.name)
            elif isinstance(child, (ast.Import, ast.ImportFrom)):
                for alias in child.names:
                    bound.add(alias.asname or alias.name.split('.')[0])
        return bound

    def _fresh(self, used: set) -> str:
        while True:

            size = self._rng.randrange(11, 19)
            candidate = '_' + ''.join(
                self._rng.choice('abcdefghijklmnopqrstuvwxyz')
                for _ in range(size)
            )
            if candidate not in used:
                used.add(candidate)
                return candidate

    @staticmethod
    def _main_guard(test: ast.AST):
        if not isinstance(test, ast.Compare):
            return None
        if len(test.ops) != 1 or not isinstance(test.ops[0], ast.Eq):
            return None
        if len(test.comparators) != 1:
            return None
        left, right = test.left, test.comparators[0]
        if (
            isinstance(left, ast.Name) and left.id == '__name__'
            and isinstance(right, ast.Constant) and right.value == '__main__'
        ):
            return True
        if (
            isinstance(right, ast.Name) and right.id == '__name__'
            and isinstance(left, ast.Constant) and left.value == '__main__'
        ):
            return True
        return None

    def _site_ref(self, builtin_name: str) -> ast.Name:

        site = self._fresh(self._used)
        key_shares, key_layout = self._capability_key_shares(builtin_name)
        self._sites.append({
            'name': site,
            'builtin': builtin_name,

            'key_shares': key_shares,
            'key_layout': key_layout,
            'ticket': self._rng.randrange(1 << 30, (1 << 61) - 1),
            'multiplier': self._rng.randrange(1 << 20, 1 << 42) | 1,
            'epoch_multiplier': self._rng.randrange(1 << 20, 1 << 42) | 1,
            'codebook_multiplier_a': self._rng.randrange(1 << 20, 1 << 42) | 1,
            'codebook_multiplier_b': self._rng.randrange(1 << 20, 1 << 42) | 1,
            'slot_multiplier': self._rng.randrange(1 << 20, 1 << 42) | 1,
            'twist': self._rng.randrange(1 << 27, 1 << 51),
            'binding_seed': self._rng.randrange(1 << 30, (1 << 61) - 1),
        })
        return _n(site)

    def _capability_key_shares(self, builtin_name: str):

        share_count = 2 if self._profile == 'adaptive' else min(4, len(builtin_name))
        positions = list(range(len(builtin_name)))
        self._rng.shuffle(positions)
        buckets = [[] for _ in range(share_count)]
        for ordinal, position in enumerate(positions):
            buckets[ordinal % share_count].append((position, builtin_name[position]))

        locations = {}
        shares = []
        for share_index, bucket in enumerate(buckets):
            self._rng.shuffle(bucket)
            shares.append(''.join(character for _, character in bucket))
            for character_index, (position, _) in enumerate(bucket):
                locations[position] = (share_index, character_index)
        return tuple(shares), tuple(
            locations[position] for position in range(len(builtin_name))
        )

    @staticmethod
    def _namespace_expr() -> ast.Call:

        return ast.Call(
            func=_n('getattr'),
            args=[
                ast.Lambda(
                    args=ast.arguments(
                        posonlyargs=[], args=[], kwonlyargs=[],
                        kw_defaults=[], defaults=[], vararg=None, kwarg=None,
                    ),
                    body=_c(0),
                ),
                _c('__globals__'),
            ],
            keywords=[],
        )

    def _main_entry_machine(self, body: list, orelse: list) -> list:

        selector_name = self._fresh(self._used)
        route_name = self._fresh(self._used)
        state_name = self._fresh(self._used)
        drift_name = self._fresh(self._used) if self._module_drift_names else None
        main_code = self._rng.randrange(1 << 35, 1 << 52)
        terminal_code = self._rng.randrange(1 << 35, 1 << 52)
        while terminal_code == main_code:
            terminal_code = self._rng.randrange(1 << 35, 1 << 52)

        other_code = terminal_code
        if orelse:
            other_code = self._rng.randrange(1 << 35, 1 << 52)
            while other_code in {main_code, terminal_code}:
                other_code = self._rng.randrange(1 << 35, 1 << 52)

        runtime_name = ast.Subscript(
            value=self._namespace_expr(),
            slice=_c('__name__'),
            ctx=ast.Load(),
        )
        selector = _assn(
            selector_name,
            ast.Compare(
                left=runtime_name,
                ops=[ast.Eq()],
                comparators=[_c('__main__')],
            ),
        )

        routes = _assn(
            route_name,
            ast.Tuple(elts=[_c(other_code), _c(main_code)], ctx=ast.Load()),
        )
        initial_state = _assn(
            state_name,
            ast.Subscript(
                value=_n(route_name),

                slice=(
                    ast.BinOp(
                        left=_n(selector_name), op=ast.Add(),
                        right=ast.BinOp(
                            left=_n(drift_name), op=ast.Mult(), right=_c(2),
                        ),
                    ) if drift_name is not None else _n(selector_name)
                ),
                ctx=ast.Load(),
            ),
        )
        main_case = ast.If(
            test=ast.Compare(
                left=_n(state_name), ops=[ast.Eq()], comparators=[_c(main_code)],
            ),
            body=list(body) + [_assn(state_name, _c(terminal_code))],
            orelse=[],
        )
        dispatcher_body = [main_case]
        if orelse:
            dispatcher_body[0].orelse = [ast.If(
                test=ast.Compare(
                    left=_n(state_name), ops=[ast.Eq()],
                    comparators=[_c(other_code)],
                ),
                body=list(orelse) + [_assn(state_name, _c(terminal_code))],
                orelse=[],
            )]
        machine = ast.While(
            test=ast.Compare(
                left=_n(state_name), ops=[ast.NotEq()],
                comparators=[_c(terminal_code)],
            ),
            body=dispatcher_body,
            orelse=[],
        )

        cleanup = ast.Delete(targets=[
            _n(selector_name, ast.Del),
            _n(route_name, ast.Del),
            _n(state_name, ast.Del),
            *([_n(drift_name, ast.Del)] if drift_name is not None else []),
        ])
        result = [
            selector,
            routes,
        ]
        if drift_name is not None:
            result.append(_assn(drift_name, self._drift_or_ast()))
            self.stats['drift_consumers'] += 1
        result.extend([
            initial_state,
            ast.Try(body=[machine], handlers=[], orelse=[], finalbody=[cleanup]),
        ])
        # The machine owns the surrounding control flow, but its ``body`` and
        # ``orelse`` lists contain the original module statements.  Mark the
        # generated scaffolding while leaving those business statements
        # eligible for the remaining maximum-profile passes.
        for statement in (selector, routes, initial_state, cleanup):
            mark_generated_tree(
                statement,
                'injector:main_machine',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'constant_pool',
                ),
            )
        if drift_name is not None:
            mark_generated_tree(
                result[2],
                'injector:main_machine',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'constant_pool',
                ),
            )
        mark_generated(machine, 'injector:main_machine')
        mark_generated_tree(
            machine.test,
            'injector:main_machine',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'constant_pool',
            ),
        )
        for case in dispatcher_body:
            mark_generated(case, 'injector:main_machine')
            mark_generated_tree(
                case.test,
                'injector:main_machine',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'constant_pool',
                ),
            )
            mark_generated_tree(
                case.body[-1],
                'injector:main_machine',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'constant_pool',
                ),
            )
            for nested_case in case.orelse:
                mark_generated(nested_case, 'injector:main_machine')
                mark_generated_tree(
                    nested_case.test,
                    'injector:main_machine',
                    blocked_passes=(
                        'rename',
                        'dataflow_shield',
                        'constant_pool',
                    ),
                )
                mark_generated_tree(
                    nested_case.body[-1],
                    'injector:main_machine',
                    blocked_passes=(
                        'rename',
                        'dataflow_shield',
                        'constant_pool',
                    ),
                )
        return result

    @staticmethod
    def _descriptor_guard(
        epoch: int,
        ticket: int,
        codebook_a: list,
        codebook_b: list,
        turn: int,
        ring_mask: int,
        twist: int,
        slot_multiplier: int,
        drift: int = 0,
    ) -> int:

        return (
            epoch
            ^ ticket
            ^ codebook_a[turn]
            ^ codebook_b[(turn + 1) & ring_mask]
            ^ twist
            ^ ((turn + 1) * slot_multiplier)
            ^ drift
        ) & ((1 << 61) - 1)

    def _site_state(
        self,
        site: dict,
        ring_width: int,
    ) -> list:

        ring_mask = ring_width - 1
        word_mask = (1 << 61) - 1
        codebook_a = [
            self._rng.randrange(1 << 20, word_mask) | 1
            for _ in range(ring_width)
        ]
        codebook_b = [
            self._rng.randrange(1 << 20, word_mask) | 1
            for _ in range(ring_width)
        ]
        epochs = [
            self._rng.randrange(1 << 20, 1 << 50) | 1
            for _ in range(ring_width)
        ]
        records = [
            site['binding_seed'] ^ self._descriptor_guard(
                epoch, site['ticket'], codebook_a, codebook_b, turn,
                ring_mask, site['twist'], site['slot_multiplier'],
            )
            for turn, epoch in enumerate(epochs)
        ]
        state = {
            'records': self._fresh(self._used),
            'epochs': self._fresh(self._used),
            'turns': self._fresh(self._used),
            'codebook_a': self._fresh(self._used),
            'codebook_b': self._fresh(self._used),
            'ring_width': ring_width,
            'ring_mask': ring_mask,
        }
        site['state'] = state
        result = [
            _assn(
                state['records'],
                ast.List(elts=[_c(value) for value in records], ctx=ast.Load()),
            ),
            _assn(
                state['epochs'],
                ast.List(elts=[_c(value) for value in epochs], ctx=ast.Load()),
            ),
            _assn(state['turns'], ast.List(elts=[_c(0)], ctx=ast.Load())),
            _assn(
                state['codebook_a'],
                ast.List(elts=[_c(value) for value in codebook_a], ctx=ast.Load()),
            ),
            _assn(
                state['codebook_b'],
                ast.List(elts=[_c(value) for value in codebook_b], ctx=ast.Load()),
            ),
        ]
        for statement in result:
            mark_generated_tree(
                statement,
                'injector:site_state',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'string_vault',
                    'constant_pool',
                ),
            )
        return result

    def _site_helper(self, site: dict) -> ast.FunctionDef:

        state = site['state']
        args_name = self._fresh(self._used)
        kwargs_name = self._fresh(self._used)
        share_names = [
            self._fresh(self._used) for _ in site['key_shares']
        ]
        names = {
            'site': site['name'],
            'args': args_name,
            'kwargs': kwargs_name,
            'records': state['records'],
            'epochs': state['epochs'],
            'turns': state['turns'],
            'codebook_a': state['codebook_a'],
            'codebook_b': state['codebook_b'],
            'ring_mask': state['ring_mask'],
            'word_mask': (1 << 61) - 1,
            'ticket': site['ticket'],
            'multiplier': site['multiplier'],
            'epoch_multiplier': site['epoch_multiplier'],
            'codebook_multiplier_a': site['codebook_multiplier_a'],
            'codebook_multiplier_b': site['codebook_multiplier_b'],
            'slot_multiplier': site['slot_multiplier'],
            'twist': site['twist'],
            'drift_source': self._drift_or_source(),
            'turn': self._fresh(self._used),
            'epoch': self._fresh(self._used),
            'drift': self._fresh(self._used),
            'guard': self._fresh(self._used),
            'binding': self._fresh(self._used),
            'next_turn': self._fresh(self._used),
            'next_binding': self._fresh(self._used),
            'next_epoch': self._fresh(self._used),
            'a_index': self._fresh(self._used),
            'b_index': self._fresh(self._used),
            'next_guard': self._fresh(self._used),
            'key': self._fresh(self._used),
            'namespace': self._fresh(self._used),
            'builtins': self._fresh(self._used),
            'selector': self._fresh(self._used),
        }
        drift_expression = (
            '({}) & {}'.format(
                self._drift_or_source(), names['word_mask'],
            ) if self._module_drift_names else '0'
        )
        names['drift_expression'] = drift_expression

        markers = [
            '__pyobfuscator_capability_marker_{}_{}__'.format(
                self._rng.getrandbits(64), ordinal,
            )
            for ordinal in range(len(share_names))
        ]
        names['share_assignments'] = '\n'.join(
            '    {} = {!r}'.format(name, marker)
            for name, marker in zip(share_names, markers)
        )
        names['key_expression'] = ' + '.join(
            '{}[{}]'.format(share_names[share_index], character_index)
            for share_index, character_index in site['key_layout']
        )
        source = '''
def {site}(*{args}, **{kwargs}):
    {turn} = {turns}[0]
    {epoch} = {epochs}[{turn}]
    {drift} = {drift_expression}
    {guard} = ({epoch} ^ {ticket} ^ {codebook_a}[{turn}] ^ {codebook_b}[({turn} + 1) & {ring_mask}] ^ {twist} ^ (({turn} + 1) * {slot_multiplier}) ^ {drift}) & {word_mask}
    {binding} = {records}[{turn}] ^ {guard}
    {next_turn} = ({turn} + 1) & {ring_mask}
    {next_binding} = (({binding} * {multiplier}) + {epoch} + {ticket} + {codebook_a}[({binding} ^ {epoch} ^ {drift}) & {ring_mask}] + {codebook_b}[(({binding} >> 7) + {turn} + {drift}) & {ring_mask}] + {twist}) & {word_mask}
    {next_epoch} = ({epochs}[{next_turn}] + (({binding} ^ {next_binding} ^ {ticket} ^ {drift}) * {epoch_multiplier}) + {codebook_a}[({next_turn} + {turn}) & {ring_mask}] + {codebook_b}[({next_turn} + ({binding} >> 11)) & {ring_mask}]) & {word_mask}
{share_assignments}
    {key} = {key_expression}
    {a_index} = ({turn} ^ {binding} ^ {drift}) & {ring_mask}
    {b_index} = ({next_turn} ^ ({binding} >> 7) ^ {drift}) & {ring_mask}
    {codebook_a}[{a_index}] = ({codebook_a}[{a_index}] * {codebook_multiplier_a} + {next_binding} + {epoch} + {ticket} + {codebook_b}[{b_index}]) & {word_mask}
    {codebook_b}[{b_index}] = ({codebook_b}[{b_index}] * {codebook_multiplier_b} + {next_binding} + {next_epoch} + {ticket} + {codebook_a}[{a_index}]) & {word_mask}
    {next_guard} = ({next_epoch} ^ {ticket} ^ {codebook_a}[{next_turn}] ^ {codebook_b}[({next_turn} + 1) & {ring_mask}] ^ {twist} ^ (({next_turn} + 1) * {slot_multiplier}) ^ {drift}) & {word_mask}
    {records}[{next_turn}] = {next_binding} ^ {next_guard}
    {epochs}[{next_turn}] = {next_epoch}
    {turns}[0] = {next_turn}
    {namespace} = getattr((lambda: 0), '__globals__')
    {builtins} = {namespace}['__builtins__']
    {selector} = getattr({builtins}, '__getitem__', None)
    return ({selector}({key}) if {selector} is not None else getattr({builtins}, {key}))(*{args}, **{kwargs})
'''.format(**names)
        helper = ast.parse(source).body[0]
        assert isinstance(helper, ast.FunctionDef)
        marker_nodes = {}
        for node in ast.walk(helper):
            if isinstance(node, ast.Constant) and node.value in markers:
                marker_nodes[node.value] = node
        if len(marker_nodes) != len(markers):
            raise RuntimeError('capability key share marker allocation was ambiguous')
        for marker, fragment in zip(markers, site['key_shares']):
            marker_node = marker_nodes[marker]
            marker_node.value = fragment
            marker_node._pyobf_capability_binding = {
                'initial': site['binding_seed'],
                'binding_name': names['binding'],
                'next_binding_name': names['next_binding'],
            }

        mark_generated_tree(
            helper,
            'injector:capability',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'constant_pool',
                'flatten',
            ),
        )
        helper._pyobf_atomic_capability = True
        return helper

    def _helpers(self) -> list:
        if not self._sites:
            return []

        ring_width = 2 if self._profile == 'adaptive' else 4
        state_statements = []
        helpers = []
        for site in self._sites:
            state_statements.extend(
                self._site_state(site, ring_width)
            )
            helpers.append(self._site_helper(site))

        self.stats['shards'] = len(self._sites)
        self.stats['sites'] = len(self._sites)
        self.stats['descriptor_rings'] = len(self._sites)
        self.stats['descriptor_slots'] = len(self._sites) * ring_width
        self.stats['descriptor_rewrites'] = len(self._sites)
        self.stats['key_shares'] = sum(
            len(site['key_shares']) for site in self._sites
        )
        if self._module_drift_names:
            self.stats['drift_consumers'] += len(helpers)
        return [*state_statements, *helpers]

    def visit_Module(self, node: ast.Module):
        used = {
            child.id for child in ast.walk(node) if isinstance(child, ast.Name)
        }
        used.update(
            child.arg for child in ast.walk(node) if isinstance(child, ast.arg)
        )
        self._used = used
        self._used.update(self._module_drift_names)
        self._sites = []
        self.stats = {
            'sites': 0,
            'shards': 0,
            'drift_consumers': 0,
            'descriptor_slots': 0,
            'descriptor_rings': 0,
            'descriptor_rewrites': 0,
            'key_shares': 0,
        }

        bound = self._bound_names(node)
        redirectable = set(self._builtin_names) - bound
        found_guard = False
        found_name_load = False
        redirected_call = False

        class Rewriter(ast.NodeTransformer):
            def visit_Module(inner_self, module):
                nonlocal found_guard
                rewritten = []
                for statement in module.body:
                    if MainDisguiser._main_guard(getattr(statement, 'test', None)):
                        found_guard = True
                        body = [inner_self.visit(child) for child in statement.body]
                        orelse = [inner_self.visit(child) for child in statement.orelse]
                        rewritten.extend(self._main_entry_machine(body, orelse))
                    else:
                        rewritten.append(inner_self.visit(statement))
                module.body = rewritten
                return module

            def visit_If(inner_self, statement):
                statement.test = inner_self.visit(statement.test)
                statement.body = [inner_self.visit(child) for child in statement.body]
                statement.orelse = [inner_self.visit(child) for child in statement.orelse]
                return statement

            def visit_Name(inner_self, name):
                nonlocal found_name_load
                if isinstance(name.ctx, ast.Load) and name.id == '__name__':
                    found_name_load = True
                    return ast.Subscript(
                        value=self._namespace_expr(),
                        slice=_c('__name__'),
                        ctx=ast.Load(),
                    )
                return name

            def visit_Call(inner_self, call):
                nonlocal redirected_call
                call = inner_self.generic_visit(call)
                if (
                    isinstance(call.func, ast.Name)
                    and call.func.id in redirectable
                ):
                    redirected_call = True
                    call.func = self._site_ref(call.func.id)
                return call

        node = Rewriter().visit(node)
        if found_guard or found_name_load or redirected_call or self._sites:
            insert_at = 0
            while (
                insert_at < len(node.body)
                and isinstance(node.body[insert_at], ast.ImportFrom)
                and node.body[insert_at].module == '__future__'
            ):
                insert_at += 1
            node.body[insert_at:insert_at] = self._helpers()
        return node

class FakeImportTrap(ast.NodeTransformer):
    FAKE = ['_secret_crypto_core','_internal_aes_engine','_native_rsa_bridge','_hidden_socket_bridge','_license_validator','_kernel32_bridge']
    def __init__(self, seed: Optional[int] = None):
        if seed is not None: random.seed(seed)
    def _build_deep_trap(self, mod: str) -> ast.stmt:

        inner_body = [_assn(_jn(), _c(random.randint(1, 9999)))]
        opaque = OpaquePredicateEngine(seed=random.randint(1, 99999))
        dv = f'_fi_{random.randint(10000, 99999)}'
        always_false = opaque.always_false(dv)
        opaque.replace_name(always_false, dv, _c(random.randint(1, 9999)))
        trap = ast.Try(
            body=[ast.Import(names=[ast.alias(name=mod, asname=None)])],
            handlers=[ast.ExceptHandler(type=None, name=None, body=inner_body)],
            orelse=[ast.If(
                test=always_false,
                body=[ast.Expr(value=ast.Call(func=_n('getattr'),
                    args=[ast.Call(func=_n('__import__'), args=[_c('sys')], keywords=[]),
                          _c('_%s' % random.choice(['trace','profile','debug']))],
                    keywords=[]))],
                orelse=[])],
            finalbody=[ast.Pass()])
        return mark_generated_tree(
            trap,
            'injector:fake_import',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
            ),
        )
    def visit_Module(self, node: ast.Module):
        node = self.generic_visit(node)
        for _ in range(random.randint(1, 2)):
            mod = random.choice(self.FAKE)
            pos = random.randint(0, len(node.body))
            node.body.insert(pos, self._build_deep_trap(mod))
        return node

class FakeClassInjector(ast.NodeTransformer):

    def __init__(self, seed: Optional[int] = None):
        self.seed = seed

class FakeDecryptRoutine(ast.NodeTransformer):

    def __init__(self, seed: Optional[int] = None):
        self.seed = seed
