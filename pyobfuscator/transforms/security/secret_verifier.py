from __future__ import annotations

import ast
import hashlib
import random
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ...utils.names import private_name

_SALT_BYTES = 16
_VERIFIER_BYTES = 32
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_STREAM_PERSON = b'pyobfv01'
_STATE_PERSON = b'pyobfs01'

def _static_string(node: ast.AST, names: Dict[str, str]) -> Optional[str]:

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_string(node.left, names)
        right = _static_string(node.right, names)
        if left is not None and right is not None:
            return left + right
    return None

def _statement_target_names(statement: ast.stmt) -> Iterable[str]:
    if isinstance(statement, ast.Assign):
        for target in statement.targets:
            if isinstance(target, ast.Name):
                yield target.id
    elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
        yield statement.target.id
    elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        yield statement.name
    elif isinstance(statement, (ast.Import, ast.ImportFrom)):
        for alias in statement.names:
            yield alias.asname or alias.name.split('.')[0]

class _LexicalCollector(ast.NodeVisitor):

    def __init__(self) -> None:
        self.nodes: List[ast.AST] = []

    def generic_visit(self, node: ast.AST) -> None:
        self.nodes.append(node)
        super().generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef

def _lexical_nodes(statements: Sequence[ast.stmt]) -> List[ast.AST]:
    collector = _LexicalCollector()
    for statement in statements:
        collector.visit(statement)
    return collector.nodes

def _is_in_suite(statements: Sequence[ast.stmt], candidate: ast.AST) -> bool:
    return any(node is candidate for node in _lexical_nodes(statements))

def _has_unsafe_reflection(node: ast.Module) -> bool:

    reflective_builtins = {'globals', 'locals', 'vars'}
    reflective_attributes = {'__code__', '__globals__', '_getframe'}
    for item in ast.walk(node):
        if (
            isinstance(item, ast.Name)
            and isinstance(item.ctx, ast.Load)
            and item.id in reflective_builtins | {'inspect'}
        ):
            return True
        if isinstance(item, ast.Attribute) and item.attr in reflective_attributes:
            return True
        if isinstance(item, ast.Import):
            if any(alias.name == 'inspect' for alias in item.names):
                return True
        if isinstance(item, ast.ImportFrom) and item.module == 'inspect':
            return True
    return False

def _bytes_expr(value: bytes) -> ast.Call:
    return ast.Call(
        func=ast.Name(id='bytes', ctx=ast.Load()),
        args=[ast.Tuple(elts=[ast.Constant(item) for item in value], ctx=ast.Load())],
        keywords=[],
    )

@dataclass(frozen=True)
class _StaticBinding:
    name: str
    statement: ast.Assign
    value: str

class _SuccessValueProtector(ast.NodeTransformer):

    def __init__(
        self,
        owner: 'LocalSecretVerifierLowering',
        material_name: str,
        aliases: Dict[str, str],
    ) -> None:
        self._owner = owner
        self._material_name = material_name
        self._aliases = aliases
        self.replacements = 0

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        return node

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef

    def visit_JoinedStr(self, node: ast.JoinedStr) -> ast.AST:

        for item in node.values:
            if isinstance(item, ast.FormattedValue):
                item.value = self.visit(item.value)
                if item.format_spec is not None:
                    item.format_spec = self.visit(item.format_spec)
        return node

    def visit_Name(self, node: ast.Name) -> ast.AST:
        if isinstance(node.ctx, ast.Load) and node.id in self._aliases:
            self.replacements += 1
            return self._owner._unseal_call(self._material_name, self._aliases[node.id])
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str):
            self.replacements += 1
            return self._owner._unseal_call(self._material_name, node.value)
        return node

class _ScopeLowerer(ast.NodeTransformer):

    def __init__(self, owner: 'LocalSecretVerifierLowering', candidates: Set[str]) -> None:
        self._owner = owner
        self._candidates = candidates

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        return node

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef

    def _match(self, test: ast.AST) -> Optional[Tuple[ast.Name, _StaticBinding]]:
        if not isinstance(test, ast.Compare):
            return None
        if len(test.ops) != 1 or not isinstance(test.ops[0], ast.Eq):
            return None
        if len(test.comparators) != 1:
            return None
        left, right = test.left, test.comparators[0]
        if isinstance(left, ast.Name) and left.id in self._candidates:
            candidate, secret_node = left, right
        elif isinstance(right, ast.Name) and right.id in self._candidates:
            candidate, secret_node = right, left
        else:
            return None
        return self._owner._eligible_secret(candidate, secret_node)

    def visit_If(self, node: ast.If) -> ast.AST:

        node = self.generic_visit(node)
        matched = self._match(node.test)
        if matched is None:
            return node
        candidate, binding = matched
        material_name = self._owner._fresh()
        node.test = ast.Compare(
            left=ast.NamedExpr(
                target=ast.Name(id=material_name, ctx=ast.Store()),
                value=ast.Call(
                    func=ast.Name(id=self._owner._verify_name, ctx=ast.Load()),
                    args=[ast.Name(id=candidate.id, ctx=ast.Load())],
                    keywords=[],
                ),
            ),
            ops=[ast.IsNot()],
            comparators=[ast.Constant(value=None)],
        )
        aliases = self._owner._response_aliases(node.body)
        protector = _SuccessValueProtector(self._owner, material_name, aliases)
        node.body = [protector.visit(statement) for statement in node.body]
        self._owner._removed_bindings.add(id(binding.statement))
        self._owner.stats['comparisons'] += 1
        self._owner.stats['protected_response_aliases'] += len(aliases)
        self._owner.stats['protected_response_literals'] += protector.replacements
        return node

class LocalSecretVerifierLowering(ast.NodeTransformer):

    def __init__(
        self,
        seed: Optional[int] = None,
        profile: str = 'adaptive',
        progress: Optional[Callable[[str], None]] = None,
    ) -> None:
        if profile not in ('adaptive', 'maximum'):
            raise ValueError('unknown secret verifier profile {!r}'.format(profile))
        self._rng = random.Random(seed)
        self._profile = profile
        self._progress = progress
        self._used_names: Set[str] = set()
        self._bindings: Dict[str, _StaticBinding] = {}
        self._loads: Dict[str, List[ast.Name]] = {}
        self._removed_bindings: Set[int] = set()
        self._module_input_shadowed = False
        self._unsafe_reflection = False
        self._secret_value: Optional[str] = None
        self._salt = b''
        self._verifier = b''
        self._verify_name = ''
        self._unseal_name = ''
        self._salt_name = ''
        self._verifier_name = ''
        self._hashlib_name = ''
        self._hmac_name = ''
        self.stats = {
            'comparisons': 0,
            'protected_response_aliases': 0,
            'protected_response_literals': 0,
            'skipped_input_shadowed': 0,
            'skipped_non_unique_secret': 0,
            'skipped_unsafe_reflection': 0,
        }

    def _fresh(self) -> str:
        while True:
            candidate = private_name(11, 19, self._rng)
            if candidate not in self._used_names:
                self._used_names.add(candidate)
                return candidate

    def _prepare(self, node: ast.Module) -> None:
        self._used_names = {
            item.id for item in ast.walk(node) if isinstance(item, ast.Name)
        }
        self._used_names.update(
            item.arg for item in ast.walk(node) if isinstance(item, ast.arg)
        )
        self._used_names.update(
            item.name for item in ast.walk(node)
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        module_strings: Dict[str, str] = {}
        stores: Dict[str, List[ast.Assign]] = {}
        for statement in node.body:
            if (
                isinstance(statement, ast.Assign)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
            ):
                name = statement.targets[0].id
                value = _static_string(statement.value, module_strings)
                stores.setdefault(name, []).append(statement)
                if value is None:
                    module_strings.pop(name, None)
                else:
                    module_strings[name] = value
            else:
                for name in _statement_target_names(statement):
                    module_strings.pop(name, None)
        self._bindings = {
            name: _StaticBinding(name, stores[name][0], value)
            for name, value in module_strings.items()
            if len(stores.get(name, ())) == 1
        }
        self._loads = {}
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load):
                self._loads.setdefault(item.id, []).append(item)
        self._module_input_shadowed = any(
            name == 'input'
            for statement in node.body
            for name in _statement_target_names(statement)
        )
        self._unsafe_reflection = _has_unsafe_reflection(node)

    @staticmethod
    def _scope_input_candidates(statements: Sequence[ast.stmt]) -> Tuple[Set[str], bool]:
        nodes = _lexical_nodes(statements)
        stores: Dict[str, int] = {}
        direct_input: Set[str] = set()
        global_or_nonlocal: Set[str] = set()
        input_shadowed = False
        for node in nodes:
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                stores[node.id] = stores.get(node.id, 0) + 1
                input_shadowed = input_shadowed or node.id == 'input'
            elif isinstance(node, ast.arg):
                input_shadowed = input_shadowed or node.arg == 'input'
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    input_shadowed = input_shadowed or (
                        (alias.asname or alias.name.split('.')[0]) == 'input'
                    )
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                global_or_nonlocal.update(node.names)
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id == 'input'
            ):
                direct_input.add(node.targets[0].id)
        return {
            name for name in direct_input
            if stores.get(name, 0) == 1 and name not in global_or_nonlocal
        }, input_shadowed

    def _eligible_secret(
        self,
        candidate: ast.Name,
        secret_node: ast.AST,
    ) -> Optional[Tuple[ast.Name, _StaticBinding]]:

        if not isinstance(secret_node, ast.Name):
            self.stats['skipped_non_unique_secret'] += 1
            return None
        binding = self._bindings.get(secret_node.id)
        if binding is None or len(self._loads.get(secret_node.id, ())) != 1:
            self.stats['skipped_non_unique_secret'] += 1
            return None
        if self._secret_value is not None and self._secret_value != binding.value:
            self.stats['skipped_non_unique_secret'] += 1
            return None
        self._secret_value = binding.value
        return candidate, binding

    def _response_aliases(self, body: Sequence[ast.stmt]) -> Dict[str, str]:
        aliases: Dict[str, str] = {}
        for name, binding in self._bindings.items():
            loads = self._loads.get(name, ())
            if loads and all(_is_in_suite(body, load) for load in loads):
                aliases[name] = binding.value
                self._removed_bindings.add(id(binding.statement))
        return aliases

    def _derive(self, secret: str) -> bytes:
        return hashlib.scrypt(
            secret.encode('utf-8'),
            salt=self._salt,
            n=1 << (13 if self._profile == 'adaptive' else 14),
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=_VERIFIER_BYTES,
            maxmem=_SCRYPT_MAXMEM,
        )

    def _seal_value(self, material: bytes, value: str) -> Tuple[bytes, bytes]:
        nonce = bytes(self._rng.randrange(256) for _ in range(_SALT_BYTES))
        state = hashlib.blake2s(
            material + self._salt, person=_STATE_PERSON, digest_size=32,
        ).digest()
        stream = bytearray()
        payload = value.encode('utf-8')
        for counter in range((len(payload) + 31) // 32):
            stream.extend(hashlib.blake2s(
                state + nonce + counter.to_bytes(4, 'big'),
                person=_STREAM_PERSON,
                digest_size=32,
            ).digest())
        return nonce, bytes(item ^ stream[index] for index, item in enumerate(payload))

    def _unseal_call(self, material_name: str, value: str) -> ast.Call:
        if self._secret_value is None:
            raise RuntimeError('secret response encrypted before password selection')
        nonce, cipher = self._seal_value(self._derive(self._secret_value), value)
        return ast.Call(
            func=ast.Name(id=self._unseal_name, ctx=ast.Load()),
            args=[
                ast.Name(id=material_name, ctx=ast.Load()),
                _bytes_expr(nonce),
                _bytes_expr(cipher),
            ],
            keywords=[],
        )

    def _helper_nodes(self) -> List[ast.stmt]:
        source = '''import hashlib as {hashlib_name}
import hmac as {hmac_name}
{salt_name} = {salt!r}
{verifier_name} = {verifier!r}
def {verify_name}(candidate):
    material = {hashlib_name}.scrypt(candidate.encode('utf-8'), salt={salt_name}, n={n}, r={r}, p={p}, dklen={verify_bytes}, maxmem={maxmem})
    if {hmac_name}.compare_digest(material, {verifier_name}):
        return material
    return None
def {unseal_name}(material, nonce, cipher):
    state = {hashlib_name}.blake2s(material + {salt_name}, person={state_person!r}, digest_size=32).digest()
    stream = bytearray()
    for counter in range((len(cipher) + 31) // 32):
        stream.extend({hashlib_name}.blake2s(state + nonce + counter.to_bytes(4, 'big'), person={stream_person!r}, digest_size=32).digest())
    return bytes(value ^ stream[index] for index, value in enumerate(cipher)).decode('utf-8')
'''.format(
            hashlib_name=self._hashlib_name,
            hmac_name=self._hmac_name,
            salt_name=self._salt_name,
            salt=self._salt,
            verifier_name=self._verifier_name,
            verifier=self._verifier,
            verify_name=self._verify_name,
            unseal_name=self._unseal_name,
            n=1 << (13 if self._profile == 'adaptive' else 14),
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            verify_bytes=_VERIFIER_BYTES,
            maxmem=_SCRYPT_MAXMEM,
            state_person=_STATE_PERSON,
            stream_person=_STREAM_PERSON,
        )
        return ast.parse(source).body

    def _inject_helpers(self, node: ast.Module) -> None:
        position = 0
        if (
            node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)
        ):
            position = 1
        while (
            position < len(node.body)
            and isinstance(node.body[position], ast.ImportFrom)
            and node.body[position].module == '__future__'
        ):
            position += 1
        node.body[position:position] = self._helper_nodes()

    def _lower_scope(self, statements: Sequence[ast.stmt]) -> List[ast.stmt]:
        candidates, input_shadowed = self._scope_input_candidates(statements)
        if input_shadowed or self._module_input_shadowed:
            self.stats['skipped_input_shadowed'] += 1
            return list(statements)
        if not candidates:
            return list(statements)
        lowerer = _ScopeLowerer(self, candidates)
        return [lowerer.visit(statement) for statement in statements]

    def visit_Module(self, node: ast.Module) -> ast.AST:
        self._prepare(node)
        if self._unsafe_reflection:
            self.stats['skipped_unsafe_reflection'] += 1
            if self._progress is not None:
                self._progress(
                    'skipped local-secret lowering because module reflection is present'
                )
            return node
        self._removed_bindings = set()
        self._secret_value = None
        self._salt = bytes(self._rng.randrange(256) for _ in range(_SALT_BYTES))
        self._verify_name = self._fresh()
        self._unseal_name = self._fresh()
        self._salt_name = self._fresh()
        self._verifier_name = self._fresh()
        self._hashlib_name = self._fresh()
        self._hmac_name = self._fresh()

        node.body = [self.visit(statement) for statement in node.body]
        node.body = self._lower_scope(node.body)
        if not self.stats['comparisons']:
            return node
        if self._secret_value is None:
            raise RuntimeError('secret verifier selected no source password')
        self._verifier = self._derive(self._secret_value)
        node.body = [
            statement for statement in node.body
            if id(statement) not in self._removed_bindings
        ]
        self._inject_helpers(node)
        if self._progress is not None:
            self._progress(
                'lowered {} local input verifier comparison(s), response aliases={}, literals={}'.format(
                    self.stats['comparisons'],
                    self.stats['protected_response_aliases'],
                    self.stats['protected_response_literals'],
                )
            )
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        node.body = [self.visit(statement) for statement in node.body]
        node.body = self._lower_scope(node.body)
        return node

    visit_AsyncFunctionDef = visit_FunctionDef
