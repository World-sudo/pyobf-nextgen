# import ast
# import random
# from typing import Dict, List, Set, Optional
# from ...utils.names import private_name
# from ..generated import claim_generated, mark_generated_tree, should_skip

# def _n(id_: str, ctx=ast.Load) -> ast.Name:
#     return ast.Name(id=id_, ctx=ctx())
# def _c(value) -> ast.Constant:
#     return ast.Constant(value=value)

# CHUNK_SIZE = 200

# class ConstantPoolBuilder(ast.NodeTransformer):

#     def __init__(self, seed: Optional[int] = None):
#         self._rng = random.Random(seed)
#         self._table: List[int] = []
#         self._index: Dict[int, int] = {}
#         self._encoders: Dict[int, tuple] = {}
#         self._pool_indices: Set[int] = set()
#         self._used_names: Set[str] = set()
#         self._lookup_name = ''
#         self._table_name = ''
#         self._chunk_names: List[str] = []
#         self._index_arg_name = ''
#         self.stats = {
#             'pooled': 0,
#             'generated_skipped': 0,
#             'duplicate_processing': 0,
#         }

#     def _fresh_name(self) -> str:
#         while True:
#             candidate = private_name(11, 19, self._rng)
#             if candidate not in self._used_names:
#                 self._used_names.add(candidate)
#                 return candidate

#     def visit_FunctionDef(self, node: ast.FunctionDef):
#         if should_skip(node, 'constant_pool', self.stats):
#             return node
#         if getattr(node, '_pyobf_structural_native_facade', False):
#             return node
#         return self.generic_visit(node)

#     visit_AsyncFunctionDef = visit_FunctionDef

#     def _allocate_names(self, node: ast.AST) -> None:
#         self._used_names = {
#             child.id for child in ast.walk(node) if isinstance(child, ast.Name)
#         }
#         self._used_names.update(
#             child.arg for child in ast.walk(node) if isinstance(child, ast.arg)
#         )
#         self._used_names.update(
#             child.name for child in ast.walk(node)
#             if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
#         )
#         self._lookup_name = self._fresh_name()
#         self._table_name = self._fresh_name()
#         self._index_arg_name = self._fresh_name()

#     def _encode(self, v: int) -> tuple:

#         if abs(v) > 100000:
#             offset = self._rng.randint(1, 1000)
#             if v >= 0:
#                 return (v + offset, ('add', offset))
#             else:
#                 return (v - offset, ('neg_add', offset))

#         if v in (0, 1, -1, 2, 3):
#             k = self._rng.randint(1, 255)
#             return (v ^ k, ('xor', k))

#         m = self._rng.randint(0, 6)
#         if m == 0:
#             a = self._rng.randint(2, 15)
#             b = self._rng.randint(max(1, abs(v) + 1), max(10, abs(v) + 500))
#             return (v * a + b, ('mul_add', a, b))
#         elif m == 1:
#             k = self._rng.randint(1, 255)
#             return (v ^ k, ('xor', k))
#         elif m == 2:
#             offset = self._rng.randint(1, 500)
#             return (v + offset, ('add', offset))
#         elif m == 3:
#             if v > 100:
#                 offset = self._rng.randint(1, min(99, v - 1))
#                 return (v - offset, ('sub', offset))
#             if v < -100:
#                 offset = self._rng.randint(1, min(99, -v - 1))
#                 return (v + offset, ('neg_sub', offset))
#             offset = self._rng.randint(1, 500)
#             return (v + offset, ('add', offset))
#         elif m == 4:
#             a = self._rng.randint(2, 15)
#             return (v * a, ('mul', a))
#         elif m == 5:

#             a = self._rng.randint(2, min(12, max(2, abs(v))))
#             q, r = divmod(v, a)
#             return (q, ('div_recon', a, r))
#         else:
#             s = self._rng.randint(1, 4)

#             tail = self._rng.randint(1, (1 << s) - 1)
#             return ((v << s) + tail, ('shift_sub', s, tail))

#     def _decode(self, idx: int) -> ast.expr:
#         enc = self._encoders.get(idx, ('raw',))
#         method = enc[0]
#         base = ast.Call(func=_n(self._lookup_name), args=[_c(idx)], keywords=[])
#         if method == 'mul_add':
#             a, b = enc[1], enc[2]
#             return ast.BinOp(left=ast.BinOp(left=base, op=ast.Sub(), right=_c(b)), op=ast.FloorDiv(), right=_c(a))
#         elif method == 'xor':
#             return ast.BinOp(left=base, op=ast.BitXor(), right=_c(enc[1]))
#         elif method == 'add':
#             return ast.BinOp(left=base, op=ast.Sub(), right=_c(enc[1]))
#         elif method == 'sub':
#             return ast.BinOp(left=base, op=ast.Add(), right=_c(enc[1]))
#         elif method == 'mul':
#             return ast.BinOp(left=base, op=ast.FloorDiv(), right=_c(enc[1]))
#         elif method == 'div_recon':
#             a, r = enc[1], enc[2]
#             product = ast.BinOp(left=base, op=ast.Mult(), right=_c(a))
#             if not r:
#                 return product
#             return ast.BinOp(left=product, op=ast.Add(), right=_c(r))
#         elif method == 'shift_sub':
#             s, tail = enc[1], enc[2]
#             return ast.BinOp(left=ast.BinOp(left=base, op=ast.Sub(), right=_c(tail)), op=ast.RShift(), right=_c(s))
#         elif method == 'neg_add':
#             return ast.BinOp(left=base, op=ast.Add(), right=_c(enc[1]))
#         elif method == 'neg_sub':
#             return ast.BinOp(left=base, op=ast.Sub(), right=_c(enc[1]))
#         return base

#     def _register(self, v: int) -> int:
#         if v not in self._index:
#             transformed, encoder = self._encode(v)
#             idx = len(self._table)
#             self._table.append(transformed)
#             self._index[v] = idx
#             self._encoders[idx] = encoder
#             self._pool_indices.add(idx)
#         return self._index[v]

#     def _chunk_name(self, chunk_idx: int) -> str:
#         while len(self._chunk_names) <= chunk_idx:
#             self._chunk_names.append(self._fresh_name())
#         return self._chunk_names[chunk_idx]

#     def visit_Module(self, node: ast.Module):
#         self._allocate_names(node)
#         node = self.generic_visit(node)

#         if not self._table:
#             return node

#         chunks = [self._table[i:i + CHUNK_SIZE] for i in range(0, len(self._table), CHUNK_SIZE)]
#         chunk_names = [self._chunk_name(i) for i in range(len(chunks))]

#         generated_assignments = []
#         for ci in range(len(chunks) - 1, -1, -1):
#             assignment = ast.Assign(
#                 targets=[_n(chunk_names[ci], ast.Store)],
#                 value=ast.List(elts=[_c(v) for v in chunks[ci]], ctx=ast.Load()),
#             )
#             generated_assignments.append(mark_generated_tree(
#                 assignment, 'constant_pool:table',
#                 blocked_passes=('constant_pool', 'rename', 'dataflow_shield', 'string_vault'),
#             ))
#             node.body.insert(0, generated_assignments[-1])

#         lookup_body = ast.Subscript(
#             value=_n(self._table_name),
#             slice=_n(self._index_arg_name),
#             ctx=ast.Load(),
#         )

#         lookup_lambda = ast.Lambda(
#             args=ast.arguments(posonlyargs=[], args=[ast.arg(arg=self._index_arg_name)], kwonlyargs=[], kw_defaults=[], defaults=[]),
#             body=lookup_body,
#         )

#         table_assignment = ast.Assign(
#             targets=[_n(self._table_name, ast.Store)],
#             value=ast.Call(
#                 func=_n('sum'),
#                 args=[ast.Tuple(elts=[_n(name) for name in chunk_names], ctx=ast.Load()), ast.List(elts=[], ctx=ast.Load())],
#                 keywords=[],
#             ),
#         )
#         node.body.insert(
#             len(chunks),
#             mark_generated_tree(
#                 table_assignment, 'constant_pool:table',
#                 blocked_passes=('constant_pool', 'rename', 'dataflow_shield', 'string_vault'),
#             ),
#         )

#         insert_pos = len(chunks)
#         node.body.insert(
#             insert_pos + 1,
#             mark_generated_tree(
#                 ast.Assign(targets=[_n(self._lookup_name, ast.Store)], value=lookup_lambda),
#                 'constant_pool:lookup',
#                 blocked_passes=('constant_pool', 'rename', 'dataflow_shield', 'string_vault'),
#             ),
#         )

#         return node

#     def visit_Subscript(self, node: ast.Subscript):
#         if isinstance(node.value, ast.Name) and node.value.id in {
#             self._table_name, self._lookup_name,
#         }:
#             return node
#         return self.generic_visit(node)

#     def visit_Constant(self, node: ast.Constant):
#         if should_skip(node, 'constant_pool', self.stats):
#             return node
#         if not claim_generated(node, 'constant_pool', self.stats):
#             return node
#         if getattr(node, '_pyobf_cf_token', False): return node
#         if not isinstance(node.value, int) or isinstance(node.value, bool): return node
#         v = node.value
#         if v in self._pool_indices or v in (0, 1, -1, 2, 3): return node
#         self.stats['pooled'] += 1
#         return mark_generated_tree(
#             self._decode(self._register(v)),
#             'constant_pool:lookup',
#             blocked_passes=('constant_pool', 'rename', 'dataflow_shield', 'string_vault'),
#         )
import ast
import base64
import random
from typing import Dict, List, Optional, Sequence, Set, Tuple

from ...utils.names import private_name
from ..generated import claim_generated, mark_generated_tree, should_skip

def _n(id_: str, ctx=ast.Load) -> ast.Name:
    return ast.Name(id=id_, ctx=ctx())

def _c(value) -> ast.Constant:
    return ast.Constant(value=value)

CHUNK_SIZE = 200

DEFAULT_RUN_LENGTH = 64
DEFAULT_PACK_THRESHOLD = 4096
DEFAULT_PAYLOAD_CHUNK = 1 << 20

_INTEGER_PASSES = ('obf_integers', 'obf_integers_2', 'obf_integers_3')

_BLOCKED = (
    'constant_pool', 'rename', 'dataflow_shield', 'string_vault',
) + _INTEGER_PASSES

_FOREIGN_TOKENS = ('_pyobf_cf_token', '_pyobf_dataflow_token')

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

def _pack_values(values: Sequence[int]) -> Tuple[bytes, int, int]:
    low = min(values)
    width = ((max(values) - low).bit_length() + 7) // 8 or 1
    buffer = bytearray()
    for value in values:
        buffer += (value - low).to_bytes(width, 'little')
    return bytes(buffer), width, low

def _scramble(blob: bytes, key: bytes) -> bytes:
    if not blob or not key:
        return blob
    period = key * (len(blob) // len(key) + 1)
    return (
        int.from_bytes(blob, 'big') ^ int.from_bytes(period[:len(blob)], 'big')
    ).to_bytes(len(blob), 'big')

class ConstantPoolBuilder(ast.NodeTransformer):

    def __init__(
        self,
        seed: Optional[int] = None,
        min_pool_value: int = 0,
        pack_runs: bool = True,
        run_length: int = DEFAULT_RUN_LENGTH,
        pack_table: bool = True,
        pack_threshold: int = DEFAULT_PACK_THRESHOLD,
        payload_chunk: int = DEFAULT_PAYLOAD_CHUNK,
        scramble_payloads: bool = True,
        shuffle_indices: bool = True,
        require_seed: bool = False,
        fast_pack: bool = True,
        lookup_style: str = 'bound',
    ):
        if require_seed and seed is None:
            raise ValueError('constant pool builder requires an explicit seed')
        if run_length < 2:
            raise ValueError('run_length must be at least 2')
        if payload_chunk < 1:
            raise ValueError('payload_chunk must be positive')
        if lookup_style not in ('bound', 'lambda'):
            raise ValueError("lookup_style must be 'bound' or 'lambda'")
        self._rng = random.Random(seed)
        self._min_pool_value = min_pool_value
        self._pack_runs = pack_runs
        self._run_length = run_length
        self._pack_table = pack_table
        self._pack_threshold = pack_threshold
        self._payload_chunk = payload_chunk
        self._scramble_enabled = scramble_payloads
        self._shuffle_indices = shuffle_indices
        self._fast_pack = bool(fast_pack)
        self._lookup_style = lookup_style
        self._table: List[int] = []
        self._encoded: Dict[int, int] = {}
        self._index: Dict[int, int] = {}
        self._encoders: Dict[int, tuple] = {}
        self._pool_indices: Set[int] = set()
        self._sites: List[List[object]] = []
        self._chunk_statements: List[ast.stmt] = []
        self._used_names: Set[str] = set()
        self._lookup_name = ''
        self._table_name = ''
        self._chunk_names: List[str] = []
        self._index_arg_name = ''
        self._unpack_name = ''
        self._base64_name = ''
        self._struct_name = ''
        self._widths_name = ''
        self._uses_unpack = False
        self.stats = {
            'pooled': 0,
            'generated_skipped': 0,
            'duplicate_processing': 0,
            'packed_runs': 0,
            'packed_values': 0,
            'pool_entries': 0,
        }

    def _fresh_name(self) -> str:
        while True:
            candidate = private_name(11, 19, self._rng)
            if candidate not in self._used_names:
                self._used_names.add(candidate)
                return candidate

    def visit_FunctionDef(self, node: ast.FunctionDef):
        if should_skip(node, 'constant_pool', self.stats):
            return node
        if getattr(node, '_pyobf_structural_native_facade', False):
            return node
        return self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _allocate_names(self, node: ast.AST) -> None:
        self._used_names = {
            child.id for child in ast.walk(node) if isinstance(child, ast.Name)
        }
        self._used_names.update(
            child.arg for child in ast.walk(node) if isinstance(child, ast.arg)
        )
        self._used_names.update(
            child.name for child in ast.walk(node)
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        self._lookup_name = self._fresh_name()
        self._table_name = self._fresh_name()
        self._index_arg_name = self._fresh_name()
        self._unpack_name = self._fresh_name()
        self._base64_name = self._fresh_name()
        self._struct_name = self._fresh_name()
        self._widths_name = self._fresh_name()

    def _encode(self, v: int) -> tuple:

        if abs(v) > 100000:
            offset = self._rng.randint(1, 1000)
            if v >= 0:
                return (v + offset, ('add', offset))
            else:
                return (v - offset, ('neg_add', offset))

        if v in (0, 1, -1, 2, 3):
            k = self._rng.randint(1, 255)
            return (v ^ k, ('xor', k))

        m = self._rng.randint(0, 6)
        if m == 0:
            a = self._rng.randint(2, 15)
            b = self._rng.randint(max(1, abs(v) + 1), max(10, abs(v) + 500))
            return (v * a + b, ('mul_add', a, b))
        elif m == 1:
            k = self._rng.randint(1, 255)
            return (v ^ k, ('xor', k))
        elif m == 2:
            offset = self._rng.randint(1, 500)
            return (v + offset, ('add', offset))
        elif m == 3:
            if v > 100:
                offset = self._rng.randint(1, min(99, v - 1))
                return (v - offset, ('sub', offset))
            if v < -100:
                offset = self._rng.randint(1, min(99, -v - 1))
                return (v + offset, ('neg_sub', offset))
            offset = self._rng.randint(1, 500)
            return (v + offset, ('add', offset))
        elif m == 4:
            a = self._rng.randint(2, 15)
            return (v * a, ('mul', a))
        elif m == 5:
            a = self._rng.randint(2, min(12, max(2, abs(v))))
            q, r = divmod(v, a)
            return (q, ('div_recon', a, r))
        else:
            s = self._rng.randint(1, 4)
            tail = self._rng.randint(1, (1 << s) - 1)
            return ((v << s) + tail, ('shift_sub', s, tail))

    def _decode(self, idx: int) -> Tuple[ast.expr, ast.Constant]:
        enc = self._encoders.get(idx, ('raw',))
        method = enc[0]
        index_node = _c(idx)
        base = ast.Call(func=_n(self._lookup_name), args=[index_node], keywords=[])
        if method == 'mul_add':
            a, b = enc[1], enc[2]
            expression = ast.BinOp(left=ast.BinOp(left=base, op=ast.Sub(), right=_c(b)), op=ast.FloorDiv(), right=_c(a))
        elif method == 'xor':
            expression = ast.BinOp(left=base, op=ast.BitXor(), right=_c(enc[1]))
        elif method == 'add':
            expression = ast.BinOp(left=base, op=ast.Sub(), right=_c(enc[1]))
        elif method == 'sub':
            expression = ast.BinOp(left=base, op=ast.Add(), right=_c(enc[1]))
        elif method == 'mul':
            expression = ast.BinOp(left=base, op=ast.FloorDiv(), right=_c(enc[1]))
        elif method == 'div_recon':
            a, r = enc[1], enc[2]
            product = ast.BinOp(left=base, op=ast.Mult(), right=_c(a))
            if not r:
                expression = product
            else:
                expression = ast.BinOp(left=product, op=ast.Add(), right=_c(r))
        elif method == 'shift_sub':
            s, tail = enc[1], enc[2]
            expression = ast.BinOp(left=ast.BinOp(left=base, op=ast.Sub(), right=_c(tail)), op=ast.RShift(), right=_c(s))
        elif method == 'neg_add':
            expression = ast.BinOp(left=base, op=ast.Add(), right=_c(enc[1]))
        elif method == 'neg_sub':
            expression = ast.BinOp(left=base, op=ast.Sub(), right=_c(enc[1]))
        else:
            expression = base
        return expression, index_node

    def _register(self, v: int) -> int:
        if v not in self._index:
            transformed, encoder = self._encode(v)
            serial = len(self._index)
            self._encoded[serial] = transformed
            self._index[v] = serial
            self._encoders[serial] = encoder
            self._pool_indices.add(serial)
        return self._index[v]

    def _chunk_name(self, chunk_idx: int) -> str:
        while len(self._chunk_names) <= chunk_idx:
            self._chunk_names.append(self._fresh_name())
        return self._chunk_names[chunk_idx]

    def _payload_literal(self, text: str) -> ast.expr:
        if len(text) <= self._payload_chunk:
            return _c(text)
        parts = [
            text[i:i + self._payload_chunk]
            for i in range(0, len(text), self._payload_chunk)
        ]
        return ast.Call(
            func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
            args=[ast.Tuple(elts=[_c(part) for part in parts], ctx=ast.Load())],
            keywords=[],
        )

    def _packed_expression(self, values: Sequence[int]) -> ast.expr:
        blob, width, low = _pack_values(values)
        key = (
            bytes(self._rng.randrange(256) for _ in range(16))
            if self._scramble_enabled else b''
        )
        payload = _scramble(blob, key) if key else blob
        self._uses_unpack = True
        self.stats['packed_runs'] += 1
        self.stats['packed_values'] += len(values)
        return ast.Call(
            func=_n(self._unpack_name),
            args=[
                self._payload_literal(base64.b64encode(payload).decode('ascii')),
                _c(width),
                _c(low),
                _c(key.hex()),
            ],
            keywords=[],
        )

    def _pack_helper(self) -> List[ast.stmt]:
        statements: List[ast.stmt] = [
            ast.Import(names=[ast.alias(name='base64', asname=self._base64_name)]),
        ]
        if not self._fast_pack:
            text = (
                'def {unpack}(_s, _w, _b, _h):\n'
                '    _d = {b64}.b64decode(_s)\n'
                '    _n = len(_d)\n'
                '    _k = bytes.fromhex(_h)\n'
                '    if _k:\n'
                '        _k = _k * (_n // len(_k) + 1)\n'
                '        _d = (int.from_bytes(_d, "big") ^ int.from_bytes(_k[:_n], "big")).to_bytes(_n, "big")\n'
                '    return [_b + int.from_bytes(_d[_i:_i + _w], "little") for _i in range(0, _n, _w)]\n'
            ).format(unpack=self._unpack_name, b64=self._base64_name)
        else:
            statements.append(ast.Import(
                names=[ast.alias(name='struct', asname=self._struct_name)],
            ))
            statements.append(ast.Assign(
                targets=[_n(self._widths_name, ast.Store)],
                value=ast.Dict(
                    keys=[_c(1), _c(2), _c(4), _c(8)],
                    values=[_c('B'), _c('H'), _c('I'), _c('Q')],
                ),
            ))
            text = (
                'def {unpack}(_s, _w, _b, _h):\n'
                '    _d = {b64}.b64decode(_s)\n'
                '    _n = len(_d)\n'
                '    _k = bytes.fromhex(_h)\n'
                '    if _k:\n'
                '        _k = _k * (_n // len(_k) + 1)\n'
                '        _d = (int.from_bytes(_d, "big") ^ int.from_bytes(_k[:_n], "big")).to_bytes(_n, "big")\n'
                '    _f = {widths}.get(_w)\n'
                '    if _f is None or _n % _w:\n'
                '        _v = memoryview(_d)\n'
                '        return [_b + int.from_bytes(_v[_i:_i + _w], "little")\n'
                '                for _i in range(0, _n, _w)]\n'
                '    if _w == 1:\n'
                '        return [_b + _x for _x in _d] if _b else list(_d)\n'
                '    _t = {struct}.unpack("<%d%s" % (_n // _w, _f), _d)\n'
                '    return list(map(_b.__add__, _t)) if _b else list(_t)\n'
            ).format(
                unpack=self._unpack_name,
                b64=self._base64_name,
                widths=self._widths_name,
                struct=self._struct_name,
            )
        statements.extend(ast.parse(text).body)
        return [
            mark_generated_tree(statement, 'constant_pool:pack', blocked_passes=_BLOCKED)
            for statement in statements
        ]

    def _literal_values(self, elts: Sequence[ast.expr]) -> Optional[List[int]]:
        if len(elts) < self._run_length:
            return None
        values: List[int] = []
        for element in elts:
            if not isinstance(element, ast.Constant):
                return None
            if not isinstance(element.value, int) or isinstance(element.value, bool):
                return None
            if any(getattr(element, token, False) for token in _FOREIGN_TOKENS):
                return None
            values.append(element.value)
        return values

    def _decoded_values(self, elts: Sequence[ast.expr]) -> Optional[List[int]]:
        if len(elts) < self._run_length:
            return None
        values: List[int] = []
        sites: List[List[object]] = []
        for element in elts:
            site = getattr(element, '_cp_site', None)
            value = getattr(element, '_cp_value', None)
            if site is None or value is None or site[2]:
                return None
            sites.append(site)
            values.append(value)
        for site in sites:
            site[2] = True
        return values

    def _run_expression(self, node) -> Optional[ast.expr]:
        if should_skip(node, 'constant_pool', self.stats):
            return None
        values = self._literal_values(node.elts)
        if values is None:
            values = self._decoded_values(node.elts)
        if values is None:
            return None
        return mark_generated_tree(
            self._packed_expression(values), 'constant_pool:pack', blocked_passes=_BLOCKED,
        )

    def visit_List(self, node: ast.List) -> ast.expr:
        packed = self._run_expression(node)
        if packed is not None:
            return packed
        node = self.generic_visit(node)
        packed = self._run_expression(node)
        if packed is not None:
            return packed
        return node

    def visit_Tuple(self, node: ast.Tuple) -> ast.expr:
        packed = self._run_expression(node)
        if packed is not None:
            return ast.Call(func=_n('tuple'), args=[packed], keywords=[])
        node = self.generic_visit(node)
        packed = self._run_expression(node)
        if packed is not None:
            return ast.Call(func=_n('tuple'), args=[packed], keywords=[])
        return node

    def _live_serials(self) -> List[int]:
        alive: List[int] = []
        seen: Set[int] = set()
        for site in self._sites:
            serial = site[1]
            if site[2] or serial in seen:
                continue
            seen.add(serial)
            alive.append(serial)
        alive.sort()
        return alive

    def _materialize_table(self) -> ast.expr:
        alive = self._live_serials()
        slots = list(range(len(alive)))
        if self._shuffle_indices:
            self._rng.shuffle(slots)
        ordered = [0] * len(alive)
        slot_of_serial: Dict[int, int] = {}
        for position, serial in enumerate(alive):
            slot = slots[position]
            slot_of_serial[serial] = slot
            ordered[slot] = self._encoded[serial]
        for site in self._sites:
            if not site[2]:
                site[0].value = slot_of_serial[site[1]]
        self._table = ordered
        self.stats['pool_entries'] = len(ordered)
        if self._pack_table and len(ordered) >= self._pack_threshold:
            return self._packed_expression(ordered)
        chunks = [
            ordered[i:i + CHUNK_SIZE] for i in range(0, len(ordered), CHUNK_SIZE)
        ]
        chunk_names = [self._chunk_name(i) for i in range(len(chunks))]
        self._chunk_statements = []
        for ci in range(len(chunks)):
            statement = ast.Assign(
                targets=[_n(chunk_names[ci], ast.Store)],
                value=ast.List(elts=[_c(v) for v in chunks[ci]], ctx=ast.Load()),
            )
            self._chunk_statements.append(mark_generated_tree(
                statement, 'constant_pool:table', blocked_passes=_BLOCKED,
            ))
        return ast.List(
            elts=[ast.Starred(value=_n(name), ctx=ast.Load()) for name in chunk_names],
            ctx=ast.Load(),
        )

    def visit_Module(self, node: ast.Module):
        self._allocate_names(node)
        node = self.generic_visit(node)

        table_value: Optional[ast.expr] = None
        self._chunk_statements: List[ast.stmt] = []
        if self._sites:
            table_value = self._materialize_table()

        if table_value is None:
            return node

        preamble: List[ast.stmt] = []
        if self._uses_unpack:
            preamble.extend(self._pack_helper())
        preamble.extend(self._chunk_statements)

        table_assignment = ast.Assign(
            targets=[_n(self._table_name, ast.Store)], value=table_value,
        )
        preamble.append(mark_generated_tree(
            table_assignment, 'constant_pool:table', blocked_passes=_BLOCKED,
        ))

        lookup_body = ast.Subscript(
            value=_n(self._table_name),
            slice=_n(self._index_arg_name),
            ctx=ast.Load(),
        )
        if self._lookup_style == 'bound':
            lookup_value: ast.expr = ast.Attribute(
                value=_n(self._table_name),
                attr='__getitem__',
                ctx=ast.Load(),
            )
        else:
            lookup_value = ast.Lambda(
                args=ast.arguments(
                    posonlyargs=[], args=[ast.arg(arg=self._index_arg_name)],
                    kwonlyargs=[], kw_defaults=[], defaults=[],
                ),
                body=lookup_body,
            )
        preamble.append(mark_generated_tree(
            ast.Assign(targets=[_n(self._lookup_name, ast.Store)], value=lookup_value),
            'constant_pool:lookup', blocked_passes=_BLOCKED,
        ))

        index = _prologue_index(node.body)
        node.body[index:index] = preamble
        return node

    def visit_Subscript(self, node: ast.Subscript):
        if isinstance(node.value, ast.Name) and node.value.id in {
            self._table_name, self._lookup_name,
        }:
            return node
        return self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant):
        if should_skip(node, 'constant_pool', self.stats):
            return node
        if not claim_generated(node, 'constant_pool', self.stats):
            return node
        if getattr(node, '_pyobf_cf_token', False): return node
        if not isinstance(node.value, int) or isinstance(node.value, bool): return node
        v = node.value
        if v in self._pool_indices or v in (0, 1, -1, 2, 3): return node
        if abs(v) < self._min_pool_value: return node
        self.stats['pooled'] += 1
        expression, index_node = self._decode(self._register(v))
        marked = mark_generated_tree(
            expression, 'constant_pool:lookup', blocked_passes=_BLOCKED,
        )
        site: List[object] = [index_node, self._index[v], False]
        marked._cp_site = site
        marked._cp_value = v
        self._sites.append(site)
        return marked
