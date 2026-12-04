# import ast, random, base64, zlib
# from typing import Optional, Callable
# from ..generated import claim_generated, mark_generated_tree, should_skip

# def _n(id_: str, ctx: Callable = ast.Load) -> ast.Name:
#     return ast.Name(id=id_, ctx=ctx())
# def _c(v) -> ast.Constant:
#     return ast.Constant(value=v)
# def _call(fn: str, args: list) -> ast.Call:
#     return ast.Call(func=_n(fn), args=args, keywords=[])
# def _index_mod(length: int) -> ast.BinOp:
#     return ast.BinOp(left=_n('i'), op=ast.Mod(), right=_c(length))

# class LegacyStringObfuscator(ast.NodeTransformer):

#     def __init__(self, seed: Optional[int] = None):
#         if seed is not None: random.seed(seed)

#     @staticmethod
#     def _distinct_xor_key(min_length: int, max_length: int, used=()) -> list:

#         occupied = {tuple(key) for key in used}
#         while True:
#             candidate = [
#                 random.randint(1, 255)
#                 for _ in range(random.randint(min_length, max_length))
#             ]
#             if tuple(candidate) not in occupied:
#                 return candidate

#     def visit_JoinedStr(self, node: ast.JoinedStr):

#         if all(isinstance(v, ast.Constant) and isinstance(v.value, str) for v in node.values):
#             full = ''.join(v.value for v in node.values)
#             return self.visit_Constant(ast.Constant(value=full))
#         parts = []
#         for val in node.values:
#             if isinstance(val, ast.Constant) and isinstance(val.value, str):
#                 s = val.value
#                 if len(s) == 0:
#                     continue
#                 parts.append(self._encode_string_ast(s))
#             elif isinstance(val, ast.FormattedValue):
#                 parts.append(_call('str', [val.value]))
#             else:
#                 parts.append(val)
#         if not parts:
#             return _c('')
#         result = parts[0]
#         for p in parts[1:]:
#             result = ast.BinOp(left=result, op=ast.Add(), right=p)
#         return result

#     def visit_Constant(self, node: ast.Constant):
#         if not isinstance(node.value, str): return node
#         s = node.value
#         if len(s) == 0: return node
#         if len(s) > 500: return node
#         if s == 'utf-8':
#             return node
#         try:
#             return self._encode_string_ast(s)
#         except:
#             return node

#     def _encode_string_ast(self, s: str) -> ast.expr:

#         is_ascii = all(ord(c) < 256 for c in s)
#         if len(s) > 30 and random.random() < 0.6 and is_ascii:
#             return self._zlib_b64_xor(s)
#         if is_ascii:
#             m = random.randint(1, 4)
#             if m == 1: return self._chain_xor_rot(s)
#             if m == 2: return self._b64_double_xor(s)
#             if m == 3: return self._multi_key_xor(s)
#             return self._layer_xor(s)
#         else:
#             return self._unicode_zlib_xor(s)

#     def _chain_xor_rot(self, s: str) -> ast.expr:

#         k1 = self._distinct_xor_key(2, 4)
#         n = random.randint(3, 23)
#         k2 = self._distinct_xor_key(2, 4, (k1,))
#         codes = [(ord(c) ^ k1[i%len(k1)]) for i,c in enumerate(s)]
#         codes = [((c + n) ^ k2[i%len(k2)]) for i,c in enumerate(codes)]
#         k1l = ast.List(elts=[_c(k) for k in k1], ctx=ast.Load())
#         k2l = ast.List(elts=[_c(k) for k in k2], ctx=ast.Load())

#         inner = ast.BinOp(
#             left=ast.BinOp(
#                 left=ast.BinOp(
#                     left=_n('v'), op=ast.BitXor(),
#                     right=ast.Subscript(value=k2l,
#                         slice=_index_mod(len(k2)), ctx=ast.Load())),
#                 op=ast.Sub(), right=_c(n)),
#             op=ast.BitXor(),
#             right=ast.Subscript(value=k1l,
#                 slice=_index_mod(len(k1)), ctx=ast.Load()))
#         elt = ast.GeneratorExp(elt=_call('chr', [inner]),
#             generators=[ast.comprehension(
#                 target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
#                 iter=_call('enumerate', [ast.List(elts=[_c(v) for v in codes], ctx=ast.Load())]),
#                 ifs=[], is_async=0)])
#         return ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
#                         args=[elt], keywords=[])

#     def _b64_double_xor(self, s: str) -> ast.expr:

#         encoded = base64.b64encode(s.encode('utf-8')).decode('ascii')
#         k1 = self._distinct_xor_key(2, 3)
#         k2 = self._distinct_xor_key(2, 3, (k1,))
#         codes = [(ord(c) ^ k1[i%len(k1)] ^ k2[i%len(k2)]) for i,c in enumerate(encoded)]
#         k1l = ast.List(elts=[_c(k) for k in k1], ctx=ast.Load())
#         k2l = ast.List(elts=[_c(k) for k in k2], ctx=ast.Load())
#         inner = ast.BinOp(
#             left=ast.BinOp(left=_n('v'), op=ast.BitXor(),
#                 right=ast.Subscript(value=k1l,
#                     slice=_index_mod(len(k1)), ctx=ast.Load())),
#             op=ast.BitXor(),
#             right=ast.Subscript(value=k2l,
#                 slice=_index_mod(len(k2)), ctx=ast.Load()))
#         elt = ast.GeneratorExp(elt=_call('chr', [inner]),
#             generators=[ast.comprehension(
#                 target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
#                 iter=_call('enumerate', [ast.List(elts=[_c(v) for v in codes], ctx=ast.Load())]),
#                 ifs=[], is_async=0)])
#         inner_str = ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
#                              args=[elt], keywords=[])
#         b64_call = ast.Call(func=ast.Attribute(
#             value=_call('__import__', [_c('base64')]),
#             attr='b64decode', ctx=ast.Load()), args=[inner_str], keywords=[])
#         return ast.Call(func=ast.Attribute(value=b64_call, attr='decode', ctx=ast.Load()),
#                         args=[_c('utf-8')], keywords=[])

#     def _multi_key_xor(self, s: str) -> ast.expr:

#         nk = random.randint(3, 5)
#         keys = []
#         for _ in range(nk):
#             keys.append(self._distinct_xor_key(2, 4, keys))
#         vals = [ord(c) for c in s]
#         for kl in keys:
#             vals = [(v ^ kl[i % len(kl)]) for i, v in enumerate(vals)]
#         key_lists = [ast.List(elts=[_c(k) for k in kl], ctx=ast.Load()) for kl in keys]
#         inner = _n('v')
#         for ki in range(nk-1, -1, -1):
#             inner = ast.BinOp(left=inner, op=ast.BitXor(),
#                 right=ast.Subscript(value=key_lists[ki],
#                     slice=_index_mod(len(keys[ki])), ctx=ast.Load()))
#         elt = ast.GeneratorExp(elt=_call('chr', [inner]),
#             generators=[ast.comprehension(
#                 target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
#                 iter=_call('enumerate', [ast.List(elts=[_c(v) for v in vals], ctx=ast.Load())]),
#                 ifs=[], is_async=0)])
#         return ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
#                         args=[elt], keywords=[])

#     def _layer_xor(self, s: str) -> ast.expr:

#         k1 = self._distinct_xor_key(2, 4)
#         k2 = self._distinct_xor_key(2, 4, (k1,))
#         vals = [(ord(c) ^ k1[i%len(k1)] ^ k2[i%len(k2)]) for i,c in enumerate(s)]
#         k1l = ast.List(elts=[_c(k) for k in k1], ctx=ast.Load())
#         k2l = ast.List(elts=[_c(k) for k in k2], ctx=ast.Load())
#         elt = ast.GeneratorExp(elt=_call('chr', [
#             ast.BinOp(left=ast.BinOp(left=_n('v'), op=ast.BitXor(),
#                 right=ast.Subscript(value=k1l, slice=_index_mod(len(k1)), ctx=ast.Load())),
#                 op=ast.BitXor(),
#                 right=ast.Subscript(value=k2l, slice=_index_mod(len(k2)), ctx=ast.Load()))
#         ]), generators=[ast.comprehension(
#             target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
#             iter=_call('enumerate', [ast.List(elts=[_c(v) for v in vals], ctx=ast.Load())]),
#             ifs=[], is_async=0)])
#         return ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
#                         args=[elt], keywords=[])

#     def _zlib_b64_xor(self, s: str) -> ast.expr:

#         compressed = zlib.compress(s.encode('utf-8'))
#         encoded = base64.b64encode(compressed).decode('ascii')
#         n = random.randint(3, 23)
#         keys = [random.randint(1,255) for _ in range(random.randint(2,4))]
#         codes = [((ord(c) + n) ^ keys[i % len(keys)]) for i, c in enumerate(encoded)]
#         key_list = ast.List(elts=[_c(k) for k in keys], ctx=ast.Load())
#         inner = ast.BinOp(left=ast.BinOp(
#             left=_n('v'), op=ast.BitXor(),
#             right=ast.Subscript(value=key_list,
#                 slice=_index_mod(len(keys)), ctx=ast.Load())),
#             op=ast.Sub(), right=_c(n))
#         elt = ast.GeneratorExp(elt=_call('chr', [inner]),
#             generators=[ast.comprehension(
#                 target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
#                 iter=_call('enumerate', [ast.List(elts=[_c(v) for v in codes], ctx=ast.Load())]),
#                 ifs=[], is_async=0)])
#         b64_str = ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
#                            args=[elt], keywords=[])
#         b64_call = ast.Call(func=ast.Attribute(
#             value=_call('__import__', [_c('base64')]),
#             attr='b64decode', ctx=ast.Load()), args=[b64_str], keywords=[])
#         zlib_call = ast.Call(func=ast.Attribute(
#             value=_call('__import__', [_c('zlib')]),
#             attr='decompress', ctx=ast.Load()), args=[b64_call], keywords=[])
#         return ast.Call(func=ast.Attribute(value=zlib_call, attr='decode', ctx=ast.Load()),
#                         args=[_c('utf-8')], keywords=[])

#     def _unicode_zlib_xor(self, s: str) -> ast.expr:

#         compressed = zlib.compress(s.encode('utf-8'))
#         encoded = base64.b64encode(compressed).decode('ascii')
#         n = random.randint(5, 50)
#         keys = [random.randint(1,255) for _ in range(random.randint(2,4))]
#         codes = [((ord(c) + n) ^ keys[i % len(keys)]) for i, c in enumerate(encoded)]
#         key_list = ast.List(elts=[_c(k) for k in keys], ctx=ast.Load())
#         inner = ast.BinOp(left=ast.BinOp(
#             left=_n('v'), op=ast.BitXor(),
#             right=ast.Subscript(value=key_list,
#                 slice=_index_mod(len(keys)), ctx=ast.Load())),
#             op=ast.Sub(), right=_c(n))
#         elt = ast.GeneratorExp(elt=_call('chr', [inner]),
#             generators=[ast.comprehension(
#                 target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
#                 iter=_call('enumerate', [ast.List(elts=[_c(v) for v in codes], ctx=ast.Load())]),
#                 ifs=[], is_async=0)])
#         b64_str = ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
#                            args=[elt], keywords=[])
#         b64_call = ast.Call(func=ast.Attribute(
#             value=_call('__import__', [_c('base64')]),
#             attr='b64decode', ctx=ast.Load()), args=[b64_str], keywords=[])
#         zlib_call = ast.Call(func=ast.Attribute(
#             value=_call('__import__', [_c('zlib')]),
#             attr='decompress', ctx=ast.Load()), args=[b64_call], keywords=[])
#         return ast.Call(func=ast.Attribute(value=zlib_call, attr='decode', ctx=ast.Load()),
#                         args=[_c('utf-8')], keywords=[])

# class IntegerObfuscator(ast.NodeTransformer):

#     def __init__(self, seed: Optional[int] = None, pass_name: str = 'obf_integers'):
#         if seed is not None: random.seed(seed)
#         if not isinstance(pass_name, str) or not pass_name:
#             raise ValueError('integer pass name must be non-empty')
#         self.pass_name = pass_name
#         self.stats = {
#             'transformed': 0,
#             'generated_skipped': 0,
#             'duplicate_processing': 0,
#         }

#     def visit_FunctionDef(self, node: ast.FunctionDef):
#         if should_skip(node, self.pass_name, self.stats):
#             return node
#         if getattr(node, '_pyobf_structural_native_facade', False):
#             return node
#         return self.generic_visit(node)

#     visit_AsyncFunctionDef = visit_FunctionDef

#     def visit_Constant(self, node: ast.Constant):
#         if should_skip(node, self.pass_name, self.stats):
#             return node
#         if not claim_generated(node, self.pass_name, self.stats):
#             return node
#         if getattr(node, '_pyobf_cf_token', False): return node
#         if not isinstance(node.value, int) or isinstance(node.value, bool): return node
#         v = node.value

#         if v in (0, 1) or abs(v) > 50000: return node
#         try:
#             m = random.randint(1, 7)
#             if m == 1: r = self._bit_slice(v)
#             elif m == 2: r = self._split_sum(v)
#             elif m == 3: r = self._affine_word(v)
#             elif m == 4: r = self._bitwise(v)
#             elif m == 5: r = self._modular(v)
#             elif m == 6: r = self._factored(v)
#             else: r = self._chain(v)
#             result = mark_generated_tree(
#                 r,
#                 'integer:{}'.format(self.pass_name),
#                 blocked_passes=(self.pass_name, 'constant_pool'),
#             )
#             self.stats['transformed'] += 1
#             return result
#         except Exception:
#             return node

#     def _bit_slice(self, v: int) -> ast.expr:

#         if abs(v) < 4:
#             return self._bitwise(v)
#         shifts = []
#         for candidate in range(1, max(1, min(5, abs(v).bit_length() - 1)) + 1):
#             if divmod(v, 1 << candidate)[1] != 0:
#                 shifts.append(candidate)
#         if not shifts:
#             return self._affine_word(v)
#         shift = random.choice(shifts)
#         width = 1 << shift
#         quotient, remainder = divmod(v, width)
#         return ast.BinOp(
#             left=ast.BinOp(left=_c(quotient), op=ast.LShift(), right=_c(shift)),
#             op=ast.BitOr(),
#             right=_c(remainder))

#     def _split_sum(self, v: int) -> ast.BinOp:
#         a = random.randint(abs(v) + 1, abs(v) + 100)
#         b = random.randint(1, 50)
#         c = a + b - v
#         return ast.BinOp(left=ast.BinOp(left=_c(a), op=ast.Add(), right=_c(b)), op=ast.Sub(), right=_c(c))

#     @staticmethod
#     def _signed_word(decoded: ast.expr, value: int, modulus: int) -> ast.expr:
#         if value >= 0:
#             return decoded
#         return ast.BinOp(left=decoded, op=ast.Sub(), right=_c(modulus))

#     def _affine_word(self, v: int) -> ast.expr:

#         bits = max(9, abs(v).bit_length() + 2)
#         modulus = 1 << bits
#         mask = modulus - 1
#         multiplier = random.randrange(3, modulus, 2)
#         inverse = pow(multiplier, -1, modulus)
#         offset = random.randrange(17, modulus)
#         encoded = (((v & mask) * multiplier) + offset) & mask
#         decoded = ast.BinOp(
#             left=ast.BinOp(
#                 left=ast.BinOp(left=_c(encoded), op=ast.Sub(), right=_c(offset)),
#                 op=ast.Mult(),
#                 right=_c(inverse),
#             ),
#             op=ast.BitAnd(),
#             right=_c(mask),
#         )
#         return self._signed_word(decoded, v, modulus)

#     def _bitwise(self, v: int) -> ast.BinOp:

#         while True:
#             first = random.randint(257, 65535)
#             second = random.randint(257, 65535)
#             third = v ^ first ^ second
#             if len({first, second, third}) == 3 and third not in (0, 1):
#                 break
#         return ast.BinOp(
#             left=ast.BinOp(left=_c(first), op=ast.BitXor(), right=_c(second)),
#             op=ast.BitXor(),
#             right=_c(third),
#         )

#     def _modular(self, v: int) -> ast.BinOp:

#         key = random.randint(17, 511)
#         delta = random.randint(19, 997)
#         encoded = (v ^ key) + delta
#         return ast.BinOp(
#             left=ast.BinOp(
#                 left=_c(encoded), op=ast.Sub(), right=_c(delta)
#             ),
#             op=ast.BitXor(),
#             right=_c(key))

#     def _factored(self, v: int) -> ast.expr:

#         if abs(v) < 4:
#             return self._affine_word(v)
#         radices = [
#             candidate for candidate in range(2, min(20, abs(v)) + 1)
#             if divmod(v, candidate)[0] not in (-1, 0, 1)
#         ]
#         if not radices:
#             return self._affine_word(v)
#         radix = random.choice(radices)
#         quotient, remainder = divmod(v, radix)
#         r = ast.BinOp(left=_c(quotient), op=ast.Mult(), right=_c(radix))
#         if remainder:
#             r = ast.BinOp(left=r, op=ast.Add(), right=_c(remainder))
#         return r

#     def _chain(self, v: int) -> ast.expr:

#         radix = random.randint(3, 31)
#         bias = random.randint(17, 997)
#         key = random.randint(257, 65535)
#         encoded = (v * radix + bias) ^ key
#         return ast.BinOp(
#             left=ast.BinOp(
#                 left=ast.BinOp(left=_c(encoded), op=ast.BitXor(), right=_c(key)),
#                 op=ast.Sub(),
#                 right=_c(bias),
#             ),
#             op=ast.FloorDiv(),
#             right=_c(radix),
#         )

# from .string_vault import StringObfuscator

import ast, random, base64, zlib
from typing import Optional, Callable, Sequence, Tuple
from ..generated import claim_generated, mark_generated_tree, should_skip

_INTEGER_FAMILY: Tuple[str, ...] = (
    'obf_integers', 'obf_integers_2', 'obf_integers_3',
)
_INTEGER_FAMILY_PREFIX = 'obf_integers'
_INTEGER_ORIGIN_ATTR = '_pyobf_integer_origin'
_FOREIGN_TOKENS: Tuple[str, ...] = (
    '_pyobf_cf_token', '_pyobf_dataflow_token', '_pyobf_string_vault_token',
)

def _tag_integer_origin(node: ast.AST, origin: str) -> None:
    stack = [node]
    while stack:
        current = stack.pop()
        setattr(current, _INTEGER_ORIGIN_ATTR, origin)
        stack.extend(ast.iter_child_nodes(current))

def _n(id_: str, ctx: Callable = ast.Load) -> ast.Name:
    return ast.Name(id=id_, ctx=ctx())
def _c(v) -> ast.Constant:
    return ast.Constant(value=v)
def _call(fn: str, args: list) -> ast.Call:
    return ast.Call(func=_n(fn), args=args, keywords=[])
def _index_mod(length: int) -> ast.BinOp:
    return ast.BinOp(left=_n('i'), op=ast.Mod(), right=_c(length))

class LegacyStringObfuscator(ast.NodeTransformer):

    def __init__(self, seed: Optional[int] = None):
        if seed is not None: random.seed(seed)

    @staticmethod
    def _distinct_xor_key(min_length: int, max_length: int, used=()) -> list:

        occupied = {tuple(key) for key in used}
        while True:
            candidate = [
                random.randint(1, 255)
                for _ in range(random.randint(min_length, max_length))
            ]
            if tuple(candidate) not in occupied:
                return candidate

    def visit_JoinedStr(self, node: ast.JoinedStr):

        if all(isinstance(v, ast.Constant) and isinstance(v.value, str) for v in node.values):
            full = ''.join(v.value for v in node.values)
            return self.visit_Constant(ast.Constant(value=full))
        parts = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                s = val.value
                if len(s) == 0:
                    continue
                parts.append(self._encode_string_ast(s))
            elif isinstance(val, ast.FormattedValue):
                parts.append(_call('str', [val.value]))
            else:
                parts.append(val)
        if not parts:
            return _c('')
        result = parts[0]
        for p in parts[1:]:
            result = ast.BinOp(left=result, op=ast.Add(), right=p)
        return result

    def visit_Constant(self, node: ast.Constant):
        if not isinstance(node.value, str): return node
        s = node.value
        if len(s) == 0: return node
        if len(s) > 500: return node
        if s == 'utf-8':
            return node
        try:
            return self._encode_string_ast(s)
        except:
            return node

    def _encode_string_ast(self, s: str) -> ast.expr:

        is_ascii = all(ord(c) < 256 for c in s)
        if len(s) > 30 and random.random() < 0.6 and is_ascii:
            return self._zlib_b64_xor(s)
        if is_ascii:
            m = random.randint(1, 4)
            if m == 1: return self._chain_xor_rot(s)
            if m == 2: return self._b64_double_xor(s)
            if m == 3: return self._multi_key_xor(s)
            return self._layer_xor(s)
        else:
            return self._unicode_zlib_xor(s)

    def _chain_xor_rot(self, s: str) -> ast.expr:

        k1 = self._distinct_xor_key(2, 4)
        n = random.randint(3, 23)
        k2 = self._distinct_xor_key(2, 4, (k1,))
        codes = [(ord(c) ^ k1[i%len(k1)]) for i,c in enumerate(s)]
        codes = [((c + n) ^ k2[i%len(k2)]) for i,c in enumerate(codes)]
        k1l = ast.List(elts=[_c(k) for k in k1], ctx=ast.Load())
        k2l = ast.List(elts=[_c(k) for k in k2], ctx=ast.Load())

        inner = ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_n('v'), op=ast.BitXor(),
                    right=ast.Subscript(value=k2l,
                        slice=_index_mod(len(k2)), ctx=ast.Load())),
                op=ast.Sub(), right=_c(n)),
            op=ast.BitXor(),
            right=ast.Subscript(value=k1l,
                slice=_index_mod(len(k1)), ctx=ast.Load()))
        elt = ast.GeneratorExp(elt=_call('chr', [inner]),
            generators=[ast.comprehension(
                target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
                iter=_call('enumerate', [ast.List(elts=[_c(v) for v in codes], ctx=ast.Load())]),
                ifs=[], is_async=0)])
        return ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
                        args=[elt], keywords=[])

    def _b64_double_xor(self, s: str) -> ast.expr:

        encoded = base64.b64encode(s.encode('utf-8')).decode('ascii')
        k1 = self._distinct_xor_key(2, 3)
        k2 = self._distinct_xor_key(2, 3, (k1,))
        codes = [(ord(c) ^ k1[i%len(k1)] ^ k2[i%len(k2)]) for i,c in enumerate(encoded)]
        k1l = ast.List(elts=[_c(k) for k in k1], ctx=ast.Load())
        k2l = ast.List(elts=[_c(k) for k in k2], ctx=ast.Load())
        inner = ast.BinOp(
            left=ast.BinOp(left=_n('v'), op=ast.BitXor(),
                right=ast.Subscript(value=k1l,
                    slice=_index_mod(len(k1)), ctx=ast.Load())),
            op=ast.BitXor(),
            right=ast.Subscript(value=k2l,
                slice=_index_mod(len(k2)), ctx=ast.Load()))
        elt = ast.GeneratorExp(elt=_call('chr', [inner]),
            generators=[ast.comprehension(
                target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
                iter=_call('enumerate', [ast.List(elts=[_c(v) for v in codes], ctx=ast.Load())]),
                ifs=[], is_async=0)])
        inner_str = ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
                             args=[elt], keywords=[])
        b64_call = ast.Call(func=ast.Attribute(
            value=_call('__import__', [_c('base64')]),
            attr='b64decode', ctx=ast.Load()), args=[inner_str], keywords=[])
        return ast.Call(func=ast.Attribute(value=b64_call, attr='decode', ctx=ast.Load()),
                        args=[_c('utf-8')], keywords=[])

    def _multi_key_xor(self, s: str) -> ast.expr:

        nk = random.randint(3, 5)
        keys = []
        for _ in range(nk):
            keys.append(self._distinct_xor_key(2, 4, keys))
        vals = [ord(c) for c in s]
        for kl in keys:
            vals = [(v ^ kl[i % len(kl)]) for i, v in enumerate(vals)]
        key_lists = [ast.List(elts=[_c(k) for k in kl], ctx=ast.Load()) for kl in keys]
        inner = _n('v')
        for ki in range(nk-1, -1, -1):
            inner = ast.BinOp(left=inner, op=ast.BitXor(),
                right=ast.Subscript(value=key_lists[ki],
                    slice=_index_mod(len(keys[ki])), ctx=ast.Load()))
        elt = ast.GeneratorExp(elt=_call('chr', [inner]),
            generators=[ast.comprehension(
                target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
                iter=_call('enumerate', [ast.List(elts=[_c(v) for v in vals], ctx=ast.Load())]),
                ifs=[], is_async=0)])
        return ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
                        args=[elt], keywords=[])

    def _layer_xor(self, s: str) -> ast.expr:

        k1 = self._distinct_xor_key(2, 4)
        k2 = self._distinct_xor_key(2, 4, (k1,))
        vals = [(ord(c) ^ k1[i%len(k1)] ^ k2[i%len(k2)]) for i,c in enumerate(s)]
        k1l = ast.List(elts=[_c(k) for k in k1], ctx=ast.Load())
        k2l = ast.List(elts=[_c(k) for k in k2], ctx=ast.Load())
        elt = ast.GeneratorExp(elt=_call('chr', [
            ast.BinOp(left=ast.BinOp(left=_n('v'), op=ast.BitXor(),
                right=ast.Subscript(value=k1l, slice=_index_mod(len(k1)), ctx=ast.Load())),
                op=ast.BitXor(),
                right=ast.Subscript(value=k2l, slice=_index_mod(len(k2)), ctx=ast.Load()))
        ]), generators=[ast.comprehension(
            target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
            iter=_call('enumerate', [ast.List(elts=[_c(v) for v in vals], ctx=ast.Load())]),
            ifs=[], is_async=0)])
        return ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
                        args=[elt], keywords=[])

    def _zlib_b64_xor(self, s: str) -> ast.expr:

        compressed = zlib.compress(s.encode('utf-8'))
        encoded = base64.b64encode(compressed).decode('ascii')
        n = random.randint(3, 23)
        keys = [random.randint(1,255) for _ in range(random.randint(2,4))]
        codes = [((ord(c) + n) ^ keys[i % len(keys)]) for i, c in enumerate(encoded)]
        key_list = ast.List(elts=[_c(k) for k in keys], ctx=ast.Load())
        inner = ast.BinOp(left=ast.BinOp(
            left=_n('v'), op=ast.BitXor(),
            right=ast.Subscript(value=key_list,
                slice=_index_mod(len(keys)), ctx=ast.Load())),
            op=ast.Sub(), right=_c(n))
        elt = ast.GeneratorExp(elt=_call('chr', [inner]),
            generators=[ast.comprehension(
                target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
                iter=_call('enumerate', [ast.List(elts=[_c(v) for v in codes], ctx=ast.Load())]),
                ifs=[], is_async=0)])
        b64_str = ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
                           args=[elt], keywords=[])
        b64_call = ast.Call(func=ast.Attribute(
            value=_call('__import__', [_c('base64')]),
            attr='b64decode', ctx=ast.Load()), args=[b64_str], keywords=[])
        zlib_call = ast.Call(func=ast.Attribute(
            value=_call('__import__', [_c('zlib')]),
            attr='decompress', ctx=ast.Load()), args=[b64_call], keywords=[])
        return ast.Call(func=ast.Attribute(value=zlib_call, attr='decode', ctx=ast.Load()),
                        args=[_c('utf-8')], keywords=[])

    def _unicode_zlib_xor(self, s: str) -> ast.expr:

        compressed = zlib.compress(s.encode('utf-8'))
        encoded = base64.b64encode(compressed).decode('ascii')
        n = random.randint(5, 50)
        keys = [random.randint(1,255) for _ in range(random.randint(2,4))]
        codes = [((ord(c) + n) ^ keys[i % len(keys)]) for i, c in enumerate(encoded)]
        key_list = ast.List(elts=[_c(k) for k in keys], ctx=ast.Load())
        inner = ast.BinOp(left=ast.BinOp(
            left=_n('v'), op=ast.BitXor(),
            right=ast.Subscript(value=key_list,
                slice=_index_mod(len(keys)), ctx=ast.Load())),
            op=ast.Sub(), right=_c(n))
        elt = ast.GeneratorExp(elt=_call('chr', [inner]),
            generators=[ast.comprehension(
                target=ast.Tuple(elts=[_n('i',ast.Store), _n('v',ast.Store)], ctx=ast.Store()),
                iter=_call('enumerate', [ast.List(elts=[_c(v) for v in codes], ctx=ast.Load())]),
                ifs=[], is_async=0)])
        b64_str = ast.Call(func=ast.Attribute(value=_c(''), attr='join', ctx=ast.Load()),
                           args=[elt], keywords=[])
        b64_call = ast.Call(func=ast.Attribute(
            value=_call('__import__', [_c('base64')]),
            attr='b64decode', ctx=ast.Load()), args=[b64_str], keywords=[])
        zlib_call = ast.Call(func=ast.Attribute(
            value=_call('__import__', [_c('zlib')]),
            attr='decompress', ctx=ast.Load()), args=[b64_call], keywords=[])
        return ast.Call(func=ast.Attribute(value=zlib_call, attr='decode', ctx=ast.Load()),
                        args=[_c('utf-8')], keywords=[])

class IntegerObfuscator(ast.NodeTransformer):

    def __init__(
        self,
        seed: Optional[int] = None,
        pass_name: str = 'obf_integers',
        require_seed: bool = False,
        anchor: bool = True,
        family_block: bool = True,
        family_passes: Sequence[str] = _INTEGER_FAMILY,
        family_prefix: str = _INTEGER_FAMILY_PREFIX,
        foreign_block: bool = True,
        foreign_tokens: Sequence[str] = _FOREIGN_TOKENS,
        anchor_per_module: bool = False,
    ):
        if require_seed and seed is None:
            raise ValueError('integer pass requires an explicit deterministic seed')
        self._rng = random.Random(seed)
        if not isinstance(pass_name, str) or not pass_name:
            raise ValueError('integer pass name must be non-empty')
        self.pass_name = pass_name
        self.anchor = bool(anchor)
        self.anchor_per_module = bool(anchor_per_module)
        self.family_block = bool(family_block)
        self.foreign_block = bool(foreign_block)
        self._family = tuple(
            dict.fromkeys(tuple(family_passes) + (pass_name,))
        )
        self._family_prefix = str(family_prefix or '')
        self._foreign = tuple(foreign_tokens)
        self._anchor_name = None
        self._anchor_value = 0
        self.stats = {
            'anchored': 0,
            'transformed': 0,
            'generated_skipped': 0,
            'duplicate_processing': 0,
            'family_skipped': 0,
            'foreign_skipped': 0,
            'anchor_emitted': 0,
        }

    def _blocked_passes(self) -> Tuple[str, ...]:
        if self.family_block:
            return tuple(dict.fromkeys(self._family + ('constant_pool',)))
        return (self.pass_name, 'constant_pool')

    def _is_family_material(self, node: ast.AST) -> bool:
        if not self.family_block:
            return False
        origin = getattr(node, _INTEGER_ORIGIN_ATTR, None)
        if origin is None:
            return False
        if origin in self._family:
            return True
        return bool(self._family_prefix) and str(origin).startswith(
            self._family_prefix
        )

    def _is_foreign_material(self, node: ast.AST) -> bool:
        if not self.foreign_block:
            return False
        return any(getattr(node, token, False) for token in self._foreign)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        if should_skip(node, self.pass_name, self.stats):
            return node
        if getattr(node, '_pyobf_structural_native_facade', False):
            return node
        return self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _allocate_anchor(self, node: ast.AST) -> None:
        if not self.anchor or self._anchor_name is not None:
            return
        used = {
            child.id for child in ast.walk(node) if isinstance(child, ast.Name)
        }
        used.update(
            child.arg for child in ast.walk(node) if isinstance(child, ast.arg)
        )
        used.update(
            child.name for child in ast.walk(node)
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        alphabet = 'abcdefghijklmnopqrstuvwxyz'
        width = 3
        attempts = 0
        while self._anchor_name is None or self._anchor_name in used:
            if attempts and attempts % 64 == 0:
                width += 1
            self._anchor_name = '_' + ''.join(
                self._rng.choice(alphabet) for _ in range(width)
            )
            attempts += 1
        self._anchor_value = self._rng.randrange(1 << 24, 1 << 49) | 1

    def visit_Module(self, node: ast.Module):
        if self.anchor_per_module:
            self._anchor_name = None
            self._anchor_value = 0
        self._allocate_anchor(node)
        before = self.stats['transformed']
        node = self.generic_visit(node)
        if (
            not self.anchor
            or self._anchor_name is None
            or self.stats['transformed'] == before
        ):
            return node
        statement = ast.Assign(
            targets=[_n(self._anchor_name, ast.Store)],
            value=_c(self._anchor_value),
        )
        mark_generated_tree(
            statement,
            'integer:{}:anchor'.format(self.pass_name),
            blocked_passes=self._blocked_passes(),
        )
        _tag_integer_origin(statement, self.pass_name)
        self.stats['anchor_emitted'] = 1
        insert_at = 0
        while (
            insert_at < len(node.body)
            and isinstance(node.body[insert_at], ast.ImportFrom)
            and node.body[insert_at].module == '__future__'
        ):
            insert_at += 1
        node.body.insert(insert_at, statement)
        return node

    def _anchor_expression(self, expr: ast.expr) -> ast.expr:
        if not self.anchor or self._anchor_name is None:
            return expr
        self.stats['anchored'] += 1
        return ast.BinOp(
            left=ast.BinOp(
                left=_n(self._anchor_name),
                op=ast.BitXor(),
                right=expr,
            ),
            op=ast.BitXor(),
            right=_n(self._anchor_name),
        )

    def visit_Constant(self, node: ast.Constant):
        if should_skip(node, self.pass_name, self.stats):
            return node
        if self._is_family_material(node):
            self.stats['family_skipped'] += 1
            return node
        if self._is_foreign_material(node):
            self.stats['foreign_skipped'] += 1
            return node
        if not claim_generated(node, self.pass_name, self.stats):
            return node
        if getattr(node, '_pyobf_cf_token', False): return node
        if not isinstance(node.value, int) or isinstance(node.value, bool): return node
        v = node.value

        if v in (0, 1) or abs(v) > 50000: return node
        try:
            m = self._rng.randint(1, 7)
            if m == 1: r = self._bit_slice(v)
            elif m == 2: r = self._split_sum(v)
            elif m == 3: r = self._affine_word(v)
            elif m == 4: r = self._bitwise(v)
            elif m == 5: r = self._modular(v)
            elif m == 6: r = self._factored(v)
            else: r = self._chain(v)
            result = mark_generated_tree(
                self._anchor_expression(r),
                'integer:{}'.format(self.pass_name),
                blocked_passes=self._blocked_passes(),
            )
            _tag_integer_origin(result, self.pass_name)
            self.stats['transformed'] += 1
            return result
        except Exception:
            return node

    def _bit_slice(self, v: int) -> ast.expr:

        if abs(v) < 4:
            return self._bitwise(v)
        shifts = []
        for candidate in range(1, max(1, min(5, abs(v).bit_length() - 1)) + 1):
            if divmod(v, 1 << candidate)[1] != 0:
                shifts.append(candidate)
        if not shifts:
            return self._affine_word(v)
        shift = self._rng.choice(shifts)
        width = 1 << shift
        quotient, remainder = divmod(v, width)
        return ast.BinOp(
            left=ast.BinOp(left=_c(quotient), op=ast.LShift(), right=_c(shift)),
            op=ast.BitOr(),
            right=_c(remainder))

    def _split_sum(self, v: int) -> ast.BinOp:
        b = self._rng.randrange(1, 1 + max(3, abs(v) >> 3))
        a = v + b
        return ast.BinOp(left=_c(a), op=ast.Sub(), right=_c(b))

    @staticmethod
    def _signed_word(decoded: ast.expr, value: int, modulus: int) -> ast.expr:
        if value >= 0:
            return decoded
        return ast.BinOp(left=decoded, op=ast.Sub(), right=_c(modulus))

    def _affine_word(self, v: int) -> ast.expr:

        bits = max(8, abs(v).bit_length() + 1)
        modulus = 1 << bits
        mask = modulus - 1
        multiplier = self._rng.randrange(3, modulus, 2)
        inverse = pow(multiplier, -1, modulus)
        offset = self._rng.randrange(17, modulus)
        encoded = (((v & mask) * multiplier) + offset) & mask
        decoded = ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(left=_c(encoded), op=ast.Sub(), right=_c(offset)),
                op=ast.Mult(),
                right=_c(inverse),
            ),
            op=ast.BitAnd(),
            right=_c(mask),
        )
        return self._signed_word(decoded, v, modulus)

    def _bitwise(self, v: int) -> ast.BinOp:

        width = max(9, abs(v).bit_length() + 3)
        floor = 1 << (width - 1)
        ceiling = (1 << width) - 1
        while True:
            first = self._rng.randint(floor, ceiling)
            second = self._rng.randint(floor, ceiling)
            third = v ^ first ^ second
            if len({first, second, third}) == 3 and third not in (0, 1):
                break
        return ast.BinOp(
            left=ast.BinOp(left=_c(first), op=ast.BitXor(), right=_c(second)),
            op=ast.BitXor(),
            right=_c(third),
        )

    def _modular(self, v: int) -> ast.BinOp:

        key = self._rng.randint(17, 511)
        delta = self._rng.randint(19, 997)
        encoded = (v ^ key) + delta
        return ast.BinOp(
            left=ast.BinOp(
                left=_c(encoded), op=ast.Sub(), right=_c(delta)
            ),
            op=ast.BitXor(),
            right=_c(key))

    def _factored(self, v: int) -> ast.expr:

        if abs(v) < 4:
            return self._affine_word(v)
        radices = [
            candidate for candidate in range(2, min(20, abs(v)) + 1)
            if divmod(v, candidate)[0] not in (-1, 0, 1)
        ]
        if not radices:
            return self._affine_word(v)
        radix = self._rng.choice(radices)
        quotient, remainder = divmod(v, radix)
        r = ast.BinOp(left=_c(quotient), op=ast.Mult(), right=_c(radix))
        if remainder:
            r = ast.BinOp(left=r, op=ast.Add(), right=_c(remainder))
        return r

    def _chain(self, v: int) -> ast.expr:

        width = max(9, abs(v).bit_length() + 3)
        radix = self._rng.randint(3, 31)
        bias = self._rng.randint(3, max(4, 1 << min(10, width - 1)))
        key = self._rng.randint(1 << (width - 1), (1 << width) - 1)
        encoded = (v * radix + bias) ^ key
        return ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(left=_c(encoded), op=ast.BitXor(), right=_c(key)),
                op=ast.Sub(),
                right=_c(bias),
            ),
            op=ast.FloorDiv(),
            right=_c(radix),
        )

from .string_vault import StringObfuscator
