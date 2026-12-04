import ast
import random
from typing import Optional, Callable
from ..control_flow.opaque import OpaquePredicateEngine

def _n(id_: str, ctx: Callable = ast.Load) -> ast.Name:
    return ast.Name(id=id_, ctx=ctx())
def _c(v) -> ast.Constant:
    return ast.Constant(value=v)
def _call(fn: str, args: list) -> ast.Call:
    return ast.Call(func=_n(fn), args=args, keywords=[])

class BuiltinObfuscator(ast.NodeTransformer):

    def __init__(self, seed: Optional[int] = None):
        self._opaque = OpaquePredicateEngine(seed)
        self._rng = random.Random(seed)

    def _true_expr(self) -> ast.expr:

        dv = f'__bt_{self._rng.randint(10000, 99999)}'
        node = self._opaque.always_true(dv)
        self._opaque.replace_name(node, dv, _c(self._rng.randint(1, 9999)))
        return node

    def _false_expr(self) -> ast.expr:

        dv = f'__bf_{self._rng.randint(10000, 99999)}'
        node = self._opaque.always_false(dv)
        self._opaque.replace_name(node, dv, _c(self._rng.randint(1, 9999)))
        return node

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load):
            if node.id == 'True':
                return self._true_expr()
            if node.id == 'False':
                return self._false_expr()
            if node.id == 'None':
                return _call('getattr',
                    [_call('__import__', [_c('builtins')]), _c('None')])
        return node

    def visit_Constant(self, node: ast.Constant):
        if node.value is True:
            return self._true_expr()
        if node.value is False:
            return self._false_expr()
        if node.value is None:
            return _call('getattr',
                [_call('__import__', [_c('builtins')]), _c('None')])
        return node
