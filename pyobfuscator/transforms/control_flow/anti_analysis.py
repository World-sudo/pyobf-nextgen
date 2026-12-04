import ast
from typing import Optional
import random
from .opaque import OpaquePredicateEngine

def _n(id_: str, ctx=ast.Load) -> ast.Name: return ast.Name(id=id_, ctx=ctx())
def _c(v) -> ast.Constant: return ast.Constant(value=v)
def _assn(t: str, v): return ast.Assign(targets=[_n(t, ast.Store)], value=v)

def _junk_expr(dv: str) -> ast.expr:
    k = random.randint(1, 4); r = _n(dv); c = _c(random.randint(1, 1000))
    if k == 1: return ast.BinOp(ast.BinOp(r, ast.Mult(), _c(0)), ast.Add(), c)
    elif k == 2: return ast.Call(func=_n('len'), args=[ast.Call(func=_n('str'), args=[r], keywords=[])], keywords=[])
    elif k == 3: return ast.BinOp(r, ast.BitXor(), _c(random.randint(0, 255)))
    else: return ast.BinOp(ast.BinOp(r, ast.FloorDiv(), _c(max(1, random.randint(1, 20)))), ast.Mult(), _c(random.randint(1, 20)))

def _junk_lines(dv: str, min_lines=2, max_lines=5) -> list:

    return [_assn('_j_' + str(random.randint(10000, 99999)), _junk_expr(dv))
            for _ in range(random.randint(min_lines, max_lines))]

class AntiDecompile(ast.NodeTransformer):
    def __init__(self, seed: Optional[int] = None, opaque: Optional[OpaquePredicateEngine] = None):
        if seed is not None: random.seed(seed)
        self.opaque = opaque

    def _pyramid(self, dv: str, depth: int) -> list:

        define = _assn(dv, _c(0))
        if_node = self._make_if(dv, depth)
        return [define, if_node]

    def _make_if(self, dv: str, depth: int) -> ast.If:

        if depth <= 1:
            return ast.If(test=self.opaque.always_false(dv),
                          body=_junk_lines(dv, 1, 2),
                          orelse=_junk_lines(dv, 1, 2))
        kind = random.randint(1, 2)
        if kind == 1:
            return ast.If(test=self.opaque.always_false(dv),
                          body=_junk_lines(dv, 1, 2) + [self._make_if(dv, depth - 1)],
                          orelse=_junk_lines(dv, 1, 2))
        else:
            return ast.If(test=self.opaque.always_false(dv),
                          body=_junk_lines(dv, 1, 2),
                          orelse=_junk_lines(dv, 1, 2) + [self._make_if(dv, depth - 1)])

    def visit_FunctionDef(self, node: ast.FunctionDef):
        node = self.generic_visit(node)
        if any(isinstance(s, ast.Try) for s in node.body): return node
        if self.opaque and random.random() < 0.95:
            for _ in range(random.randint(1, 2)):
                dv = '_p_' + str(random.randint(10000, 99999))
                depth = random.randint(15, 25)
                pos = random.randint(0, len(node.body))
                node.body[pos:pos] = self._pyramid(dv, depth)
        return node
