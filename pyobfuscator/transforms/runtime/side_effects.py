import ast
import random

class SideEffectInjector(ast.NodeTransformer):

    def __init__(self, seed=None):
        if seed is not None:
            random.seed(seed)

    def _n(self, id_, ctx=ast.Load):
        return ast.Name(id=id_, ctx=ctx())
    def _c(self, v):
        return ast.Constant(value=v)
    def _assn(self, t, v):
        return ast.Assign(targets=[self._n(t, ast.Store)], value=v)

    def _inject_at(self, node, stmts):
        if not stmts:
            return
        pos = random.randint(0, max(0, len(node.body) - 1))
        node.body[pos:pos] = stmts

    def visit_Module(self, node: ast.Module):
        node = self.generic_visit(node)
        if random.random() < 0.6:
            self._inject_at(node, self._make_setattr_chain())
        if random.random() < 0.5:
            self._inject_at(node, self._make_fake_logger())
        return node

    def _make_setattr_chain(self):
        v = '_se_' + str(random.randint(10000, 99999))
        return [
            self._assn(v, ast.Lambda(
                args=ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]),
                body=self._c(None))),
            ast.Expr(value=ast.Call(
                func=self._n('setattr'),
                args=[self._n(v), self._c('_key'), self._c(random.randint(1, 255))], keywords=[])),
            ast.Expr(value=ast.Call(
                func=self._n('setattr'),
                args=[self._n(v), self._c('_iv'), self._c(random.randint(1, 255))], keywords=[])),
        ]

    def _make_fake_logger(self):
        v = '_se_' + str(random.randint(10000, 99999))

        cls = ast.ClassDef(
            name=v,
            bases=[self._n('object')],
            keywords=[], body=[
                ast.FunctionDef(name='__init__',
                    args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s')], kwonlyargs=[], kw_defaults=[], defaults=[]),
                    body=[ast.Pass()], decorator_list=[]),
                ast.FunctionDef(name='info',
                    args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s'), ast.arg(arg='m')], kwonlyargs=[], kw_defaults=[], defaults=[]),
                    body=[ast.Pass()], decorator_list=[]),
                ast.FunctionDef(name='debug',
                    args=ast.arguments(posonlyargs=[], args=[ast.arg(arg='s'), ast.arg(arg='m')], kwonlyargs=[], kw_defaults=[], defaults=[]),
                    body=[ast.Pass()], decorator_list=[]),
            ], decorator_list=[])
        inst = v + '_i'
        return [
            cls,
            self._assn(inst, ast.Call(func=self._n(v), args=[], keywords=[])),
            ast.Expr(value=ast.Call(
                func=ast.Attribute(value=self._n(inst), attr='info', ctx=ast.Load()),
                args=[self._c('_init_phase_' + str(random.randint(1, 9)))], keywords=[])),
            ast.Expr(value=ast.Call(
                func=ast.Attribute(value=self._n(inst), attr='debug', ctx=ast.Load()),
                args=[self._c('cfg_' + str(random.randint(1, 9)))], keywords=[])),
        ]
