import ast
import random
from typing import Optional, List

class ImportDynamicer(ast.NodeTransformer):

    def __init__(self, seed: Optional[int] = None):
        if seed is not None: random.seed(seed)
        self._to_remove: set = set()

    def visit_Module(self, node: ast.Module):
        self._to_remove = set()
        node = self.generic_visit(node)
        node.body = [s for s in node.body if id(s) not in self._to_remove]
        return node

    def visit_Import(self, node: ast.Import):
        stmts = []
        for alias in node.names:
            # ``import a.b`` binds ``a`` while ``import a.b as c`` binds
            # ``c``.  Using the dotted name as an AST Name creates invalid
            # Python and was the source of a separate runtime failure.
            name = alias.asname or alias.name.split('.', 1)[0]
            target = ast.Name(id=name, ctx=ast.Store())
            keywords = []
            if alias.asname and '.' in alias.name:
                # ``import package.submodule as alias`` binds the submodule,
                # unlike the unaliased form which binds ``package``.
                keywords.append(ast.keyword(
                    arg='fromlist',
                    value=ast.Tuple(
                        elts=[ast.Constant(value=alias.name.rsplit('.', 1)[-1])],
                        ctx=ast.Load(),
                    ),
                ))
            call = ast.Call(
                func=ast.Name(id='__import__', ctx=ast.Load()),
                args=[ast.Constant(value=alias.name)],
                keywords=keywords)
            stmts.append(ast.Assign(targets=[target], value=call))
        self._to_remove.add(id(node))
        return stmts

    def visit_ImportFrom(self, node: ast.ImportFrom):
        # Future imports must remain at the start of the module.  Star
        # imports also need the interpreter's locals-update semantics, which
        # cannot be reproduced by a normal assignment safely.
        if node.module == '__future__' or any(
            alias.name == '*' for alias in node.names
        ):
            return node
        # Relative imports need the original package globals and level.
        # Leave them intact rather than silently changing their resolution.
        if node.level:
            return node
        if not node.module:
            return node

        stmts = []
        for alias in node.names:
            orig_name = alias.name
            as_name = alias.asname or orig_name
            target = ast.Name(id=as_name, ctx=ast.Store())
            # ``__import__('urllib.parse')`` returns ``urllib``.  Supplying
            # fromlist returns the requested module/object and keeps
            # ``from urllib.parse import quote`` equivalent to the source.
            attr = ast.Call(
                func=ast.Name(id='getattr', ctx=ast.Load()),
                args=[
                    ast.Call(
                        func=ast.Name(id='__import__', ctx=ast.Load()),
                        args=[ast.Constant(value=node.module)],
                        keywords=[ast.keyword(
                            arg='fromlist',
                            value=ast.Tuple(
                                elts=[ast.Constant(value=orig_name)],
                                ctx=ast.Load(),
                            ),
                        )],
                    ),
                    ast.Constant(value=orig_name),
                ],
                keywords=[],
            )
            stmts.append(ast.Assign(targets=[target], value=attr))
        self._to_remove.add(id(node))
        return stmts
