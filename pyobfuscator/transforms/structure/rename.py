import ast
import hashlib
import random
from typing import Any, Iterable, Optional, Dict, List, Set
from ...utils.names import private_name
from ..generated import should_skip

RESERVED = {
    '__builtins__', '__name__', '__file__',
    'getattr', 'eval', 'self', 'cls',

    'print', 'range', 'len', 'int', 'str', 'float', 'bool', 'list',
    'dict', 'set', 'tuple', 'type', 'object', 'super', 'isinstance',
    'issubclass', 'hasattr', 'iter', 'next', 'enumerate', 'zip', 'map',
    'filter', 'reversed', 'sorted', 'any', 'all', 'sum', 'min', 'max',
    'abs', 'round', 'pow', 'divmod', 'chr', 'ord', 'hex', 'oct', 'bin',
    'open', 'input', 'bytes', 'bytearray', 'memoryview', 'slice',
    'property', 'staticmethod', 'classmethod',
    'format', 'repr', 'id', 'vars', 'dir',

    'Exception', 'BaseException', 'ValueError', 'TypeError', 'KeyError',
    'IndexError', 'ZeroDivisionError', 'AttributeError', 'ImportError',
    'NameError', 'StopIteration', 'RuntimeError', 'NotImplementedError',
    'OSError', 'IOError', 'StopAsyncIteration',

    'json', 're', 'sys', 'os', 'math', 'random', 'time', 'base64',
    'hashlib', 'struct', 'itertools', 'functools', 'collections',
    'operator', 'typing', 'io', 'contextlib', 'copy', 'string',

    'True', 'False', 'None',
}

class VariableRenamer(ast.NodeTransformer):

    def __init__(
        self,
        seed: Optional[int] = None,
        reserved_names: Iterable[str] = (),
        rename_class_members: bool = False,
    ):
        if seed is not None:
            random.seed(seed)
        self._scopes: List[Set[str]] = []
        self._renames: Dict[str, str] = {}
        self._reserved_names = frozenset(reserved_names)
        self._class_depth = 0
        self._rename_class_members = bool(rename_class_members)
        self._class_infos: Dict[int, Dict[str, Any]] = {}
        self._active_class: Optional[Dict[str, Any]] = None
        self._active_method_class: Optional[Dict[str, Any]] = None
        # 类体里"裸名字定义"的节点 id（类属性定义），以及"当前是否在函数体内"——
        # 两者一起决定一个 Load 名字到底该跟成员映射还是普通名字映射。
        self._class_attribute_targets: Set[int] = set()
        self._in_function = False
        self._member_used: Set[str] = set()
        # 关键字实参的"拼写"是跨作用域共享的公共名字（`f(cookie=x)` 里的 cookie 属于被调
        # 函数的形参），本改名器又是按拼写全局改名的，所以这些拼写必须冻结，见
        # `_freeze_call_spellings`。
        self._frozen_spellings: Set[str] = set()
        self._keyword_labels: Set[str] = set()
        self._parameter_spellings: Set[str] = set()
        self._opaque_keywords = False
        self.stats = {
            'classes_scanned': 0,
            'classes_eligible': 0,
            'classes_skipped': 0,
            'methods_renamed': 0,
            'attributes_renamed': 0,
            'keyword_labels_seen': 0,
            'keyword_spellings_frozen': 0,
            'opaque_keyword_call': 0,
            'skip_reasons': {},
        }

    _DYNAMIC_CALLS = frozenset({
        'getattr', 'setattr', 'hasattr', 'delattr', 'vars', 'dir',
        'globals', 'locals', 'eval', 'exec', 'compile',
    })

    def _record_class_skip(self, reason: str) -> None:
        self.stats['classes_skipped'] += 1
        reasons = self.stats['skip_reasons']
        reasons[reason] = reasons.get(reason, 0) + 1

    @staticmethod
    def _walk_with_parents(root: ast.AST):
        stack = [(root, None)]
        while stack:
            node, parent = stack.pop()
            yield node, parent
            for child in ast.iter_child_nodes(node):
                stack.append((child, node))

    def _class_member_name_allowed(self, name: str) -> bool:
        if self._should_skip(name) or name.startswith('visit'):
            return False
        return name.isidentifier()

    def _analyze_class(self, node: ast.ClassDef) -> Dict[str, Any]:
        info: Dict[str, Any] = {
            'node': node,
            'name': node.name,
            'eligible': False,
            'reason': None,
            'methods': set(),
            'attributes': set(),
            'members': {},
            'method_nodes': set(),
        }
        if node.bases or node.keywords or node.decorator_list:
            info['reason'] = 'inheritance-or-decorator'
            return info

        methods = [
            child for child in node.body
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        # Keep ownership information even when the class is rejected by a
        # later safety check.  Skipped classes must retain their receiver
        # attributes; otherwise a module-level variable with the same spelling
        # can be mistaken for ``self.field`` during the generic rename pass.
        info['method_nodes'] = {id(method) for method in methods}
        if not methods:
            info['reason'] = 'no-methods'
            return info
        if any(statement not in methods and not (
            isinstance(statement, ast.Expr)
            and isinstance(getattr(statement, 'value', None), ast.Constant)
            and isinstance(statement.value.value, str)
        ) for statement in node.body):
            info['reason'] = 'class-body-side-effects'
            return info
        if any(method.decorator_list for method in methods):
            info['reason'] = 'method-decorator'
            return info

        method_names = {
            method.name for method in methods
            if self._class_member_name_allowed(method.name)
        }
        for current, _parent in self._walk_with_parents(node):
            if current is node:
                continue
            if isinstance(current, ast.ClassDef):
                info['reason'] = 'nested-class'
                return info
            if isinstance(current, ast.Call):
                if isinstance(current.func, ast.Name) and current.func.id in self._DYNAMIC_CALLS:
                    info['reason'] = 'dynamic-reflection'
                    return info
                if isinstance(current.func, ast.Name) and current.func.id == 'super':
                    info['reason'] = 'dynamic-inheritance'
                    return info
            if isinstance(current, ast.Name) and current.id in {
                '__dict__', '__slots__', 'self', 'cls',
            } and isinstance(current.ctx, ast.Store) and current.id in {'self', 'cls'}:
                info['reason'] = 'receiver-rebinding'
                return info
            if isinstance(current, ast.Attribute):
                if current.attr in {'__dict__', '__slots__'}:
                    info['reason'] = 'introspection'
                    return info
                if (
                    isinstance(current.value, ast.Name)
                    and current.value.id in {'self', 'cls'}
                    and self._class_member_name_allowed(current.attr)
                ):
                    info['attributes'].add(current.attr)

        info['methods'] = method_names
        members = sorted(method_names | info['attributes'])
        if not members:
            info['reason'] = 'no-eligible-members'
            return info
        # A member name used as data is indistinguishable from reflective
        # lookup after renaming, so conservatively leave the whole class.
        if any(
            isinstance(current, ast.Constant)
            and isinstance(current.value, str)
            and current.value in members
            for current, _parent in self._walk_with_parents(node)
        ):
            info['reason'] = 'member-name-as-data'
            return info
        info['eligible'] = True
        return info

    def _analyze_classes(self, node: ast.Module) -> None:
        self._class_infos = {}
        if not self._rename_class_members:
            return
        # Only module-local, top-level classes are eligible.  This keeps the
        # proof boundary explicit and avoids guessing the type of instances
        # returned through arbitrary control flow.
        for statement in node.body:
            if not isinstance(statement, ast.ClassDef):
                continue
            self.stats['classes_scanned'] += 1
            info = self._analyze_class(statement)
            self._class_infos[id(statement)] = info
            if info['eligible']:
                self.stats['classes_eligible'] += 1
            else:
                self._record_class_skip(info['reason'] or 'unknown')

        # A class instance may be safely rewritten only when construction is
        # used directly (``Worker().run()``).  Aliasing it into a variable
        # would require whole-program type inference, so reject that class.
        for info in self._class_infos.values():
            if not info['eligible']:
                continue
            class_name = info['name']
            class_node = info['node']
            for current, parent in self._walk_with_parents(node):
                if current is class_node or current in set(ast.walk(class_node)):
                    continue
                if not isinstance(current, ast.Name) or current.id != class_name:
                    continue
                if isinstance(parent, ast.Call) and parent.func is current:
                    call_parent = next(
                        (candidate_parent for candidate, candidate_parent in
                         self._walk_with_parents(node)
                         if candidate is parent),
                        None,
                    )
                    if isinstance(call_parent, ast.Attribute) and call_parent.value is parent:
                        continue
                    if isinstance(call_parent, ast.Expr):
                        continue
                if isinstance(parent, ast.Attribute) and parent.value is current:
                    continue
                info['eligible'] = False
                info['reason'] = 'class-escape'
                self.stats['classes_eligible'] -= 1
                self._record_class_skip('class-escape')
                break

    def _fresh_member(self, old: str) -> str:
        used = set(self._renames.values()) | self._member_used
        new = private_name(11, 19)
        while new in RESERVED or new in self._reserved_names or new in used:
            new = private_name(11, 19)
        self._member_used.add(new)
        return new

    def _member_map_for_receiver(self, value: ast.AST) -> Optional[Dict[str, str]]:
        if self._active_method_class is not None and isinstance(value, ast.Name):
            if value.id in {'self', 'cls'}:
                return self._active_method_class['members']
        if isinstance(value, ast.Name):
            for info in self._class_infos.values():
                current_name = self._renames.get(info['name'], info['name'])
                if info['eligible'] and value.id == current_name:
                    return info['members']
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            for info in self._class_infos.values():
                current_name = self._renames.get(info['name'], info['name'])
                if info['eligible'] and value.func.id == current_name:
                    return info['members']
        return None

    def _predeclare_definitions(self, statements: Iterable[ast.stmt]) -> None:
        """Allocate names before visiting bodies so sibling calls stay valid."""

        for statement in statements:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not self._should_skip(statement.name):
                    self._fresh(statement.name)

    @staticmethod
    def _parameter_spellings_of(node: ast.AST) -> Set[str]:
        found: Set[str] = set()
        for child in ast.walk(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                arguments = child.args
                for argument in list(arguments.args) + list(arguments.kwonlyargs):
                    # positional-only 形参不可能被 `f(name=...)` 命中，冻结它没意义。
                    found.add(argument.arg)
        return found

    def _freeze_call_spellings(self, node: ast.AST) -> None:
        """把"关键字实参名字"与"形参拼写"的交集冻结掉。

        为什么必须冻结：本改名器的 `_renames` 以**拼写**为键、整个模块共用一张表，
        而关键字实参的名字属于**被调方**的形参名。于是有三种错法：

        * 改了形参、没改关键字实参 —— 产物 `TypeError: got an unexpected keyword argument`。
          实测：`examples/photo_stats.py` 里 `photo_info(photo_id, cookie=cookie)`，
          `cookie` 被改成 `_qnysiswamtivjpvgf`，调用点却还写着 `cookie=`；
        * 只改了同一拼写的一部分 —— 同一个名字在不同作用域指向不同绑定；
        * `f(**{...})` / `f(**kwargs)` 连关键字名字都看不见 —— 此时模块内**所有**形参
          拼写都不能改（可见的标签仍然可以只冻结交集那部分）。
        """

        labels: Set[str] = set()
        opaque = False
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                for keyword in child.keywords:
                    if keyword.arg is None:
                        opaque = True
                    else:
                        labels.add(keyword.arg)
        self._keyword_labels = labels
        self._parameter_spellings = self._parameter_spellings_of(node)
        self._opaque_keywords = opaque
        frozen = {label for label in labels if label in self._parameter_spellings}
        if opaque:
            frozen |= self._parameter_spellings
        self._frozen_spellings = frozen
        self.stats['keyword_labels_seen'] = len(labels)
        self.stats['keyword_spellings_frozen'] = len(frozen)
        self.stats['opaque_keyword_call'] = 1 if opaque else 0

    def _push(self) -> None:
        self._scopes.append(set())

    def _pop(self) -> None:
        if self._scopes:
            self._scopes.pop()

    def _should_skip(self, name: str) -> bool:
        if name in RESERVED or name in self._reserved_names or name.startswith('__'):
            return True
        if name in self._frozen_spellings:
            # 这个拼写出现在关键字实参上，而模块里又有同名的形参：改一边不改另一边必然
            # 把产物改坏（`TypeError: got an unexpected keyword argument`），整个拼写冻结。
            return True

        for prefix in ('_j_', '_fd_', '_fj_', '_fe_', '_ex_', '_p_', '_fc_', '_fdk_', '_fdd_'):
            if name.startswith(prefix):
                return True
        return False

    def _fresh(self, old: str) -> str:

        if old in self._renames:
            return self._renames[old]
        new = private_name(11, 19)
        used = set(self._renames.values())
        for s in self._scopes:
            used |= s

        while new in RESERVED or new in used or new in self._renames:
            new = private_name(11, 19)
        self._renames[old] = new
        return new

    def _visit_comprehension(self, node):

        self._push()

        node.generators = [self.visit(g) for g in node.generators]

        if hasattr(node, 'elt'):
            node.elt = self.visit(node.elt)
        if hasattr(node, 'key'):
            node.key = self.visit(node.key)
        if hasattr(node, 'value'):
            node.value = self.visit(node.value)
        self._pop()
        return node

    def visit_Module(self, node: ast.Module):
        self._freeze_call_spellings(node)
        self._analyze_classes(node)
        self._push()
        self._predeclare_definitions(node.body)
        node.body = [self.visit(statement) for statement in node.body]
        self._pop()
        return node

    def visit_ListComp(self, node: ast.ListComp):
        return self._visit_comprehension(node)

    def visit_SetComp(self, node: ast.SetComp):
        return self._visit_comprehension(node)

    def visit_DictComp(self, node: ast.DictComp):
        return self._visit_comprehension(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp):
        return self._visit_comprehension(node)

    def visit_Global(self, node: ast.Global):
        for i, name in enumerate(node.names):
            if name in self._renames:
                node.names[i] = self._renames[name]
            elif not self._should_skip(name):
                node.names[i] = self._fresh(name)
        return node

    def visit_Nonlocal(self, node: ast.Nonlocal):
        for i, name in enumerate(node.names):
            if name in self._renames:
                node.names[i] = self._renames[name]
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef):
        if should_skip(node, 'rename', self.stats):
            return node
        # Method lookup is frequently convention or framework driven
        # (``ast.NodeTransformer.visit_Foo``, descriptors, plugins, etc.).
        # A whole-program method dispatch proof does not exist in this pass,
        # so only module and nested functions are renamed automatically.
        class_info = None
        for info in self._class_infos.values():
            if id(node) in info.get('method_nodes', ()):
                class_info = info
                break
        if class_info is not None:
            if class_info['eligible'] and node.name in class_info['members']:
                node.name = class_info['members'][node.name]
                self.stats['methods_renamed'] += 1
        elif self._class_depth == 0 and not self._should_skip(node.name):
            node.name = self._fresh(node.name)
        previous_method_class = self._active_method_class
        self._active_method_class = class_info

        # 默认值与注解都在**外层作用域**求值（`def f(x=g)` 里的 g 是外层的 g），所以要在
        # push 之前、用外层的作用域访问它们。这里以前只访问 body 与 decorator_list，于是
        # "默认值/注解里引用的模块级名字"永远不改名：一旦那些名字的**绑定**被改了（例如
        # 整数混淆插进来的锚点 `_lcd = ...`），产物就留下一个只被引用、从未定义的名字，
        # 运行期 `NameError: name '_lcd' is not defined` —— 这正是 examples/photo_stats_obf.py
        # 跑不起来的原因之一。
        node.args.defaults = [
            self.visit(default) for default in node.args.defaults
        ]
        node.args.kw_defaults = [
            None if default is None else self.visit(default)
            for default in node.args.kw_defaults
        ]
        for argument in (
            list(node.args.posonlyargs) + list(node.args.args)
            + list(node.args.kwonlyargs)
            + ([node.args.vararg] if node.args.vararg is not None else [])
            + ([node.args.kwarg] if node.args.kwarg is not None else [])
        ):
            if argument.annotation is not None:
                argument.annotation = self.visit(argument.annotation)
        if node.returns is not None:
            node.returns = self.visit(node.returns)

        self._push()

        for a in node.args.args + node.args.posonlyargs + node.args.kwonlyargs:
            if not self._should_skip(a.arg):
                a.arg = self._fresh(a.arg)
        if node.args.vararg and not self._should_skip(node.args.vararg.arg):
            node.args.vararg.arg = self._fresh(node.args.vararg.arg)
        if node.args.kwarg and not self._should_skip(node.args.kwarg.arg):
            node.args.kwarg.arg = self._fresh(node.args.kwarg.arg)

        self._predeclare_definitions(node.body)
        previous_in_function = self._in_function
        self._in_function = True
        try:
            node.body = [self.visit(s) for s in node.body]
        finally:
            self._in_function = previous_in_function
        node.decorator_list = [self.visit(d) for d in node.decorator_list]
        self._pop()
        self._active_method_class = previous_method_class
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda):
        """lambda 的形参也要跟着改名。

        以前没有这个方法：lambda 的形参拼写不动，而函数体里的同名读取却会跟着 `_renames`
        走，只要模块里别处给过同一个拼写赋值，产物就留下"形参叫 cookie、函数体却引用 _xyz"。
        默认值/注解在外层作用域求值，先访问它们。
        """

        node.args.defaults = [self.visit(default) for default in node.args.defaults]
        node.args.kw_defaults = [
            None if default is None else self.visit(default)
            for default in node.args.kw_defaults
        ]
        arguments = (
            list(node.args.posonlyargs) + list(node.args.args)
            + list(node.args.kwonlyargs)
            + ([node.args.vararg] if node.args.vararg is not None else [])
            + ([node.args.kwarg] if node.args.kwarg is not None else [])
        )
        for argument in arguments:
            if argument.annotation is not None:
                argument.annotation = self.visit(argument.annotation)
        for argument in arguments:
            if not self._should_skip(argument.arg):
                argument.arg = self._fresh(argument.arg)
        node.body = self.visit(node.body)
        return node

    def visit_ClassDef(self, node: ast.ClassDef):
        if should_skip(node, 'rename', self.stats):
            return node
        if not self._should_skip(node.name):
            node.name = self._fresh(node.name)
        self._push()
        self._class_depth += 1
        info = self._class_infos.get(id(node))
        previous_class = self._active_class
        self._active_class = info if info and info['eligible'] else None
        if self._active_class is not None:
            for member in sorted(
                self._active_class['methods'] | self._active_class['attributes']
            ):
                self._active_class['members'][member] = self._fresh_member(member)
        # 类体里的裸名字赋值是**类属性**（`class C: total = 0`），不是普通局部/全局绑定：
        # 它的读取方是 `C.total` / `self.total` / 类体内裸名字。属性访问那一侧按设计
        # 只走成员映射（见 visit_Attribute 底部那段注释），所以定义这一侧也只能走成员映射，
        # 否则就会出现"定义改成了 _abc、访问还叫 total"的错位——
        # `AttributeError: type object '_x' has no attribute 'total'`。
        members = (
            self._active_class['members'] if self._active_class is not None else None
        )
        for statement in node.body:
            targets: List[ast.AST] = []
            if isinstance(statement, ast.Assign):
                targets = list(statement.targets)
            elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
                targets = [statement.target]
            for target in targets:
                for child in ast.walk(target):
                    if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                        self._class_attribute_targets.add(id(child))
                        if members and child.id in members:
                            child.id = members[child.id]
        try:
            node.body = [self.visit(s) for s in node.body]
            node.decorator_list = [self.visit(d) for d in node.decorator_list]
        finally:
            self._active_class = previous_class
            self._class_depth -= 1
            self._pop()
        return node

    def visit_Name(self, node: ast.Name):
        if should_skip(node, 'rename', self.stats):
            return node
        if id(node) in self._class_attribute_targets:
            # 类体里的属性定义：改名只由成员映射负责（上面 visit_ClassDef 已经改过），
            # 这里绝不能再走普通名字映射，否则定义与访问两侧错位。
            return node
        if isinstance(node.ctx, ast.Store):
            if not self._should_skip(node.id):
                node.id = self._fresh(node.id)
        elif isinstance(node.ctx, ast.Load):
            if (
                not self._in_function
                and self._class_depth
                and self._active_class is not None
            ):
                # 类体内、又不属于任何函数的裸名字读取：读的就是类属性，跟成员映射走。
                member = self._active_class['members'].get(node.id)
                if member is not None:
                    node.id = member
                    return node
            if node.id in self._renames and not self._should_skip(node.id):
                node.id = self._renames[node.id]
        elif isinstance(node.ctx, ast.Del):
            if node.id in self._renames:
                node.id = self._renames[node.id]
        return node

    def visit_Attribute(self, node: ast.Attribute):
        if should_skip(node, 'rename', self.stats):
            return node
        node.value = self.visit(node.value)
        member_map = self._member_map_for_receiver(node.value)
        if member_map is not None and node.attr in member_map:
            node.attr = member_map[node.attr]
            self.stats['attributes_renamed'] += 1
        elif (
            self._active_method_class is not None
            and isinstance(node.value, ast.Name)
            and node.value.id in {'self', 'cls'}
        ):
            # A skipped class still owns its receiver attributes.  The generic
            # module-name map may contain the same spelling for an unrelated
            # local/global, but changing ``self.field`` would break reflection
            # or framework dispatch in the skipped class.
            return node
        # NOTE: there used to be a third branch here that renamed ``X.attr`` whenever
        # ``attr`` appeared in the *local/global* rename map and ``X`` was itself a
        # renamed name.  That rule is unsound: an attribute name has nothing to do with
        # a local variable of the same spelling, so a function whose parameter was named
        # ``items`` (or a local named ``values``) had every ``d.items()`` /
        # ``d.values()`` rewritten to ``d.<renamed local>()`` and died with
        # ``AttributeError: 'dict' object has no attribute '_xquz...'``.  Member renaming
        # now happens only where the receiver's class is actually known
        # (``_member_map_for_receiver``) or inside the class being rewritten
        # (``self``/``cls``); anything else keeps its spelling.
        return node

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            if alias.asname and not self._should_skip(alias.asname):
                alias.asname = self._fresh(alias.asname)
            elif alias.asname is None and alias.name not in self._renames:

                pass
        return node

    def visit_ImportFrom(self, node: ast.ImportFrom):
        for alias in node.names:
            if alias.asname and not self._should_skip(alias.asname):
                alias.asname = self._fresh(alias.asname)
        return node

class PublicFunctionAliasLowering(ast.NodeTransformer):
    """Keep an explicit public binding while hiding a function's code-object name.

    Project packaging cannot rename an exported binding such as ``from pkg import
    api`` without rewriting every importer.  This lowering changes the actual
    implementation name and appends ``api = <opaque implementation>``.  The
    subsequent :class:`VariableRenamer` randomizes that implementation name,
    while the intentionally public alias remains stable.
    """

    def __init__(
        self,
        public_names: Iterable[str],
        *,
        seed: Optional[int] = None,
    ):
        self._public_names = frozenset(public_names)
        self._seed = 0 if seed is None else int(seed)
        self._occupied: Set[str] = set()
        self._lowered: Set[str] = set()

    @property
    def lowered_names(self) -> frozenset[str]:
        return frozenset(self._lowered)

    def _implementation_name(self, public_name: str) -> str:
        ordinal = 0
        while True:
            digest = hashlib.blake2s(
                (
                    'pyobfuscator-public-function-alias-v1\\0{}\\0{}\\0{}'.format(
                        self._seed, public_name, ordinal,
                    )
                ).encode('utf-8'),
                digest_size=10,
            ).hexdigest()
            candidate = '_pyo_impl_' + digest
            if candidate not in self._occupied and candidate not in self._public_names:
                self._occupied.add(candidate)
                return candidate
            ordinal += 1

    def visit_Module(self, node: ast.Module):
        self._occupied = {
            child.id for child in ast.walk(node) if isinstance(child, ast.Name)
        }
        self._occupied.update(
            child.name for child in ast.walk(node)
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        rewritten: List[ast.stmt] = []
        for statement in node.body:
            if (
                isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)) and
                statement.name in self._public_names
            ):
                public_name = statement.name
                implementation_name = self._implementation_name(public_name)
                statement.name = implementation_name
                rewritten.append(statement)
                rewritten.append(ast.copy_location(
                    ast.Assign(
                        targets=[ast.Name(id=public_name, ctx=ast.Store())],
                        value=ast.Name(id=implementation_name, ctx=ast.Load()),
                    ),
                    statement,
                ))
                self._lowered.add(public_name)
            else:
                rewritten.append(self.visit(statement))
        node.body = rewritten
        return node
