#!/usr/bin/env python3

import ast
import copy
import contextlib
import hashlib
import io
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from pyobfuscator import config
from pyobfuscator.pipeline import _integrity_enabled, obfuscate
from pyobfuscator.security_audit import audit_local_secrets
from pyobfuscator.transforms.constant_pool import ConstantPoolBuilder
from pyobfuscator.transforms.dataflow_shield import DataflowShield
from pyobfuscator.transforms.flatten import ControlFlowFlattener
from pyobfuscator.transforms.injectors import (
    DocstringStripper,
    ExceptionInjector,
    MainDisguiser,
)
from pyobfuscator.transforms.literals import IntegerObfuscator, StringObfuscator
from pyobfuscator.transforms.opaque import OpaquePredicateEngine
from pyobfuscator.transforms.runtime.imports import ImportDynamicer
from pyobfuscator.transforms.integrity import bind_module_code, bind_module_source_tokens
from pyobfuscator.transforms.rename import (
    PublicFunctionAliasLowering,
    VariableRenamer,
)
from pyobfuscator.transforms.secret_verifier import LocalSecretVerifierLowering
from pyobfuscator.utils.names import arabic_name, arabic_short
from verify_obfuscation import (
    AuditResult,
    _capability_transaction_shapes,
    _check_capability_transactions,
    _code_object_binding_shapes,
    _check_runtime_indirection,
    _generated_runtime_intrinsic_call_ids,
    _source_token_binding_shapes,
    _integrity_binding_shapes,
    _dispatch_metrics,
    _dispatch_shapes,
    _dataflow_witness_shapes,
    _legacy_source_slot_binding,
    _mechanical_expression_counts,
    _module_entry_fsm_issues,
    _seal_as_key_issues,
    _secret_verifier_shape_issues,
    _sealed_marshal_capsule_issues,
    _subscript_indices,
    _subscript_root,
    _module_vault_transaction_shapes,
    _check_module_vault_transactions,
    _module_vault_mesh_shapes,
    _module_vault_mesh_entry_facade_shapes,
    _check_module_vault_meshes,
    _profile_obfuscate_timeout,
    _vault_shapes,
)

def _derive_test_verifier(password, salt):
    return hashlib.scrypt(
        password.encode('utf-8'),
        salt=salt,
        n=1 << 14,
        r=8,
        p=1,
        dklen=32,
    )

def _render_test_verifier_demo(salt, verifier):
    return '''import getpass
import hashlib
import hmac

_SALT = bytes.fromhex({salt!r})
_VERIFIER = bytes.fromhex({verifier!r})

def unlock():
    candidate = getpass.getpass('Password: ')
    actual = hashlib.scrypt(
        candidate.encode('utf-8'), salt=_SALT,
        n=1 << 14, r=8, p=1, dklen=32,
    )
    if not hmac.compare_digest(actual, _VERIFIER):
        return ''
    key = 'K-' + hashlib.blake2s(
        candidate.encode('utf-8'), key=_SALT, digest_size=8,
    ).hexdigest().upper()
    print(key)
    return key
'''.format(salt=salt.hex(), verifier=verifier.hex())

def _transform(source, transformer):
    tree = transformer.visit(ast.parse(source))
    ast.fix_missing_locations(tree)
    compile(tree, '<transform-test>', 'exec')
    return tree

def _run(source, namespace=None):
    output = io.StringIO()
    scope = {} if namespace is None else namespace

    if (
        isinstance(source, str)
        and "globals().get('__file__')" in source
        and '.generate_tokens(' in source
    ):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'protected.py'
            with open(path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(source)
            scope.setdefault('__file__', str(path))
            with contextlib.redirect_stdout(output):
                exec(compile(source, str(path), 'exec'), scope)
    else:
        with contextlib.redirect_stdout(output):
            exec(compile(source, '<execution-test>', 'exec'), scope)
    return output.getvalue(), scope

def _same_ast(left, right):
    return ast.dump(left, include_attributes=False) == ast.dump(
        right, include_attributes=False
    )

def _has_mechanical_binop(tree):
    def integer(node, value):
        return (
            isinstance(node, ast.Constant)
            and isinstance(node.value, int)
            and not isinstance(node.value, bool)
            and node.value == value
        )

    for node in ast.walk(tree):
        if not isinstance(node, ast.BinOp):
            continue
        if isinstance(node.op, ast.Mult) and (
            integer(node.left, 0) or integer(node.right, 0)
        ):
            return True
        if isinstance(node.op, (ast.Add, ast.BitOr, ast.BitXor)) and (
            integer(node.left, 0) or integer(node.right, 0)
        ):
            return True
        if isinstance(node.op, (ast.Sub, ast.LShift, ast.RShift)) and integer(
            node.right, 0
        ):
            return True
        if isinstance(node.op, (ast.Mult, ast.FloorDiv)) and (
            integer(node.left, 1) or integer(node.right, 1)
        ):
            return True
        if isinstance(node.op, ast.BitXor):
            if _same_ast(node.left, node.right):
                return True
            if isinstance(node.left, ast.BinOp) and isinstance(node.left.op, ast.BitXor):
                if _same_ast(node.left.left, node.right) or _same_ast(
                    node.left.right, node.right
                ):
                    return True
    return False

class _OwnScopeNames(ast.NodeVisitor):
    def __init__(self):
        self.names = set()

    def visit_FunctionDef(self, node):
        return

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Name(self, node):
        self.names.add(node.id)

def _function_own_names(function):
    collector = _OwnScopeNames()
    for statement in function.body:
        collector.visit(statement)
    return collector.names

def _table_sizes(function):
    sizes = {}
    for node in ast.walk(function):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.List):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name):
                sizes[target.id] = len(node.value.elts)
    return sizes

def _replace_name_assignments(root, identifier, value_factory):
    changed = 0
    for node in ast.walk(root):
        if not isinstance(node, ast.Assign):
            continue
        if any(isinstance(target, ast.Name) and target.id == identifier for target in node.targets):
            node.value = value_factory()
            changed += 1
    return changed

class _ReplaceLoads(ast.NodeTransformer):
    def __init__(self, identifiers):
        self.identifiers = set(identifiers)
        self.replaced = 0

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load) and node.id in self.identifiers:
            self.replaced += 1
            return ast.copy_location(ast.Constant(value=0), node)
        return node

class _StripLoadFromFunction(ast.NodeTransformer):
    def __init__(self, function_name, identifier):
        self.function_name = function_name
        self.identifier = identifier
        self.active = False
        self.replaced = 0

    def visit_FunctionDef(self, node):
        previous = self.active
        self.active = node.name == self.function_name
        try:
            return self.generic_visit(node) if self.active else node
        finally:
            self.active = previous

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Name(self, node):
        if self.active and isinstance(node.ctx, ast.Load) and node.id == self.identifier:
            self.replaced += 1
            return ast.copy_location(ast.Constant(value=0), node)
        return node

class _StripCapsuleKeysFromSequentialLoop(ast.NodeTransformer):

    def __init__(self):
        self.active = False
        self.replaced = 0

    @staticmethod
    def _is_sequential_loop(node):
        return (
            isinstance(node.iter, ast.Call)
            and isinstance(node.iter.func, ast.Name)
            and node.iter.func.id == 'enumerate'
        )

    def visit_For(self, node):
        previous = self.active
        self.active = self.active or self._is_sequential_loop(node)
        try:
            return self.generic_visit(node)
        finally:
            self.active = previous

    def visit_Call(self, node):
        node = self.generic_visit(node)
        if not self.active:
            return node
        if not (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == 'blake2s'
        ):
            return node
        for keyword in node.keywords:
            if keyword.arg == 'key':

                keyword.value = ast.copy_location(
                    ast.Constant(value=b'\x00' * 16), keyword.value,
                )
                self.replaced += 1
        return node

class _DropDescriptorRewrites(ast.NodeTransformer):
    def __init__(self, tables, slot):
        self.tables = set(tables)
        self.slot = slot
        self.removed = 0

    def visit_Assign(self, node):
        node = self.generic_visit(node)
        for target in node.targets:
            if not isinstance(target, ast.Subscript):
                continue
            if _subscript_root(target) not in self.tables:
                continue
            if self.slot in {
                name for name in _subscript_indices(target)
            }:
                self.removed += 1
                return None
        return node

class _DropTableRewrites(ast.NodeTransformer):
    def __init__(self, table):
        self.table = table
        self.removed = 0

    def visit_Assign(self, node):
        node = self.generic_visit(node)
        if any(
            isinstance(target, ast.Subscript)
            and isinstance(target.value, ast.Name)
            and target.value.id == self.table
            for target in node.targets
        ):
            self.removed += 1
            return None
        return node

class _DropTableLoads(ast.NodeTransformer):

    def __init__(self, table):
        self.table = table
        self.replaced = 0

    def visit_Subscript(self, node):
        node = self.generic_visit(node)
        if (
            isinstance(node.ctx, ast.Load)
            and _subscript_root(node) == self.table
        ):
            self.replaced += 1
            return ast.copy_location(ast.Constant(value=0), node)
        return node

class _StripCodebookUses(ast.NodeTransformer):
    def __init__(self, load_targets):
        self.load_targets = set(load_targets)
        self.replaced = 0

    def visit_Assign(self, node):
        if any(
            isinstance(target, ast.Name) and target.id in self.load_targets
            for target in node.targets
        ):
            return node
        return self.generic_visit(node)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load) and node.id in self.load_targets:
            self.replaced += 1
            return ast.copy_location(ast.Constant(value=0), node)
        return node

class _DropVaultTransactionWrites(ast.NodeTransformer):
    def __init__(self, table):
        self.table = table
        self.removed = 0

    def visit_Assign(self, node):
        node = self.generic_visit(node)
        if any(
            isinstance(target, ast.Subscript)
            and self._root(target) == self.table
            for target in node.targets
        ):
            self.removed += 1
            return None
        return node

    @staticmethod
    def _root(node):
        current = node
        while isinstance(current, ast.Subscript):
            current = current.value
        return current.id if isinstance(current, ast.Name) else None

class _StripVaultNameUses(ast.NodeTransformer):
    def __init__(self, name):
        self.name = name
        self.replaced = 0

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load) and node.id == self.name:
            self.replaced += 1
            return ast.copy_location(ast.Constant(value=0), node)
        return node

class _DropVaultLock(ast.NodeTransformer):
    def __init__(self):
        self.removed = 0

    def visit_With(self, node):
        node = self.generic_visit(node)
        self.removed += 1
        return node.body

class _StripVaultPreviousPad(ast.NodeTransformer):
    def __init__(self, previous, codebooks):
        self.previous = previous
        self.codebooks = set(codebooks)
        self.replaced = 0

    def visit_Assign(self, node):
        node = self.generic_visit(node)
        loaded = {
            child.id for child in ast.walk(node.value)
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load)
        }
        if self.previous not in loaded or not self.codebooks.issubset(loaded):
            return node
        node.value = _StripVaultNameUses(self.previous).visit(node.value)
        self.replaced += 1
        return node

class TestSimpleTransforms(unittest.TestCase):
    def test_docstring_stripper(self):
        tree = _transform(
            '"""module docs"""\nx = "payload"\n', DocstringStripper()
        )
        result = ast.unparse(tree)
        self.assertNotIn('module docs', result)
        self.assertIn('payload', result)

    def test_variable_renamer_preserves_semantics(self):
        source = 'def add(value):\n    result = value + 3\n    return result\n'
        tree = _transform(source, VariableRenamer(seed=42))
        _, scope = _run(tree)
        function = next(value for value in scope.values() if callable(value))
        self.assertEqual(function(9), 12)

    def test_variable_renamer_hides_recursive_and_sibling_function_names(self):
        source = '''
def factorial(value):
    if value <= 1:
        return 1
    return value * factorial(value - 1)

def odd(value):
    return False if value == 0 else even(value - 1)

def even(value):
    return True if value == 0 else odd(value - 1)
'''
        tree = _transform(source, VariableRenamer(seed=42))
        function_names = {
            node.name for node in tree.body if isinstance(node, ast.FunctionDef)
        }
        self.assertTrue(function_names.isdisjoint({'factorial', 'odd', 'even'}))
        _, scope = _run(tree)
        functions = [
            value for value in scope.values()
            if callable(value) and getattr(value, '__code__', None)
        ]
        self.assertTrue(any(function(6) == 720 for function in functions))
        self.assertTrue(any(function(9) is True for function in functions))

    def test_public_function_alias_hides_implementation_code_object_name(self):
        tree = ast.parse('def public_api(value):\n    return value + 4\n')
        tree = PublicFunctionAliasLowering(('public_api',), seed=42).visit(tree)
        tree = VariableRenamer(seed=42, reserved_names=('public_api',)).visit(tree)
        ast.fix_missing_locations(tree)
        _, scope = _run(tree)
        self.assertEqual(scope['public_api'](8), 12)
        self.assertNotEqual(scope['public_api'].__name__, 'public_api')
        function_names = {
            node.name for node in tree.body if isinstance(node, ast.FunctionDef)
        }
        self.assertNotIn('public_api', function_names)

    def test_variable_renamer_preserves_framework_method_dispatch_names(self):
        source = '''
class Visitor:
    def visit_Node(self, value):
        return value + 1

    def visit(self, kind, value):
        return getattr(self, 'visit_' + kind)(value)

result = Visitor().visit('Node', 41)
'''
        tree = _transform(source, VariableRenamer(seed=42))
        methods = next(
            node for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef)
        ).body
        method_names = {
            node.name for node in methods if isinstance(node, ast.FunctionDef)
        }
        self.assertEqual(method_names, {'visit_Node', 'visit'})
        _, scope = _run(tree)
        self.assertIn(42, scope.values())

    def test_maximum_renames_safe_class_members_and_attributes(self):
        source = '''
class Worker:
    def __init__(self, value):
        self.value = value
        self.result = self.compute(value)

    def compute(self, value):
        return value + self.value

answer = Worker(3).compute(4)
'''
        tree = _transform(
            source,
            VariableRenamer(seed=42, rename_class_members=True),
        )
        methods = [
            node.name for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef)
        ]
        self.assertNotIn('compute', methods)
        self.assertIn('__init__', methods)
        attributes = {
            node.attr for node in ast.walk(tree)
            if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == 'self'
        }
        self.assertTrue(attributes.isdisjoint({'value', 'result'}))
        _, scope = _run(tree)
        self.assertEqual(next(value for key, value in scope.items() if key != '__builtins__' and value == 7), 7)

    def test_maximum_keeps_reflective_class_members_intact(self):
        source = '''
class Dynamic:
    def __init__(self):
        self.value = 1
        self.name = 'value'

    def read(self):
        return getattr(self, self.name)

answer = Dynamic().read()
'''
        tree = _transform(
            source,
            VariableRenamer(seed=42, rename_class_members=True),
        )
        dynamic = next(
            node for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef)
        )
        self.assertEqual(
            {node.name for node in dynamic.body if isinstance(node, ast.FunctionDef)},
            {'__init__', 'read'},
        )
        self.assertTrue(any(
            isinstance(node, ast.Attribute) and node.attr == 'value'
            for node in ast.walk(dynamic)
        ))
        _, scope = _run(tree)
        self.assertEqual(next(value for key, value in scope.items() if key != '__builtins__' and value == 1), 1)

    def test_skipped_class_receiver_does_not_use_unrelated_global_rename(self):
        source = '''
value = 7

class Dynamic:
    def __init__(self):
        self.value = 1
        self.name = 'value'

    def read(self):
        return getattr(self, self.name)

answer = (value, Dynamic().read())
'''
        tree = _transform(
            source,
            VariableRenamer(seed=42, rename_class_members=True),
        )
        dynamic = next(
            node for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef) and node.name != 'Dynamic'
        )
        self.assertTrue(any(
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == 'self'
            and node.attr == 'value'
            for node in ast.walk(dynamic)
        ))
        _, scope = _run(tree)
        answer_name = next(
            target.id for statement in tree.body
            if isinstance(statement, ast.Assign)
            and isinstance(statement.value, ast.Tuple)
            for target in statement.targets
            if isinstance(target, ast.Name)
        )
        self.assertEqual(scope[answer_name], (7, 1))

    def test_maximum_isolates_same_named_members_between_safe_classes(self):
        source = '''
class Left:
    def __init__(self, value):
        self.value = value

    def run(self):
        return self.value + 1

class Right:
    def __init__(self, value):
        self.value = value

    def run(self):
        return self.value + 2

answer = (Left(4).run(), Right(4).run())
'''
        tree = _transform(
            source,
            VariableRenamer(seed=42, rename_class_members=True),
        )
        classes = [node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)]
        self.assertEqual(len(classes), 2)
        method_names = [
            next(
                node.name for node in cls.body
                if isinstance(node, ast.FunctionDef) and node.name != '__init__'
            )
            for cls in classes
        ]
        self.assertEqual(len(set(method_names)), 2)
        _, scope = _run(tree)
        answer_name = next(
            target.id for statement in tree.body
            if isinstance(statement, ast.Assign)
            and isinstance(statement.value, ast.Tuple)
            for target in statement.targets
            if isinstance(target, ast.Name)
        )
        self.assertEqual(scope[answer_name], (5, 6))

    def test_import_dynamicer_preserves_from_import_semantics(self):
        source = '''
from urllib.parse import quote
import urllib.parse as urlparse
answer = (quote('a b'), urlparse.quote('c d'))
'''
        tree = _transform(source, ImportDynamicer(seed=42))
        _, scope = _run(tree)
        self.assertEqual(scope['answer'], ('a%20b', 'c%20d'))

    def test_string_vault_round_trip_is_deterministic_and_has_no_chr_abi(self):
        source = '''
value = 'A😀𐍈中\\x00'
empty = ''
dynamic_width = 4
rendered = f'left={value!r:{dynamic_width}}; right={value!s}'
result = (value, empty, rendered, 'repeat', 'repeat')
'''
        for profile in ('adaptive', 'maximum'):
            with self.subTest(profile=profile):
                first = _transform(source, StringObfuscator(seed=42, profile=profile))
                second = _transform(source, StringObfuscator(seed=42, profile=profile))
                self.assertTrue(_same_ast(first, second))
                self.assertFalse(any(
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in {'chr', 'ord'}
                    for node in ast.walk(first)
                ))
                shapes, issues = _vault_shapes(first)
                self.assertEqual(issues, [])
                self.assertGreaterEqual(len(shapes), 1)

                self.assertFalse(_has_mechanical_binop(first))
                self.assertFalse(any(
                    isinstance(node, ast.While)
                    and isinstance(node.test, ast.Compare)
                    and len(node.test.ops) == 1
                    and isinstance(node.test.ops[0], ast.Lt)
                    and len(node.test.comparators) == 1
                    and isinstance(node.test.comparators[0], ast.Constant)
                    and node.test.comparators[0].value == 0
                    for node in ast.walk(shapes[0].function)
                ))
                output, scope = _run(first)
                self.assertEqual(output, '')
                self.assertEqual(
                    scope['result'],
                    ('A😀𐍈中\x00', '', "left='A😀𐍈中\\x00'; right=A😀𐍈中\x00", 'repeat', 'repeat'),
                )

                decoder_names = {shape.function.name for shape in shapes}
                calls = [
                    node for node in ast.walk(first)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and getattr(node, '_pyobf_module_vault_transaction', None)
                ]
                self.assertTrue(calls)
                self.assertFalse(any(
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in decoder_names
                    and not getattr(node, '_pyobf_module_vault_transaction', None)
                    and not any(
                        node is nested
                        for wrapper in ast.walk(first)
                        if isinstance(wrapper, ast.FunctionDef)
                        and getattr(wrapper, '_pyobf_atomic_vault_transaction', False)
                        for nested in ast.walk(wrapper)
                    )
                    for node in ast.walk(first)
                ))
                for call in calls:
                    decoder = scope[call.func.id]
                    arguments = [
                        eval(compile(ast.Expression(argument), '<vault-arg>', 'eval'), scope)
                        for argument in call.args
                    ]
                    expected = decoder(*arguments)
                    observed = []
                    failures = []

                    def worker():
                        try:
                            observed.append(decoder(*arguments))
                        except Exception as exc:
                            failures.append(exc)

                    threads = [threading.Thread(target=worker) for _ in range(8)]
                    for thread in threads:
                        thread.start()
                    for thread in threads:
                        thread.join()
                    self.assertEqual(failures, [])
                    self.assertEqual(observed, [expected] * len(threads))

    def test_vault_verifier_rejects_removed_live_dependencies(self):
        source = "value = 'alpha'; other = 'A😀𐍈中'\n"
        for profile in ('adaptive', 'maximum'):
            with self.subTest(profile=profile):
                tree = _transform(source, StringObfuscator(seed=42, profile=profile))
                shapes, issues = _vault_shapes(tree)
                self.assertEqual(issues, [])
                self.assertGreaterEqual(len(shapes), 1)

                def assert_rejected(mutated, phrase=None):
                    mutated_shapes, mutated_issues = _vault_shapes(mutated)
                    self.assertTrue(
                        not mutated_shapes or mutated_issues,
                        'mutated vault shape was accepted',
                    )
                    if phrase is not None and mutated_issues:
                        self.assertTrue(
                            any(phrase in issue for issue in mutated_issues),
                            'expected {!r}; got {}'.format(phrase, mutated_issues),
                        )

                for shape in shapes:
                    for codebook in shape.codebooks:
                        broken = copy.deepcopy(tree)
                        mutator = _StripVaultNameUses(codebook)
                        mutator.visit(broken)
                        self.assertGreater(mutator.replaced, 0)
                        assert_rejected(
                            broken,
                            'vault lacks a live dual codebook',
                        )

                    for metadata in shape.metadata_tables:
                        broken = copy.deepcopy(tree)
                        mutator = _DropVaultTransactionWrites(metadata)
                        mutator.visit(broken)
                        self.assertGreater(mutator.removed, 0)
                        assert_rejected(broken, 'lacks mutable bank/epoch/turn metadata')

                    broken = copy.deepcopy(tree)
                    mutator = _DropVaultTransactionWrites(shape.descriptor_bundle)
                    mutator.visit(broken)
                    self.assertGreater(mutator.removed, 0)
                    assert_rejected(broken)

                    previous = next(
                        target.id
                        for node in ast.walk(shape.function)
                        if isinstance(node, ast.Assign)
                        and any(
                            isinstance(target, ast.Name)
                            and isinstance(node.value, ast.Name)
                            and node.value.id == shape.recovered
                            for target in node.targets
                        )
                        for target in node.targets
                        if isinstance(target, ast.Name)
                    )
                    broken = copy.deepcopy(tree)
                    mutator = _StripVaultPreviousPad(previous, shape.codebooks)
                    mutator.visit(broken)
                    self.assertGreater(mutator.replaced, 0)
                    assert_rejected(broken, 'byte recovery lacks previous-byte feedback')

                broken = copy.deepcopy(tree)
                mutator = _DropVaultLock()
                mutator.visit(broken)
                self.assertGreater(mutator.removed, 0)
                assert_rejected(broken)

    def test_module_vault_transaction_rejects_dependency_cuts(self):

        source = "first = 'alpha'; second = 'beta'; third = 'gamma'\n"

        def transaction_shapes(tree, drifts=()):
            vaults, issues = _vault_shapes(tree)
            self.assertEqual(issues, [])
            decoder_names = {shape.function.name for shape in vaults}
            shapes, issues = _module_vault_transaction_shapes(
                tree, decoder_names, drifts,
            )
            self.assertEqual(issues, [])
            self.assertTrue(shapes)
            return decoder_names, shapes

        def assert_rejected(tree, mutate, drifts=()):
            broken = copy.deepcopy(tree)
            decoder_names, shapes = transaction_shapes(broken, drifts)
            mutate(shapes[0])
            ast.fix_missing_locations(broken)
            result = AuditResult(Path('module-vault-transaction-mutation.py'))
            _check_module_vault_transactions(
                broken, result, decoder_names, True, drifts,
            )
            self.assertTrue(
                result.failures,
                'module Vault transaction mutation unexpectedly passed',
            )

        for profile in ('adaptive', 'maximum'):
            with self.subTest(profile=profile):
                tree = _transform(
                    source, StringObfuscator(seed=42, profile=profile),
                )
                decoder_names, shapes = transaction_shapes(tree)
                valid = AuditResult(Path('module-vault-transaction-valid.py'))
                _check_module_vault_transactions(
                    tree, valid, decoder_names, True,
                )
                self.assertEqual(valid.failures, [])
                reference = shapes[0]

                def cut_current_binding(shape):
                    shape.decoder_call.args[shape.current_arg] = ast.Constant(value=0)

                def cut_next_binding(shape):
                    shape.decoder_call.args[shape.next_arg] = ast.Constant(value=0)

                def drop_table(table):
                    def mutate(shape):
                        mutator = _DropVaultTransactionWrites(table)
                        mutator.visit(shape.function)
                        self.assertGreater(mutator.removed, 0)
                    return mutate

                for label, mutate in (
                    ('current binding', cut_current_binding),
                    ('next binding', cut_next_binding),
                    ('record rewrite', drop_table(reference.records)),
                    ('epoch rewrite', drop_table(reference.epochs)),
                    ('first codebook rewrite', drop_table(reference.codebooks[0])),
                    ('second codebook rewrite', drop_table(reference.codebooks[1])),
                    ('turn publish', drop_table(reference.turn_table)),
                ):
                    with self.subTest(profile=profile, cut=label):
                        assert_rejected(tree, mutate)

        protected_source = "seal = 173\ndrift = 0\nvalue = 'delta'\n"
        protected = _transform(
            protected_source,
            StringObfuscator(
                seed=19,
                profile='adaptive',
                module_seal_name='seal',
                module_seal_secret=173,
                module_drift_names=('drift',),
            ),
        )

        def cut_drift(shape):
            mutator = _StripVaultNameUses('drift')
            mutator.visit(shape.function)
            self.assertGreater(mutator.replaced, 0)

        assert_rejected(protected, cut_drift, ('drift',))

    def test_module_vault_mesh_rejects_cross_call_dependency_cuts(self):

        source = "first = 'alpha'; second = 'beta'; third = 'gamma'\n"

        def mesh_shapes(tree, drifts=()):
            vaults, issues = _vault_shapes(tree)
            self.assertEqual(issues, [])
            decoder_names = {shape.function.name for shape in vaults}
            transactions, issues = _module_vault_transaction_shapes(
                tree, decoder_names, drifts,
            )
            self.assertEqual(issues, [])
            meshes, issues = _module_vault_mesh_shapes(
                tree, transactions, drifts,
            )
            self.assertEqual(issues, [])
            self.assertTrue(meshes)
            return transactions, meshes

        def assert_rejected(tree, mutate, drifts=()):
            broken = copy.deepcopy(tree)
            transactions, meshes = mesh_shapes(broken, drifts)
            mutate(meshes[0])
            ast.fix_missing_locations(broken)
            result = AuditResult(Path('module-vault-mesh-mutation.py'))
            _check_module_vault_meshes(
                broken, result, transactions, True, drifts,
            )
            self.assertTrue(
                result.failures,
                'module Vault mesh mutation unexpectedly passed',
            )

        for profile in ('adaptive', 'maximum'):
            with self.subTest(profile=profile):
                tree = _transform(
                    source, StringObfuscator(seed=42, profile=profile),
                )
                transactions, meshes = mesh_shapes(tree)
                valid = AuditResult(Path('module-vault-mesh-valid.py'))
                _check_module_vault_meshes(tree, valid, transactions, True)
                self.assertEqual(valid.failures, [])
                reference = meshes[0]
                width = 2 if profile == 'adaptive' else 4
                self.assertGreaterEqual(len(reference.facades), width)
                self.assertEqual(len(reference.facades) % width, 0)

                def fix_route(shape):
                    shape.route_assignment.value = ast.Constant(value=0)

                def bypass_router(shape):
                    shape.route_call.func = ast.Name(
                        id=shape.facades[0], ctx=ast.Load(),
                    )

                def drop_table(table):
                    def mutate(shape):
                        mutator = _DropVaultTransactionWrites(table)
                        mutator.visit(shape.function)
                        self.assertGreater(mutator.removed, 0)
                    return mutate

                def cut_phase(shape):
                    mutator = _StripVaultNameUses(shape.phase)
                    mutator.visit(shape.function)
                    self.assertGreater(mutator.replaced, 0)

                def commit_early(shape):
                    with_node = next(
                        node for node in shape.function.body
                        if isinstance(node, ast.With)
                    )
                    commit = shape.commit_assignments[0]
                    with_node.body.remove(commit)
                    route_index = next(
                        index for index, statement in enumerate(with_node.body)
                        if isinstance(statement, ast.Assign)
                        and len(statement.targets) == 1
                        and isinstance(statement.targets[0], ast.Name)
                        and statement.targets[0].id == shape.value
                    )
                    with_node.body.insert(route_index, commit)

                for label, mutate in (
                    ('fixed route', fix_route),
                    ('static facade', bypass_router),
                    ('record rewrite', drop_table(reference.records)),
                    ('epoch rewrite', drop_table(reference.epochs)),
                    ('first codebook rewrite', drop_table(reference.codebooks[0])),
                    ('second codebook rewrite', drop_table(reference.codebooks[1])),
                    ('turn publish', drop_table(reference.turn_table)),
                    ('phase dependency', cut_phase),
                    ('commit ordering', commit_early),
                ):
                    with self.subTest(profile=profile, cut=label):
                        assert_rejected(tree, mutate)

        protected = _transform(
            "seal = 173\ndrift = 0\nvalue = 'delta'\n",
            StringObfuscator(
                seed=19,
                profile='adaptive',
                module_seal_name='seal',
                module_seal_secret=173,
                module_drift_names=('drift',),
            ),
        )

        def cut_drift(shape):
            mutator = _StripVaultNameUses('drift')
            mutator.visit(shape.function)
            self.assertGreater(mutator.replaced, 0)

        assert_rejected(protected, cut_drift, ('drift',))

    def test_module_vault_mesh_entry_facades_reject_boundary_cuts(self):

        source = '\n'.join(
            "slot_{} = {!r}".format(index, 'payload-{}'.format(index))
            for index in range(9)
        ) + '\nresult = ({})\n'.format(
            ', '.join('slot_{}'.format(index) for index in range(9)),
        )
        expected = tuple('payload-{}'.format(index) for index in range(9))

        def mesh_shapes(tree, drifts=()):
            vaults, issues = _vault_shapes(tree)
            self.assertEqual(issues, [])
            decoder_names = {shape.function.name for shape in vaults}
            transactions, issues = _module_vault_transaction_shapes(
                tree, decoder_names, drifts,
            )
            self.assertEqual(issues, [])
            meshes, issues = _module_vault_mesh_shapes(
                tree, transactions, drifts,
            )
            self.assertEqual(issues, [])
            entries, issues = _module_vault_mesh_entry_facade_shapes(
                tree, meshes, drifts,
            )
            self.assertEqual(issues, [])
            self.assertTrue(meshes)
            self.assertTrue(entries)
            return transactions, meshes, entries

        def assert_rejected(tree, mutate, drifts=()):
            broken = copy.deepcopy(tree)
            transactions, meshes, entries = mesh_shapes(broken, drifts)
            mutate(broken, meshes, entries)
            ast.fix_missing_locations(broken)
            result = AuditResult(Path('module-vault-mesh-entry-mutation.py'))
            _check_module_vault_meshes(
                broken, result, transactions, True, drifts,
            )
            self.assertTrue(
                result.failures,
                'module Vault mesh entry mutation unexpectedly passed',
            )

        for profile in ('adaptive', 'maximum'):
            with self.subTest(profile=profile):
                first = _transform(
                    source, StringObfuscator(seed=42, profile=profile),
                )
                second = _transform(
                    source, StringObfuscator(seed=42, profile=profile),
                )
                self.assertTrue(_same_ast(first, second))
                self.assertFalse(_has_mechanical_binop(first))
                _, scope = _run(first)
                self.assertEqual(scope['result'], expected)

                transactions, meshes, entries = mesh_shapes(first)
                valid = AuditResult(Path('module-vault-mesh-entry-valid.py'))
                _check_module_vault_meshes(first, valid, transactions, True)
                self.assertEqual(valid.failures, [])
                self.assertEqual(len(entries), 9)
                self.assertEqual(
                    {len(shape.public_args) for shape in entries}, {3, 4, 5},
                )
                entry_names = {shape.function.name for shape in entries}
                entry_calls = {
                    name: [
                        node for node in ast.walk(first)
                        if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name)
                        and node.func.id == name
                    ]
                    for name in entry_names
                }
                self.assertEqual(sum(map(len, entry_calls.values())), len(entries))
                self.assertTrue(all(len(calls) == 1 for calls in entry_calls.values()))

                def bypass_entry_facade(tree, meshes, entries):
                    entry = entries[0]
                    source_call = next(
                        node for node in ast.walk(tree)
                        if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name)
                        and node.func.id == entry.function.name
                    )
                    source_call.func = ast.Name(id=entry.core, ctx=ast.Load())

                def fix_core_proof(tree, meshes, entries):
                    mesh = meshes[0]
                    assignment = next(
                        node for node in ast.walk(mesh.function)
                        if isinstance(node, ast.Assign)
                        and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Name)
                        and node.targets[0].id == mesh.packet_proof
                    )
                    assignment.value = ast.Name(
                        id=mesh.expected_proof, ctx=ast.Load(),
                    )

                def remove_entry_table_read(tree, meshes, entries):
                    mesh = meshes[0]
                    mutator = _DropTableLoads(mesh.entry_material_tables[0])
                    mutator.visit(mesh.function)
                    self.assertGreater(mutator.replaced, 0)

                def replace_core_proof_argument(tree, meshes, entries):
                    entries[0].core_call.args[3] = ast.Constant(value=0)

                def remove_entry_packet_rewrite(tree, meshes, entries):
                    entry = entries[0]
                    for loop in ast.walk(entry.function):
                        if not isinstance(loop, ast.While):
                            continue
                        for index, statement in enumerate(loop.body):
                            if (
                                isinstance(statement, ast.AugAssign)
                                and isinstance(statement.target, ast.Subscript)
                                and _subscript_root(statement.target) == entry.packet
                            ):
                                del loop.body[index]
                                return
                    self.fail('entry facade packet rewrite was not found')

                def return_raw_packet(tree, meshes, entries):
                    entry = entries[0]
                    returned = [
                        node for node in ast.walk(entry.function)
                        if isinstance(node, ast.Return)
                    ]
                    self.assertEqual(len(returned), 1)
                    returned[0].value = ast.Name(id=entry.packet, ctx=ast.Load())

                def cut_entry_phase(tree, meshes, entries):
                    entry = entries[0]
                    mutator = _StripVaultNameUses(entry.phase)
                    mutator.visit(entry.function)
                    self.assertGreater(mutator.replaced, 0)

                for label, mutate in (
                    ('source core bypass', bypass_entry_facade),
                    ('core dual-proof closure', fix_core_proof),
                    ('core entry material table', remove_entry_table_read),
                    ('entry core proof argument', replace_core_proof_argument),
                    ('entry packet rewrite', remove_entry_packet_rewrite),
                    ('entry UTF-8 boundary', return_raw_packet),
                    ('entry phase dependency', cut_entry_phase),
                ):
                    with self.subTest(profile=profile, cut=label):
                        assert_rejected(first, mutate)

        protected = _transform(
            "seal = 173\ndrift = 0\nvalue = 'delta'\n",
            StringObfuscator(
                seed=19,
                profile='adaptive',
                module_seal_name='seal',
                module_seal_secret=173,
                module_drift_names=('drift',),
            ),
        )

        def cut_entry_drift(tree, meshes, entries):
            mutator = _StripVaultNameUses('drift')
            mutator.visit(entries[0].function)
            self.assertGreater(mutator.replaced, 0)

        assert_rejected(protected, cut_entry_drift, ('drift',))

    def test_module_vault_mesh_receipt_patch_fails_before_business_output(self):

        source = '\n'.join(
            "slot_{} = {!r}".format(index, 'payload-{}'.format(index))
            for index in range(9)
        ) + '\nprint(slot_0)\n'

        for profile in ('adaptive', 'maximum'):
            with self.subTest(profile=profile):
                tree = _transform(
                    source, StringObfuscator(seed=42, profile=profile),
                )
                output, _ = _run(tree)
                self.assertEqual(output, 'payload-0\n')

                vaults, issues = _vault_shapes(tree)
                self.assertEqual(issues, [])
                transactions, issues = _module_vault_transaction_shapes(
                    tree, {shape.function.name for shape in vaults},
                )
                self.assertEqual(issues, [])
                meshes, issues = _module_vault_mesh_shapes(tree, transactions)
                self.assertEqual(issues, [])
                entries, issues = _module_vault_mesh_entry_facade_shapes(tree, meshes)
                self.assertEqual(issues, [])

                broken = copy.deepcopy(tree)
                target = next(
                    shape for shape in entries
                    if len(shape.public_args) in {4, 5}
                )
                source_call = next(
                    node for node in ast.walk(broken)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == target.function.name
                )

                source_call.args[1] = ast.Constant(value=0)
                ast.fix_missing_locations(broken)

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    with self.assertRaises(Exception):
                        exec(
                            compile(broken, '<mesh-receipt-mutation>', 'exec'),
                            {'__name__': '__main__'},
                        )
                self.assertEqual(output.getvalue(), '')

    def test_integer_encoders_have_no_neutral_operands(self):
        values = tuple(range(-200, 201)) + (-50000, -4096, 4096, 50000)
        for seed in (1, 17, 42):
            transformer = IntegerObfuscator(seed=seed)
            for value in values:
                expression = transformer.visit_Constant(ast.Constant(value=value))
                tree = ast.Expression(body=expression)
                ast.fix_missing_locations(tree)
                self.assertEqual(eval(compile(tree, '<integer-test>', 'eval')), value)
                self.assertFalse(_has_mechanical_binop(tree))

    def test_constant_pool_round_trip(self):
        source = 'result = (42, -7, 200, 4096, -50000)\n'
        tree = _transform(source, ConstantPoolBuilder(seed=42))
        _, scope = _run(tree)
        self.assertEqual(scope['result'], (42, -7, 200, 4096, -50000))

class TestControlFlow(unittest.TestCase):
    @staticmethod
    def _descriptor_fixture(profile='adaptive'):
        source = '''
def route(value):
    total = 0
    for item in range(value):
        if item & 1:
            total += item
        else:
            total -= item
    return total
'''
        tree = _transform(
            source,
            ControlFlowFlattener(
                OpaquePredicateEngine(42), seed=42, profile=profile,
            ),
        )
        shapes, nested, issues = _dispatch_shapes(tree)
        if nested or issues or len(shapes) != 1:
            raise AssertionError((nested, issues, len(shapes)))
        return tree, shapes[0]

    def _assert_descriptor_rejected(self, tree, expected_issue):
        dispatchers, _, _, issues = _dispatch_metrics(tree)
        self.assertTrue(
            issues,
            'mutated descriptor dispatcher was accepted (dispatchers={})'.format(
                dispatchers,
            ),
        )
        self.assertTrue(
            any(expected_issue in issue for issue in issues),
            'expected {!r}; got {}'.format(expected_issue, issues),
        )

    def test_nested_functions_each_receive_their_own_dispatcher(self):
        source = '''
def outer(start):
    total = start
    def inner(count):
        value = 0
        for item in range(count):
            value += item
        return value
    total += inner(4)
    return total
'''
        tree = _transform(
            source,
            ControlFlowFlattener(OpaquePredicateEngine(42), seed=42),
        )
        functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
        self.assertEqual(sum(function.name == 'outer' for function in functions), 1)
        self.assertGreaterEqual(sum(function.name == 'inner' for function in functions), 1)
        dispatchers, cases, nested, issues = _dispatch_metrics(tree)
        self.assertEqual(dispatchers, 2)
        self.assertGreaterEqual(cases, 2)
        self.assertEqual(nested, 0)
        self.assertEqual(issues, [])
        for function in functions:
            loops = [node for node in ast.walk(function) if isinstance(node, ast.While)]
            self.assertTrue(any(not isinstance(loop.test, ast.Constant) for loop in loops))
        _, scope = _run(tree)
        self.assertEqual(scope['outer'](5), 11)

    def test_exception_trace_is_only_created_when_used(self):
        source = 'def constant_only():\n    value = 7\n    return value\n'
        tree = _transform(
            source, ExceptionInjector(OpaquePredicateEngine(42), seed=42)
        )
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        self.assertFalse(any(name.startswith('_fc_trace_') for name in names))

    def test_exception_trace_preserves_exceptions(self):
        source = '''
def fail():
    value = 1 / 0
    return value

try:
    fail()
except ZeroDivisionError:
    print('preserved')
'''
        tree = _transform(
            source, ExceptionInjector(OpaquePredicateEngine(17), seed=17)
        )
        output, _ = _run(tree)
        self.assertEqual(output.strip(), 'preserved')

    def test_dispatcher_keeps_live_dual_codebook(self):
        source = '''
def route(value):
    total = 0
    for item in range(value):
        if item % 2:
            total += item
        else:
            total -= item
    return total
'''
        tree = _transform(
            source,
            ControlFlowFlattener(OpaquePredicateEngine(31), seed=31),
        )
        dispatchers, cases, nested, issues = _dispatch_metrics(tree)
        self.assertEqual(dispatchers, 1)
        self.assertGreaterEqual(cases, 2)
        self.assertEqual(nested, 0)
        self.assertEqual(issues, [])
        _, scope = _run(tree)
        self.assertEqual(scope['route'](8), 4)

    def test_profiles_scale_live_state_and_codebook_tables(self):
        adaptive_tree, adaptive = self._descriptor_fixture('adaptive')
        maximum_tree, maximum = self._descriptor_fixture('maximum')
        for tree, shape, codebook_words, minimum_states in (
            (adaptive_tree, adaptive, 64, 16),
            (maximum_tree, maximum, 256, 48),
        ):
            dispatchers, cases, nested, issues = _dispatch_metrics(tree)
            self.assertEqual(dispatchers, 1)
            self.assertEqual(nested, 0)
            self.assertEqual(issues, [])
            self.assertGreaterEqual(cases, minimum_states)
            sizes = _table_sizes(shape.function)
            self.assertEqual(
                tuple(sizes[table] for table in shape.codebooks),
                (codebook_words, codebook_words),
            )
            self.assertEqual(
                len({sizes[table] for table in shape.descriptor_tables}), 1,
            )
        adaptive_size = _table_sizes(adaptive.function)[adaptive.descriptor_tables[0]]
        maximum_size = _table_sizes(maximum.function)[maximum.descriptor_tables[0]]
        self.assertGreater(maximum_size, adaptive_size)
        self.assertIsNone(adaptive.descriptor_turn_table)
        self.assertIsNotNone(maximum.descriptor_turn_table)

        broken_turns = copy.deepcopy(maximum_tree)
        drop_turns = _DropTableRewrites(maximum.descriptor_turn_table)
        drop_turns.visit(broken_turns)
        self.assertGreater(drop_turns.removed, 0)
        self._assert_descriptor_rejected(
            broken_turns, 'lacks a mutable descriptor-turn lane',
        )

    def test_descriptor_dialects_have_no_canceling_xor(self):

        source = '''
def choose(flag):
    if flag:
        return 3
    return 7
'''
        expected = {True: 3, False: 7}

        observed_styles = set()
        for seed in (1, 2, 3, 9):
            with self.subTest(seed=seed):
                flattener = ControlFlowFlattener(
                    OpaquePredicateEngine(seed), seed=seed, profile='maximum',
                )
                tree = _transform(source, flattener)
                observed_styles.add(flattener._descriptor_store_style)
                self.assertEqual(
                    _mechanical_expression_counts(tree)['canceling XOR'], 0,
                )
                _, scope = _run(tree)
                self.assertEqual(
                    {flag: scope['choose'](flag) for flag in expected}, expected,
                )
        self.assertEqual(
            observed_styles,
            {'parallel', 'record-permuted', 'ring-record', 'xor-record'},
        )

    def test_descriptor_verifier_rejects_broken_dataflow(self):
        tree, shape = self._descriptor_fixture()

        broken_decode = copy.deepcopy(tree)
        self.assertGreater(
            _replace_name_assignments(
                broken_decode, shape.next_state, lambda: ast.Constant(value=0),
            ),
            0,
        )
        self._assert_descriptor_rejected(
            broken_decode, 'decoded successor does not feed a rolling state/phase encoding',
        )

        broken_phase = copy.deepcopy(tree)
        self.assertGreater(
            _replace_name_assignments(
                broken_phase, shape.descriptor_slot, lambda: ast.Constant(value=0),
            ),
            0,
        )
        self._assert_descriptor_rejected(
            broken_phase, 'descriptor selection is independent of the live phase',
        )

        for codebook in shape.codebooks:
            with self.subTest(codebook_lane=codebook):
                broken_codebook = copy.deepcopy(tree)
                mutator = _StripCodebookUses(shape.codebook_loads[codebook])
                mutator.visit(broken_codebook)
                self.assertGreater(mutator.replaced, 0)
                self._assert_descriptor_rejected(
                    broken_codebook,
                    'descriptor selection is independent of one codebook lane',
                )

        broken_rewrite = copy.deepcopy(tree)
        drop_rewrites = _DropDescriptorRewrites(
            shape.descriptor_tables, shape.descriptor_slot,
        )
        drop_rewrites.visit(broken_rewrite)
        self.assertGreater(drop_rewrites.removed, 0)
        self._assert_descriptor_rejected(
            broken_rewrite, 'fewer than three mutable runtime tables',
        )

        broken_choice = copy.deepcopy(tree)
        choice_rewriter = _ReplaceLoads(shape.choices)
        choice_rewriter.visit(broken_choice)
        self.assertGreater(choice_rewriter.replaced, 0)
        self._assert_descriptor_rejected(
            broken_choice, 'branch result does not select a descriptor slot',
        )

    def test_dataflow_witness_is_live_and_rejects_read_write_mutations(self):

        source = '''
def calc():
    base = 4
    result = base * 7 + 3
    return result
'''
        tree = ast.parse(source)
        tree = DataflowShield(seed=42, profile='adaptive').visit(tree)
        tree = ControlFlowFlattener(
            OpaquePredicateEngine(42), seed=42, profile='adaptive',
        ).visit(tree)
        ast.fix_missing_locations(tree)
        output, scope = _run(tree)
        self.assertEqual(output, '')
        self.assertEqual(scope['calc'](), 31)

        dispatchers, nested, cff_issues = _dispatch_shapes(tree)
        self.assertEqual(nested, 0)
        self.assertEqual(cff_issues, [])
        shapes, witness_issues = _dataflow_witness_shapes(
            tree, dispatchers, required_minimum=1,
        )
        self.assertEqual(witness_issues, [])
        self.assertEqual(len(shapes), 1)
        shape = shapes[0]

        broken_write = copy.deepcopy(tree)
        drop_writes = _DropTableRewrites(shape.table)
        drop_writes.visit(broken_write)
        self.assertGreater(drop_writes.removed, 0)
        _, issues = _dataflow_witness_shapes(
            broken_write, required_minimum=1,
        )
        self.assertTrue(any(
            'witness table is not rewritten at the descriptor slot' in issue
            for issue in issues
        ), issues)

        broken_read = copy.deepcopy(tree)
        drop_loads = _DropTableLoads(shape.table)
        drop_loads.visit(broken_read)
        self.assertGreater(drop_loads.replaced, 0)
        _, issues = _dataflow_witness_shapes(
            broken_read, required_minimum=1,
        )
        self.assertTrue(any(
            'witness table does not feed the decoded successor' in issue
            for issue in issues
        ), issues)

    def test_maximum_dataflow_keeps_zero_initializer_direct(self):

        source = '''
def calc():
    accumulator = 0
    base = 7
    scale = 4
    result = base * scale + 5
    return accumulator + result
'''
        shield = DataflowShield(seed=42, profile='maximum')
        tree = shield.visit(ast.parse(source))
        ast.fix_missing_locations(tree)

        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == 'calc'
        )
        zero_assignments = [
            statement for statement in function.body
            if (
                isinstance(statement, ast.Assign)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
                and statement.targets[0].id == 'accumulator'
            )
        ]
        self.assertEqual(len(zero_assignments), 1)
        self.assertIsInstance(zero_assignments[0].value, ast.Constant)
        self.assertEqual(zero_assignments[0].value.value, 0)
        self.assertEqual(shield.stats['assignments'], 3)
        self.assertEqual(
            _mechanical_expression_counts(tree)['neutral arithmetic'], 0,
        )

        _, scope = _run(tree)
        self.assertEqual(scope['calc'](), 33)

    def test_profiles_preserve_branch_loop_scope_async_and_atomic_semantics(self):
        source = '''
import asyncio
import contextlib

events = []
global_total = 4

class Flag:
    def __init__(self, value):
        self.value = value

    def __bool__(self):
        events.append(self.value)
        return bool(self.value)

def flow(limit):
    total = 0
    for outer in range(limit):
        for inner in range(4):
            if Flag((outer + inner) % 3):
                total += outer * 5 + inner
            else:
                total -= 1
            if outer == 1 and inner == 2:
                break
            if inner == 0:
                continue
        else:
            total += 7
    while total > 25:
        total -= 4
    return total

def update_global(step):
    global global_total
    global_total += step
    return global_total

def make_counter(start):
    total = start
    def counter(step):
        nonlocal total
        total += step
        return total
    return counter

def atomic(value):
    try:
        if value:
            raise ValueError('expected')
    except ValueError:
        return 'caught'
    with contextlib.nullcontext('open') as marker:
        return marker

async def async_total(limit):
    total = 0
    for item in range(limit):
        if item & 1:
            total += item
        else:
            total -= item
    return total

def inspect_scope():
    snapshot = locals()
    return tuple(sorted(snapshot))
'''
        _, original = _run(source)

        def exercise(scope):
            counter = scope['make_counter'](3)
            return (
                scope['flow'](4),
                tuple(scope['events']),
                scope['update_global'](5),
                counter(2),
                counter(4),
                scope['atomic'](True),
                scope['atomic'](False),
                scope['asyncio'].run(scope['async_total'](8)),
                scope['inspect_scope'](),
            )

        expected = exercise(original)
        original_inspect = next(
            node for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.FunctionDef) and node.name == 'inspect_scope'
        )
        for profile in ('adaptive', 'maximum'):
            with self.subTest(profile=profile):
                tree = _transform(
                    source,
                    ControlFlowFlattener(
                        OpaquePredicateEngine(17), seed=17, profile=profile,
                    ),
                )
                _, transformed = _run(tree)
                self.assertEqual(exercise(transformed), expected)
                inspect_function = next(
                    node for node in ast.walk(tree)
                    if isinstance(node, ast.FunctionDef) and node.name == 'inspect_scope'
                )
                self.assertEqual(
                    ast.dump(inspect_function, include_attributes=False),
                    ast.dump(original_inspect, include_attributes=False),
                )

class TestRuntimeIndirection(unittest.TestCase):
    @staticmethod
    def _rolling_capability_tree():

        source = '''
def announce(values):
    for value in values:
        print(value)
    return sum(values) + len(values)

print(announce([2, 5, 7]))
'''
        tree = _transform(
            source,
            MainDisguiser(
                OpaquePredicateEngine(71), seed=71,
                builtin_names=('print', 'sum', 'len'),
            ),
        )
        tree = StringObfuscator(seed=73, profile='adaptive').visit(tree)
        ast.fix_missing_locations(tree)
        return tree

    @staticmethod
    def _capability_store_assignments(shape, table):
        return [
            statement for statement in ast.walk(shape.function)
            if isinstance(statement, ast.Assign)
            and any(
                isinstance(target, ast.Subscript)
                and _subscript_root(target) == table
                for target in statement.targets
            )
        ]

    def _assert_capability_mutation_rejected(self, tree, mutate):
        broken = copy.deepcopy(tree)
        shapes, issues = _capability_transaction_shapes(broken)
        self.assertFalse(issues)
        self.assertTrue(shapes)
        mutate(shapes[0])
        ast.fix_missing_locations(broken)
        result = AuditResult(Path('capability-transaction-mutation.py'))
        _check_capability_transactions(broken, result, True)
        self.assertTrue(result.failures, 'transaction mutation unexpectedly passed')

    def test_rolling_capability_transaction_rejects_dependency_cuts(self):
        tree = self._rolling_capability_tree()
        output, _ = _run(tree)
        self.assertEqual(output, '2\n5\n7\n17\n')

        shapes, issues = _capability_transaction_shapes(tree)
        self.assertFalse(issues)

        self.assertEqual(len(shapes), 4)
        self.assertTrue(all(len(shape.key_shares) >= 2 for shape in shapes))
        valid = AuditResult(Path('capability-transaction-valid.py'))
        _check_capability_transactions(tree, valid, True)
        self.assertEqual(valid.failures, [])

        reference = shapes[0]
        turn_store = self._capability_store_assignments(
            reference, reference.turn_table,
        )
        self.assertEqual(len(turn_store), 1)
        self.assertIsInstance(turn_store[0].value, ast.Name)
        next_turn = turn_store[0].value.id
        next_turn_stores = []
        for table in reference.rewritten_tables:
            for statement in self._capability_store_assignments(reference, table):
                if any(
                    next_turn in _subscript_indices(target)
                    for target in statement.targets
                    if isinstance(target, ast.Subscript)
                ):
                    next_turn_stores.append(statement)
        self.assertEqual(len(next_turn_stores), 2)
        record_store = next(
            statement for statement in next_turn_stores
            if reference.next_binding in {
                node.id for node in ast.walk(statement.value)
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
            }
        )
        epoch_store = next(
            statement for statement in next_turn_stores
            if statement is not record_store
        )

        def binding_decode_cut(shape):
            assignment = next(
                statement for statement in ast.walk(shape.function)
                if isinstance(statement, ast.Assign)
                and any(
                    isinstance(target, ast.Name)
                    and target.id == shape.current_binding
                    for target in statement.targets
                )
            )
            assignment.value = ast.Constant(value=0)

        def vault_current_cut(shape):
            shape.vault_call.args[3] = ast.Constant(value=0)

        def vault_next_cut(shape):
            shape.vault_call.args[4] = ast.Constant(value=0)

        def vault_share_cut(shape):
            share = shape.key_shares[1]
            assignment = next(
                statement for statement in ast.walk(shape.function)
                if isinstance(statement, ast.Assign)
                and any(
                    isinstance(target, ast.Name) and target.id == share
                    for target in statement.targets
                )
            )
            assignment.value = ast.Constant(value=0)

        def rewrite_cut(shape, ordinal):
            turn_store = self._capability_store_assignments(
                shape, shape.turn_table,
            )[0]
            next_turn = turn_store.value.id
            stores = []
            for table in shape.rewritten_tables:
                for statement in self._capability_store_assignments(shape, table):
                    if any(
                        next_turn in _subscript_indices(target)
                        for target in statement.targets
                        if isinstance(target, ast.Subscript)
                    ):
                        stores.append(statement)
            record = next(
                statement for statement in stores
                if shape.next_binding in {
                    node.id for node in ast.walk(statement.value)
                    if isinstance(node, ast.Name)
                    and isinstance(node.ctx, ast.Load)
                }
            )
            selected = record if ordinal == 0 else next(
                statement for statement in stores if statement is not record
            )
            selected.value = ast.Constant(value=0)

        def turn_publish_cut(shape):
            self._capability_store_assignments(
                shape, shape.turn_table,
            )[0].value = ast.Constant(value=0)

        for label, mutate in (
            ('binding decode', binding_decode_cut),
            ('Vault current binding', vault_current_cut),
            ('Vault next binding', vault_next_cut),
            ('Vault key share', vault_share_cut),
            ('record rewrite', lambda shape: rewrite_cut(shape, 0)),
            ('epoch rewrite', lambda shape: rewrite_cut(shape, 1)),
            ('turn publication', turn_publish_cut),
        ):
            with self.subTest(cut=label):
                self._assert_capability_mutation_rejected(tree, mutate)

    def test_name_guard_and_print_are_indirect(self):
        source = '''
if __name__ == '__main__':
    print('module', __name__)
'''
        tree = _transform(
            source, MainDisguiser(OpaquePredicateEngine(42), seed=42)
        )
        for seed in (9, 13, 15):
            tree = StringObfuscator(seed=seed).visit(tree)
            ast.fix_missing_locations(tree)

        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        self.assertNotIn('__name__', names)
        exposed = {
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        }
        self.assertTrue({'__name__', '__main__', 'print'}.isdisjoint(exposed))
        direct_print = any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == 'print'
            for node in ast.walk(tree)
        )
        self.assertFalse(direct_print)
        output, _ = _run(tree, {'__name__': '__main__'})
        self.assertEqual(output.strip(), 'module __main__')

    def test_each_sensitive_builtin_call_uses_an_independent_capability(self):
        source = '''
value = input('question')
handle = open('asset.bin', 'rb')
print(value, handle)
'''
        tree = _transform(
            source, MainDisguiser(OpaquePredicateEngine(27), seed=27)
        )
        direct = {
            node.func.id for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertTrue({'print', 'input', 'open'}.isdisjoint(direct))

        helpers = [
            node for node in tree.body if isinstance(node, ast.FunctionDef)
            and getattr(node, '_pyobf_atomic_capability', False)
        ]
        self.assertEqual(len(helpers), 3)
        self.assertEqual(len({helper.name for helper in helpers}), 3)
        self.assertTrue(all(
            getattr(helper, '_pyobf_atomic_capability', False)
            for helper in helpers
        ))

        events = []
        sentinel = object()
        builtin_scope = {
            'getattr': getattr,
            'input': lambda prompt: events.append(('input', prompt)) or 'answer',
            'open': lambda path, mode: events.append(('open', path, mode)) or sentinel,
            'print': lambda *args, **kwargs: events.append(('print', args, kwargs)),
        }
        _, scope = _run(tree, {'__builtins__': builtin_scope})
        self.assertEqual(scope['value'], 'answer')
        self.assertIs(scope['handle'], sentinel)
        self.assertEqual(events, [
            ('input', 'question'),
            ('open', 'asset.bin', 'rb'),
            ('print', ('answer', sentinel), {}),
        ])

    def test_requested_builtin_capabilities_are_independent_and_shadow_safe(self):
        source = '''
def report(values):
    return sum(values) + len(values) + max(values)

print(report([2, 4, 6]))
'''
        tree = _transform(
            source,
            MainDisguiser(
                OpaquePredicateEngine(53), seed=53,
                builtin_names=('print', 'sum', 'len', 'max'),
            ),
        )
        direct = {
            node.func.id for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertTrue({'print', 'sum', 'len', 'max'}.isdisjoint(direct))
        helpers = [
            node for node in tree.body if isinstance(node, ast.FunctionDef)
            and getattr(node, '_pyobf_atomic_capability', False)
        ]
        self.assertEqual(len(helpers), 4)
        output, _ = _run(tree)
        self.assertEqual(output, '21\n')

        shadowed = '''
def len(values):
    return 97

print(len([1, 2, 3]))
'''
        shadowed_tree = _transform(
            shadowed,
            MainDisguiser(
                OpaquePredicateEngine(53), seed=53,
                builtin_names=('print', 'len'),
            ),
        )
        direct_len = [
            node for node in ast.walk(shadowed_tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == 'len'
        ]
        self.assertEqual(len(direct_len), 1)
        output, _ = _run(shadowed_tree)
        self.assertEqual(output, '97\n')

    def test_invalid_capability_requests_fail_before_transformation(self):
        for capability, pattern in (
            ('globals', 'scope-sensitive'),
            ('__import__', 'scope-sensitive'),
            ('not_a_builtin', 'not portable to Python 3.9\\+'),
            ('not-valid', 'valid identifier'),
        ):
            with self.subTest(capability=capability):
                with self.assertRaisesRegex(ValueError, pattern):
                    obfuscate("print('x')\n", seed=53, capabilities=(capability,))

    def test_verifier_allows_only_generated_intrinsics_and_rejects_restored_capability(self):

        source = '''
def total(values):
    return sum(values) + len(values)

print(total([2, 5, 7]))
'''
        tree = ast.parse(obfuscate(
            source, seed=61, profile='adaptive', capabilities=('sum', 'len'),
        ))
        result = AuditResult(Path('capability-regression.py'))
        _check_runtime_indirection(
            tree, result, False, {'print', 'sum', 'len'},
        )
        self.assertEqual(result.failures, [])

        generated = _generated_runtime_intrinsic_call_ids(tree)
        candidate = next(
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and id(node) not in generated
        )
        candidate.func = ast.copy_location(ast.Name(id='sum', ctx=ast.Load()), candidate.func)
        ast.fix_missing_locations(tree)
        mutated = AuditResult(Path('capability-restored.py'))
        _check_runtime_indirection(
            tree, mutated, False, {'print', 'sum', 'len'},
        )
        self.assertIn(
            'runtime indirection: direct sum(...) call remains', mutated.failures,
        )

    def test_main_guard_is_module_scope_state_machine_and_rejects_selector_cut(self):
        source = '''
value = []
if __name__ == '__main__':
    value.append(('main', __name__))
    print('main')
else:
    value.append(('other', __name__))
    print('other')
'''
        tree = _transform(
            source, MainDisguiser(OpaquePredicateEngine(19), seed=19)
        )
        self.assertEqual(_module_entry_fsm_issues(tree), [])
        self.assertTrue(any(isinstance(node, ast.While) for node in ast.walk(tree)))
        for module_name, expected in (('__main__', 'main'), ('worker', 'other')):
            with self.subTest(module_name=module_name):
                output, scope = _run(tree, {'__name__': module_name})
                self.assertEqual(output.strip(), expected)
                self.assertEqual(scope['value'], [(expected, module_name)])

        broken = copy.deepcopy(tree)
        machine = next(node for node in ast.walk(broken) if isinstance(node, ast.While))
        state_name = machine.test.left.id
        initial = next(
            statement for statement in broken.body
            if isinstance(statement, ast.Assign)
            and isinstance(statement.targets[0], ast.Name)
            and statement.targets[0].id == state_name
        )
        initial.value = ast.Constant(value=0)
        ast.fix_missing_locations(broken)
        self.assertTrue(_module_entry_fsm_issues(broken))

    def test_main_guard_cleans_dispatch_locals_when_guarded_body_raises(self):
        source = '''
if __name__ == '__main__':
    raise ValueError('body failure')
'''
        tree = _transform(
            source, MainDisguiser(OpaquePredicateEngine(29), seed=29)
        )
        injected = {
            statement.targets[0].id
            for statement in tree.body
            if isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
        }
        scope = {'__name__': '__main__'}
        with self.assertRaisesRegex(ValueError, 'body failure'):
            exec(compile(tree, '<entry-fsm-exception>', 'exec'), scope, scope)
        self.assertTrue(injected)
        self.assertTrue(injected.isdisjoint(scope))

    def test_reverse_main_guard_keeps_definitions_in_module_globals(self):
        source = '''
if '__main__' == __name__:
    def exposed(value):
        return value + 4

    class Marker:
        label = 'main'
else:
    def exposed(value):
        return value - 4

    class Marker:
        label = 'other'
'''
        tree = _transform(
            source, MainDisguiser(OpaquePredicateEngine(31), seed=31)
        )
        self.assertEqual(_module_entry_fsm_issues(tree), [])
        for module_name, expected, label in (
            ('__main__', 9, 'main'), ('worker', 1, 'other'),
        ):
            with self.subTest(module_name=module_name):
                _, scope = _run(tree, {'__name__': module_name})
                self.assertEqual(scope['exposed'](5), expected)
                self.assertEqual(scope['Marker'].label, label)

class TestPipeline(unittest.TestCase):
    def test_end_to_end_control_flow_and_module_guard(self):
        source = '''
def score(values, limit):
    total = 0
    for value in values:
        if value < 0:
            continue
        total += value
        if total >= limit:
            break
    else:
        total += 11
    while total > limit:
        total -= 3
    return total

if __name__ == '__main__':
    print(score([4, -2, 7, 9], 12))
    print(score([1, 2, 3], 20))
'''
        transformed = obfuscate(source, seed=42)
        original_output, _ = _run(source, {'__name__': '__main__'})
        transformed_output, _ = _run(transformed, {'__name__': '__main__'})
        self.assertEqual(transformed_output, original_output)
        tree = ast.parse(transformed)
        self.assertFalse(_has_mechanical_binop(tree))
        self.assertFalse(any(
            isinstance(node, ast.Name) and node.id == '__name__'
            for node in ast.walk(tree)
        ))

    def test_same_seed_is_deterministic(self):
        source = 'def add(a, b):\n    return a + b\nprint(add(3, 4))\n'
        default = obfuscate(source, seed=17)
        self.assertEqual(default, obfuscate(source, seed=17))
        self.assertEqual(default, obfuscate(source, seed=17, bind_seal=True))

    def test_explicit_unbound_source_omits_integrity_context(self):
        source = "print('unbound-source-output')\n"
        transformed = obfuscate(source, seed=42, bind_seal=False)
        tree = ast.parse(transformed)
        self.assertEqual(_source_token_binding_shapes(tree), [])
        self.assertEqual(_code_object_binding_shapes(tree), [])
        self.assertNotIn('.generate_tokens(', transformed)
        output, _ = _run(transformed)
        self.assertEqual(output, 'unbound-source-output\n')

    def test_explicit_unbound_marshal_keeps_version_gate(self):
        source = "print('unbound-marshal-output')\n"
        transformed = obfuscate(
            source,
            seed=42,
            use_marshal=True,
            logical_filename='unbound-marshal.py',
            bind_seal=False,
        )
        tree = ast.parse(transformed)
        self.assertEqual(_source_token_binding_shapes(tree), [])
        self.assertEqual(_code_object_binding_shapes(tree), [])
        self.assertNotIn('.generate_tokens(', transformed)
        version_gates = [
            statement for statement in tree.body
            if isinstance(statement, ast.If)
            and isinstance(statement.test, ast.Compare)
            and len(statement.test.ops) == 1
            and isinstance(statement.test.ops[0], ast.NotEq)
            and isinstance(statement.test.comparators[0], ast.Tuple)
        ]
        self.assertEqual(len(version_gates), 1)
        self.assertIn('marshal capsule requires Python', transformed)
        output, _ = _run(transformed)
        self.assertEqual(output, 'unbound-marshal-output\n')

    def test_protection_failures_are_bare_except_version_gates(self):
        source = "print('uniform-runtime-error')\n"
        for use_marshal in (False, True):
            with self.subTest(use_marshal=use_marshal):
                transformed = obfuscate(
                    source, seed=42, use_marshal=use_marshal,
                    logical_filename='uniform-runtime-error.py',
                )
                described = []
                runtime_raises = 0
                for node in ast.walk(ast.parse(transformed)):
                    if not (
                        isinstance(node, ast.Raise)
                        and isinstance(node.exc, ast.Call)
                        and isinstance(node.exc.func, ast.Name)
                        and node.exc.func.id == 'RuntimeError'
                    ):
                        continue
                    runtime_raises += 1
                    if node.exc.args or node.exc.keywords:
                        described.append(node.exc)
                self.assertGreater(runtime_raises, 0)
                if use_marshal:
                    self.assertGreaterEqual(len(described), 1)
                    for call in described:
                        self.assertEqual(len(call.args), 1)
                        self.assertIsInstance(call.args[0], ast.Constant)
                        self.assertIn('requires Python', call.args[0].value)
                else:
                    self.assertEqual(described, [])
                self.assertNotIn('protected source', transformed)
                self.assertNotIn('integrity check failed', transformed)

    def test_sealed_marshal_capsules_are_deterministic_and_mask_bound(self):
        source = "print('capsule-business-output')\n"
        transformed = obfuscate(
            source, seed=42, use_marshal=True,
            logical_filename='sealed_capsule_test.py',
        )
        self.assertEqual(
            transformed,
            obfuscate(
                source, seed=42, use_marshal=True,
                logical_filename='sealed_capsule_test.py',
            ),
        )
        output, _ = _run(transformed)
        self.assertEqual(output, 'capsule-business-output\n')

        tree = ast.parse(transformed)
        self.assertEqual(_sealed_marshal_capsule_issues(tree), [])
        bindings = _code_object_binding_shapes(tree)
        self.assertEqual(len(bindings), 1)
        binding_names = {binding.name for binding in bindings}
        seal_call = next(
            statement.value
            for statement in tree.body
            if isinstance(statement, ast.Assign)
            and isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Name)
            and statement.value.func.id in binding_names
            and len(statement.value.args) >= 2
        )

        seal_call.args[1] = ast.BinOp(
            left=seal_call.args[1], op=ast.Add(), right=ast.Constant(value=1),
        )
        ast.fix_missing_locations(tree)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(RuntimeError):
                exec(
                    compile(ast.unparse(tree), '<sealed-capsule-mask-test>', 'exec'),
                    {},
                )
        self.assertEqual(output.getvalue(), '')

        wrong_version = ast.parse(transformed)
        version_gate = next(
            statement for statement in wrong_version.body
            if isinstance(statement, ast.If)
            and isinstance(statement.test, ast.Compare)
            and isinstance(statement.test.ops[0], ast.NotEq)
            and isinstance(statement.test.comparators[0], ast.Tuple)
        )
        version_gate.test.comparators[0] = ast.Tuple(
            elts=[ast.Constant(value=0), ast.Constant(value=0)], ctx=ast.Load(),
        )
        ast.fix_missing_locations(wrong_version)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(RuntimeError):
                exec(
                    compile(ast.unparse(wrong_version), '<sealed-capsule-version-test>', 'exec'),
                    {},
                )
        self.assertEqual(output.getvalue(), '')

        missing_version_gate = ast.parse(transformed)
        missing_version_gate.body = [
            statement for statement in missing_version_gate.body
            if not (
                isinstance(statement, ast.If)
                and isinstance(statement.test, ast.Compare)
                and len(statement.test.ops) == 1
                and isinstance(statement.test.ops[0], ast.NotEq)
                and isinstance(statement.test.comparators[0], ast.Tuple)
            )
        ]
        self.assertIn(
            'marshal capsule: early Python major/minor version gate is missing',
            _sealed_marshal_capsule_issues(missing_version_gate),
        )

        broken_capsule = copy.deepcopy(tree)
        capsule_mutator = _StripCapsuleKeysFromSequentialLoop()
        capsule_mutator.visit(broken_capsule)
        self.assertGreater(capsule_mutator.replaced, 0)
        capsule_issues = _sealed_marshal_capsule_issues(broken_capsule)
        self.assertIn(
            'marshal capsule: active seal is absent from capsule ratchet',
            capsule_issues,
        )

        ordinary_tree = ast.parse(obfuscate(source, seed=42))
        ordinary_issues = _sealed_marshal_capsule_issues(ordinary_tree)
        self.assertTrue(
            any('sequential descriptor loop is missing' in issue or
                'active outer seal assignment is missing' in issue
                for issue in ordinary_issues),
            ordinary_issues,
        )

    def test_active_seal_is_live_and_wrong_mask_breaks_runtime(self):
        source = '''
def choose(value):
    return 'odd-value' if value & 1 else 'even-value'

print(choose(5))
'''
        transformed = obfuscate(source, seed=42)
        tree = ast.parse(transformed)
        dispatchers, _, dispatch_issues = _dispatch_shapes(tree)
        vaults, vault_issues = _vault_shapes(tree)
        self.assertEqual(dispatch_issues, [])
        self.assertGreaterEqual(len(dispatchers), 1)
        self.assertEqual(vault_issues, [])
        self.assertGreaterEqual(len(vaults), 1)
        self.assertEqual(_seal_as_key_issues(tree, dispatchers), [])

        bindings = _integrity_binding_shapes(tree)
        binding_names = {binding.name for binding in bindings}
        seal_call = next(
            statement.value
            for statement in tree.body
            if isinstance(statement, ast.Assign)
            and isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Name)
            and statement.value.func.id in binding_names
            and len(statement.value.args) >= 2
        )
        seal_target = next(
            target.id for statement in tree.body
            if isinstance(statement, ast.Assign)
            and statement.value is seal_call
            for target in ast.walk(statement.targets[0])
            if isinstance(target, ast.Name) and isinstance(target.ctx, ast.Store)
        )

        broken_vault = copy.deepcopy(tree)
        vault_mutator = _StripLoadFromFunction(
            vaults[0].function.name, seal_target,
        )
        vault_mutator.visit(broken_vault)
        self.assertGreater(vault_mutator.replaced, 0)
        vault_dispatchers, _, _ = _dispatch_shapes(broken_vault)
        self.assertTrue(any(
            'Vault descriptor decode' in issue
            for issue in _seal_as_key_issues(broken_vault, vault_dispatchers)
        ))

        cff_candidates = [
            dispatcher for dispatcher in dispatchers
            if dispatcher.function.name != vaults[0].function.name
        ]
        self.assertTrue(cff_candidates)
        target_dispatcher = cff_candidates[0]
        broken_cff = copy.deepcopy(tree)
        cff_mutator = _StripLoadFromFunction(
            target_dispatcher.function.name, seal_target,
        )
        cff_mutator.visit(broken_cff)
        self.assertGreater(cff_mutator.replaced, 0)
        cff_dispatchers, _, _ = _dispatch_shapes(broken_cff)
        cff_issues = _seal_as_key_issues(broken_cff, cff_dispatchers)
        self.assertTrue(any('CFF descriptor decode' in issue for issue in cff_issues))
        self.assertTrue(any('CFF descriptor rewrite' in issue for issue in cff_issues))

        broken_mask = copy.deepcopy(tree)
        tampered_call = next(
            statement.value
            for statement in broken_mask.body
            if isinstance(statement, ast.Assign)
            and isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Name)
            and statement.value.func.id in binding_names
            and len(statement.value.args) >= 2
        )
        tampered_call.args[1] = ast.BinOp(
            left=tampered_call.args[1], op=ast.Add(), right=ast.Constant(value=1),
        )
        ast.fix_missing_locations(broken_mask)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(RuntimeError):
                exec(
                    compile(ast.unparse(broken_mask), '<wrong-seal-test>', 'exec'),
                    {},
                )
        self.assertEqual(output.getvalue(), '')

    def test_source_token_binding_is_file_backed_and_rejects_mutation(self):
        source = "print('portable-source-output')\n"
        transformed = bind_module_source_tokens(source, seed=42)
        self.assertEqual(transformed, bind_module_source_tokens(source, seed=42))
        tree = ast.parse(transformed)
        self.assertEqual(len(_source_token_binding_shapes(tree)), 1)
        self.assertEqual(len(_code_object_binding_shapes(tree)), 0)
        output, _ = _run(transformed)
        self.assertEqual(output, 'portable-source-output\n')

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'protected.py'
            with open(path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(transformed + "\nprint('mutation-must-not-run')\n")
            completed = subprocess.run(
                [sys.executable, str(path)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertNotIn('portable-source-output', completed.stdout)
        self.assertNotIn('mutation-must-not-run', completed.stdout)

    def test_code_object_binding_version_gate_precedes_fingerprint(self):

        transformed = bind_module_code(
            "print('business-must-not-run')\n",
            seed=42,
            filename='<version-gate-test>',
            runtime_version=(0, 0),
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaisesRegex(
                RuntimeError,
                r'protected output requires Python 0\.0',
            ):
                exec(compile(transformed, '<version-gate-test>', 'exec'), {})
        self.assertEqual(output.getvalue(), '')

    def test_source_token_binding_rejects_inserted_statement(self):
        source = "print('protected-output')\n"
        transformed = obfuscate(source, seed=42)
        tree = ast.parse(transformed)
        self.assertEqual(len(_source_token_binding_shapes(tree)), 1)
        self.assertIn('__file__', transformed)
        self.assertNotIn('_pyobf_seal', transformed)

        pristine_output, _ = _run(transformed)
        self.assertEqual(pristine_output, 'protected-output\n')

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'tampered.py'
            with open(path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(transformed + "\nprint('integrity-mutation')\n")
            completed = subprocess.run(
                [sys.executable, str(path)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20,
            )
        self.assertNotEqual(completed.returncode, 0)

        self.assertEqual(completed.stdout, '')
        self.assertIn('RuntimeError', completed.stderr)
        self.assertNotIn('protected source', completed.stderr)
        self.assertNotIn('integrity', completed.stderr.lower())

    def test_integrity_drift_blocks_business_output_when_entry_raise_is_removed(self):

        transformed = obfuscate("print('business-marker')\n", seed=42)
        guarded = 'raise RuntimeError()'
        self.assertIn(guarded, transformed)
        self.assertNotIn('protected source', transformed)
        self.assertNotIn('integrity check failed', transformed)
        mutated = transformed.replace(guarded, 'pass', 1)
        mutated += '\n_integrity_probe = 1\n'

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'raise-removed.py'
            with open(path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(mutated)
            completed = subprocess.run(
                [sys.executable, str(path)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )

        self.assertNotEqual(completed.returncode, 0)
        self.assertNotIn('business-marker', completed.stdout)

class TestNames(unittest.TestCase):
    def test_pipeline_output_uses_one_private_ascii_grammar(self):
        source = '''
def process(value):
    item = input('value')
    print(item, value)
    return item

if __name__ == '__main__':
    process(3)
'''
        tree = ast.parse(obfuscate(source, seed=42, profile='adaptive'))
        private = {
            node.id for node in ast.walk(tree)
            if isinstance(node, ast.Name)
            and node.id.startswith('_')
            and not node.id.startswith('__')
        }
        self.assertTrue(private)
        self.assertTrue(all(name.isascii() for name in private))
        self.assertTrue(all(re.fullmatch(r'_[a-z]+', name) for name in private))
        self.assertFalse(any(
            name.startswith(('_fc_', '_rt_', '_j_', '_fd_', '_fdk_', '_fdd_'))
            for name in private
        ))

    def test_generated_names_are_valid_identifiers(self):
        for generator in (arabic_short, arabic_name):
            for _ in range(25):
                name = generator()
                self.assertTrue(name.isidentifier())
                self.assertGreaterEqual(len(name), 4)
                self.assertTrue(name.isascii())
                self.assertIsNotNone(re.fullmatch(r'_[a-z]+', name))

class TestIntegrityConfiguration(unittest.TestCase):
    def test_verifier_uses_profile_aware_transform_budgets(self):
        self.assertEqual(_profile_obfuscate_timeout('adaptive', None), 180.0)
        self.assertEqual(_profile_obfuscate_timeout('maximum', None), 600.0)
        self.assertEqual(_profile_obfuscate_timeout('maximum', 37.5), 37.5)

    def test_canonical_integrity_switch_honors_legacy_disable_alias(self):
        with mock.patch.object(config, 'INTEGRITY_ENABLED', True), mock.patch.object(
            config, 'CODE_OBJECT_INTEGRITY_ENABLED', True,
        ):
            self.assertTrue(_integrity_enabled())
        with mock.patch.object(config, 'INTEGRITY_ENABLED', False), mock.patch.object(
            config, 'CODE_OBJECT_INTEGRITY_ENABLED', True,
        ):
            self.assertFalse(_integrity_enabled())
        with mock.patch.object(config, 'INTEGRITY_ENABLED', True), mock.patch.object(
            config, 'CODE_OBJECT_INTEGRITY_ENABLED', False,
        ):
            self.assertFalse(_integrity_enabled())

class TestLocalSecretWorkflow(unittest.TestCase):
    @staticmethod
    def _lower_local_secret(source, seed=42, profile='adaptive'):
        transformer = LocalSecretVerifierLowering(seed=seed, profile=profile)
        tree = transformer.visit(ast.parse(source))
        ast.fix_missing_locations(tree)
        compile(tree, '<local-secret-verifier>', 'exec')
        return transformer, tree

    def test_local_secret_verifier_removes_password_and_success_key(self):
        source = '''
PASSWORD = 'north' + 'wind-ember-42'
KEY = 'Cobalt-' + 'Maple-7391'

def unlock():
    while True:
        candidate = input('Enter password: ')
        if candidate == PASSWORD:
            print('Excellent! Your key is: {}'.format(KEY))
            return KEY
        print('Invalid password. Try again.')
'''
        transformer, tree = self._lower_local_secret(source)
        rendered = ast.unparse(tree)
        self.assertEqual(transformer.stats['comparisons'], 1)
        self.assertNotIn('northwind-ember-42', rendered)
        self.assertNotIn('Cobalt-Maple-7391', rendered)
        self.assertIn('.scrypt(', rendered)
        self.assertIn('.compare_digest(', rendered)

        namespace = {'__name__': 'not-main'}
        exec(compile(tree, '<local-secret-verifier>', 'exec'), namespace)
        output = io.StringIO()
        with mock.patch('builtins.input', side_effect=['wrong', 'northwind-ember-42']), contextlib.redirect_stdout(output):
            result = namespace['unlock']()
        self.assertEqual(result, 'Cobalt-Maple-7391')
        self.assertEqual(
            output.getvalue(),
            'Invalid password. Try again.\nExcellent! Your key is: Cobalt-Maple-7391\n',
        )

    def test_local_secret_verifier_is_seed_deterministic_and_profile_aware(self):
        source = '''
PASSWORD = 'blue-harbor-88'
KEY = 'K-921'
def unlock():
    candidate = input('Password: ')
    if PASSWORD == candidate:
        return KEY
    return 'no'
'''
        adaptive_a, adaptive_tree_a = self._lower_local_secret(source, seed=77)
        adaptive_b, adaptive_tree_b = self._lower_local_secret(source, seed=77)
        maximum, maximum_tree = self._lower_local_secret(source, seed=77, profile='maximum')
        self.assertTrue(_same_ast(adaptive_tree_a, adaptive_tree_b))
        self.assertEqual(adaptive_a.stats['comparisons'], 1)
        self.assertEqual(maximum.stats['comparisons'], 1)
        self.assertNotEqual(
            ast.dump(adaptive_tree_a, include_attributes=False),
            ast.dump(maximum_tree, include_attributes=False),
        )

    def test_local_secret_verifier_skips_shadowed_input_and_inline_literal(self):
        shadowed = '''
PASSWORD = 'static-secret'
def unlock():
    input = lambda prompt: 'static-secret'
    candidate = input('Password: ')
    if candidate == PASSWORD:
        return 'ok'
'''
        inline = '''
def unlock():
    candidate = input('Password: ')
    if candidate == 'static-secret':
        return 'ok'
'''
        shadowed_transform, shadowed_tree = self._lower_local_secret(shadowed)
        inline_transform, inline_tree = self._lower_local_secret(inline)
        self.assertEqual(shadowed_transform.stats['comparisons'], 0)
        self.assertGreater(shadowed_transform.stats['skipped_input_shadowed'], 0)
        self.assertIn('static-secret', ast.unparse(shadowed_tree))
        self.assertEqual(inline_transform.stats['comparisons'], 0)
        self.assertGreater(inline_transform.stats['skipped_non_unique_secret'], 0)
        self.assertIn('static-secret', ast.unparse(inline_tree))

    def test_local_secret_verifier_skips_reflection_sensitive_module(self):
        source = '''
PASSWORD = 'static-secret'
KEY = 'static-key'
snapshot = globals()
def unlock():
    candidate = input('Password: ')
    if candidate == PASSWORD:
        return KEY
    return 'no'
'''
        transformer, tree = self._lower_local_secret(source)
        self.assertEqual(transformer.stats['comparisons'], 0)
        self.assertEqual(transformer.stats['skipped_unsafe_reflection'], 1)
        rendered = ast.unparse(tree)
        self.assertIn('static-secret', rendered)
        self.assertIn('static-key', rendered)

    def test_secret_verifier_shape_requires_live_material_and_unseal_xor(self):
        source = '''
PASSWORD = 'northwind-ember-42'
KEY = 'Cobalt-Maple-7391'
def unlock():
    candidate = input('Password: ')
    if candidate == PASSWORD:
        return KEY
    return 'no'
'''
        _, tree = self._lower_local_secret(source)
        self.assertEqual(_secret_verifier_shape_issues(tree), [])

        class DetachMaterial(ast.NodeTransformer):
            def visit_Call(self, node):
                node = self.generic_visit(node)
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'compare_digest'
                    and node.args
                ):
                    node.args[0] = ast.Constant(value=b'fixed')
                return node

        detached = DetachMaterial().visit(copy.deepcopy(tree))
        ast.fix_missing_locations(detached)
        detached_issues = _secret_verifier_shape_issues(detached)
        self.assertTrue(any('compare_digest' in issue for issue in detached_issues))

        class RemoveUnsealXor(ast.NodeTransformer):
            def visit_BinOp(self, node):
                node = self.generic_visit(node)
                if isinstance(node.op, ast.BitXor):
                    return node.left
                return node

        xor_removed = RemoveUnsealXor().visit(copy.deepcopy(tree))
        ast.fix_missing_locations(xor_removed)
        xor_issues = _secret_verifier_shape_issues(xor_removed)
        self.assertTrue(any('byte unseal' in issue for issue in xor_issues))

    def test_pipeline_lower_local_secrets_keeps_portable_integrity_chain(self):
        source = '''
PASSWORD = 'river-ember-92'
KEY = 'K-117'
def unlock():
    while True:
        candidate = input('Password: ')
        if candidate == PASSWORD:
            print(KEY)
            return KEY
        print('no')
if __name__ == '__main__':
    unlock()
'''
        transformed = obfuscate(
            source, seed=91, profile='adaptive', lower_local_secrets=True,
        )
        self.assertNotIn('river-ember-92', transformed)
        self.assertNotIn('K-117', transformed)
        tree = ast.parse(transformed)
        self.assertTrue(_source_token_binding_shapes(tree))
        self.assertEqual(_secret_verifier_shape_issues(tree), [])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'portable.py'
            with open(path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(transformed)
            compiled = subprocess.run(
                [sys.executable, '-m', 'py_compile', str(path)],
                cwd=str(path.parent), text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=30,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            completed = subprocess.run(
                [sys.executable, str(path)], cwd=str(path.parent),
                input='bad\nriver-ember-92\n', text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'Password: no\nPassword: K-117\n')

    def test_static_password_demo_is_flagged_but_verifier_demo_is_not(self):
        source = '''
PASSWORD = 'test-only-password'
KEY = 'K-TEST-ONLY'
candidate = input('Password: ')
if candidate == PASSWORD:
    print(KEY)
'''
        findings = audit_local_secrets(source)
        self.assertEqual(
            {finding.category for finding in findings},
            {
                'input-compared-to-static-string',
                'success-branch-emits-static-string',
            },
        )

        salt = bytes(range(16))
        verifier = _derive_test_verifier('test-only-password', salt)
        generated = _render_test_verifier_demo(salt, verifier)
        compile(generated, '<verifier-demo>', 'exec')
        self.assertEqual(audit_local_secrets(generated), [])

        scope = {'__name__': 'not-main'}
        exec(compile(generated, '<verifier-demo>', 'exec'), scope)
        output = io.StringIO()
        with mock.patch.object(
            scope['getpass'], 'getpass', return_value='test-only-password',
        ), contextlib.redirect_stdout(output):
            result = scope['unlock']()
        self.assertTrue(result.startswith('K-'))
        self.assertIn(result, output.getvalue())

    def test_cli_secret_audit_blocks_or_allows_explicit_override(self):
        source = '''
candidate = input('Password: ')
if candidate == 'static-secret':
    print('static-key')
'''
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / 'secret.py'
            rejected_path = Path(directory) / 'rejected.py'
            allowed_path = Path(directory) / 'allowed.py'
            input_path.write_text(source, encoding='utf-8')

            rejected = subprocess.run(
                [
                    sys.executable, str(root / 'obfuscator.py'), str(input_path),
                    '-o', str(rejected_path), '--fail-on-local-secret', '-q',
                ],
                cwd=str(root), text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=30,
            )
            self.assertEqual(rejected.returncode, 2)
            self.assertFalse(rejected_path.exists())
            self.assertIn('local-secret audit', rejected.stderr)

            allowed = subprocess.run(
                [
                    sys.executable, str(root / 'obfuscator.py'), str(input_path),
                    '-o', str(allowed_path), '--no-secret-audit', '-q', '-s', '61',
                ],
                cwd=str(root), text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=60,
            )
            self.assertEqual(allowed.returncode, 0, allowed.stderr)
            self.assertTrue(allowed_path.is_file())

    def test_cli_lower_local_secret_allows_eligible_audit_and_rejects_unsafe_case(self):
        eligible = '''
PASSWORD = 'static-secret'
KEY = 'static-key'
candidate = input('Password: ')
if candidate == PASSWORD:
    print(KEY)
'''
        unsafe = '''
PASSWORD = 'static-secret'
candidate = input('Password: ')
if candidate == PASSWORD:
    print('static-key')
snapshot = globals()
'''
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            eligible_path = directory / 'eligible.py'
            eligible_output = directory / 'eligible_obf.py'
            unsafe_path = directory / 'unsafe.py'
            unsafe_output = directory / 'unsafe_obf.py'
            eligible_path.write_text(eligible, encoding='utf-8')
            unsafe_path.write_text(unsafe, encoding='utf-8')

            lowered = subprocess.run(
                [
                    sys.executable, str(root / 'obfuscator.py'), str(eligible_path),
                    '-o', str(eligible_output), '--fail-on-local-secret',
                    '--lower-local-secrets', '-q', '-s', '61',
                ],
                cwd=str(root), text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=90,
            )
            self.assertEqual(lowered.returncode, 0, lowered.stderr)
            rendered = eligible_output.read_text(encoding='utf-8')
            self.assertNotIn('static-secret', rendered)
            self.assertNotIn('static-key', rendered)

            rejected = subprocess.run(
                [
                    sys.executable, str(root / 'obfuscator.py'), str(unsafe_path),
                    '-o', str(unsafe_output), '--fail-on-local-secret',
                    '--lower-local-secrets', '-q', '-s', '61',
                ],
                cwd=str(root), text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=30,
            )
            self.assertEqual(rejected.returncode, 2)
            self.assertFalse(unsafe_output.exists())
            self.assertIn('local-secret audit', rejected.stderr)

    def test_cli_syntax_error_uses_the_pipeline_failure_path(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / 'broken.py'
            output_path = Path(directory) / 'broken_obf.py'
            input_path.write_text('def incomplete(:\n', encoding='utf-8')
            completed = subprocess.run(
                [
                    sys.executable, str(root / 'obfuscator.py'), str(input_path),
                    '-o', str(output_path), '-q',
                ],
                cwd=str(root), text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=30,
            )
        self.assertEqual(completed.returncode, 1)
        self.assertFalse(output_path.exists())
        self.assertIn('Obfuscation failed', completed.stderr)

if __name__ == '__main__':
    unittest.main()
