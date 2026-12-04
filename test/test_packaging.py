#!/usr/bin/env python3

import ast
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest import mock

from obfuscator import _atomic_write_text

from pyobfuscator.packaging import (
    MAX_LAYERS,
    ProtectedModuleArtifact,
    _project_master,
    _project_root_material,
    _seal_project,
    _sealed_project_loader,
    build_layered_output,
    parse_layer_list,
    resolve_layer_options,
    resolve_project,
)
from pyobfuscator.packaging.project import (
    _build_layered_output_once,
    _project_name_visibility,
)
from pyobfuscator.pipeline import _embed_unbound_runtime_key, _marshal_wrap
from pyobfuscator.transforms.integrity import allocate_seal_binding
from pyobfuscator.utils.log import get_logger
from pyobfuscator.zip_container import (
    RAW_LEDGER_MARKER_SIZE,
    _ZIP_PREAMBLE,
    _build_legacy_zip_layer,
    build_zip_layer,
)

def _create_layered_package_fixture(root):
    package = root / 'layered_package'
    data = package / 'data'
    data.mkdir(parents=True)
    (package / '__init__.py').write_text(
        "BASE = 20\nfrom .support import sealed_value\n",
        encoding='utf-8',
    )
    (package / 'support.py').write_text(
        "from . import BASE\ndef sealed_value(): return BASE + 1\n",
        encoding='utf-8',
    )
    (package / 'main.py').write_text(
        "import pkgutil\n"
        "from .support import sealed_value\n"
        "print('sealed:{}'.format(sealed_value()))\n"
        "print(pkgutil.get_data(__package__, 'data/message.txt').decode('utf-8'))\n",
        encoding='utf-8',
    )
    (data / 'message.txt').write_text('memory-resource-ok', encoding='utf-8')
    return package / 'main.py'

class TestLayerOptions(unittest.TestCase):
    def test_shortcuts_and_explicit_order(self):
        self.assertEqual(resolve_layer_options(True, False), ('zip',))
        self.assertEqual(resolve_layer_options(True, True), ('marshal', 'zip'))
        self.assertIsNone(resolve_layer_options(False, True))
        self.assertEqual(
            parse_layer_list('zip,marshal,zip'),
            ('zip', 'marshal', 'zip'),
        )

    def test_invalid_layers_are_rejected(self):
        for value in ('', 'zip,,zip', 'zip,tar', 'marshal', 'marshal,zip,marshal'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_layer_list(value)
        with self.assertRaises(ValueError):
            parse_layer_list(','.join(['zip'] * (MAX_LAYERS + 1)))
        with self.assertRaises(ValueError):
            resolve_layer_options(True, False, 'zip')

class TestPackagingCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parents[1]
        cls.cli = cls.root / 'obfuscator.py'

    def _run(self, entry, *arguments):
        return subprocess.run(
            [sys.executable, str(self.cli), str(entry), *arguments],
            cwd=str(self.root), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
        )

    def test_invalid_layer_cli_combinations_fail_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / 'input.py'
            output = root / 'output.py'
            entry.write_text("print('ok')\n", encoding='utf-8')
            cases = (
                ('-z', '--layers', 'zip'),
                ('--layers', ','.join(['zip'] * (MAX_LAYERS + 1))),
                ('--layers', 'zip,marshal,marshal'),
                ('--layers', 'marshal'),
                ('--include-module', 'plugin'),
                ('--source-root', str(root)),
                ('--include-resource', 'data.txt'),
            )
            for arguments in cases:
                with self.subTest(arguments=arguments):
                    completed = self._run(
                        entry, '-o', str(output), '--no-secret-audit', *arguments,
                    )
                    self.assertEqual(completed.returncode, 2)
                    self.assertFalse(output.exists())

    def test_cli_refuses_to_overwrite_input(self):
        with tempfile.TemporaryDirectory() as directory:
            entry = Path(directory) / 'input.py'
            original = "print('preserved')\n"
            entry.write_text(original, encoding='utf-8')
            completed = self._run(
                entry, '-o', str(entry), '-z', '--no-secret-audit',
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn('output must not overwrite', completed.stderr)
            self.assertEqual(entry.read_text(encoding='utf-8'), original)

    def test_atomic_replace_failure_preserves_destination_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / 'release.py'
            destination.write_text('old-content', encoding='utf-8')
            with mock.patch.object(os, 'replace', side_effect=OSError('replace failed')):
                with self.assertRaisesRegex(OSError, 'replace failed'):
                    _atomic_write_text(str(destination), 'new-content')
            self.assertEqual(destination.read_text(encoding='utf-8'), 'old-content')
            self.assertEqual(list(root.glob('.pyobf-*.tmp')), [])

    def test_atomic_bytes_replace_writes_an_executable_zip(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'release.py'
            archive, _ = build_zip_layer(
                b"print('atomic-zip-ok')\n",
                payload_is_zip=False,
                seed=42,
                profile='adaptive',
                domain=0xA70C,
                bind_seal=True,
            )
            _atomic_write_text(str(destination), archive)
            self.assertTrue(zipfile.is_zipfile(str(destination)))
            completed = subprocess.run(
                [sys.executable, str(destination)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'atomic-zip-ok\n')

class TestProjectResolver(unittest.TestCase):
    def _project(self, root):
        package = root / 'samplepkg'
        data = package / 'data'
        data.mkdir(parents=True)
        (package / '__init__.py').write_text(
            "PREFIX = 'ok'\nfrom .support import render\n", encoding='utf-8',
        )
        (package / 'support.py').write_text(
            "from . import PREFIX\ndef render(): return PREFIX\n", encoding='utf-8',
        )
        (package / 'main.py').write_text(
            "from .support import render\nprint(render())\n", encoding='utf-8',
        )
        (data / 'message.txt').write_text('resource', encoding='utf-8')
        return package / 'main.py'

    def test_static_relative_closure_and_resource(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = self._project(root)
            graph = resolve_project(
                entry,
                include_resources=('samplepkg/data/message.txt',),
            )
        self.assertEqual(graph.root, root)
        self.assertEqual(
            {module.name for module in graph.modules},
            {'samplepkg', 'samplepkg.main', 'samplepkg.support'},
        )
        self.assertEqual(len(graph.resources), 1)
        self.assertEqual(graph.resources[0].package, 'samplepkg')

    def test_non_identifier_script_entry_gets_a_stable_importable_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / '2.py'
            entry.write_text("print('entry')\n", encoding='utf-8')
            first = resolve_project(entry)
            second = resolve_project(entry)
        self.assertEqual(first.entry.path, entry.resolve())
        self.assertFalse(first.entry.is_package)
        self.assertTrue(first.entry.name.isidentifier())
        self.assertTrue(first.entry.name.startswith('_pyo_entry_'))
        self.assertEqual(first.entry.name, second.entry.name)

    def test_identifier_script_entry_name_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            entry = Path(directory) / '_2.py'
            entry.write_text("print('entry')\n", encoding='utf-8')
            graph = resolve_project(entry)
        self.assertEqual(graph.entry.name, '_2')

    def test_dynamic_import_requires_explicit_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / 'main.py'
            (root / 'plugin.py').write_text('VALUE = 3\n', encoding='utf-8')
            entry.write_text(
                "name = input()\nmodule = __import__(name)\n", encoding='utf-8',
            )
            with self.assertRaisesRegex(ValueError, 'dynamic import'):
                resolve_project(entry)
            graph = resolve_project(entry, include_modules=('plugin',))
        self.assertEqual({module.name for module in graph.modules}, {'main', 'plugin'})

    def test_project_visibility_preserves_only_exported_function_aliases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'support.py').write_text(
                "__all__ = ['exported']\n"
                'def exported(value):\n'
                '    return value + 5\n\n'
                'def hidden(value):\n'
                '    return value - 5\n',
                encoding='utf-8',
            )
            (root / 'main.py').write_text(
                'from support import exported\n'
                'print(exported(9))\n',
                encoding='utf-8',
            )
            graph = resolve_project(root / 'main.py')
            visibility = _project_name_visibility(graph)
        self.assertEqual(visibility['support'], ((), ('exported',)))

    def test_project_export_aliases_execute_after_layered_packaging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'support.py').write_text(
                "__all__ = ['exported']\n"
                'def exported(value):\n'
                '    return value + 5\n\n'
                'def hidden(value):\n'
                '    return value - 5\n',
                encoding='utf-8',
            )
            entry = root / 'main.py'
            entry.write_text(
                'from support import exported\n'
                'print(exported(9))\n',
                encoding='utf-8',
            )
            result = build_layered_output(
                entry,
                ('zip',),
                seed=42,
                profile='adaptive',
                logger=get_logger(verbose=False),
            )
            release = root / 'release.py'
            release.write_bytes(result.source)
            completed = subprocess.run(
                [sys.executable, str(release)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, '14\n')

    def test_file_relative_resource_and_path_escape_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / 'main.py'
            entry.write_text(
                "from pathlib import Path\n"
                "print(Path(__file__).with_name('data.txt').read_text())\n",
                encoding='utf-8',
            )
            with self.assertRaisesRegex(ValueError, '__file__-relative'):
                resolve_project(entry)
            outside = root.parent / 'outside-resource.txt'
            outside.write_text('x', encoding='utf-8')
            try:
                entry.write_text("print('ok')\n", encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'escapes source root'):
                    resolve_project(
                        entry, source_root=root,
                        include_resources=(str(outside),),
                    )
            finally:
                outside.unlink()

    def test_android_hybrid_rejects_multiple_local_modules_before_build(self):
        """Hybrid publication must not silently native-lower only the entry."""

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / 'main.py'
            entry.write_text(
                "import support\nprint(support.value())\n", encoding='utf-8',
            )
            (root / 'support.py').write_text(
                "def value():\n    return 1\n", encoding='utf-8',
            )
            with mock.patch(
                'pyobfuscator.packaging.project.validate_android_aot_backend',
                return_value=mock.sentinel.aot_profile,
            ), mock.patch(
                'pyobfuscator.packaging.project.validate_android_cython_toolchains',
                return_value=mock.sentinel.cython_toolchains,
            ), self.assertRaisesRegex(ValueError, 'exactly one local entry module') as error:
                _build_layered_output_once(
                    entry,
                    ('zip',),
                    seed=42,
                    profile='maximum',
                    native_target='android-arm64-api24',
                    native_obfuscation_backend='omvll',
                    omvll_toolchain=root / 'omvll.json',
                    android_python_abi='cp39',
                    android_python_sdk=root / 'python-sdk.json',
                    cython_toolchain=root / 'cython.json',
                )
        self.assertIn('main', str(error.exception))
        self.assertIn('support', str(error.exception))

class TestExecutableZipContainer(unittest.TestCase):
    payload = b"print('zip-business-ok')\n"

    @staticmethod
    def _run(path):
        return subprocess.run(
            [sys.executable, str(path)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )

    @staticmethod
    def _write(path, content):
        path.write_bytes(content)
        return path

    @staticmethod
    def _mutate_local_member(archive, member):
        mutated = bytearray(archive)
        offset = member.header_offset
        if mutated[offset:offset + 4] != b'PK\x03\x04':
            raise AssertionError('member does not have a local ZIP header')
        name_size = int.from_bytes(mutated[offset + 26:offset + 28], 'little')
        extra_size = int.from_bytes(mutated[offset + 28:offset + 30], 'little')
        data_offset = offset + 30 + name_size + extra_size
        if data_offset >= len(mutated):
            raise AssertionError('member has no data to mutate')
        mutated[data_offset] ^= 0x5A
        return bytes(mutated)

    @staticmethod
    def _mutate_central_directory(archive):
        mutated = bytearray(archive)
        offset = mutated.find(b'PK\x01\x02')
        if offset < 0 or offset + 42 > len(mutated):
            raise AssertionError('central directory is unavailable')

        mutated[offset + 38] ^= 0x01
        return bytes(mutated)

    @staticmethod
    def _nested_witness_members(archive):

        nested = []
        with zipfile.ZipFile(io.BytesIO(archive), 'r') as container:
            for info in container.infolist():
                if info.filename == '__main__.py':
                    continue
                data = container.read(info)
                if not zipfile.is_zipfile(io.BytesIO(data)):
                    continue
                with zipfile.ZipFile(io.BytesIO(data), 'r') as inner:
                    if inner.comment.startswith(b'PZW1'):
                        nested.append(info)
        return nested

    @staticmethod
    def _without_member(archive, member_name):
        source = io.BytesIO(archive)
        output = io.BytesIO()
        with zipfile.ZipFile(source, 'r') as original, zipfile.ZipFile(output, 'w') as rebuilt:
            for info in original.infolist():
                if info.filename == member_name:
                    continue
                clone = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                clone.compress_type = info.compress_type
                clone.create_system = info.create_system
                clone.external_attr = info.external_attr
                clone.extra = info.extra
                clone.comment = info.comment
                rebuilt.writestr(clone, original.read(info))
            rebuilt.comment = original.comment
        return output.getvalue()

    def _build(self, profile='adaptive', bind_seal=True, seed=42):
        return build_zip_layer(
            self.payload,
            payload_is_zip=False,
            seed=seed,
            profile=profile,
            domain=0x515A4950,
            bind_seal=bind_seal,
        )

    def test_legacy_bootstrap_uses_route_queries_with_zipfile_compatibility(self):
        archive, _ = _build_legacy_zip_layer(
            self.payload,
            payload_is_zip=False,
            seed=42,
            profile='maximum',
            domain=0x524F555445515259,
            bind_seal=False,
        )
        with zipfile.ZipFile(io.BytesIO(archive), 'r') as container:
            bootstrap = container.read('__main__.py').decode('utf-8')
        self.assertIn("'resolve_routes'", bootstrap)
        self.assertEqual(bootstrap.count('.infolist()'), 2)
        with tempfile.TemporaryDirectory() as directory:
            completed = self._run(self._write(Path(directory) / 'legacy.py', archive))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'zip-business-ok\n')

    def test_route_query_rejects_inventory_scans_and_malformed_results(self):
        archive, _ = _build_legacy_zip_layer(
            self.payload,
            payload_is_zip=False,
            seed=43,
            profile='maximum',
            domain=0x524F555445564945,
            bind_seal=False,
        )
        with zipfile.ZipFile(io.BytesIO(archive), 'r') as container:
            bootstrap = container.read('__main__.py').decode('utf-8')

        class RouteOnlyView:
            def __init__(self, mode='valid'):
                self.archive = zipfile.ZipFile(io.BytesIO(archive), 'r')
                self.mode = mode
                self.route_calls = 0

            def infolist(self):
                raise AssertionError('protected inventory enumeration')

            def namelist(self):
                raise AssertionError('protected inventory enumeration')

            def resolve_routes(self, prefix, key, tokens):
                self.route_calls += 1
                result = [None] * len(tokens)
                for info in self.archive.infolist():
                    if info.filename == '__main__.py':
                        continue
                    candidate = hashlib.blake2s(
                        prefix + info.filename.encode('utf-8'),
                        key=key,
                        digest_size=16,
                    ).digest()
                    if candidate not in tokens:
                        continue
                    index = tokens.index(candidate)
                    if result[index] is not None:
                        raise RuntimeError()
                    result[index] = info
                if any(info is None for info in result):
                    raise RuntimeError()
                if self.mode == 'missing':
                    return tuple(result[:-1])
                if self.mode == 'replay':
                    result[-1] = result[0]
                elif self.mode == 'swapped':
                    result[0], result[-1] = result[-1], result[0]
                return tuple(result)

            def read(self, member):
                return self.archive.read(member)

            def close(self):
                self.archive.close()

        for mode, succeeds in (
            ('valid', True),
            ('missing', False),
            ('replay', False),
            ('swapped', False),
        ):
            with self.subTest(mode=mode):
                view = RouteOnlyView(mode)
                output = io.StringIO()
                namespace = {
                    '__name__': '__main__',
                    '__PYOBF_LEDGER_ARCHIVE__': view,
                }
                if succeeds:
                    with mock.patch('sys.stdout', output):
                        exec(compile(bootstrap, '<route-query>', 'exec'), namespace, namespace)
                    self.assertEqual(output.getvalue(), 'zip-business-ok\n')
                    self.assertGreaterEqual(view.route_calls, 3)
                else:
                    with self.assertRaises(RuntimeError), mock.patch('sys.stdout', output):
                        exec(compile(bootstrap, '<route-query>', 'exec'), namespace, namespace)
                    self.assertNotIn('zip-business-ok', output.getvalue())
                    view.close()

    def test_raw_ledger_archive_view_hides_inventory_and_validates_tokens(self):
        archive, _ = self._build(bind_seal=False)
        with zipfile.ZipFile(io.BytesIO(archive), 'r') as container:
            bootstrap = container.read('__main__.py').decode('utf-8')
        with tempfile.TemporaryDirectory() as directory:
            release = self._write(Path(directory) / 'release.py', archive)
            namespace = {
                '__name__': '__main__',
                '__file__': '__main__.py',
                '__loader__': type('Loader', (), {'archive': str(release)})(),
            }
            original_compile = compile

            def intercept(source, filename, mode, *args, **kwargs):
                if filename == '<sealed-zip-facade-stage>':
                    return original_compile('pass\n', filename, mode)
                return original_compile(source, filename, mode, *args, **kwargs)

            code = original_compile(bootstrap, '<raw-ledger-view>', 'exec')
            with mock.patch('builtins.compile', side_effect=intercept):
                exec(code, namespace, namespace)
        view = namespace.pop('__PYOBF_LEDGER_ARCHIVE__')
        with self.assertRaises(RuntimeError):
            view.infolist()
        with self.assertRaises(RuntimeError):
            view.namelist()
        with self.assertRaises(RuntimeError):
            view.resolve_routes(b'', b'k' * 32, (b'x' * 16, b'x' * 16))
        with self.assertRaises(RuntimeError):
            view.resolve_routes(b'', b'k' * 32, (b'x' * 16,))
        view.close()

    def test_real_zip_round_trip_profiles_and_determinism(self):
        for profile, minimum_decoys, banks in (
            ('adaptive', 5, 2),
            ('maximum', 12, 4),
        ):
            with self.subTest(profile=profile):
                archive, stats = self._build(profile=profile)
                repeated, repeated_stats = self._build(profile=profile)
                self.assertEqual(archive, repeated)
                self.assertEqual(stats, repeated_stats)
                self.assertTrue(zipfile.is_zipfile(io.BytesIO(archive)))
                self.assertGreaterEqual(stats.decoy_records, minimum_decoys)
                self.assertGreaterEqual(stats.active_witnesses, 2)
                self.assertLessEqual(stats.active_witnesses, stats.decoy_records)
                self.assertEqual(stats.descriptor_banks, banks)
                self.assertIn(stats.bank_dialect, ('xor', 'cascade'))
                if profile == 'maximum':
                    self.assertEqual(stats.bank_dialect, 'cascade')
                self.assertTrue(stats.binder_enabled)
                self.assertNotIn(b'zip-business-ok', archive)
                self.assertTrue(archive.startswith(
                    b'#                         .-.\n'
                ))
                self.assertIn(b'The map is not the territory.', archive[:512])
                with zipfile.ZipFile(io.BytesIO(archive), 'r') as container:
                    self.assertIn('__main__.py', container.namelist())
                    names = container.namelist()
                    bootstrap = container.read('__main__.py').decode('utf-8')
                    self.assertEqual(len(names), 1 + stats.facade_anchors)
                    self.assertEqual(
                        sum(name.endswith('.anchor') for name in names),
                        stats.facade_anchors,
                    )
                    self.assertEqual(stats.facade_anchors,
                                     len([name for name in names if name != '__main__.py']))
                    self.assertNotIn('payload.py', container.namelist())
                    self.assertIn("globals()['__PYOBF_LEDGER_ARCHIVE__'] =", bootstrap)
                    self.assertNotIn("globals()['__PYOBF_ARCHIVE__'] =", bootstrap)
                    self.assertNotIn("zipfile.ZipFile(io.BytesIO({legacy})", bootstrap)
                with tempfile.TemporaryDirectory() as directory:
                    completed = self._run(
                        self._write(Path(directory) / 'release.py', archive)
                    )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stdout, 'zip-business-ok\n')

    def test_outer_runtime_uses_only_bounded_file_reads(self):
        source = (
            'payload = bytes(range(256)) * 256\n'
            "print('bounded-ledger-ok')\n"
        ).encode('utf-8')
        archive, stats = build_zip_layer(
            source,
            payload_is_zip=False,
            seed=913,
            profile='maximum',
            domain=0x424F554E44454452,
            bind_seal=True,
            raw_ledger_layout='split-bank',
        )
        with zipfile.ZipFile(io.BytesIO(archive), 'r') as container:
            bootstrap = container.read('__main__.py').decode('utf-8')
        self.assertNotIn('.read()', bootstrap)
        self.assertGreaterEqual(stats.raw_ledger_records, 2)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = self._write(root / 'bounded-release.py', archive)
            trace = root / 'reads.txt'
            runner = root / 'guarded-runner.py'
            runner.write_text(
                """import builtins
import io
import os
import types
import zipfile

release = {release!r}
trace = {trace!r}
original_open = builtins.open
with zipfile.ZipFile(release, 'r') as archive:
    bootstrap = archive.read('__main__.py').decode('utf-8')
reads = []

class GuardedFile:
    def __init__(self, handle):
        self._handle = handle

    def read(self, size=-1):
        if size is None or size < 0:
            raise AssertionError('unbounded release read')
        reads.append(size)
        return self._handle.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return self._handle.__exit__(*args)

    def __getattr__(self, name):
        return getattr(self._handle, name)

def guarded(opener, file, *args, **kwargs):
    handle = opener(file, *args, **kwargs)
    try:
        same_file = os.path.abspath(os.fspath(file)) == os.path.abspath(release)
    except TypeError:
        same_file = False
    return GuardedFile(handle) if same_file else handle

builtins.open = lambda file, *args, **kwargs: guarded(
    original_open, file, *args, **kwargs
)
try:
    namespace = {{
        '__name__': '__main__',
        '__file__': '__main__.py',
        '__loader__': types.SimpleNamespace(archive=release),
    }}
    exec(compile(bootstrap, '<guarded-bootstrap>', 'exec'), namespace, namespace)
finally:
    builtins.open = original_open
with original_open(trace, 'w', encoding='ascii') as handle:
    handle.write(','.join(str(size) for size in reads))
""".format(release=str(release), trace=str(trace)),
                encoding='utf-8',
            )
            completed = subprocess.run(
                [sys.executable, str(runner)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
            read_sizes = [
                int(value) for value in trace.read_text(encoding='ascii').split(',')
                if value
            ] if trace.exists() else []
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'bounded-ledger-ok\n')
        self.assertTrue(read_sizes)
        self.assertTrue(all(size >= 0 for size in read_sizes))
        self.assertGreaterEqual(len(read_sizes), stats.raw_ledger_records)

    def test_binder_rejects_local_member_central_directory_and_digest_tampering(self):
        archive, _ = self._build(bind_seal=True)
        with zipfile.ZipFile(io.BytesIO(archive), 'r') as container:
            member = next(info for info in container.infolist() if info.filename != '__main__.py')
        eocd = archive.rfind(b'PK\x05\x06')
        self.assertGreaterEqual(eocd, 0)
        comment_start = eocd + 22
        variants = (
            self._mutate_local_member(archive, member),
            self._mutate_central_directory(archive),
            archive[:comment_start + 4] + bytes((archive[comment_start + 4] ^ 0x80,))
            + archive[comment_start + 5:],
        )
        with tempfile.TemporaryDirectory() as directory:
            for index, variant in enumerate(variants):
                with self.subTest(variant=index):
                    completed = self._run(
                        self._write(Path(directory) / 'tampered-{}.py'.format(index), variant)
                    )
                    self.assertNotEqual(completed.returncode, 0)
                    self.assertNotIn('zip-business-ok', completed.stdout)

    def test_payload_or_descriptor_bank_mutation_fails_without_archive_binder(self):
        archive, stats = self._build(bind_seal=False)
        with zipfile.ZipFile(io.BytesIO(archive), 'r') as container:
            members = [info for info in container.infolist() if info.filename != '__main__.py']
        with tempfile.TemporaryDirectory() as directory:
            outcomes = []
            for index, member in enumerate(members):
                completed = self._run(self._write(
                    Path(directory) / 'anchor-{}.py'.format(index),
                    self._mutate_local_member(archive, member),
                ))
                outcomes.append(completed)
        self.assertNotIn(b'PYO_RAW_LEDGER_V1\0', archive)
        self.assertNotIn(b'PYO_FACADE_SHARD_V1\0', archive)
        raw_marker = len(_ZIP_PREAMBLE)
        header_size = RAW_LEDGER_MARKER_SIZE + 4 + 4 + 8 + 8 + 16 + 16 + 32 + 16 + 16
        directory_size = int.from_bytes(
            archive[raw_marker + RAW_LEDGER_MARKER_SIZE + 4 + 4:
                    raw_marker + RAW_LEDGER_MARKER_SIZE + 4 + 4 + 8],
            'big',
        )
        data_start = raw_marker + header_size + directory_size
        variants = [bytearray(archive)]
        variants[0][raw_marker + RAW_LEDGER_MARKER_SIZE + 4 + 4 + 8 + 8 + 16 + 16] ^= 0x31
        directory_variant = bytearray(archive)
        directory_variant[raw_marker + header_size] ^= 0x52
        variants.append(directory_variant)
        data_variant = bytearray(archive)
        data_variant[data_start] ^= 0x73
        variants.append(data_variant)
        final_record_variant = bytearray(archive)
        raw_data_size = int.from_bytes(
            archive[raw_marker + RAW_LEDGER_MARKER_SIZE + 4 + 4 + 8:
                    raw_marker + RAW_LEDGER_MARKER_SIZE + 4 + 4 + 8 + 8],
            'big',
        )
        final_record_variant[data_start + raw_data_size - 1] ^= 0x29
        variants.append(final_record_variant)
        with tempfile.TemporaryDirectory() as directory:
            for index, variant in enumerate(variants):
                outcomes.append(self._run(self._write(
                    Path(directory) / 'ledger-{}.py'.format(index), bytes(variant),
                )))
        failures = [item for item in outcomes if item.returncode != 0]
        self.assertGreaterEqual(
            len(failures),
            stats.facade_anchors + 4,
        )
        self.assertTrue(all('zip-business-ok' not in item.stdout for item in outcomes if item.returncode != 0))

    def test_unbound_archive_accepts_unused_eocd_comment_mutation(self):
        archive, stats = self._build(bind_seal=False)
        self.assertFalse(stats.binder_enabled)
        mutated = archive[:-1] + bytes((archive[-1] ^ 0x3C,))
        with tempfile.TemporaryDirectory() as directory:
            completed = self._run(self._write(Path(directory) / 'unbound.py', mutated))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'zip-business-ok\n')

    def test_active_witnesses_remain_required_without_archive_binder(self):
        archive, stats = self._build(bind_seal=False)
        with zipfile.ZipFile(io.BytesIO(archive), 'r') as container:
            anchors = [info for info in container.infolist() if info.filename.endswith('.anchor')]
        self.assertEqual(len(anchors), stats.facade_anchors)
        self.assertGreaterEqual(len(anchors), 2)
        variants = [
            ('mutated-{}'.format(index), self._mutate_local_member(archive, member), False)
            for index, member in enumerate(anchors)
        ]
        variants.append((
            'removed-active', self._without_member(archive, anchors[0].filename), False,
        ))
        with tempfile.TemporaryDirectory() as directory:
            for name, variant, succeeds in variants:
                with self.subTest(variant=name):
                    completed = self._run(self._write(Path(directory) / '{}.py'.format(name), variant))
                    self.assertEqual(completed.returncode == 0, succeeds, completed.stderr)
                    self.assertEqual(
                        completed.stdout == 'zip-business-ok\n', succeeds,
                    )

    def test_adaptive_bank_dialect_is_seed_diversified(self):
        dialects = {}
        for seed in range(32):
            archive, stats = self._build(bind_seal=False, seed=seed)
            dialects.setdefault(stats.bank_dialect, archive)
            if set(dialects) == {'xor', 'cascade'}:
                break
        self.assertEqual(set(dialects), {'xor', 'cascade'})
        with tempfile.TemporaryDirectory() as directory:
            for dialect, archive in dialects.items():
                with self.subTest(dialect=dialect):
                    completed = self._run(self._write(
                        Path(directory) / '{}.py'.format(dialect), archive,
                    ))
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(completed.stdout, 'zip-business-ok\n')

    def test_raw_ledger_layouts_execute_with_multiple_frames(self):

        source = (
            'blob = bytes(range(256)) * 256\n'
            "print('multi-layout-ok')\n"
        ).encode('utf-8')
        layouts = ('cursor-chain', 'keyed-bucket', 'rotating-ring', 'split-bank')
        archives = {}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for layout in layouts:
                with self.subTest(layout=layout):
                    archive, stats = build_zip_layer(
                        source,
                        payload_is_zip=False,
                        seed=91,
                        profile='maximum',
                        domain=0x5241574C41594752,
                        bind_seal=False,
                        raw_ledger_layout=layout,
                    )
                    self.assertEqual(stats.raw_ledger_layout, layout)
                    self.assertGreaterEqual(stats.raw_ledger_records, 2)
                    path = self._write(root / '{}.py'.format(layout), archive)
                    completed = self._run(path)
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(completed.stdout, 'multi-layout-ok\n')
                    archives[layout] = archive
        self.assertEqual(len(archives), len(layouts))
        self.assertNotEqual(archives['cursor-chain'], archives['rotating-ring'])

class TestLayerHandoff(unittest.TestCase):
    @staticmethod
    def _run(path):
        return subprocess.run(
            [sys.executable, str(path)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )

    @staticmethod
    def _inner_source(slot, token, consume):
        if not consume:
            return 'pass\n'
        return (
            "if globals().pop({!r}, None) != {!r}:\n"
            "    raise RuntimeError()\n"
            "print('handoff-consumed')\n"
        ).format(slot, token)

    def _zip_stage(self, slot, token, consume):
        archive, _ = build_zip_layer(
            self._inner_source(slot, token, consume).encode('utf-8'),
            payload_is_zip=False,
            seed=91,
            profile='adaptive',
            domain=0x48414E444F46465A,
            bind_seal=False,
            emitted_handoff=token,
            emitted_handoff_slot=slot,
        )
        return archive

    def _marshal_stage(self, slot, token, consume):
        source = self._inner_source(slot, token, consume)
        binding = allocate_seal_binding(
            ast.parse(source), seed=73, layer=0x484D, profile='adaptive',
        )
        wrapped = _marshal_wrap(
            source,
            seed=73,
            profile='adaptive',
            logical_filename='<handoff-marshal-test>',
            runtime_seal_name=binding.name,
            runtime_seal_secret=binding.secret,
            emitted_handoff=token,
            emitted_handoff_slot=slot,
        )
        return _embed_unbound_runtime_key(wrapped, binding)

    def test_emitted_handoff_must_be_consumed_by_inner_zip_stage(self):
        token = bytes(range(32))
        slot = 'handoff_zip_token'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            successful = root / 'zip-consumed.py'
            rejected = root / 'zip-unconsumed.py'
            successful.write_bytes(self._zip_stage(slot, token, True))
            rejected.write_bytes(self._zip_stage(slot, token, False))
            completed = self._run(successful)
            failed = self._run(rejected)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'handoff-consumed\n')
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(failed.stdout, '')

    def test_emitted_handoff_must_be_consumed_by_inner_marshal_stage(self):
        token = bytes(reversed(range(32)))
        slot = 'handoff_marshal_token'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            successful = root / 'marshal-consumed.py'
            rejected = root / 'marshal-unconsumed.py'
            successful.write_text(self._marshal_stage(slot, token, True), encoding='utf-8')
            rejected.write_text(self._marshal_stage(slot, token, False), encoding='utf-8')
            completed = self._run(successful)
            failed = self._run(rejected)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'handoff-consumed\n')
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(failed.stdout, '')

class TestLazyProjectSealing(unittest.TestCase):
    @staticmethod
    def _flip(value):
        if not value:
            raise AssertionError('expected mutable non-empty protected data')
        return value[:-1] + bytes((value[-1] ^ 0xA7,))

    @staticmethod
    def _run(path):
        return subprocess.run(
            [sys.executable, str(path)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )

    def _sealed_fixture(self, root):
        package = root / 'lazy_fixture'
        package.mkdir()
        (package / '__init__.py').write_text('PREFIX = "lazy"\n', encoding='utf-8')
        (package / 'support.py').write_text(
            'from . import PREFIX\ndef render():\n    return PREFIX + "-module"\n',
            encoding='utf-8',
        )
        entry = package / 'main.py'
        entry.write_text(
            'from .support import render\n'
            'from importlib import resources\n'
            'print(render())\n'
            'print(resources.files("lazy_fixture").joinpath("data.txt").read_text())\n',
            encoding='utf-8',
        )
        (package / 'data.txt').write_text('lazy-resource', encoding='utf-8')
        graph = resolve_project(entry, include_resources=('lazy_fixture/data.txt',))
        artifacts = {
            module.name: ProtectedModuleArtifact(module.path.read_text(encoding='utf-8'))
            for module in graph.modules
        }
        token = bytes(range(32))
        sealed = _seal_project(
            graph,
            artifacts,
            token,
            seed=109,
            profile='maximum',
            domain=0x4C415A595345414C,
        )
        return graph, token, sealed

    @staticmethod
    def _runner(sealed, token, slot='lazy_fixture_token'):
        return (
            'globals()[{!r}] = {!r}\n'.format(slot, token) +
            _sealed_project_loader(
                sealed,
                seed=109,
                domain=0x4C415A595345414C,
                required_handoff_slot=slot,
            )
        )

    def _mutated_record(self, sealed, index, field):
        records = list(sealed.records)
        record = list(records[index])
        if field == 'descriptor':
            lanes = list(record[2])
            lanes[0] = self._flip(lanes[0])
            record[2] = tuple(lanes)
        elif field == 'payload':
            record[4] = self._flip(record[4])
        elif field == 'commitment':
            record[6] = self._flip(record[6])
        else:
            raise AssertionError('unknown record field')
        records[index] = tuple(record)
        return replace(sealed, records=tuple(records))

    def test_catalog_descriptor_payload_commitment_and_resource_tampering_fail_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            graph, token, sealed = self._sealed_fixture(root)
            catalogs = list(sealed.catalogs)
            catalog = list(catalogs[0])
            catalog[2] = self._flip(catalog[2])
            catalogs[0] = tuple(catalog)
            resource_index = len(graph.modules)
            variants = {
                'catalog': replace(sealed, catalogs=tuple(catalogs)),
                'entry-ticket': replace(
                    sealed, entry_ticket=self._flip(sealed.entry_ticket),
                ),
                'catalog-route-salt': replace(
                    sealed, catalog_route_salt=self._flip(sealed.catalog_route_salt),
                ),
                'descriptor': self._mutated_record(sealed, 0, 'descriptor'),
                'payload': self._mutated_record(sealed, 0, 'payload'),
                'commitment': self._mutated_record(sealed, 0, 'commitment'),
                'resource': self._mutated_record(sealed, resource_index, 'payload'),
            }
            resource_directories = list(sealed.resource_directories)
            resource_directory = list(resource_directories[0])
            resource_directory[2] = self._flip(resource_directory[2])
            resource_directories[0] = tuple(resource_directory)
            variants['resource-directory'] = replace(
                sealed, resource_directories=tuple(resource_directories),
            )
            for name, mutated in variants.items():
                with self.subTest(variant=name):
                    path = root / '{}.py'.format(name)
                    path.write_text(self._runner(mutated, token), encoding='utf-8')
                    completed = self._run(path)
                    self.assertNotEqual(completed.returncode, 0)
                    self.assertEqual(completed.stdout, '')

    def test_startup_opens_only_the_entry_catalog_shard(self):

        domain = 0x4C415A595345414C
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / 'main.py'
            entry.write_text("print('route-only-entry')\n", encoding='utf-8')
            for index in range(12):
                (root / 'plugin{}.py'.format(index)).write_text(
                    'VALUE = {}\n'.format(index), encoding='utf-8',
                )
            graph = resolve_project(
                entry,
                include_modules=tuple('plugin{}'.format(index) for index in range(12)),
            )
            artifacts = {
                module.name: ProtectedModuleArtifact(module.path.read_text(encoding='utf-8'))
                for module in graph.modules
            }
            token = bytes(range(32))
            sealed = _seal_project(
                graph, artifacts, token, seed=701, profile='maximum', domain=domain,
            )
            self.assertGreaterEqual(sealed.stats.shards, 4)
            master = _project_master(
                token, domain, sealed.catalog_marker, sealed.descriptor_marker,
                sealed.resource_marker,
            )
            entry_route = hashlib.blake2s(
                b'pyobfuscator-project-route-v2\0\0main',
                key=master, digest_size=16,
            ).digest()
            entry_shard = int.from_bytes(
                hashlib.blake2s(
                    b'project-catalog-route-v2\0' + sealed.catalog_route_salt + entry_route,
                    key=master, digest_size=4,
                ).digest(),
                'big',
            ) % len(sealed.catalogs)
            target_shard = next(
                index for index in range(len(sealed.catalogs)) if index != entry_shard
            )
            catalogs = list(sealed.catalogs)
            catalog = list(catalogs[target_shard])
            catalog[2] = self._flip(catalog[2])
            catalogs[target_shard] = tuple(catalog)
            mutated_catalogs = tuple(catalogs)
            root_tag = hashlib.blake2s(
                _project_root_material(
                    mutated_catalogs,
                    sealed.records,
                    sealed.entry_ticket,
                    sealed.catalog_route_salt,
                    sealed.resource_directories,
                ),
                key=master,
                digest_size=32,
            ).digest()
            release = root / 'route-only.py'
            release.write_text(
                self._runner(
                    replace(sealed, catalogs=mutated_catalogs, root_tag=root_tag), token,
                ),
                encoding='utf-8',
            )
            completed = self._run(release)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'route-only-entry\n')

    def test_resource_directory_lookup_does_not_open_unrelated_catalog_shards(self):
        domain = 0x4C415A595345414C
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / 'route_resources'
            package.mkdir()
            (package / '__init__.py').write_text('', encoding='utf-8')
            entry = package / 'main.py'
            entry.write_text(
                'from importlib import resources\n'
                'print(",".join(item.name for item in resources.files('
                '"route_resources").iterdir()))\n',
                encoding='utf-8',
            )
            resources = []
            for index in range(10):
                name = 'data{:02d}.txt'.format(index)
                (package / name).write_text('resource-{}'.format(index), encoding='utf-8')
                resources.append('route_resources/' + name)
            for index in range(12):
                (root / 'plugin{}.py'.format(index)).write_text(
                    'VALUE = {}\n'.format(index), encoding='utf-8',
                )
            graph = resolve_project(
                entry,
                include_modules=tuple('plugin{}'.format(index) for index in range(12)),
                include_resources=tuple(resources),
            )
            artifacts = {
                module.name: ProtectedModuleArtifact(module.path.read_text(encoding='utf-8'))
                for module in graph.modules
            }
            token = bytes(range(32))
            sealed = _seal_project(
                graph, artifacts, token, seed=811, profile='maximum', domain=domain,
            )
            master = _project_master(
                token, domain, sealed.catalog_marker, sealed.descriptor_marker,
                sealed.resource_marker,
            )

            required_shards = set()
            for kind, name in (
                (0, b'route_resources.main'),
                (0, b'route_resources'),
            ):
                route = hashlib.blake2s(
                    b'pyobfuscator-project-route-v2\0' + bytes((kind,)) + name,
                    key=master,
                    digest_size=16,
                ).digest()
                required_shards.add(int.from_bytes(
                    hashlib.blake2s(
                        b'project-catalog-route-v2\0' + sealed.catalog_route_salt + route,
                        key=master,
                        digest_size=4,
                    ).digest(),
                    'big',
                ) % len(sealed.catalogs))
            target_shard = next(
                index for index in range(len(sealed.catalogs))
                if index not in required_shards
            )
            catalogs = list(sealed.catalogs)
            catalog = list(catalogs[target_shard])
            catalog[2] = self._flip(catalog[2])
            catalogs[target_shard] = tuple(catalog)
            mutated_catalogs = tuple(catalogs)
            root_tag = hashlib.blake2s(
                _project_root_material(
                    mutated_catalogs,
                    sealed.records,
                    sealed.entry_ticket,
                    sealed.catalog_route_salt,
                    sealed.resource_directories,
                ),
                key=master,
                digest_size=32,
            ).digest()
            release = root / 'resource-route-only.py'
            release.write_text(
                self._runner(
                    replace(sealed, catalogs=mutated_catalogs, root_tag=root_tag), token,
                ),
                encoding='utf-8',
            )
            completed = self._run(release)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            completed.stdout,
            ','.join('data{:02d}.txt'.format(index) for index in range(10)) + '\n',
        )

    def test_compile_is_lazy_and_resource_read_does_not_compile_unrelated_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / 'lazy_compile'
            package.mkdir()
            (package / '__init__.py').write_text('PREFIX = "compile"\n', encoding='utf-8')
            (package / 'used.py').write_text(
                'from . import PREFIX\ndef render():\n    return PREFIX + "-used"\n',
                encoding='utf-8',
            )
            (package / 'unused.py').write_text(
                'raise RuntimeError("unrelated module was opened")\n', encoding='utf-8',
            )
            entry = package / 'main.py'
            entry.write_text(
                'from .used import render\n'
                'from importlib import resources\n'
                'print(render())\n'
                'print(resources.files("lazy_compile").joinpath("data.txt").read_text())\n',
                encoding='utf-8',
            )
            (package / 'data.txt').write_text('compile-resource', encoding='utf-8')
            result = build_layered_output(
                entry,
                ('zip',),
                seed=211,
                profile='adaptive',
                logger=get_logger(verbose=False),
                include_modules=('lazy_compile.unused',),
                include_resources=('lazy_compile/data.txt',),
            )
            release = root / 'release.py'
            release.write_bytes(result.source)
            probe = root / 'probe.py'
            probe.write_text(
                'import builtins\n'
                'import json\n'
                'import runpy\n'
                'import sys\n'
                '_original = builtins.compile\n'
                '_seen = []\n'
                'def _probe(source, filename, mode, *args, **kwargs):\n'
                "    if isinstance(filename, str) and filename.startswith('sealed:/'):\n"
                '        _seen.append(filename)\n'
                '    return _original(source, filename, mode, *args, **kwargs)\n'
                'builtins.compile = _probe\n'
                'runpy.run_path(sys.argv[1], run_name="__main__")\n'
                'print("compile-events=" + json.dumps(_seen))\n',
                encoding='utf-8',
            )
            completed = subprocess.run(
                [sys.executable, str(probe), str(release)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        lines = completed.stdout.splitlines()
        self.assertEqual(lines[:2], ['compile-used', 'compile-resource'])
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[2].startswith('compile-events='))
        compiled = __import__('json').loads(lines[2].split('=', 1)[1])
        self.assertIn('sealed:/lazy_compile/main.py', compiled)
        self.assertIn('sealed:/lazy_compile/used.py', compiled)
        self.assertNotIn('sealed:/lazy_compile/unused.py', compiled)
        self.assertFalse(any('data.txt' in value for value in compiled))

class TestLayeredProject(unittest.TestCase):
    def test_package_cycle_resource_and_real_zip_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = _create_layered_package_fixture(root)
            result = build_layered_output(
                entry,
                ('zip',),
                seed=42,
                profile='adaptive',
                logger=get_logger(verbose=False),
                include_resources=('layered_package/data/message.txt',),
            )
            self.assertEqual(result.modules, 3)
            self.assertEqual(result.resources, 1)
            self.assertEqual(result.layers, ('zip',))
            self.assertIsInstance(result.source, bytes)
            self.assertNotIn(b'layered_package', result.source)
            self.assertNotIn(b'memory-resource-ok', result.source)
            path = root / 'release.py'
            path.write_bytes(result.source)
            self.assertTrue(zipfile.is_zipfile(str(path)))
            completed = subprocess.run(
                [sys.executable, str(path)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'sealed:21\nmemory-resource-ok\n')

    def test_all_supported_layer_orders_execute_with_the_same_output(self):
        expected = 'layer-order-ok\n'
        orders = (
            ('zip',),
            ('marshal', 'zip'),
            ('zip', 'marshal'),
            ('zip', 'marshal', 'zip'),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / 'main.py'
            entry.write_text("print('layer-order-ok')\n", encoding='utf-8')
            for index, layers in enumerate(orders):
                with self.subTest(layers=layers):
                    result = build_layered_output(
                        entry,
                        layers,
                        seed=17,
                        profile='adaptive',
                        logger=get_logger(verbose=False),
                    )
                    path = root / 'release-{}.py'.format(index)
                    if isinstance(result.source, bytes):
                        path.write_bytes(result.source)
                        self.assertTrue(zipfile.is_zipfile(str(path)))
                    else:
                        path.write_text(result.source, encoding='utf-8')
                        self.assertFalse(zipfile.is_zipfile(str(path)))
                    completed = subprocess.run(
                        [sys.executable, str(path)],
                        text=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=120,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(completed.stdout, expected)
                    self.assertEqual(result.version_bound, 'marshal' in layers)

    def test_non_identifier_script_entry_executes_through_zip_and_marshal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / '2.py'
            entry.write_text("print('numeric-entry-ok')\n", encoding='utf-8')
            result = build_layered_output(
                entry,
                ('zip', 'marshal'),
                seed=23,
                profile='adaptive',
                logger=get_logger(verbose=False),
            )
            release = root / 'release.py'
            release.write_bytes(result.source)
            completed = subprocess.run(
                [sys.executable, str(release)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=120,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, 'numeric-entry-ok\n')

if __name__ == '__main__':
    unittest.main()
