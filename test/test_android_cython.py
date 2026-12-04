#!/usr/bin/env python3

import ctypes
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from pyobfuscator.packaging.android_cython import (
    ANDROID_CYTHON_API,
    ANDROID_CYTHON_BACKEND,
    ANDROID_CYTHON_CLANG_TARGET,
    ANDROID_CYTHON_TRANSACTION_EXPORTS,
    CYTHON_CANDIDATE_BRIDGE,
    CYTHON_CANDIDATE_SIMPLE_TYPED,
    CYTHON_CANDIDATE_UNSUPPORTED,
    AndroidCythonCommandError,
    AndroidCythonBackendError,
    AndroidCythonCandidateError,
    AndroidCythonElfError,
    AndroidPythonAbiSdkError,
    CythonManifestError,
    android_sdk_tree_sha256,
    classify_android_cython_candidates,
    build_android_cython_metadata_payload,
    compose_android_cython_commands,
    execute_android_cython_command,
    generate_android_cython_source,
    inspect_android_cython_elf,
    select_android_cython_candidates,
    validate_android_cython_backend,
    validate_android_cython_toolchains,
    validate_android_python_abi_sdk,
    validate_cython_toolchain,
)
from pyobfuscator.packaging.native_function_ir import (
    decode_result_envelope,
    encode_argument_envelope_v2,
)

def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

_HOST_CYTHON = Path(
    os.environ.get(
        'PYOBF_HOST_CYTHON',
        r'C:\BuildTools\Cython\Scripts\cython.exe',
    ),
)
_HOST_VSDEVCMD = Path(
    os.environ.get(
        'PYOBF_HOST_VSDEVCMD',
        r'C:\BuildTools\VisualStudio\Common7\Tools\VsDevCmd.bat',
    ),
)

def _host_cython_transaction_available():
    """Return whether the optional Windows host ABI regression can run."""

    return (
        os.name == 'nt' and
        _HOST_CYTHON.is_file() and
        _HOST_VSDEVCMD.is_file() and
        (Path(sys.base_prefix) / 'include' / 'Python.h').is_file() and
        (Path(sys.base_prefix) / 'libs' / 'python{}.lib'.format(
            ''.join(map(str, sys.version_info[:2])),
        )).is_file()
    )

def _host_cython_pointer(data):
    if not data:
        return None
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)

def _compile_host_cython_transaction(root, generated):
    """Compile one generated transaction against the active host CPython ABI."""

    module_path = root / '{}.pyx'.format(generated.extension_module)
    c_path = root / '{}.c'.format(generated.extension_module)
    shared_path = root / '{}.pyd'.format(generated.extension_module)
    module_path.write_text(generated.source, encoding='utf-8')
    subprocess.run(
        [
            str(_HOST_CYTHON), '--3str', '--output-file', str(c_path),
            str(module_path),
        ],
        cwd=str(root), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    python_version = ''.join(map(str, sys.version_info[:2]))
    include = Path(sys.base_prefix) / 'include'
    library = Path(sys.base_prefix) / 'libs' / 'python{}.lib'.format(python_version)
    # A batch file keeps the Visual Studio environment setup and compile step
    # in one cmd.exe process. Passing a nested `call "..."` through
    # subprocess argument quoting is not reliable on Windows.
    build_script = root / 'build_host.cmd'
    build_script.write_text(
        '\r\n'.join((
            '@echo off',
            'call "{}" -arch=x64 -host_arch=x64 >nul'.format(_HOST_VSDEVCMD),
            'if errorlevel 1 exit /b %errorlevel%',
            (
                'cl /nologo /LD /O2 /I"{}" "{}" '
                '/link /OUT:"{}" /LIBPATH:"{}" "{}"'
            ).format(
                include, c_path, shared_path, library.parent, library.name,
            ),
            'exit /b %errorlevel%',
            '',
        )),
        encoding='ascii',
        newline='',
    )
    subprocess.run(
        ['cmd.exe', '/d', '/s', '/c', build_script.name],
        cwd=str(root), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return shared_path

def _run_host_cython_transaction(root, generated, shared_path, function_ids):
    """Exercise a loaded .pyd in a child so Windows can release it on exit."""

    runner = root / 'run_host_transaction.py'
    runner.write_text(
        '''import ctypes
import importlib.util
import sys

from pyobfuscator.packaging.native_function_ir import (
    decode_result_envelope,
    encode_argument_envelope_v2,
)

def pointer(data):
    return (ctypes.c_ubyte * len(data)).from_buffer_copy(data)

def invoke(execute, free, function_id, arguments):
    result = ctypes.POINTER(ctypes.c_ubyte)()
    result_size = ctypes.c_size_t()
    status = execute(
        pointer(function_id), pointer(arguments), len(arguments),
        ctypes.byref(result), ctypes.byref(result_size),
    )
    assert status == 0
    assert result
    try:
        return decode_result_envelope(ctypes.string_at(result, result_size.value))
    finally:
        free(result, result_size.value)

module_name = sys.argv[1]
shared_path = sys.argv[2]
manifest = bytes.fromhex(sys.argv[3])
function_ids = {name: bytes.fromhex(value) for name, value in (
    item.split('=', 1) for item in sys.argv[4:-2]
)}
spec = importlib.util.spec_from_file_location(module_name, shared_path)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
sys.modules[module_name] = module
spec.loader.exec_module(module)

library = ctypes.PyDLL(shared_path)
abi = library.pyo_cython_abi
abi.argtypes = ()
abi.restype = ctypes.c_uint32
variant = library.pyo_cython_variant
variant.argtypes = ()
variant.restype = ctypes.c_uint32
open_backend = library.pyo_cython_open
open_backend.argtypes = (ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t)
open_backend.restype = ctypes.c_int
execute = library.pyo_cython_execute_bound
execute.argtypes = (
    ctypes.POINTER(ctypes.c_ubyte),
    ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t,
    ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ctypes.POINTER(ctypes.c_size_t),
)
execute.restype = ctypes.c_int
free = library.pyo_cython_free
free.argtypes = (ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t)
free.restype = None
close_backend = library.pyo_cython_close
close_backend.argtypes = ()
close_backend.restype = ctypes.c_int

assert abi() == int(sys.argv[-2], 16)
assert variant() == int(sys.argv[-1], 16)
assert open_backend(pointer(manifest), len(manifest)) == 0
try:
    open_backend(pointer(manifest), len(manifest))
except RuntimeError:
    pass
else:
    raise AssertionError('duplicate open succeeded')

assert invoke(execute, free, function_ids['invert'], encode_argument_envelope_v2((True,))) is False
assert invoke(execute, free, function_ids['render'], encode_argument_envelope_v2((12345678901234567890,))) == '12345678901234567890'
for identifier, arguments, expected in (
    (b'\\xff' * 16, encode_argument_envelope_v2((True,)), KeyError),
    (function_ids['invert'], b'PYOARG2\\0', ValueError),
    (function_ids['explode'], encode_argument_envelope_v2((0,)), ZeroDivisionError),
):
    try:
        invoke(execute, free, identifier, arguments)
    except expected:
        pass
    else:
        raise AssertionError('expected native exception was not raised')

assert close_backend() == 0
try:
    close_backend()
except RuntimeError:
    pass
else:
    raise AssertionError('duplicate close succeeded')
assert open_backend(pointer(manifest), len(manifest)) == 0
assert close_backend() == 0
print('host Cython transaction OK')
''',
        encoding='ascii',
    )
    arguments = [
        sys.executable, str(runner), generated.extension_module,
        str(shared_path), generated.manifest_digest.hex(),
    ]
    arguments.extend(
        '{}={}'.format(name, function_ids[name].hex())
        for name in sorted(function_ids)
    )
    arguments.extend((
        '{:08x}'.format(0x00010000),
        '{:08x}'.format(generated.variant_word),
    ))
    environment = os.environ.copy()
    repository = str(Path(__file__).resolve().parents[1])
    environment['PYTHONPATH'] = os.pathsep.join(filter(
        None, (repository, environment.get('PYTHONPATH')),
    ))
    completed = subprocess.run(
        arguments,
        cwd=str(root), env=environment, check=False,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if completed.returncode:
        raise AssertionError(
            'host Cython transaction failed ({}):\nstdout:\n{}\nstderr:\n{}'.format(
                completed.returncode, completed.stdout, completed.stderr,
            ),
        )
    if completed.stdout.strip() != 'host Cython transaction OK':
        raise AssertionError('unexpected host transaction output: {!r}'.format(
            completed.stdout,
        ))

def _load_host_cython_module(module_name, path):
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError('failed to create host Cython module spec')
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return module

def _align(value, amount=8):
    return (value + amount - 1) & -amount

def _build_android_elf(path, source, *, extra_export=None, python_library='libpython3.13.so'):
    """Build a static-inspection-only ELF fixture, not executable code."""

    names = (
        '', '.shstrtab', '.dynstr', '.dynsym', '.dynamic',
        '.note.pyobf.aot', '.text',
    )
    shstr = bytearray()
    name_offsets = {}
    for name in names:
        name_offsets[name] = len(shstr)
        shstr.extend(name.encode('ascii') + b'\0')

    exports = list(source.expected_exports)
    if extra_export:
        exports.append(extra_export)
    libraries = ['libc.so', python_library]
    dynstr = bytearray(b'\0')
    dyn_offsets = {}
    for name in exports + libraries:
        dyn_offsets[name] = len(dynstr)
        dynstr.extend(name.encode('ascii') + b'\0')
    dynsym = bytearray(24)
    for name in exports:
        dynsym.extend(struct.pack(
            '<IBBHQQ', dyn_offsets[name], (1 << 4) | 2, 0, 6, 0, 0,
        ))
    dynamic = b''.join(
        struct.pack('<qQ', 1, dyn_offsets[name]) for name in libraries
    ) + struct.pack('<qQ', 30, 0x8) + struct.pack('<qQ', 0, 0)
    sections_data = [
        b'', bytes(shstr), bytes(dynstr), bytes(dynsym), dynamic,
        source.metadata_note, b'PYOCY1\0',
    ]
    section_types = [0, 3, 3, 11, 6, 1, 1]
    section_links = [0, 0, 0, 2, 2, 0, 0]
    section_entry_sizes = [0, 0, 0, 24, 16, 0, 0]

    data = bytearray(64 + 2 * 56)
    offsets = []
    for blob in sections_data:
        if not blob:
            offsets.append(0)
            continue
        start = _align(len(data))
        data.extend(b'\0' * (start - len(data)))
        offsets.append(start)
        data.extend(blob)
    section_offset = _align(len(data))
    data.extend(b'\0' * (section_offset - len(data)))
    for index, blob in enumerate(sections_data):
        data.extend(struct.pack(
            '<IIQQQQIIQQ',
            name_offsets[names[index]], section_types[index], 0, 0,
            offsets[index], len(blob), section_links[index], 0, 8,
            section_entry_sizes[index],
        ))
    data[:64] = struct.pack(
        '<16sHHIQQQIHHHHHH',
        b'\x7fELF' + bytes((2, 1, 1)) + b'\0' * 9,
        3, 183, 1, 0, 64, section_offset, 0,
        64, 56, 2, 64, len(sections_data), 1,
    )
    data[64:120] = struct.pack('<IIQQQQQQ', 0x6474E551, 0x6, 0, 0, 0, 0, 0, 0)
    data[120:176] = struct.pack('<IIQQQQQQ', 0x6474E552, 0x4, 0, 0, 0, 0, 0, 0)
    path.write_bytes(data)

class _ManifestFixture:
    def __init__(self, root, abi='cp313'):
        self.root = Path(root)
        self.abi = abi
        self.cython = self.root / 'cython-tool'
        self.clang = self.root / 'clang-tool'
        self.llvm_objcopy = self.root / 'llvm-objcopy-tool'
        self.sysroot = self.root / 'sysroot'
        self.include = self.root / 'python-include'
        self.library = self.root / (
            'libpython3.9.so' if abi == 'cp39' else 'libpython3.13.so'
        )
        self.cython_manifest = self.root / 'cython.json'
        self.sdk_manifest = self.root / 'android-python.json'

        self.cython.write_bytes(b'pinned-cython-executable')
        self.clang.write_bytes(b'pinned-android-clang')
        self.llvm_objcopy.write_bytes(b'pinned-android-llvm-objcopy')
        (self.sysroot / 'usr' / 'include').mkdir(parents=True)
        (self.sysroot / 'usr' / 'include' / 'stdint.h').write_bytes(b'int-types')
        self.include.mkdir()
        (self.include / 'Python.h').write_bytes(b'android-python-header')
        self.library.write_bytes(b'android-python-shared-library')

    def write(self):
        self.cython_manifest.write_text(json.dumps({
            'schema': 'pyobfuscator-cython-toolchain-v1',
            'backend': ANDROID_CYTHON_BACKEND,
            'executable': str(self.cython.resolve()),
            'executable_sha256': _sha256(self.cython),
            'version_substring': 'Cython version 3.1.0',
            'cython_args': ['--3str'],
        }), encoding='utf-8')
        version = '3.9' if self.abi == 'cp39' else '3.13'
        self.sdk_manifest.write_text(json.dumps({
            'schema': 'pyobfuscator-android-python-sdk-v1',
            'python_abi': self.abi,
            'python_version': version,
            'android_target': ANDROID_CYTHON_CLANG_TARGET,
            'android_api': ANDROID_CYTHON_API,
            'clang': str(self.clang.resolve()),
            'clang_sha256': _sha256(self.clang),
            'clang_version_substring': 'Android clang 19.0.0',
            'llvm_objcopy': str(self.llvm_objcopy.resolve()),
            'llvm_objcopy_sha256': _sha256(self.llvm_objcopy),
            'sysroot': str(self.sysroot.resolve()),
            'sysroot_sha256': android_sdk_tree_sha256(self.sysroot),
            'python_include': str(self.include.resolve()),
            'python_header_sha256': _sha256(self.include / 'Python.h'),
            'python_library': str(self.library.resolve()),
            'python_library_sha256': _sha256(self.library),
            'compile_args': ['-DPYO_ANDROID_CYTHON=1'],
            'link_args': ['-Wl,--gc-sections'],
        }), encoding='utf-8')
        return self

class TestAndroidCythonManifests(unittest.TestCase):
    def test_cp39_and_cp313_manifests_validate_without_external_invocation(self):
        for abi in ('cp39', 'cp313'):
            with self.subTest(abi=abi), tempfile.TemporaryDirectory() as directory:
                fixture = _ManifestFixture(directory, abi).write()
                with patch(
                    'pyobfuscator.packaging.android_cython.subprocess.run',
                    side_effect=AssertionError('external process was invoked'),
                ):
                    toolchains = validate_android_cython_toolchains(
                        fixture.cython_manifest,
                        fixture.sdk_manifest,
                        python_abi=abi,
                    )
                self.assertEqual(toolchains.python_abi, abi)
                self.assertEqual(len(toolchains.fingerprint), 64)
                self.assertEqual(toolchains.sdk.sysroot_sha256, android_sdk_tree_sha256(
                    fixture.sysroot,
                ))

    def test_requested_manifest_is_required_and_mismatches_hard_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(CythonManifestError):
                validate_cython_toolchain(root / 'missing-cython.json')
            fixture = _ManifestFixture(root, 'cp39').write()
            with self.assertRaises(AndroidPythonAbiSdkError):
                validate_android_python_abi_sdk(
                    fixture.sdk_manifest, expected_abi='cp313',
                )
            payload = json.loads(fixture.sdk_manifest.read_text(encoding='utf-8'))
            payload['python_header_sha256'] = '0' * 64
            fixture.sdk_manifest.write_text(json.dumps(payload), encoding='utf-8')
            with self.assertRaises(AndroidPythonAbiSdkError):
                validate_android_python_abi_sdk(fixture.sdk_manifest)

            cython_payload = json.loads(
                fixture.cython_manifest.read_text(encoding='utf-8'),
            )
            cython_payload['cython_args'] = ['--output-file=untrusted.c']
            fixture.cython_manifest.write_text(
                json.dumps(cython_payload), encoding='utf-8',
            )
            with self.assertRaises(CythonManifestError):
                validate_cython_toolchain(fixture.cython_manifest)

    def test_version_probes_are_opt_in_and_must_match(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = _ManifestFixture(directory).write()
            calls = []

            def runner(argv, **kwargs):
                calls.append(tuple(argv))
                output = (
                    b'Cython version 3.1.0\n'
                    if '--version' in argv and argv[0] == str(fixture.cython.resolve())
                    else b'Android clang 19.0.0\n'
                )
                return SimpleNamespace(returncode=0, stdout=output, stderr=b'')

            toolchains = validate_android_cython_toolchains(
                fixture.cython_manifest,
                fixture.sdk_manifest,
                python_abi='cp313',
                probe_versions=True,
                runner=runner,
            )
            self.assertEqual(len(calls), 2)
            self.assertIn('Cython version', toolchains.cython.actual_version)
            self.assertIn('Android clang', toolchains.sdk.actual_clang_version)

    def test_backend_and_schema_are_explicit_and_never_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = _ManifestFixture(directory).write()
            payload = json.loads(
                fixture.cython_manifest.read_text(encoding='utf-8'),
            )
            payload.pop('backend')
            fixture.cython_manifest.write_text(
                json.dumps(payload), encoding='utf-8',
            )
            with self.assertRaises(CythonManifestError):
                validate_cython_toolchain(fixture.cython_manifest)

            payload['backend'] = 'other'
            fixture.cython_manifest.write_text(
                json.dumps(payload), encoding='utf-8',
            )
            with self.assertRaises(CythonManifestError):
                validate_android_cython_backend(
                    fixture.cython_manifest, backend=ANDROID_CYTHON_BACKEND,
                )

            payload['backend'] = ANDROID_CYTHON_BACKEND
            payload['schema'] = 'wrong-schema'
            fixture.cython_manifest.write_text(
                json.dumps(payload), encoding='utf-8',
            )
            with self.assertRaises(CythonManifestError):
                validate_cython_toolchain(fixture.cython_manifest)

            with self.assertRaises(AndroidCythonBackendError):
                validate_android_cython_backend(
                    fixture.cython_manifest, backend='fallback',
                )

class TestAndroidCythonCandidates(unittest.TestCase):
    SOURCE = '''
def typed_flag(left: bool, right: bool) -> bool:
    return left and not right

def python_bridge(value: int, scale: int) -> str:
    return str(value) * scale

async def deferred(value):
    return value

def contains_nested_generator(value):
    def values():
        yield value
    return tuple(values())
'''

    def test_candidate_classification_and_report_are_deterministic(self):
        first = classify_android_cython_candidates(
            self.SOURCE, module_name='sample.hybrid',
        )
        second = classify_android_cython_candidates(
            self.SOURCE, module_name='sample.hybrid',
        )
        self.assertEqual(first, second)
        self.assertEqual(first.to_json(), second.to_json())
        self.assertEqual(tuple(item.classification for item in first.candidates), (
            CYTHON_CANDIDATE_SIMPLE_TYPED,
            CYTHON_CANDIDATE_BRIDGE,
            CYTHON_CANDIDATE_UNSUPPORTED,
            CYTHON_CANDIDATE_UNSUPPORTED,
        ))
        self.assertEqual(len(first.report_sha256), 64)
        self.assertEqual(first.typed[0].argument_types, ('bool', 'bool'))

    def test_generated_source_contains_typed_and_generic_bridge_candidates(self):
        generated = generate_android_cython_source(
            self.SOURCE,
            module_name='sample.hybrid',
            python_abi='cp313',
            extension_module_name='_hybrid_fixture',
        )
        repeated = generate_android_cython_source(
            self.SOURCE,
            module_name='sample.hybrid',
            python_abi='cp313',
            extension_module_name='_hybrid_fixture',
        )
        self.assertEqual(generated, repeated)
        self.assertEqual(generated.init_symbol, 'PyInit__hybrid_fixture')
        self.assertEqual(len(generated.emitted_candidates), 2)
        self.assertIn('cdef bint _pyo_cy_business_', generated.source)
        self.assertIn('cdef object _pyo_cy_business_', generated.source)
        self.assertIn('def _pyo_cy_bridge_', generated.source)
        self.assertIn('pyo_cython_execute_bound', generated.source)
        self.assertIn('.note.pyobf.aot', generated.source)
        self.assertNotIn('def deferred', generated.source)
        self.assertEqual(len(generated.functions), 2)
        self.assertTrue(all(len(item.function_id) == 16 for item in generated.functions))
        self.assertEqual(generated.source_sha256, hashlib.sha256(
            generated.source.encode('utf-8'),
        ).hexdigest())

    def test_selection_is_order_independent_and_reports_exclusions(self):
        report = classify_android_cython_candidates(
            self.SOURCE, module_name='sample.hybrid',
        )
        first = select_android_cython_candidates(
            report.candidates,
            profile='adaptive',
            maximum_candidates=1,
            maximum_cost=10_000,
        )
        second = select_android_cython_candidates(
            tuple(reversed(report.candidates)),
            profile='adaptive',
            maximum_candidates=1,
            maximum_cost=10_000,
        )
        self.assertEqual(first, second)
        self.assertEqual(len(first.selected), 1)
        self.assertTrue(all(not item.selected for item in first.excluded[1:]))
        self.assertEqual(
            {item.reason for item in first.excluded},
            {
                'candidate-limit',
                'async functions require an asynchronous runtime bridge',
                'function requires a dynamic or unsupported Python call edge',
            },
        )
        self.assertEqual(len(first.selection_digest), 64)
        self.assertEqual(json.loads(json.dumps(first.to_report_dict()))['selected_count'], 1)
        self.assertEqual(first.to_dict(), first.to_report_dict())
        self.assertEqual(json.loads(first.to_json()), first.to_dict())
        self.assertEqual(
            first.report_sha256,
            hashlib.sha256(first.to_json().encode('ascii')).hexdigest(),
        )

    def test_selection_rejects_invalid_external_candidate_classification(self):
        report = classify_android_cython_candidates(
            self.SOURCE, module_name='sample.hybrid',
        )
        invalid = replace(report.candidates[0], classification='invalid')
        with self.assertRaises(AndroidCythonCandidateError):
            select_android_cython_candidates(
                (invalid,), profile='maximum',
            )

    def test_adaptive_selection_prefers_typed_candidates_before_generic_bridges(self):
        report = classify_android_cython_candidates(
            self.SOURCE, module_name='sample.hybrid',
        )
        typed = report.typed[0]
        selection = select_android_cython_candidates(
            tuple(reversed(report.candidates)),
            profile='adaptive',
            maximum_candidates=2,
            maximum_cost=typed.estimated_cost,
        )

        self.assertEqual(
            tuple(item.candidate.function for item in selection.selected),
            ('typed_flag',),
        )
        self.assertEqual(selection.selected_cost, typed.estimated_cost)
        decisions = {
            item.candidate.function: item for item in selection.candidates
        }
        self.assertEqual(decisions['typed_flag'].reason, 'adaptive-budget')
        self.assertEqual(decisions['python_bridge'].reason, 'cost-limit')
        self.assertEqual(
            decisions['contains_nested_generator'].reason,
            'function requires a dynamic or unsupported Python call edge',
        )
        self.assertEqual(
            decisions['deferred'].reason,
            'async functions require an asynchronous runtime bridge',
        )
        self.assertFalse(decisions['deferred'].selected)

    def test_metadata_payload_is_canonical_and_generation_binds_selection(self):
        report = classify_android_cython_candidates(
            self.SOURCE, module_name='sample.hybrid',
        )
        selection = select_android_cython_candidates(
            report.candidates, profile='adaptive', maximum_candidates=1,
            maximum_cost=10_000,
        )
        generated = generate_android_cython_source(
            self.SOURCE,
            module_name='sample.hybrid',
            python_abi='cp313',
            selection=selection,
            profile='adaptive',
            maximum_candidates=1,
            maximum_cost=10_000,
            extension_module_name='_hybrid_fixture',
        )
        payload = build_android_cython_metadata_payload(
            report,
            selection,
            python_abi='cp313',
            extension_module='_hybrid_fixture',
            functions=generated.functions,
        )
        self.assertEqual(payload, generated.metadata_payload)
        self.assertEqual(
            hashlib.sha256(payload).hexdigest(), generated.report.metadata_sha256,
        )
        self.assertEqual(generated.report.to_json(), generated.report.to_json())
        self.assertEqual(json.loads(generated.report.to_json())['schema_version'], 1)
        self.assertEqual(len(generated.emitted_candidates), 1)
        self.assertNotIn('def deferred', generated.source)
        self.assertNotIn('contains_nested_generator', generated.source)

    def test_metadata_payload_records_exact_selected_hybrid_candidates(self):
        report = classify_android_cython_candidates(
            self.SOURCE, module_name='sample.hybrid',
        )
        selection = select_android_cython_candidates(
            report.candidates,
            profile='maximum',
        )
        generated = generate_android_cython_source(
            self.SOURCE,
            module_name='sample.hybrid',
            python_abi='cp313',
            selection=selection,
            profile='maximum',
            extension_module_name='_hybrid_fixture',
        )
        payload = build_android_cython_metadata_payload(
            report,
            selection,
            python_abi='cp313',
            extension_module='_hybrid_fixture',
            functions=generated.functions,
        )
        metadata = json.loads(payload.decode('ascii'))
        selected_candidates = sorted(
            (item for item in report.candidates if item.eligible),
            key=lambda item: item.candidate_id,
        )

        self.assertEqual(metadata, {
            'android_api': ANDROID_CYTHON_API,
            'backend': ANDROID_CYTHON_BACKEND,
            'candidate_report_sha256': report.report_sha256,
            'extension_module': '_hybrid_fixture',
            'profile': 'maximum',
            'python_abi': 'cp313',
            'schema_version': 1,
            'selected_candidates': [dict(
                item.to_report_dict(),
                function_id=next(
                    function.function_id.hex()
                    for function in generated.functions
                    if function.candidate_id == item.candidate_id
                ),
            ) for item in selected_candidates],
            'selection_digest': selection.selection_digest,
            'source_sha256': report.source_sha256,
            'target': selection.target,
        })
        self.assertEqual(
            payload,
            json.dumps(
                metadata, sort_keys=True, separators=(',', ':'),
                ensure_ascii=True,
            ).encode('ascii'),
        )
        self.assertNotIn('deferred', json.dumps(metadata, sort_keys=True))
        self.assertEqual(
            tuple(item['classification'] for item in metadata['selected_candidates']),
            (CYTHON_CANDIDATE_BRIDGE, CYTHON_CANDIDATE_SIMPLE_TYPED),
        )

    def test_maximum_emits_all_eligible_and_never_unsupported(self):
        generated = generate_android_cython_source(
            self.SOURCE,
            module_name='sample.hybrid',
            python_abi='cp313',
            profile='maximum',
            maximum_candidates=0,
            maximum_cost=0,
            extension_module_name='_hybrid_fixture',
        )
        self.assertEqual(len(generated.emitted_candidates), 2)
        self.assertTrue(all(item.eligible for item in generated.emitted_candidates))

class TestAndroidCythonCommands(unittest.TestCase):
    SOURCE = '''
def add(left: int, right: int) -> int:
    return left + right
'''

    def test_command_composition_is_stable_and_external_invocation_is_optional(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = _ManifestFixture(directory).write()
            toolchains = validate_android_cython_toolchains(
                fixture.cython_manifest,
                fixture.sdk_manifest,
                python_abi='cp313',
            )
            generated = generate_android_cython_source(
                self.SOURCE,
                module_name='sample.commands',
                python_abi='cp313',
                extension_module_name='_command_fixture',
            )
            root = Path(directory)
            pyx = root / '_command_fixture.pyx'
            c_file = root / '_command_fixture.c'
            obj = root / '_command_fixture.o'
            shared = root / '_command_fixture.so'
            pyx.write_text(generated.source, encoding='utf-8')

            with patch(
                'pyobfuscator.packaging.android_cython.subprocess.run',
                side_effect=AssertionError('external process was invoked'),
            ):
                commands = compose_android_cython_commands(
                    generated, toolchains, pyx, c_file, obj, shared,
                )
            self.assertEqual(tuple(item.stage for item in commands.commands), (
                'cythonize', 'compile', 'link',
            ))
            self.assertEqual(commands.cythonize.argv[-3:], (
                '--output-file', c_file.name, pyx.name,
            ))
            self.assertEqual(commands.cythonize.cwd, pyx.parent.resolve())
            self.assertEqual(commands.cythonize.input_paths, (pyx.resolve(),))
            self.assertIn('-target', commands.compile.argv)
            self.assertIn(ANDROID_CYTHON_CLANG_TARGET, commands.compile.argv)
            self.assertEqual(commands.compile.argv[-4:], (
                '-c', c_file.name, '-o', obj.name,
            ))
            self.assertEqual(commands.compile.cwd, c_file.parent.resolve())
            self.assertEqual(commands.link.argv[-2:], ('-o', shared.name))
            self.assertEqual(commands.link.cwd, obj.parent.resolve())
            build_map = c_file.parent.resolve()
            self.assertIn(
                '-ffile-prefix-map={}={}'.format(build_map, '.'),
                commands.compile.argv,
            )
            self.assertIn(
                '-fdebug-prefix-map={}={}'.format(build_map, '.'),
                commands.compile.argv,
            )
            self.assertIn('-Wl,-z,relro', commands.link.argv)
            self.assertIn('-Wl,-z,now', commands.link.argv)

    def test_execution_uses_injected_runner_and_detects_input_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = _ManifestFixture(directory).write()
            toolchains = validate_android_cython_toolchains(
                fixture.cython_manifest,
                fixture.sdk_manifest,
                python_abi='cp313',
            )
            generated = generate_android_cython_source(
                self.SOURCE,
                module_name='sample.execute',
                python_abi='cp313',
                extension_module_name='_execute_fixture',
            )
            root = Path(directory)
            pyx = root / '_execute_fixture.pyx'
            c_file = root / '_execute_fixture.c'
            pyx.write_text(generated.source, encoding='utf-8')
            command = compose_android_cython_commands(
                generated, toolchains, pyx, c_file,
                root / '_execute_fixture.o', root / '_execute_fixture.so',
            ).cythonize

            def runner(argv, **kwargs):
                Path(kwargs['cwd']).joinpath(argv[-2]).write_bytes(b'generated-c')
                return SimpleNamespace(returncode=0, stdout=b'ok', stderr=b'')

            result = execute_android_cython_command(command, runner=runner)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.output_sha256, hashlib.sha256(b'generated-c').hexdigest())

            second_output = root / 'second.c'
            pyx.write_text(generated.source + '# changed\n', encoding='utf-8')
            changed = type(command)(
                stage=command.stage,
                argv=command.argv[:-2] + (str(second_output.resolve()), command.argv[-1]),
                input_paths=command.input_paths,
                input_sha256s=command.input_sha256s,
                output_path=second_output.resolve(),
                cwd=command.cwd,
                toolchain_fingerprint=command.toolchain_fingerprint,
            )
            with self.assertRaises(AndroidCythonCommandError):
                execute_android_cython_command(changed, runner=runner)

@unittest.skipUnless(
    _host_cython_transaction_available(),
    'host Cython 3.1.8, MSVC, or active CPython development files are unavailable',
)
class TestAndroidCythonHostTransaction(unittest.TestCase):
    """Execute the generated fixed-ABI transaction on the host CPython ABI."""

    SOURCE = '''
def invert(value: bool) -> bool:
    return not value

def render(value: int) -> str:
    return str(value)

def explode(value: int) -> str:
    return str(1 // value)
'''

    def _invoke(self, execute, free, function_id, arguments):
        identifier = _host_cython_pointer(function_id)
        envelope = _host_cython_pointer(arguments)
        result = ctypes.POINTER(ctypes.c_ubyte)()
        result_size = ctypes.c_size_t()
        status = execute(
            identifier,
            envelope,
            len(arguments),
            ctypes.byref(result),
            ctypes.byref(result_size),
        )
        self.assertEqual(status, 0)
        self.assertTrue(result)
        try:
            return decode_result_envelope(
                ctypes.string_at(result, result_size.value),
            )
        finally:
            free(result, result_size.value)

    def test_generated_transaction_open_execute_free_close(self):
        generated = generate_android_cython_source(
            self.SOURCE,
            module_name='host.transaction',
            python_abi='cp313',
            extension_module_name='_pyo_host_transaction',
            profile='maximum',
            variant_word=0x13572468,
        )
        function_ids = {
            item.candidate.function: item.function_id
            for item in generated.functions
        }
        self.assertEqual(set(function_ids), {'invert', 'render', 'explode'})

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shared = _compile_host_cython_transaction(root, generated)
            _run_host_cython_transaction(root, generated, shared, function_ids)

class TestAndroidCythonElf(unittest.TestCase):
    def test_elf_adapter_checks_init_export_note_and_python_library(self):
        source = generate_android_cython_source(
            'def add(left: int, right: int) -> int:\n    return left + right\n',
            module_name='sample.elf',
            python_abi='cp313',
            extension_module_name='_elf_fixture',
        )
        with tempfile.TemporaryDirectory() as directory:
            fixture = _ManifestFixture(directory).write()
            sdk = validate_android_python_abi_sdk(fixture.sdk_manifest)
            elf = Path(directory) / '_elf_fixture.so'
            _build_android_elf(elf, source, python_library=fixture.library.name)
            inspection = inspect_android_cython_elf(
                elf, source, sdk=sdk, require_python_library=True,
            )
            self.assertEqual(inspection.init_symbol, 'PyInit__elf_fixture')
            self.assertEqual(
                inspection.inspection.exports,
                tuple(sorted((source.init_symbol,) + ANDROID_CYTHON_TRANSACTION_EXPORTS)),
            )
            self.assertEqual(inspection.manifest_digest, source.manifest_digest)

            extra = Path(directory) / 'extra.so'
            _build_android_elf(extra, source, extra_export='private_symbol')
            with self.assertRaises(AndroidCythonElfError):
                inspect_android_cython_elf(extra, source)

            literal = Path(directory) / 'literal.so'
            _build_android_elf(literal, source)
            literal.write_bytes(literal.read_bytes() + b'cython-sensitive-fixture')
            with self.assertRaisesRegex(
                AndroidCythonElfError,
                'plaintext policy rejected a prohibited value',
            ):
                inspect_android_cython_elf(
                    literal,
                    source,
                    forbidden_plaintexts=(b'cython-sensitive-fixture',),
                )

            path = Path(directory) / 'path.so'
            _build_android_elf(path, source)
            path.write_bytes(path.read_bytes() + b'C:\\build\\generated_cython.c')
            with self.assertRaisesRegex(
                AndroidCythonElfError,
                'plaintext policy rejected a Windows absolute path',
            ):
                inspect_android_cython_elf(path, source)

if __name__ == '__main__':
    unittest.main()
