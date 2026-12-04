import ast
from pathlib import Path
import unittest
from unittest.mock import patch

from pyobfuscator.packaging import _native_project_loader
import pyobfuscator.packaging.project as project_module
from pyobfuscator.packaging.native_sector import resolve_native_target
from pyobfuscator.packaging.project import (
    NATIVE_FUNCTION_BACKEND_AOT,
    NATIVE_FUNCTION_BACKEND_CYTHON,
    _hybrid_cache_key,
)

ROOT = Path(__file__).resolve().parents[1]

def _runtime_source(
    *,
    aot_manifest_digest=None,
    cython_manifest_digest=None,
    cython_init_symbol=None,
    native_route_bindings=None,
):
    original = project_module._randomize_runtime_source
    project_module._randomize_runtime_source = lambda source, seed, domain: source
    try:
        return _native_project_loader(
            target=resolve_native_target('android-arm64-api24'),
            profile='maximum',
            variant_word=0x12345678,
            entry_name='runtime_order',
            entry_flags=2,
            project_token=b'T' * 32,
            required_handoff_slot='_runtime_token',
            bind_seal=False,
            seed=73,
            domain=0x50424F5A00000001,
            aot_manifest_digest=aot_manifest_digest,
            cython_manifest_digest=cython_manifest_digest,
            cython_init_symbol=cython_init_symbol,
            native_route_bindings=native_route_bindings,
            native_analysis_guard='strict' if native_route_bindings else None,
        )
    finally:
        project_module._randomize_runtime_source = original

class TestAndroidRuntimeLoadOrder(unittest.TestCase):
    def test_android_python_loads_only_stage0_and_gate_opens_payloads(self):
        source = _runtime_source()
        ast.parse(source)

        stage0_load = source.index(
            '_pz_gate = _pz_ctypes.CDLL(_pz_stage0_path)',
        )
        gate_open = source.index(
            'pyo_android_gate_open_v5_prefix',
        )

        self.assertLess(stage0_load, gate_open)
        self.assertEqual(source.count('_pz_ctypes.CDLL('), 1)
        self.assertNotIn('_pz_reader_module = _pz_ctypes.CDLL', source)
        self.assertNotIn('_pz_aot_module = _pz_ctypes.CDLL', source)
        self.assertNotIn('_pz_cython_module = _pz_ctypes.CDLL', source)
        self.assertNotIn('pyo_android_sector_', source)
        self.assertIn('pyo_android_gate_read', source)
        self.assertIn('pyo_android_gate_execute_bound', source)
        self.assertIn('_pz_v5_prefix_offset', source)
        self.assertIn(
            '_pz_gate_abi not in (0x00010007, 0x00010008, 0x00010009) if _pz_v5_prefix_offset is not None',
            source,
        )
        self.assertNotIn('_pz_v5_stage', source)
        self.assertNotIn('pyo_android_stage0_unlock_v5_prefix_section_file', source)
        self.assertNotIn('_pz_validate_staged_payload', source)

    def test_v5_does_not_expose_staged_payload_material_to_python(self):
        source = _runtime_source()
        gate_open = source.index('pyo_android_gate_open_v5_prefix')
        v5_branch = source[source.index('elif _pz_is_prefix_v5:'):]

        self.assertIn('_pz_os.fsencode(_pz_source_path)', v5_branch)
        self.assertIn('_pz_os.fsencode(_pz_cache)', v5_branch)
        self.assertLess(source.index('_pz_gate = _pz_ctypes.CDLL(_pz_stage0_path)'), gate_open)

        # V2-V4 compatibility retains these legacy variables elsewhere in
        # the loader.  The V5 contract is instead that its old Python-owned
        # staging/unlock flow is absent, as asserted by the caller test.

    def test_android_elf_validation_uses_target_branch_not_numeric_target_id(self):
        source = _runtime_source()

        self.assertIn("if _pz_target_branch != 'android':", source)
        self.assertNotIn("_pz_target != 'android-arm64-api24'", source)

    def test_android_elf_validation_uses_kind_specific_metadata_magic(self):
        source = _runtime_source()

        self.assertIn("if _pz_kind == 'aot':", source)
        self.assertIn("_pz_note_magic = b'PYOAOT1\\0'", source)
        self.assertIn("elif _pz_kind == 'cython':", source)
        self.assertIn("_pz_note_magic = b'PYOCY1\\0'", source)
        self.assertNotIn("not _pz_note.startswith(b'PYOAOT1\\0')", source)

    def test_kind_three_routes_use_gate_aot_only_with_bound_function_id(self):
        route = b'opaque-route'
        function_id = b'F' * 16
        source = _runtime_source(
            aot_manifest_digest=b'M' * 32,
            native_route_bindings={
                route: (NATIVE_FUNCTION_BACKEND_AOT, function_id),
            },
        )

        self.assertIn(
            "_pz_native_functions = {b'opaque-route': (3, b'FFFFFFFFFFFFFFFF')}",
            source,
        )
        self.assertIn('pyo_android_gate_execute_aot_bound', source)
        self.assertIn('bytes((_pz_payload_kind,)) +', source)
        self.assertIn(
            'for _pz_version in ((2,) if _pz_payload_kind in (3, 4) else (2, 1))',
            source,
        )

        android_execute = source.index('        def execute(self, _pz_route, _pz_arguments):')
        android_bound = source.index('        def execute_bound(', android_execute)
        plain_execute = source[android_execute:android_bound]
        self.assertNotIn('_pz_payload_kind', plain_execute)
        self.assertNotIn('_pz_function_id', plain_execute)

        kind_three = source.index('if _pz_payload_kind == 3:')
        kind_four = source.index('elif _pz_payload_kind == 4:', kind_three)
        kind_two = source.index(
            'else:\n                        _pz_rc = _pz_gate.pyo_android_gate_execute_bound(',
            kind_four,
        )
        self.assertIn('pyo_android_gate_execute_aot_bound', source[kind_three:kind_four])
        self.assertNotIn('pyo_android_gate_execute_bound', source[kind_three:kind_four])
        self.assertNotIn('pyo_android_gate_execute_cython_bound', source[kind_three:kind_four])

    def test_kind_four_routes_use_pydll_cython_only_with_bound_function_id(self):
        route = b'opaque-cython-route'
        function_id = b'C' * 16
        source = _runtime_source(
            cython_manifest_digest=b'M' * 32,
            cython_init_symbol='PyInit__opaque_cython',
            native_route_bindings={
                route: (NATIVE_FUNCTION_BACKEND_CYTHON, function_id),
            },
        )

        self.assertIn(
            "_pz_native_functions = {b'opaque-cython-route': (4, b'CCCCCCCCCCCCCCCC')}",
            source,
        )
        self.assertIn('_pz_gate_py = _pz_ctypes.PyDLL(_pz_stage0_path)', source)
        self.assertIn('pyo_android_gate_execute_cython_bound', source)

        kind_three = source.index('if _pz_payload_kind == 3:')
        kind_four = source.index('elif _pz_payload_kind == 4:', kind_three)
        kind_two = source.index(
            'else:\n                        _pz_rc = _pz_gate.pyo_android_gate_execute_bound(',
            kind_four,
        )
        kind_four_source = source[kind_four:kind_two]
        self.assertIn('_pz_gate_py.pyo_android_gate_execute_cython_bound', kind_four_source)
        self.assertNotIn('pyo_android_gate_execute_aot_bound', kind_four_source)
        self.assertNotIn('pyo_android_gate_execute_bound', kind_four_source)

    def test_native_route_mapping_requires_backend_metadata_and_16_byte_function_id(self):
        with self.assertRaisesRegex(ValueError, '16-byte'):
            _runtime_source(
                aot_manifest_digest=b'M' * 32,
                native_route_bindings={
                    b'route': (NATIVE_FUNCTION_BACKEND_AOT, b'short'),
                },
            )
        with self.assertRaisesRegex(ValueError, 'manifest'):
            _runtime_source(native_route_bindings={
                b'route': (NATIVE_FUNCTION_BACKEND_AOT, b'F' * 16),
            })
        with self.assertRaisesRegex(ValueError, 'manifest'):
            _runtime_source(
                cython_init_symbol='PyInit__opaque_cython',
                native_route_bindings={
                    b'route': (NATIVE_FUNCTION_BACKEND_CYTHON, b'C' * 16),
                },
            )
        with self.assertRaisesRegex(ValueError, 'PyInit'):
            _runtime_source(
                cython_manifest_digest=b'M' * 32,
                cython_init_symbol='not-an-init-symbol',
                native_route_bindings={
                    b'route': (NATIVE_FUNCTION_BACKEND_CYTHON, b'C' * 16),
                },
            )

    def test_audit_loader_reports_aot_status_without_weakening_strict_path(self):
        route = b'opaque-route'
        function_id = b'F' * 16
        original = project_module._randomize_runtime_source
        project_module._randomize_runtime_source = lambda source, seed, domain: source
        try:
            audit = _native_project_loader(
                target=resolve_native_target('android-arm64-api24'),
                profile='maximum', variant_word=0x12345678,
                entry_name='runtime_order', entry_flags=2, project_token=b'T' * 32,
                required_handoff_slot='_runtime_token', bind_seal=False,
                seed=73, domain=0x50424F5A00000001,
                aot_manifest_digest=b'M' * 32,
                native_route_bindings={
                    route: (NATIVE_FUNCTION_BACKEND_AOT, function_id),
                },
                native_analysis_guard='audit',
            )
            strict = _runtime_source(
                aot_manifest_digest=b'M' * 32,
                native_route_bindings={
                    route: (NATIVE_FUNCTION_BACKEND_AOT, function_id),
                },
            )
        finally:
            project_module._randomize_runtime_source = original

        marker = "raise RuntimeError('native AOT audit status {}'.format(int(_pz_rc)))"
        lease_marker = "'native AOT audit lease status {}'.format(int(_pz_lease_rc))"
        self.assertIn(marker, audit)
        self.assertIn(lease_marker, audit)
        self.assertIn('_pz_payload_kind == 3 and _pz_aot_guard_mode == 0', audit)
        self.assertIn(marker, strict)
        self.assertIn(lease_marker, strict)
        self.assertIn('_pz_payload_kind == 3 and _pz_aot_guard_mode == 0', strict)

        bound_start = audit.index('        def execute_bound(')
        bound_end = audit.index('\ndef _pz_parse_children', bound_start)
        bound_source = audit[bound_start:bound_end]
        self.assertIn(lease_marker, bound_source)
        self.assertIn(marker, bound_source)

    def test_hybrid_cache_key_includes_native_aot_runtime_inputs(self):
        arguments = dict(
            source='def protected():\n    return 1\n', records=(), seed=73,
            profile='maximum', variant_id='runtime-cache',
            omvll_toolchain=Path('omvll.json'), android_python_abi='cp313',
            android_python_sdk=Path('android-python.json'),
            cython_toolchain=Path('cython.json'), native_cython_report=None,
            variant_word=0x12345678,
        )
        with patch.object(
            project_module, 'android_aot_runtime_input_fingerprint',
            return_value='1' * 64,
        ):
            first = _hybrid_cache_key(**arguments)
        with patch.object(
            project_module, 'android_aot_runtime_input_fingerprint',
            return_value='2' * 64,
        ):
            second = _hybrid_cache_key(**arguments)

        self.assertNotEqual(first, second)

if __name__ == '__main__':
    unittest.main()
