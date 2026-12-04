#!/usr/bin/env python3

import struct
import unittest
from pathlib import Path

from pyobfuscator.packaging.native_function_ir import NativeFunctionRecord
from pyobfuscator.packaging.project import (
    NATIVE_FUNCTION_BACKEND_AOT,
    NATIVE_FUNCTION_BACKEND_CYTHON,
    NATIVE_FUNCTION_BACKEND_IR,
    _native_backend_binding,
    _native_bound_function_payload,
    _native_function_payload,
    _bind_android_python_boundary,
)

MODULE_TICKET = b'M' * 32
FUNCTION_ID = bytes(range(16))
MODULE_BINDING = b'authenticated-module-binding'
ROUTE = b'opaque-route-01'
PROGRAM = b'PYOFIR2\0' + b'program-body'

def _record(*, ir=PROGRAM, ir_version=2, route=ROUTE, binding=MODULE_BINDING):
    return NativeFunctionRecord(
        module='fixture',
        function='sample',
        line=7,
        route_name=route,
        ir=ir,
        argument_types=(),
        return_type=0,
        ir_version=ir_version,
        module_binding=binding,
    )

class TestNativeFunctionPayload(unittest.TestCase):
    def test_bound_acquire_treats_zero_decrypt_status_as_success(self):
        sector_core = (
            Path(__file__).resolve().parents[1] / 'native' / 'sector_core.c'
        ).read_text(encoding='utf-8')
        self.assertIn(
            'decrypt_record(reader, record, &lease->packed_plain) != 0',
            sector_core,
        )
        self.assertIn(
            'decode_record_plain(\n'
            '            reader, record, lease->packed_plain,\n'
            '            &lease->decoded_plain, &lease->decoded_plain_size)',
            sector_core,
        )
        self.assertNotIn(
            '!decrypt_record(reader, record, &lease->packed_plain)',
            sector_core,
        )

    def test_v1_is_kept_as_raw_program(self):
        program = b'PYOFIR1\0legacy-program'
        self.assertEqual(
            _native_function_payload(
                _record(ir=program, ir_version=1), MODULE_TICKET,
            ),
            program,
        )

    def test_v2_without_function_id_uses_nc5_with_ir_backend(self):
        payload = _native_function_payload(_record(), MODULE_TICKET)
        self.assertEqual(payload[:8], b'PYOFNC5\0')
        self.assertEqual(payload[8], NATIVE_FUNCTION_BACKEND_IR)
        self.assertEqual(payload[9:41], MODULE_TICKET)
        self.assertEqual(len(payload[41:57]), 16)
        self.assertEqual(len(payload[57:89]), 32)
        binding_size, route_size = struct.unpack('>HH', payload[89:93])
        self.assertEqual(binding_size, len(MODULE_BINDING))
        self.assertEqual(route_size, len(ROUTE))
        cursor = 93
        self.assertEqual(payload[cursor:cursor + binding_size], MODULE_BINDING)
        cursor += binding_size
        self.assertEqual(payload[cursor:cursor + route_size], ROUTE)
        cursor += route_size
        self.assertEqual(payload[cursor:], PROGRAM)

    def test_v2_with_function_id_uses_nc5_and_preserves_offsets(self):
        payload = _native_function_payload(
            _record(), MODULE_TICKET, FUNCTION_ID,
        )
        self.assertEqual(payload[:8], b'PYOFNC5\0')
        self.assertEqual(payload[8], NATIVE_FUNCTION_BACKEND_AOT)
        self.assertEqual(payload[9:41], MODULE_TICKET)
        self.assertEqual(payload[41:57], FUNCTION_ID)
        self.assertEqual(len(payload[57:89]), 32)
        binding_size, route_size = struct.unpack('>HH', payload[89:93])
        self.assertEqual(binding_size, len(MODULE_BINDING))
        self.assertEqual(route_size, len(ROUTE))
        cursor = 93
        self.assertEqual(payload[cursor:cursor + binding_size], MODULE_BINDING)
        cursor += binding_size
        self.assertEqual(payload[cursor:cursor + route_size], ROUTE)
        cursor += route_size
        self.assertEqual(payload[cursor:], PROGRAM)

    def test_function_id_is_required_to_be_exactly_sixteen_bytes(self):
        for bad in (b'', b'1' * 15, b'1' * 17, bytearray(16), memoryview(b'1' * 16)):
            with self.subTest(bad_type=type(bad).__name__, length=len(bad)):
                with self.assertRaisesRegex(RuntimeError, 'backend binding inputs'):
                    _native_function_payload(_record(), MODULE_TICKET, bad)

    def test_nc5_rejects_invalid_record_and_ticket_inputs(self):
        with self.assertRaisesRegex(RuntimeError, 'backend binding inputs'):
            _native_function_payload(
                _record(binding=b'B' * 65536), MODULE_TICKET, FUNCTION_ID,
            )
        with self.assertRaisesRegex(RuntimeError, 'requires PYOFIR2'):
            _native_function_payload(
                _record(ir=b'not-ir'), MODULE_TICKET, FUNCTION_ID,
            )
        with self.assertRaisesRegex(RuntimeError, 'backend binding inputs'):
            _native_function_payload(_record(), b'T' * 31, FUNCTION_ID)

    def test_cython_backend_substitution_breaks_the_authenticated_binding(self):
        manifest_digest = b'A' * 32
        image_digest = b'B' * 32
        payload = _native_bound_function_payload(
            backend=NATIVE_FUNCTION_BACKEND_CYTHON,
            module_ticket=MODULE_TICKET,
            function_id=FUNCTION_ID,
            module_binding=MODULE_BINDING,
            route_name=ROUTE,
            manifest_digest=manifest_digest,
            image_digest=image_digest,
        )
        self.assertEqual(
            payload[57:89],
            _native_backend_binding(
                NATIVE_FUNCTION_BACKEND_CYTHON,
                FUNCTION_ID,
                MODULE_TICKET,
                MODULE_BINDING,
                ROUTE,
                manifest_digest,
                image_digest,
            ),
        )
        substituted = bytearray(payload)
        substituted[8] = NATIVE_FUNCTION_BACKEND_AOT
        self.assertNotEqual(
            bytes(substituted[57:89]),
            _native_backend_binding(
                NATIVE_FUNCTION_BACKEND_AOT,
                FUNCTION_ID,
                MODULE_TICKET,
                MODULE_BINDING,
                ROUTE,
                manifest_digest,
                image_digest,
            ),
        )

    def test_cython_backend_rejects_replayable_ir_program(self):
        with self.assertRaisesRegex(
            RuntimeError,
            'native Cython backend cannot carry replayable IR',
        ):
            _native_bound_function_payload(
                backend=NATIVE_FUNCTION_BACKEND_CYTHON,
                module_ticket=MODULE_TICKET,
                function_id=FUNCTION_ID,
                module_binding=MODULE_BINDING,
                route_name=ROUTE,
                manifest_digest=b'A' * 32,
                image_digest=b'B' * 32,
                program=PROGRAM,
            )

    def test_android_boundary_digest_is_authenticated_inside_module_binding(self):
        boundary = b'B' * 32
        payload = _native_bound_function_payload(
            backend=NATIVE_FUNCTION_BACKEND_AOT,
            module_ticket=MODULE_TICKET,
            function_id=FUNCTION_ID,
            module_binding=MODULE_BINDING,
            route_name=ROUTE,
            manifest_digest=b'A' * 32,
            image_digest=b'C' * 32,
            program=PROGRAM,
            python_boundary_digest=boundary,
        )
        binding_size, route_size = struct.unpack('>HH', payload[89:93])
        self.assertEqual(route_size, len(ROUTE))
        bound = payload[93:93 + binding_size]
        self.assertEqual(
            bound,
            _bind_android_python_boundary(MODULE_BINDING, boundary),
        )
        self.assertEqual(bound[-32:], boundary)

    def test_android_boundary_digest_changes_backend_binding(self):
        common = dict(
            backend=NATIVE_FUNCTION_BACKEND_AOT,
            module_ticket=MODULE_TICKET,
            function_id=FUNCTION_ID,
            module_binding=MODULE_BINDING,
            route_name=ROUTE,
            manifest_digest=b'A' * 32,
            image_digest=b'C' * 32,
            program=PROGRAM,
        )
        first = _native_bound_function_payload(
            **common, python_boundary_digest=b'B' * 32,
        )
        second = _native_bound_function_payload(
            **common, python_boundary_digest=b'D' * 32,
        )
        self.assertNotEqual(first[57:89], second[57:89])
        self.assertNotEqual(first, second)

if __name__ == '__main__':
    unittest.main()
