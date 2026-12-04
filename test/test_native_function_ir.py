#!/usr/bin/env python3

import ast
import struct
import unittest
from pathlib import Path

from pyobfuscator.packaging.android_aot import parse_native_ir_v2
from pyobfuscator.packaging.native_function_ir import (
    NATIVE_FUNCTION_IR_HEADER_SIZE,
    NATIVE_FUNCTION_IR_INSTRUCTION_SIZE,
    NATIVE_FUNCTION_IR_MAGIC,
    NATIVE_FUNCTION_IR_VERSION,
    NATIVE_FUNCTION_IR_V2_HEADER_SIZE,
    NATIVE_FUNCTION_IR_V2_MAGIC,
    NATIVE_FUNCTION_IR_V2_VERSION,
    OP_FAIL,
    OP_JUMP,
    OP_LOAD_ARG,
    OP_LOAD_LOCAL,
    OP_POP_JUMP_IF_FALSE,
    OP_RANGE_CHECK,
    OP_RANGE_INIT,
    OP_RANGE_STEP,
    OP_RETURN,
    OP_STORE_LOCAL,
    VALUE_BOOL,
    VALUE_BYTES,
    VALUE_INT64,
    VALUE_TEXT,
    NativeFunctionFacade,
    NativeFunctionUnsupported,
    _Instruction,
    _v2_stack_budget,
    analyze_native_functions,
    decode_result_envelope,
    encode_argument_envelope,
    encode_argument_envelope_v2,
    lower_native_functions,
    native_function_bridge_name,
    rewrite_native_function_facades,
)

class TestNativeFunctionIrLowering(unittest.TestCase):
    def test_analysis_preserves_source_and_selective_rewrite_uses_locations(self):
        source = '''\
def first(value: int) -> int:
    return value + 1

def second(value: int) -> int:
    return value + 2
'''
        analysis = analyze_native_functions(
            source,
            filename=Path('selective.py'),
            module_name='selective',
            seed=42,
        )
        self.assertEqual(
            tuple(item.function for item in analysis.records),
            ('first', 'second'),
        )
        selected = analysis.records[1]
        rewritten = rewrite_native_function_facades(
            source,
            filename=Path('selective.py'),
            module_name='selective',
            bridge_name=analysis.bridge_name,
            facades=(NativeFunctionFacade(
                module=selected.module,
                function=selected.function,
                line=selected.line,
                route_name=selected.route_name,
            ),),
        )
        tree = ast.parse(rewritten)
        functions = {
            item.name: item
            for item in tree.body
            if isinstance(item, ast.FunctionDef)
        }
        self.assertIsInstance(functions['first'].body[0].value, ast.BinOp)
        self.assertIsInstance(functions['second'].body[0].value, ast.Call)
        self.assertEqual(
            functions['second'].body[0].value.func.id,
            analysis.bridge_name,
        )

    @staticmethod
    def _v2_instructions(ir):
        fields = struct.unpack('>HHHHHHHHIIIIII', ir[8:48])
        argc = fields[1]
        local_count = fields[4]
        constant_size = fields[10]
        instruction_count = fields[9]
        offset = NATIVE_FUNCTION_IR_V2_HEADER_SIZE + argc + local_count + constant_size
        return [
            (item, ir[offset + item * NATIVE_FUNCTION_IR_INSTRUCTION_SIZE], struct.unpack(
                '>I', ir[offset + item * NATIVE_FUNCTION_IR_INSTRUCTION_SIZE + 4:
                offset + (item + 1) * NATIVE_FUNCTION_IR_INSTRUCTION_SIZE],
            )[0])
            for item in range(instruction_count)
        ]

    def test_strict_expression_function_is_replaced_by_opaque_facade(self):
        source = '''
def choose(value: int, threshold: int) -> int:
    return value * 3 + 1 if value >= threshold else value - 2
'''
        first = lower_native_functions(
            source,
            filename=Path('sample.py'),
            module_name='sample',
            seed=42,
            variant_id='release-42',
        )
        repeated = lower_native_functions(
            source,
            filename=Path('sample.py'),
            module_name='sample',
            seed=42,
            variant_id='release-42',
        )
        self.assertEqual(first, repeated)
        self.assertEqual(len(first.records), 1)
        self.assertEqual(first.fallbacks, ())
        record = first.records[0]
        self.assertEqual(record.argument_types, (VALUE_INT64, VALUE_INT64))
        self.assertEqual(record.return_type, VALUE_INT64)
        self.assertNotIn(b'choose', record.route_name)
        self.assertNotIn(b'threshold', record.route_name)
        self.assertEqual(record.ir_version, NATIVE_FUNCTION_IR_V2_VERSION)
        self.assertTrue(record.ir.startswith(NATIVE_FUNCTION_IR_V2_MAGIC))
        self.assertNotIn(b'value', record.ir)
        tree = ast.parse(first.source)
        function = tree.body[0]
        self.assertIsInstance(function, ast.FunctionDef)
        self.assertEqual(len(function.body), 1)
        self.assertIsInstance(function.body[0], ast.Return)
        call = function.body[0].value
        self.assertIsInstance(call, ast.Call)
        self.assertEqual(call.func.id, first.bridge_name)
        self.assertEqual(call.args[0].value, record.route_name)

    def test_ir_header_and_instruction_stream_are_bounded_and_deterministic(self):
        lowered = lower_native_functions(
            '''
def gate(text: str, expected: str, raw: bytes) -> bool:
    return text == expected and raw != b"blocked"
''',
            filename=Path('gate.py'),
            module_name='pkg.gate',
            seed=73,
        )
        ir = lowered.records[0].ir
        self.assertGreaterEqual(len(ir), NATIVE_FUNCTION_IR_V2_HEADER_SIZE)
        fields = struct.unpack('>HHHHHHHHIIIIII', ir[8:48])
        (
            version, argc, result_type, max_stack, local_count,
            capability_count, reserved0, reserved1, constant_count,
            instruction_count, constant_size, max_steps, max_value_bytes,
            flags,
        ) = fields
        self.assertEqual(version, NATIVE_FUNCTION_IR_V2_VERSION)
        self.assertEqual(argc, 3)
        self.assertEqual(result_type, VALUE_BOOL)
        self.assertGreater(max_stack, 0)
        self.assertGreater(constant_count, 0)
        self.assertGreater(instruction_count, 0)
        self.assertEqual(local_count, 0)
        self.assertEqual(capability_count, 0)
        self.assertEqual((reserved0, reserved1), (0, 0))
        self.assertEqual(max_steps, 0)
        self.assertEqual(max_value_bytes, 0)
        self.assertEqual(flags, 0)
        instruction_offset = (
            NATIVE_FUNCTION_IR_V2_HEADER_SIZE + argc + local_count + constant_size
        )
        self.assertEqual(
            len(ir) - instruction_offset,
            instruction_count * NATIVE_FUNCTION_IR_INSTRUCTION_SIZE,
        )
        self.assertEqual(ir[-8], OP_RETURN)

    def test_v2_wire_format_accepts_more_than_legacy_argument_and_local_counts(self):
        argument_names = [f'arg_{index}' for index in range(33)]
        argument_source = (
            f"def wide_arguments({', '.join(f'{name}: int' for name in argument_names)}) -> int:\n"
            f"    return {argument_names[-1]}\n"
        )
        argument_lowering = lower_native_functions(
            argument_source,
            filename=Path('wide_arguments.py'),
            module_name='wide_arguments',
            seed=31,
        )
        self.assertEqual(len(argument_lowering.records), 1)
        self.assertEqual(argument_lowering.fallbacks, ())
        self.assertEqual(
            len(parse_native_ir_v2(argument_lowering.records[0].ir).argument_types),
            33,
        )

        local_lines = ['def many_locals(seed: int) -> int:', '    local_0 = seed']
        local_lines.extend(
            f'    local_{index} = local_{index - 1}'
            for index in range(1, 257)
        )
        local_lines.append('    return local_256')
        local_lowering = lower_native_functions(
            '\n'.join(local_lines) + '\n',
            filename=Path('many_locals.py'),
            module_name='many_locals',
            seed=31,
        )
        self.assertEqual(len(local_lowering.records), 1)
        self.assertEqual(local_lowering.fallbacks, ())
        self.assertEqual(
            len(parse_native_ir_v2(local_lowering.records[0].ir).local_types),
            257,
        )

    def test_supported_static_types_are_encoded_in_one_module(self):
        lowered = lower_native_functions(
            '''
def text(a: str, b: str) -> str:
    return a + b

def raw(a: bytes, count: int) -> bytes:
    return a * count

def integer(a: int, b: int) -> int:
    return (a ^ b) + (a // 3)
''',
            filename=Path('types.py'),
            module_name='types_sample',
            seed=9,
        )
        self.assertEqual(len(lowered.records), 3)
        self.assertEqual(lowered.fallbacks, ())
        self.assertEqual(
            [record.return_type for record in lowered.records],
            [VALUE_TEXT, VALUE_BYTES, VALUE_INT64],
        )

    def test_bridge_name_avoids_source_binding_collision_deterministically(self):
        occupied = native_function_bridge_name(42, 'collision_sample')
        source = '''
{0} = "user binding"

def score(value: int) -> int:
    return value + 1
'''.format(occupied)
        first = lower_native_functions(
            source,
            filename=Path('collision.py'),
            module_name='collision_sample',
            seed=42,
        )
        repeated = lower_native_functions(
            source,
            filename=Path('collision.py'),
            module_name='collision_sample',
            seed=42,
        )
        self.assertEqual(first, repeated)
        self.assertNotEqual(first.bridge_name, occupied)
        namespace = {first.bridge_name: lambda route, arguments: arguments[0] + 1}
        exec(compile(first.source, 'collision.py', 'exec'), namespace, namespace)
        self.assertEqual(namespace[occupied], 'user binding')
        self.assertEqual(namespace['score'](6), 7)

    def test_unsupported_functions_remain_python_with_precise_fallbacks(self):
        source = '''
def calls(value: int) -> int:
    return abs(value)

def defaults(value: int = 4) -> int:
    return value + 1

def missing(value):
    return value

class Holder:
    def method(self, value: int) -> int:
        return value + 1

async def coro(value: int) -> int:
    return value
'''
        lowered = lower_native_functions(
            source,
            filename=Path('fallbacks.py'),
            module_name='fallbacks',
            seed=42,
        )
        self.assertEqual(lowered.records, ())
        reasons = {
            fallback.function: (fallback.line, fallback.classification)
            for fallback in lowered.fallbacks
        }
        self.assertEqual(reasons['calls'], (2, 'dynamic-call'))
        self.assertEqual(reasons['defaults'], (5, 'signature'))
        self.assertEqual(reasons['missing'], (8, 'annotation'))
        self.assertEqual(reasons['method'], (12, 'body-shape'))
        self.assertEqual(reasons['coro'], (15, 'async'))
        self.assertIn('return abs(value)', lowered.source)
        self.assertIn('value: int=4', lowered.source)

    def test_argument_and_result_envelopes_are_strict(self):
        envelope = encode_argument_envelope((None, True, -7, 'hello', b'raw'))
        self.assertEqual(envelope[:8], b'PYOARG1\0')
        self.assertEqual(struct.unpack('>HH', envelope[8:12]), (1, 5))
        fixtures = (
            (None, 0, b''),
            (True, 1, b'\1'),
            (-7, 2, struct.pack('>q', -7)),
            ('hello', 3, b'hello'),
            (b'raw', 4, b'raw'),
        )
        for expected, tag, payload in fixtures:
            result = (
                b'PYORES1\0' + struct.pack('>HH', 1, 0) +
                bytes((tag, 0, 0, 0)) + struct.pack('>I', len(payload)) + payload
            )
            self.assertEqual(decode_result_envelope(result), expected)
        with self.assertRaises(ValueError):
            decode_result_envelope(b'PYORES1\0' + b'\0' * 20)

    def test_v2_argument_and_result_envelopes_support_canonical_bigints(self):
        value = -((1 << 200) + 12345)
        envelope = encode_argument_envelope_v2((value,))
        self.assertEqual(envelope[:8], b'PYOARG2\0')
        self.assertEqual(struct.unpack('>HH', envelope[8:12]), (2, 1))
        self.assertEqual(envelope[12], VALUE_INT64)
        payload_size = struct.unpack('>I', envelope[16:20])[0]
        payload = envelope[20:20 + payload_size]
        self.assertEqual(payload[0], 1)
        self.assertEqual(int.from_bytes(payload[1:], 'big'), abs(value))
        result = (
            b'PYORES2\0' + struct.pack('>HH', 2, 0) +
            bytes((VALUE_INT64, 0, 0, 0)) +
            struct.pack('>I', len(payload)) + payload
        )
        self.assertEqual(decode_result_envelope(result), value)
        with self.assertRaises(ValueError):
            decode_result_envelope(result + b'\0')
        for invalid_payload in (b'\1\0', b'\0\0\1'):
            invalid = (
                b'PYORES2\0' + struct.pack('>HH', 2, 0) +
                bytes((VALUE_INT64, 0, 0, 0)) +
                struct.pack('>I', len(invalid_payload)) + invalid_payload
            )
            with self.assertRaises(ValueError):
                decode_result_envelope(invalid)

    def test_v2_structured_flow_is_lowered_and_safe_fallbacks_remain_python(self):
        source = '''
def ranges(limit: int) -> int:
    total = 0
    for item in range(limit, -3, -1):
        if item == 2:
            continue
        if item == 0:
            break
        total += item
    else:
        total += 100
    return total

def countdown(limit: int) -> int:
    total = 0
    while limit > 0:
        total += limit
        limit -= 1
    else:
        total += 1
    return total

def multi(value: int) -> int:
    left = right = value
    return left + right

def missing_return(value: int) -> int:
    if value > 0:
        return value

def maybe_uninitialized(flag: bool) -> int:
    if flag:
        value = 1
    return value
'''
        lowered = lower_native_functions(
            source,
            filename=Path('flow.py'),
            module_name='flow',
            seed=17,
        )
        self.assertEqual([record.function for record in lowered.records], ['ranges', 'countdown'])
        self.assertTrue(all(record.ir_version == 2 for record in lowered.records))
        fallbacks = {item.function: item.classification for item in lowered.fallbacks}
        self.assertEqual(fallbacks['multi'], 'body-shape')
        self.assertEqual(fallbacks['missing_return'], 'body-shape')
        self.assertEqual(fallbacks['maybe_uninitialized'], 'external-read')
        self.assertIn('left = right = value', lowered.source)
        self.assertIn('return value', lowered.source)

    def test_v2_loops_use_only_c_supported_cfg_opcodes_and_shadow_written_arguments(self):
        lowered = lower_native_functions(
            '''
def sum_range(limit: int) -> int:
    total = 0
    for item in range(limit):
        total += item
    return total

def countdown(limit: int) -> int:
    total = 0
    while limit > 0:
        total += limit
        limit -= 1
    else:
        total += 100
    return total
''',
            filename=Path('loop_cfg.py'),
            module_name='loop_cfg',
            seed=37,
        )
        self.assertEqual(lowered.fallbacks, ())
        records = {record.function: record for record in lowered.records}
        self.assertEqual(set(records), {'sum_range', 'countdown'})

        reserved = {OP_RANGE_INIT, OP_RANGE_CHECK, OP_RANGE_STEP}
        sum_instructions = self._v2_instructions(records['sum_range'].ir)
        self.assertFalse(reserved & {opcode for _, opcode, _ in sum_instructions})
        self.assertIn(OP_FAIL, {opcode for _, opcode, _ in sum_instructions})
        self.assertIn(OP_POP_JUMP_IF_FALSE, {opcode for _, opcode, _ in sum_instructions})

        # The normal range-exhaustion path jumps directly to the load preceding
        # RETURN, so ``range(0)`` cannot enter the body.  The back edge is
        # separately present and targets an earlier range check.
        return_index = next(index for index, opcode, _ in sum_instructions if opcode == OP_RETURN)
        self.assertTrue(any(
            opcode == OP_JUMP and target == return_index - 1
            for _, opcode, target in sum_instructions
        ))
        self.assertTrue(any(
            opcode == OP_JUMP and target < index
            for index, opcode, target in sum_instructions
        ))

        # A written parameter is copied to a local at entry.  Every later
        # read of ``limit`` uses that local, so the while test sees ``limit -=
        # 1`` instead of repeatedly reloading the immutable argument slot.
        countdown_instructions = self._v2_instructions(records['countdown'].ir)
        self.assertEqual(countdown_instructions[:2], [
            (0, OP_LOAD_ARG, 0),
            (1, OP_STORE_LOCAL, 0),
        ])
        self.assertFalse(any(
            opcode == OP_LOAD_ARG
            for _, opcode, _ in countdown_instructions[2:]
        ))
        self.assertGreaterEqual(sum(
            opcode == OP_LOAD_LOCAL for _, opcode, _ in countdown_instructions
        ), 2)

    def test_v2_python_validator_rejects_c_reserved_range_opcodes(self):
        for opcode in (OP_RANGE_INIT, OP_RANGE_CHECK, OP_RANGE_STEP):
            with self.subTest(opcode=opcode):
                with self.assertRaises(NativeFunctionUnsupported) as caught:
                    _v2_stack_budget(
                        [_Instruction(opcode)],
                        argument_count=0,
                        constant_count=0,
                        local_count=0,
                    )
                self.assertEqual(caught.exception.classification, 'body-shape')

    def test_capabilities_lower_to_fixed_native_allowlist(self):
        source = '''
def digest(raw: bytes) -> bytes:
    return hashlib.blake2s(raw, digest_size=32).digest()

def compare(left: bytes, right: bytes) -> bool:
    return hmac.compare_digest(left, right)

def decode(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=False)

def encode(value: int) -> bytes:
    return value.to_bytes(4, "big", signed=False)

def rejected(raw: bytes) -> bytes:
    return hashlib.blake2s(raw, digest_size=16).digest()
'''
        lowered = lower_native_functions(
            source,
            filename=Path('caps.py'),
            module_name='caps',
            seed=3,
        )
        self.assertEqual(
            [(record.function, record.capability_ids) for record in lowered.records],
            [
                ('digest', (2,)),
                ('compare', (1,)),
                ('decode', (3,)),
                ('encode', (4,)),
            ],
        )
        self.assertEqual(
            [fallback.function for fallback in lowered.fallbacks],
            ['rejected'],
        )
        self.assertEqual(lowered.fallbacks[0].classification, 'dynamic-call')
        self.assertEqual(lowered.capability_count, 4)

if __name__ == '__main__':
    unittest.main()
