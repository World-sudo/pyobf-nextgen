#!/usr/bin/env python3

import ast
import unittest

from pyobfuscator.pipeline import obfuscate

class TestNativeFacadePolicy(unittest.TestCase):
    def test_structural_native_facade_skips_only_body_expansion(self):
        route = b'published-native-route'
        source = '''
def native_bridge(route_name, arguments):
    return route_name, arguments

def native_value(value):
    return native_bridge(b"published-native-route", (value,))

def python_fallback(value):
    total = 7
    if value > 2:
        total += value
    return total
'''
        metrics = []
        transformed = obfuscate(
            source,
            seed=91,
            profile='maximum',
            bind_seal=False,
            integrity_mode='none',
            structural_native_facade_routes=(route,),
            transform_metrics_out=metrics,
        )
        compile(transformed, '<structural-native-facade>', 'exec')
        policy = next(
            item['stats'] for item in metrics
            if item['label'] == 'native_facade_policy'
        )
        flatten = next(
            item['stats'] for item in metrics if item['label'] == 'flatten'
        )
        self.assertEqual(policy['native_facades'], 1)
        self.assertEqual(policy['business_functions'], 2)
        self.assertEqual(
            tuple(policy['business_body_transforms']),
            (
                'dataflow_shield', 'string_vault', 'flatten',
                'obf_integers', 'obf_integers_2', 'obf_integers_3',
                'constant_pool',
            ),
        )
        self.assertEqual(flatten['skipped_structural_facade'], 1)
        self.assertEqual(flatten['flattened_functions'], 2)
        tree = ast.parse(transformed)
        self.assertEqual(
            sum(
                1 for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and node.value == route
            ),
            1,
        )
        self.assertNotIn('_pyobf_structural_native_facade', transformed)

    def test_structural_native_facade_routes_must_match_exactly(self):
        source = '''
def native_bridge(route_name, arguments):
    return route_name, arguments

def native_value(value):
    return native_bridge(b"published-native-route", (value,))
'''
        with self.assertRaisesRegex(ValueError, 'no longer match rewritten source'):
            obfuscate(
                source,
                seed=92,
                bind_seal=False,
                integrity_mode='none',
                structural_native_facade_routes=(b'wrong-route',),
            )
        with self.assertRaisesRegex(ValueError, 'must be unique'):
            obfuscate(
                source,
                seed=92,
                bind_seal=False,
                integrity_mode='none',
                structural_native_facade_routes=(
                    b'published-native-route', b'published-native-route',
                ),
            )

if __name__ == '__main__':
    unittest.main()
