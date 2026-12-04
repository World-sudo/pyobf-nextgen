import hashlib
import unittest

from pyobfuscator.packaging.android_islands import (
    ANDROID_V6_ISLAND_MAX_RAW_ELF_BYTES,
    AndroidV6FunctionDecision,
    AndroidV6PolicyError,
    index_android_v6_function_sources,
    make_android_v6_island_plan,
    parse_android_native_required_pragmas,
    plan_android_v6_top_level_segments,
)

def _digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()

def _decision(index, *, tier="strong-cython", required=False, size=64):
    return AndroidV6FunctionDecision(
        module="package.entry",
        function="internal_{}".format(index),
        line=index + 10,
        source_sha256=_digest("source-{}".format(index)),
        tier=tier,
        function_id=bytes((index,)) * 16,
        native_required=required,
        python_abi=("cp313" if tier.endswith("cython") else None),
        estimated_raw_elf_bytes=(0 if tier == "python-fallback" else size),
    )

class TestAndroidV6Islands(unittest.TestCase):
    def test_exact_module_pragma_binds_original_function_digest(self):
        source = """# pyo:native-required\ndef critical(value):\n    return value + 1\n\ndef ordinary():\n    return 1\n"""
        pragmas = parse_android_native_required_pragmas(
            source, module_name="package.entry",
        )
        self.assertEqual(len(pragmas), 1)
        pragma = pragmas[0]
        self.assertEqual(pragma.function, "critical")
        self.assertEqual(pragma.line, 2)
        self.assertEqual(pragma.as_anonymous_dict()["line"], 2)
        self.assertNotIn("critical", str(pragma.as_anonymous_dict()))

    def test_pragma_rejects_dangling_nested_async_and_generator_use(self):
        sources = (
            "# pyo:native-required\nvalue = 1\n",
            "def outer():\n    # pyo:native-required\n    def inner():\n        return 1\n",
            "# pyo:native-required\nasync def async_value():\n    return 1\n",
            "# pyo:native-required\ndef stream():\n    yield 1\n",
        )
        for source in sources:
            with self.subTest(source=source):
                with self.assertRaises(AndroidV6PolicyError):
                    parse_android_native_required_pragmas(
                        source, module_name="package.entry",
                    )

    def test_required_winner_cannot_downgrade_to_baseline_or_python(self):
        with self.assertRaises(AndroidV6PolicyError):
            _decision(1, tier="baseline-cython", required=True)
        with self.assertRaises(AndroidV6PolicyError):
            _decision(2, tier="python-fallback", required=True)

    def test_partition_respects_backend_abi_count_size_and_required_singletons(self):
        plan = make_android_v6_island_plan(
            (
                _decision(1, tier="aot", size=100),
                _decision(2, tier="aot", size=100),
                _decision(3, tier="aot", size=100),
                _decision(4, tier="strong-cython", required=True, size=100),
                _decision(5, tier="baseline-cython", size=100),
                _decision(6, tier="python-fallback"),
            ),
            seed=73,
            variant_id="v6-island-test",
        )
        self.assertEqual(sum(len(item.function_ids) for item in plan.islands), 5)
        required = next(item for item in plan.islands if item.singleton_required)
        self.assertEqual(required.function_ids, (bytes((4,)) * 16,))
        self.assertTrue(all(len(item.function_ids) <= 2 for item in plan.islands))
        self.assertTrue(all(item.estimated_raw_elf_bytes <= 192 * 1024 for item in plan.islands))
        self.assertNotIn("internal_", str(plan.as_anonymous_dict()))

    def test_oversized_single_function_is_explicitly_marked(self):
        plan = make_android_v6_island_plan(
            (_decision(9, tier="aot", size=ANDROID_V6_ISLAND_MAX_RAW_ELF_BYTES + 1),),
            seed=99,
            variant_id="large",
        )
        self.assertEqual(len(plan.islands), 1)
        self.assertTrue(plan.islands[0].singleton_over_limit)

    def test_same_inputs_are_deterministic_and_variant_changes_island_identity(self):
        decisions = (_decision(1), _decision(2))
        left = make_android_v6_island_plan(decisions, seed=17, variant_id="same")
        right = make_android_v6_island_plan(decisions, seed=17, variant_id="same")
        changed = make_android_v6_island_plan(decisions, seed=17, variant_id="other")
        self.assertEqual(left, right)
        self.assertNotEqual(left.islands[0].island_id, changed.islands[0].island_id)

    def test_function_source_index_is_bound_before_facade_rewriting(self):
        source = (
            "def first(value):\n"
            "    return value + 1\n"
            "\n"
            "async def deferred():\n"
            "    return 2\n"
            "\n"
            "class Holder:\n"
            "    def nested(self):\n"
            "        return 3\n"
        )
        indexed = index_android_v6_function_sources(
            source, module_name="package.entry",
        )
        self.assertEqual(
            set(indexed),
            {
                ("package.entry", "first", 1),
                ("package.entry", "deferred", 4),
            },
        )
        self.assertTrue(all(len(item) == 64 for item in indexed.values()))

    def test_top_level_planner_splits_dynamic_and_definition_boundaries(self):
        source = (
            "left = 3\n"
            "right = left + 4\n"
            "import os\n"
            "dynamic = fetch_value()\n"
            "after = 9\n"
            "def worker():\n"
            "    return after\n"
            "for index in range(3):\n"
            "    after += index\n"
        )
        segments = plan_android_v6_top_level_segments(
            source, module_name="package.entry",
        )
        self.assertEqual(
            [item.native_eligible for item in segments],
            [True, False, True, False, True],
        )
        self.assertEqual(segments[0].statement_count, 2)
        self.assertEqual(segments[1].boundary_reason, "import-boundary")
        self.assertEqual(segments[3].boundary_reason, "definition-boundary")
        self.assertIsNone(segments[-1].boundary_reason)

    def test_plan_rejects_missing_or_duplicate_island_membership(self):
        decision = _decision(1, tier="aot")
        valid = make_android_v6_island_plan(
            (decision,), seed=5, variant_id="membership",
        )
        with self.assertRaises(AndroidV6PolicyError):
            type(valid)(valid.decisions, (), valid.digest)
        with self.assertRaises(AndroidV6PolicyError):
            type(valid)(valid.decisions, valid.islands + valid.islands, valid.digest)

if __name__ == "__main__":
    unittest.main()
