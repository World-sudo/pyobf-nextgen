import ast
import copy
import unittest

from pyobfuscator.pipeline import obfuscate
from pyobfuscator.transforms.generated import (
    _can_own_generated_metadata,
    claim_generated,
    is_blocked,
    is_generated,
    mark_generated,
    mark_generated_tree,
    tree_metrics,
)
from pyobfuscator.utils.log import get_logger

class GeneratedMetadataTests(unittest.TestCase):
    def test_marks_are_tree_local_and_survive_deepcopy(self):
        tree = ast.parse("def business(value):\n    return value + 7\n")
        function = tree.body[0]
        self.assertFalse(is_generated(tree))
        self.assertFalse(any(is_generated(node) for node in ast.walk(tree)))

        mark_generated_tree(
            function,
            "fixture:helper",
            blocked_passes=("rename", "constant_pool"),
        )
        self.assertTrue(is_generated(function))
        self.assertTrue(all(
            is_generated(node)
            for node in ast.walk(function)
            if _can_own_generated_metadata(node)
        ))
        self.assertTrue(is_blocked(function, "rename"))
        self.assertTrue(is_blocked(function, "constant_pool"))
        self.assertFalse(is_blocked(function, "flatten"))

        copied = copy.deepcopy(tree)
        copied_function = copied.body[0]
        self.assertTrue(is_generated(copied_function))
        self.assertTrue(all(
            is_generated(node)
            for node in ast.walk(copied_function)
            if _can_own_generated_metadata(node)
        ))
        self.assertTrue(is_blocked(copied_function, "rename"))
        self.assertNotIn("_pyobf_", ast.unparse(copied))

    def test_original_nodes_are_not_marked_and_claims_are_idempotent(self):
        tree = ast.parse("value = 3\n")
        constant = tree.body[0].value
        self.assertFalse(is_generated(tree))
        self.assertFalse(is_generated(constant))
        self.assertTrue(claim_generated(constant, "integer"))

        generated = mark_generated(ast.Constant(value=9), "fixture:constant")
        stats = {}
        self.assertTrue(claim_generated(generated, "integer", stats))
        self.assertFalse(claim_generated(generated, "integer", stats))
        self.assertEqual(stats["duplicate_processing"], 1)

    def test_tree_metrics_are_deterministic_and_owner_scoped(self):
        tree = ast.parse("value = 3\n")
        generated = mark_generated_tree(
            ast.Assign(
                targets=[ast.Name(id="helper", ctx=ast.Store())],
                value=ast.Constant(value=4),
            ),
            "fixture:helper",
        )
        tree.body.append(generated)
        first = tree_metrics(tree)
        second = tree_metrics(tree)
        self.assertEqual(first, second)
        self.assertEqual(first["original_or_business_nodes"] + first["generated_nodes"], first["total_nodes"])
        self.assertEqual(first["generated_by_owner"]["fixture:helper"], 3)

    def test_marking_one_tree_cannot_pollute_a_later_parse(self):
        source = "def compute(value):\n    return value + 'x'\n"
        first_metrics = []
        second_metrics = []
        common = {
            "seed": 412,
            "profile": "adaptive",
            "logger": get_logger(verbose=False),
            "integrity_mode": "none",
            "bind_seal": False,
        }
        obfuscate(source, transform_metrics_out=first_metrics, **common)
        obfuscate(source, transform_metrics_out=second_metrics, **common)

        self.assertEqual(first_metrics, second_metrics)
        later_tree = ast.parse(source)
        self.assertFalse(any(is_generated(node) for node in ast.walk(later_tree)))

    def test_pipeline_reports_generated_skip_and_structural_counts(self):
        source = (
            "def compute(value):\n"
            "    total = value * 7 + 13\n"
            "    for item in range(3):\n"
            "        total += item\n"
            "    return total\n"
            "\n"
            "print(compute(5))\n"
        )
        metrics = []
        audit_metrics = []
        output = obfuscate(
            source,
            seed=123,
            profile="adaptive",
            logger=get_logger(verbose=False),
            integrity_mode="none",
            bind_seal=False,
            transform_metrics_out=metrics,
            transform_audit_metrics_out=audit_metrics,
        )
        self.assertTrue(output)
        self.assertTrue(metrics)
        transform_labels = [item["label"] for item in metrics]
        self.assertIn("string_vault", transform_labels)
        self.assertIn("flatten", transform_labels)

        flatten = next(item for item in metrics if item["label"] == "flatten")["stats"]
        self.assertGreater(flatten["generated_nodes"], 0)
        self.assertGreaterEqual(flatten["generated_skipped"], 0)
        self.assertEqual(flatten["duplicate_processing"], 0)
        self.assertIn("generated_by_owner", flatten)
        self.assertIn("after_total_nodes", flatten)
        self.assertIn("before_source_chars", flatten)
        self.assertTrue(audit_metrics)
        self.assertEqual(
            [item["label"] for item in audit_metrics],
            [item["label"] for item in metrics if item["label"] not in {
                "integrity_binding", "transformed_source",
            }],
        )
        self.assertTrue(all(
            item["stats"]["elapsed_ms"] >= 0
            for item in audit_metrics
        ))

        integer_passes = {
            item["label"]: item["stats"]
            for item in metrics
            if item["label"] in {"obf_integers", "obf_integers_2", "obf_integers_3"}
        }
        self.assertEqual(set(integer_passes), {"obf_integers", "obf_integers_2", "obf_integers_3"})
        self.assertTrue(all(stats["duplicate_processing"] == 0 for stats in integer_passes.values()))

if __name__ == "__main__":
    unittest.main()
