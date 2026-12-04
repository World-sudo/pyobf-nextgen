#!/usr/bin/env python3
"""Report static coverage and obvious residuals for a Python-only build."""
# Add the repository root when this tool is executed directly.
import sys as _project_sys
from pathlib import Path as _ProjectPath
_project_root = str(_ProjectPath(__file__).resolve().parents[1])
if _project_root not in _project_sys.path:
    _project_sys.path.insert(0, _project_root)
del _project_root, _project_sys, _ProjectPath

import argparse
import ast
import json
from pathlib import Path

BUSINESS_NAMES = {
    "Accumulator", "Box", "ReflectiveBox", "build_result", "classify",
    "decorated_total", "dynamic_json", "evaluate_small_expression",
    "factorial", "fibonacci", "make_accumulator", "async_increment",
    "DirectPair", "current", "history", "push", "snapshot", "doubled", "read",
    "left", "right", "total",
    "SALT", "LABEL", "boundary-demo",
}

class Inventory(ast.NodeVisitor):
    def __init__(self):
        self.functions = []
        self.classes = []
        self.methods = []
        self.attributes = []
        self.names = []
        self.strings = []
        self.integers = []
        self.calls = []
        self.imports = []
        self.constructs = {
            "async": 0, "await": 0, "yield": 0, "try": 0, "with": 0,
            "comprehensions": 0, "lambda": 0, "decorators": 0,
        }

    def visit_FunctionDef(self, node):
        self.functions.append(node.name)
        self.constructs["decorators"] += len(node.decorator_list)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.classes.append(node.name)
        self.constructs["decorators"] += len(node.decorator_list)
        self.generic_visit(node)

    def visit_Attribute(self, node):
        self.attributes.append(node.attr)
        self.generic_visit(node)

    def visit_Name(self, node):
        self.names.append(node.id)

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            self.strings.append(node.value)
        elif isinstance(node.value, int) and not isinstance(node.value, bool):
            self.integers.append(node.value)

    def visit_Call(self, node):
        if isinstance(node.func, ast.Name):
            self.calls.append(node.func.id)
        elif isinstance(node.func, ast.Attribute):
            self.calls.append(node.func.attr)
        self.generic_visit(node)

    def visit_Import(self, node):
        self.imports.extend(alias.name for alias in node.names)

    def visit_ImportFrom(self, node):
        prefix = "." * node.level + (node.module or "")
        self.imports.extend(prefix + ":" + alias.name for alias in node.names)

    def visit_AsyncFunctionDef(self, node):
        self.constructs["async"] += 1
        self.functions.append(node.name)
        self.constructs["decorators"] += len(node.decorator_list)
        self.generic_visit(node)

    def visit_Await(self, node):
        self.constructs["await"] += 1
        self.generic_visit(node)

    def visit_Yield(self, node):
        self.constructs["yield"] += 1
        self.generic_visit(node)

    def visit_YieldFrom(self, node):
        self.constructs["yield"] += 1
        self.generic_visit(node)

    def visit_Try(self, node):
        self.constructs["try"] += 1
        self.generic_visit(node)

    def visit_With(self, node):
        self.constructs["with"] += 1
        self.generic_visit(node)

    def visit_Lambda(self, node):
        self.constructs["lambda"] += 1
        self.generic_visit(node)

    def visit_ListComp(self, node):
        self.constructs["comprehensions"] += 1
        self.generic_visit(node)

    visit_SetComp = visit_ListComp
    visit_DictComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    def finalize(self, source):
        class_methods = {}
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ClassDef):
                class_methods[node.name] = [
                    child.name for child in node.body
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                ]
        self.methods = [name for names in class_methods.values() for name in names]
        return class_methods

def scan(path):
    source = Path(path).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    inventory = Inventory()
    inventory.visit(tree)
    class_methods = inventory.finalize(source)
    self_attributes = sorted({
        node.attr for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id in {"self", "cls"}
    })
    residual_names = sorted(BUSINESS_NAMES.intersection(inventory.names + inventory.functions + inventory.classes))
    residual_attrs = sorted(BUSINESS_NAMES.intersection(inventory.attributes))
    special_calls = sorted({
        name for name in inventory.calls
        if name in {"__import__", "getattr", "eval", "exec", "compile", "marshal", "run"}
    })
    return {
        "file": str(Path(path).resolve()),
        "bytes": Path(path).stat().st_size,
        "functions": len(inventory.functions),
        "classes": len(inventory.classes),
        "methods": len(inventory.methods),
        "class_methods": class_methods,
        "self_or_cls_attributes": self_attributes,
        "strings": len(inventory.strings),
        "integers": len(inventory.integers),
        "imports": inventory.imports,
        "special_calls": special_calls,
        "constructs": inventory.constructs,
        "residual_business_names": residual_names,
        "residual_business_attributes": residual_attrs,
        "long_strings": sorted(
            (value for value in inventory.strings if len(value) >= 8),
            key=lambda value: (-len(value), value),
        )[:20],
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("original")
    parser.add_argument("obfuscated")
    args = parser.parse_args()
    result = {
        "original": scan(args.original),
        "obfuscated": scan(args.obfuscated),
    }
    original = result["original"]
    obfuscated = result["obfuscated"]
    result["comparison"] = {
        "size_ratio": round(obfuscated["bytes"] / original["bytes"], 3),
        "business_name_reduction": len(original["residual_business_names"]) - len(obfuscated["residual_business_names"]),
        "business_attribute_reduction": len(original["residual_business_attributes"]) - len(obfuscated["residual_business_attributes"]),
        "notes": [
            "Static residuals do not prove runtime recoverability or non-recoverability.",
            "Generators, async functions, reflection and dynamic evaluation remain semantic boundaries to inspect.",
        ],
    }
    print(json.dumps(result, ensure_ascii=True, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
