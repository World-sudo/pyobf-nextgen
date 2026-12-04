"""Parameterised Android CP313 native build runner for the pure-VM demo.

Mirrors examples/build_pure_vm_demo.py's manual invocation but drives the full
native pipeline through obfuscator.py so a build can be reproduced with a
smaller transform profile while diagnosing failures.  The final release build
must still use --profile maximum; the profile switch exists so a failing guard
can be reproduced in minutes instead of tens of minutes.
"""

from __future__ import annotations
# Add the repository root when this tool is executed directly.
import sys as _project_sys
from pathlib import Path as _ProjectPath
_project_root = str(_ProjectPath(__file__).resolve().parents[1])
if _project_root not in _project_sys.path:
    _project_sys.path.insert(0, _project_root)
del _project_root, _project_sys, _ProjectPath

import argparse
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True,
                        help="Python source file to package")
    parser.add_argument("--omvll-manifest", type=Path,
                        default=os.environ.get("PYO_OMVLL_MANIFEST"), required=False)
    parser.add_argument("--android-python-sdk", type=Path,
                        default=os.environ.get("PYO_ANDROID_PYTHON_SDK"), required=False)
    parser.add_argument("--cython-manifest", type=Path,
                        default=os.environ.get("PYO_CYTHON_MANIFEST"), required=False)
    parser.add_argument("--profile", default="maximum")
    parser.add_argument("--layers", default="zip,marshal")
    parser.add_argument("--output-dir", default="artifacts/pure_vm_demo_android_arm64_cp313")
    parser.add_argument("--guard", default="strict")
    parser.add_argument("--python-exe", default=sys.executable)
    parser.add_argument("--seed", default="20260905")
    args = parser.parse_args()

    missing = [name for name, value in (
        ("--omvll-manifest / PYO_OMVLL_MANIFEST", args.omvll_manifest),
        ("--android-python-sdk / PYO_ANDROID_PYTHON_SDK", args.android_python_sdk),
        ("--cython-manifest / PYO_CYTHON_MANIFEST", args.cython_manifest),
    ) if not value]
    if missing:
        parser.error("missing toolchain configuration: " + ", ".join(missing))
    input_path = args.input.expanduser().resolve()
    if not input_path.is_file():
        parser.error("input file does not exist: {}".format(input_path))
    omvll = str(Path(args.omvll_manifest).expanduser().resolve())
    sdk = str(Path(args.android_python_sdk).expanduser().resolve())
    cython = str(Path(args.cython_manifest).expanduser().resolve())
    output_root = (REPO / args.output_dir).resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    audit_root = output_root / "native-audit"
    audit_root.mkdir(parents=True, exist_ok=True)
    output_path = output_root / (output_root.name + ".py")

    reports = {
        "ir": "native-ir.json",
        "aot": "native-aot.json",
        "cython": "native-cython.json",
        "analysis": "native-analysis.json",
        "publication": "native-publication.json",
        "size": "native-size.json",
        "islands": "native-islands.json",
        "topLevel": "native-top-level.json",
        "guard": "native-guard.json",
        "boundary": "native-boundary.json",
        "integrity": "native-integrity.json",
        "vm": "native-vm.json",
    }

    command = [
        args.python_exe,
        str(REPO / "obfuscator.py"),
        str(input_path),
        "-o", str(output_path),
        "-s", args.seed,
        "--variant-id", "pure-vm-demo-android-arm64-cp313-v6",
        "--profile", args.profile,
        "--layers", args.layers,
        "--native-target", "android-arm64-api24",
        "--native-backend", "internal",
        "--native-obfuscation-backend", "omvll",
        "--omvll-toolchain", omvll,
        "--native-analysis-guard", args.guard,
        "--android-python-abi", "cp313",
        "--android-python-sdk", sdk,
        "--cython-toolchain", cython,
        "--vm-mode", "auto",
    ]
    for flag, name in (
        ("--native-ir-report", "ir"),
        ("--native-aot-report", "aot"),
        ("--native-cython-report", "cython"),
        ("--native-analysis-report", "analysis"),
        ("--native-publication-report", "publication"),
        ("--native-size-report", "size"),
        ("--native-island-report", "islands"),
        ("--native-top-level-report", "topLevel"),
        ("--native-guard-report", "guard"),
        ("--native-boundary-report", "boundary"),
        ("--native-integrity-report", "integrity"),
        ("--native-vm-report", "vm"),
    ):
        command += [flag, str(output_root / reports[name])]
    command += ["--native-audit-dir", str(audit_root)]

    print("running:", " ".join(command))
    completed = subprocess.run(command, cwd=str(REPO))
    if completed.returncode != 0:
        print("build failed with code", completed.returncode, file=sys.stderr)
        return completed.returncode
    print("output:", output_path)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
