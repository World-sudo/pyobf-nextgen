# Test and Validation Report

**Date:** 2026-12-04  
**Environment:** Linux container, CPython 3.13. Windows PowerShell, Android NDK,
and real Android device execution were not available for this validation.

## Passed in this release state

| Validation | Result |
|---|---:|
| Focused core/guard/packaging/native regression set | 119 passed, 125 subtests passed |
| AOT Runtime subset excluding the known malformed-result case | 4 passed, 1 deselected, 3 subtests passed |
| Python bytecode compilation (`compileall`) | Passed |
| Imports of package, pipeline, VM composer, project packaging, and ZIP container | Passed |
| CLI `--help` | Passed |
| Native Stage0 C syntax-only check | Passed with `-D_POSIX_C_SOURCE=200809L` |
| First-party source scan for prior author-brand strings and removed verification references | No residual references found |

## Incomplete or unresolved checks

- The complete test suite was not run to completion; no claim is made that all tests pass.
- `test/test_transforms.py::TestSimpleTransforms::test_integer_encoders_have_no_neutral_operands` fails because the generated integer expression contains a mechanical binary operand. The value-equivalence assertion passes before the mechanical-operand assertion fails. This is an existing transform behavior issue and was not changed as part of author-brand removal.
- `test/test_aot_runtime.py::test_malformed_result_envelopes_never_commit_the_record` remains excluded from the passing AOT subset and is unresolved.
- `test/test_android_native_boundary_demo.py` refers to `examples/android_native_boundary_demo/main.py`, which is absent from the uploaded source archive.
- No Windows PowerShell build, Android NDK build, or on-device Android execution was performed in this Linux environment.

## Reproduction commands

```bash
PYTHONPATH=. pytest -q -p no:cacheprovider \
  test/test_stage0_guard_chain.py test/test_protection_fingerprint.py \
  test/test_android_python_integrity.py test/test_android_aot_cli.py \
  test/test_lossless_codec.py test/test_native_facade_policy.py \
  test/test_generated_metadata.py test/test_android_runtime_load_order.py \
  test/test_native_function_ir.py test/test_native_function_payload.py \
  test/test_native_payload_linkage.py test/test_native_prefix_v5.py \
  test/test_native_prefix_v6.py

PYTHONPATH=. pytest -q -p no:cacheprovider test/test_aot_runtime.py \
  -k 'not malformed_result_envelopes_never_commit_the_record'

cc -std=c11 -D_POSIX_C_SOURCE=200809L -fsyntax-only -I native native/stage0_core.c
python obfuscator.py --help
```
