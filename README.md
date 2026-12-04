# PyObfuscator

[中文文档](README.zh-CN.md) | English

PyObfuscator is an offline Python source-transformation and project-packaging
toolkit. It produces executable `output.py` releases from Python source with
conservative AST transforms, authenticated packaging, and optional
target-specific native readers.

The entry point is [`obfuscator.py`](obfuscator.py). Ordinary source and ZIP
paths use only the Python standard library. Native releases require a matching
local toolchain.

> **Security boundary:** PyObfuscator raises the cost of static recovery,
> bulk extraction, simple source patches, and common Python-level hooks. It
> cannot make code or values absolutely secret from an attacker who controls
> the local interpreter, process, and machine. Do not embed credentials or
> long-lived secrets in an offline client.

## Features

- `adaptive` and `maximum` profiles for practical or higher-density output.
- Deterministic AST protection: private names, integer and constant rewriting,
  String Vault protection, dataflow material, safe control-flow flattening,
  runtime capability indirection, and main-guard rewriting.
- Conservative semantics policy: transformations skip constructs they cannot
  safely handle rather than emitting an incorrect fallback.
- Source integrity binding through `--seal-bind` (enabled by default), with
  material consumed by Vault, control-flow, capability, and packaging paths.
- Local-secret audit and optional lowering of strictly eligible password
  comparisons to `scrypt` verifier form.
- Authenticated executable ZIP project packages with static local-import
  discovery, explicit modules/resources, and nested ZIP/Marshal layers.
- Optional native Sector Readers for Windows abi3 `.pyd` and Android arm64
  `.so` releases, including an Android Maximum hybrid path with a native gate,
  selective AOT/Cython function payloads, and authenticated Sector records.
- Native Function IR v2 for a strict subset of top-level typed functions:
  eligible structured statements, bounded `if`/`for range`/`while` control
  flow, fixed native capabilities, and bounded arbitrary-precision integers
  are lowered to an authenticated native transaction. Native releases compile
  only a Python facade while the protected function body is validated and
  executed in C; unsupported Python semantics remain protected in Python.
- Reproducible build variants with `--seed` and `--variant-id`; these vary
  structure deterministically but are not a security boundary by themselves.

## What It Does and Does Not Do

### It Can Do

- Transform a single Python entry file into an executable `output.py` using
  conservative, deterministic AST protection passes.
- Build portable source and ZIP releases for Python 3.9+ without third-party
  Python runtime dependencies.
- Package a statically discoverable local-import closure, explicitly included
  local modules, and declared resources into an authenticated executable ZIP
  release with optional ZIP/Marshal layer handoff.
- Detect source/package changes through integrity material that is consumed by
  the protection and packaging paths. With `--seal-bind`, a simple deletion of
  one visible failure branch is not intended to restore a valid release.
- Audit likely hard-coded local password/key flows and, for a narrow supported
  comparison shape, replace a plaintext password comparison with an `scrypt`
  verifier.
- Build target-specific native-reader releases when the required Windows or
  Android toolchain is available locally. Android Maximum hybrid releases use
  O-MVLL-transformed AOT/Cython candidates where their contracts are proven;
  unsupported semantics remain in protected Python.
- Lower strictly eligible typed functions into native-only Sector records so
  their original bodies do not pass through Python `compile()`, `exec()`,
  `eval()`, `marshal.loads()`, pickle, or reconstructed Python bytecode.

### It Does Not Do

- It does not provide absolute confidentiality, device binding, licensing,
  online authorization, or a trusted execution environment. Android Maximum
  includes a narrow native `strict` guard for tracing, preload/injection, and
  runtime-image anomalies, with a non-release `audit` mode for diagnostics.
  That guard raises analysis cost; it cannot stop a local attacker who controls
  the process from observing or patching execution-time arguments, results,
  memory, native calls, or control flow.
- It cannot safely transform every Python construct. Dynamic imports,
  reflection, frame and `__code__` inspection, complex scope behavior,
  generators, coroutines, and advanced metaprogramming may be retained or
  skipped; review build logs and run the released artifact's test suite.
- It does not discover every dynamic module or resource automatically. Add
  those dependencies explicitly with `--include-module` and
  `--include-resource` before packaging.
- It does not make a Marshal capsule portable: `-m` intentionally requires the
  same CPython major/minor used to build it.
- It does not download, guess, or substitute a native toolchain. Native builds
  fail when the requested compiler, headers, ABI information, or target
  libraries are unavailable. Android/Pydroid runtime validation must be done
  on the actual target device.
- It does not protect secrets that must eventually be revealed to an offline
  client. Do not treat obfuscated passwords, private keys, tokens, or returned
  plaintext values as secure storage.

## Requirements

| Build path | Requirements |
| --- | --- |
| Source and ZIP output | Python 3.9+; no third-party Python packages |
| Marshal capsule (`-m`) | Same CPython major/minor on build and target runtimes |
| Windows native release | Windows x64, MSVC, Python headers, and `python3.lib` |
| Android native release | Android NDK arm64 API 24+ compiler and a pinned O-MVLL manifest; Maximum hybrid also needs a pinned CPython ABI SDK and Cython manifest; validate on target Pydroid |

Source and ZIP paths target Python 3.9+. Marshal is deliberately version-bound
and is not portable across CPython minor versions.

## Quick Start

```powershell
# Portable output
python obfuscator.py demo\demo.py -o artifacts\demo_obf.py `
  -s 42 --profile adaptive
python artifacts\demo_obf.py

# Higher-density portable output
python obfuscator.py demo\demo.py -o artifacts\demo_maximum.py `
  -s 42 --profile maximum
```

`adaptive` is the default. Use `maximum` for offline or cold-path releases
where a larger output and longer transformation time are acceptable.

## Build Modes

### Portable Source Output

```powershell
python obfuscator.py input.py -o output.py -s 42 --profile adaptive
python obfuscator.py input.py -o output.py -s 42 --profile maximum
```

This is the ordinary `input.py -> output.py` path. It uses source-token
integrity binding and remains suitable for Python 3.9+ runtimes.

### Version-Bound Marshal Capsule

```powershell
python obfuscator.py input.py -o output.py -s 42 --profile maximum -m
```

The generated capsule checks the CPython version before `marshal.loads()`.
Use it only when build and release deliberately share a CPython major/minor.

### Authenticated ZIP Project Package

```powershell
# Package the entry module and its statically resolved local-import closure.
python obfuscator.py app\main.py -o artifacts\app_release.py `
  -s 42 --profile maximum -z

# Add a module or resource that static discovery cannot see.
python obfuscator.py app\main.py -o artifacts\app_release.py `
  -s 42 --profile maximum -z `
  --source-root app --include-module app.plugins.extra `
  --include-resource assets\defaults.json

# Layers are listed from outermost to innermost.
python obfuscator.py input.py -o output.py -s 42 --profile maximum `
  --layers zip,marshal,zip
```

ZIP layers are executable containers with authenticated handoff material.
Marshal layers retain their same-minor CPython restriction.

### Native Sector Reader Release

```powershell
# Windows x64 CPython abi3 release
python obfuscator.py demo\demo.py -o artifacts\demo_native_win.py `
  -s 42 --profile maximum -z `
  --native-target win-x64-abi3 `
  --native-backend internal `
  --variant-id release-42

# Android arm64 API 24 Maximum hybrid release
python obfuscator.py demo\demo.py -o artifacts\demo_native_android.py `
  -s 42 --profile maximum -z `
  --native-target android-arm64-api24 `
  --native-obfuscation-backend omvll `
  --omvll-toolchain C:\toolchains\omvll-android.json `
  --android-python-abi cp39 `
  --android-python-sdk C:\toolchains\android-cpython-cp39.json `
  --cython-toolchain C:\toolchains\cython.json `
  --native-analysis-guard strict `
  --native-aot-report artifacts\android_aot.json `
  --native-cython-report artifacts\android_cython.json `
  --native-publication-report artifacts\android_publication.json `
  --native-size-report artifacts\android_size.json `
  --variant-id release-42
```

Native releases require ZIP as the outermost layer. The generated single-file
release carries a target-specific Stage-0 reader and Main Reader that
authenticate and expose project records on demand. A requested native target
fails instead of silently falling back when its toolchain or ABI is unavailable.

The Android Maximum hybrid command is intentionally stricter than the ordinary
native-reader path. It requires pinned O-MVLL, CPython ABI SDK, and Cython
manifests. The generated file is still one `output.py`; it does not distribute
adjacent `.so` files. At runtime, the bootstrap writes and loads only the clear
Stage-0 gate. The gate authenticates, decrypts, decompresses, verifies, and
loads the Sector, AOT, and Cython images as needed. Temporary private `.so`
files are required by Android `ctypes` loading and are cleaned up by the gate;
they are not additional release artifacts.

The optional LLVM backend is pinned by a toolchain manifest and fails closed
when it does not match:

```powershell
python obfuscator.py input.py -o output.py -s 42 --profile maximum -z `
  --native-target win-x64-abi3 `
  --native-backend llvm --llvm-toolchain C:\toolchains\llvm.json
```

See [`native/README.md`](native/README.md) and
[`native/SECTOR_GRAPH_V4.md`](native/SECTOR_GRAPH_V4.md) for native build and
container-format notes. V4 documents the current Prefix V5/SGR4 hybrid path;
V3 remains the compatibility reference for older native-reader fixtures.

## Important Options

| Option | Purpose |
| --- | --- |
| `-s`, `--seed` | Deterministic transformation seed |
| `--variant-id VALUE` | Deterministic build-variant label |
| `--profile adaptive\|maximum` | Select transformation density |
| `--seal-bind` / `--no-seal-bind` | Enable or disable source/code binding; enabled by default |
| `--capability NAME` | Request safe indirection for an additional direct builtin |
| `--fail-on-local-secret` | Refuse likely hard-coded password/key flows |
| `--lower-local-secrets` | Lower strictly eligible password comparisons to verifier-only form |
| `-z` / `-m` / `--layers` | ZIP package, Marshal capsule, or explicit layer order |
| `--source-root`, `--include-module`, `--include-resource` | Control packaged project discovery |
| `--native-target` | Build a Windows or Android native-reader release |
| `--native-obfuscation-backend omvll`, `--omvll-toolchain` | Require a pinned Android O-MVLL backend and manifest |
| `--android-python-abi`, `--android-python-sdk`, `--cython-toolchain` | Select the pinned CPython ABI and Cython toolchain for Android hybrid output |
| `--native-analysis-guard strict\|audit` | Android gate guard; `audit` is diagnostic and non-release |
| `--native-aot-report`, `--native-cython-report` | Write candidate, transform, and ABI reports for Android Maximum |
| `--native-publication-report`, `--native-size-report` | Write final function-routing and size/audit reports for Android Maximum |

Run `python obfuscator.py --help` for the complete CLI reference.

## Verification

```powershell
python -m unittest discover -s test -v

# Focused packaging and native-reader checks
python test\test_packaging.py
python test\test_native_sector.py
```

Generated outputs belong in `artifacts/` or `demo/outputs/`. They are ignored
by Git and should not be committed.

## Repository Layout

```text
obfuscator.py          CLI entry point
pyobfuscator/
  core/                configuration, pipeline orchestration, secret audit
  transforms/          grouped control-flow, data, runtime, security, structure passes
  packaging/           project assembly, ZIP layers, native Sector integration
  utils/               logging and deterministic naming helpers
native/                C sources, target adapters, vendored crypto inputs
demo/                  canonical source demos and packaging fixtures
test/                  maintained regression and smoke tests
artifacts/             ignored generated-output directory
backup/snapshots/      local pre-change snapshots and checksums
```

Historical flat imports such as `pyobfuscator.pipeline` and
`pyobfuscator.transforms.flatten` remain compatibility shims. New internal
code uses the grouped package paths.

## Implementation Guide

This section documents the implementation as it exists in the repository. It is
not a claim that obfuscated code becomes irreversible. PyObfuscator combines
real AST transformations, runtime state, authenticated records, and packaging
layers to raise the cost of static reading, bulk string recovery, control-flow
template matching, and one-shot bundle dumping. It cannot change a basic fact
of local Python execution: an attacker who controls the interpreter may observe
a value when it is about to be compared, printed, called, or returned.

All source paths below are relative to the repository root. The main entry
points are `obfuscator.py`, `pyobfuscator/core/pipeline.py`,
`pyobfuscator/packaging/project.py`, `pyobfuscator/packaging/zip_container.py`,
and `pyobfuscator/packaging/native_sector.py`.

### 1. End-to-End Build Pipeline

The build does more than compress source into one file. It first constructs and
validates AST-level transformations, then selects a source, Marshal, ZIP
project, or native-reader output mode. Project packaging shares the front half
of the pipeline with portable source output, but additionally resolves local
imports, resources, and module boundaries.

```mermaid
flowchart TD
    A["input.py"] --> B["ast.parse"]
    B --> C["scope, reflection, and semantic scan"]
    C --> D["builtin and import indirection"]
    D --> E["names, integers, and constant pool"]
    E --> F["Dataflow Shield"]
    F --> G["String Vault"]
    G --> H["control-flow flattening CFF"]
    H --> I["integrity binding and AST compile validation"]
    I --> J["ProtectedModuleArtifact"]
    J --> K{"packaging mode"}
    K --> L["plain output.py"]
    K --> M["Marshal capsule"]
    K --> N["ZIP facade / Raw Ledger"]
    N --> O{"native target"}
    O --> P["Python reader"]
    O --> Q["Windows .pyd"]
    O --> R["Android .so"]
```

`pipeline.py` uses `_apply()` as the common boundary for AST passes. Each pass
records its start time, starts the heartbeat, visits the tree, calls
`ast.fix_missing_locations()`, validates the result with `compile()`, and
records node counts and duration. When a transformation exceeds its configured
budget, encounters an unsafe construct, or fails validation, the project can
fall back to a lower-intrusion representation. It does not force a structure
to become more complex merely for appearance when semantic safety cannot be
proved.

### 2. AST, Scope, and Transformation Safety

#### What it does

The main source transformations use Python AST nodes as both input and output.
The tree preserves statements, expressions, functions, classes, exception
regions, and scope relationships. This lets the passes work on syntax rather
than applying regular-expression replacements to source text.

#### Why it exists

Text replacement cannot reliably distinguish a local variable from an
attribute, string content, import alias, or reflected public name. AST does
not solve every dynamic Python behavior, but it exposes node kinds and scope
boundaries so the implementation can separate safe rewrites from structures
that should be preserved.

#### Inputs and internal steps

1. `ast.parse()` converts the input text into a tree.
2. Pre-scans identify scope declarations, dynamic imports, reflection,
   generators, async functions, resource access, and local-secret patterns.
3. `NodeTransformer` passes visit the tree in configured order.
4. Each pass fixes missing locations and validates the result with `compile()`.
5. Project packaging processes each module separately and wraps the result in a
   `ProtectedModuleArtifact`.

#### Output and fallback

The result remains executable code for the target Python version, or a module
payload for a later packaging stage. A function or module that cannot be safely
transformed is preserved, transformed at lower density, or reported as a
fallback in project diagnostics. A fallback is an explicit semantic safety
decision, not a silently swallowed error.

#### Cost and limits

AST processing raises the cost of source-format and fixed-template recovery. It
does not stop an attacker from capturing the semantics currently passed to
`compile()`, `exec()`, or a final function boundary.

#### Source entry points

`pyobfuscator/core/pipeline.py`, `pyobfuscator/core/config.py`, and the grouped
passes under `pyobfuscator/transforms/`.

### 3. Name Renaming: Only Safe Bindings Change

#### What it does

`VariableRenamer` gives deterministic-random names to local, non-public
identifiers and updates their definitions and references together. Generated
names follow Python identifier rules and avoid runtime helpers, reserved names,
public interfaces, and cross-module boundaries.

#### Internal flow

```text
enter function/class/module scope
 -> collect assignments, parameters, imports, and references
 -> read global/nonlocal declarations and reserved names
 -> exclude public reflection and project interfaces
 -> build old_name -> new_name mapping
 -> rewrite only safe definitions and uses in that scope
 -> leave scope and restore the parent mapping
```

Attribute access such as `obj.name`, string API names, and public names that may
be read through reflection are not treated as ordinary local variables. Project
packaging also preserves import interfaces that must remain stable between
modules. This is why the pass is not a global `replace()` operation.

#### When it skips

With `global`, `nonlocal`, closure capture, dynamic `globals()`/`locals()`,
public module interfaces, or reflection-sensitive names, the pass narrows its
scope or preserves the name. Incorrect renaming is more damaging than leaving
one name readable, so this pass is deliberately conservative.

#### Source entry point

`pyobfuscator/transforms/structure/rename.py`, class `VariableRenamer`.

### 4. Builtin and Import Indirection

#### BuiltinObfuscator

This pass safely indirects some direct calls to standard builtins when the name
is not shadowed by a local or global binding. Common targets include `print`,
`input`, and `open`; `--capability NAME` can request an additional direct
builtin. The runtime call goes through a generated capability/indirection path
and its context can participate in real ticket, witness, or binding
calculations.

It does not mechanically rewrite every name. Scope-sensitive functions such as
`globals()`, `locals()`, and `vars()`, user-shadowed builtins, and reflection-
sensitive calls are preserved. The goal is to reduce obvious static call-site
labels, not to hide Python's builtin table.

#### ImportDynamicer

Portable single-file mode can indirect some import operations and reduce the
visibility of direct import text. ZIP project mode must preserve the import
closure, so `project.py` retains required cross-module semantics and constructs
its own route-backed finder.

Static AST discovery cannot know every module name assembled at runtime. When a
program uses a runtime string with `importlib.import_module()` or equivalent,
the builder requires repeated `--include-module dotted.name` entries. It then
fails at build time instead of emitting a release with a missing dependency.
Resources can be explicitly included with `--include-resource PATH`.

#### Source entry points

`pyobfuscator/transforms/runtime/builtins.py`,
`pyobfuscator/transforms/runtime/imports.py`, and
`resolve_project()` in `pyobfuscator/packaging/project.py`.

### 5. Integer Constants and the Constant Pool

#### Integer expression transformation

`IntegerObfuscator` rewrites selected integer constants into runtime-equivalent
expressions. The implementation includes bit-slice, split-sum, affine-word,
bitwise, modular, factored, and chain expression families, and may run in more
than one pipeline phase. Each expression must preserve the target Python
version's integer value, evaluation order, and boolean context; this is not
cryptographic encryption.

A constant may become a masked combination of addition, shifts, XOR, and modular
operations that evaluates to the same integer at runtime. This mainly reduces
direct constant scanning and fixed expression matching. It is not an appropriate
place to store a secret key.

#### ConstantPoolBuilder

The constant-pool pass collects suitable integers, encodes them into pool/chunk
storage, and replaces selected sites with indexed lookups. Pool fields must be
actually referenced; large unreferenced tables are not used as the protection
mechanism. Reflection-sensitive locations, special constant identity, or
evaluation-order hazards are preserved.

#### Source entry points

`pyobfuscator/transforms/data/literals.py` and
`pyobfuscator/transforms/data/constant_pool.py`.

### 6. Local-Secret Audit and Verifier Lowering

#### Audit

`LocalSecretVerifierLowering` first scans for high-confidence local
password/key flows, such as comparing input to a static password, and reports
the risk. `--fail-on-local-secret` turns such a finding into a build failure;
`--no-secret-audit` only disables the warning and does not make a local secret
safe.

#### Strict lowering

With `--lower-local-secrets`, only a shape whose input source, comparison,
accepted branch, and static response can be uniquely proven is lowered. The
comparison value becomes a salted `scrypt` verifier and the accepted branch's
static response enters a protected representation. Multiple passwords,
shadowed `input`, dynamic reflection, non-unique binding, or complex side
effects cause the pass to skip.

```mermaid
flowchart LR
    A["input expression"] --> B["find password/key comparison"]
    B --> C{"unique and provable?"}
    C -->|"no"| D["preserve shape and record reason"]
    C -->|"yes"| E["salt + scrypt verifier"]
    E --> F["protect accepted-branch response"]
    F --> G["runtime comparison and original side effects"]
```

This reduces the value of searching for the literal password. It cannot protect
a key that the offline client must ultimately display, and it cannot stop an
attacker from patching the accepted branch or observing native/Python inputs and
outputs. Secrets that require revocation, authorization, or non-exportability
need an external trust boundary; that is outside this project.

#### Source entry point

`pyobfuscator/transforms/security/secret_verifier.py`.

### 7. Dataflow Shield: Make Intermediate State a Real Dependency

#### What it does

Dataflow Shield identifies integer dataflows that can be proven safe, then adds
carriers, masks, and witnesses for functions or assignment regions. Witnesses
are updated along real assignment paths and are consumed by String Vault, CFF,
capability, or module-seal logic.

#### Why this is not random-variable padding

If deleting a variable has no effect on any later result, it is only size noise.
Here, witness values participate in later routing, decoding, or binding
calculations. Changing them can make a later key, tag, descriptor, or state
transition fail. The purpose is to increase the cost of local patching and
single-point recovery, not to add unreachable code.

```mermaid
flowchart TD
    A["real integer assignment"] --> B["carrier / mask update"]
    B --> C["local witness"]
    C --> D["Vault decoder"]
    C --> E["CFF edge decode"]
    C --> F["capability ticket"]
    C --> G["module seal/drift"]
```

#### When it skips

Data whose integer nature cannot be proven, dynamically changing scope,
reflection access, or regions where the rewrite could change side effects are
reduced or skipped. Coverage statistics distinguish real protection from a
pass that simply had no safe target.

#### Source entry point

`pyobfuscator/transforms/data/dataflow_shield.py`.

### 8. String Vault: Shards, Context, and Epoch Updates

#### What it does

When visiting `str`/`bytes` constants, String Vault creates `_StringEntry`
records, assigns them to multiple shards, lanes, and dialects, and replaces the
literal with a decoder call carrying ticket, context, and witness material. The
plaintext is recovered near the use site rather than decoded into one startup
dictionary.

```mermaid
flowchart LR
    A["str / bytes constant"] --> B["entry collection and shard assignment"]
    B --> C["lane payload + epoch"]
    C --> D["header / codebook / descriptor"]
    D --> E["ticket + context + witness"]
    E --> F["runtime decoder"]
    F --> G["plaintext at use site"]
    G --> H["next epoch rewrites payload"]
    H --> F
```

#### Internal steps

1. `visit_Constant()` collects strings and bytes and records their source
   location and use context.
2. `_partition_entries()` divides entries into non-empty shards according to the
   profile.
3. `_shard_dialect()` chooses lane order, field order, and lane style per shard.
4. Payload is stored by lane; headers, codebooks, descriptor epochs, and tickets
   select the correct path.
5. The decoder derives the current key from ticket/witness/context, reads the
   payload epoch, recovers plaintext, computes the next epoch, and writes the
   updated state back.

Vault is therefore not a single `decode(index)` dictionary and not a one-time
XOR. Call sites carry their own context. The strings actually needed at runtime
can still be observed by a debugger, I/O hook, memory scan, or business output.

#### When it skips

Special constant identity, reflection-sensitive contexts, unsafe AST replacement,
or evaluation-order hazards preserve the original constant. Build diagnostics
should report entry count, shard count, dialect, and skip reasons.

#### Source entry point

`StringObfuscator` in `pyobfuscator/transforms/data/string_vault.py`.

### 9. Control-Flow Flattening: From AST to a Real State Machine

This is the module most likely to be misunderstood. CFF does not turn a function
into random `if` statements, and it is not a full Python VM. It rewrites the AST
of safe synchronous functions: the original statements still execute, but
successor relationships that were expressed directly by Python syntax are moved
into a dispatcher with authenticated descriptors.

#### 9.1 Function suitability scan

`visit_FunctionDef()` and `visit_AsyncFunctionDef()` are the entry points. Before
rewriting, a function is checked for:

- an existing atomic capability or atomic Vault transaction marker;
- `yield`, `yield from`, or generator behavior;
- dynamic introspection through `locals`, `vars`, `dir`, `eval`, `exec`,
  `compile`, `currentframe`, or `_getframe`;
- an existing flattening marker;
- a real CFG block count beyond the profile budget;
- the absence of a usable relay;
- generated AST that fails target-Python `compile()` validation.

When a check fails, the function is skipped or falls back to another validated
pass. This preserves `try/finally`, closures, frames, and side-effect order
instead of pursuing 100% coverage.

#### 9.2 Scope, docstring, and declarations

`_flatten_function()` deep-copies the function body, preserves the first
docstring, and uses `_ScopeDeclarationHoister` to extract `global` and `nonlocal`
declarations. After generating the dispatcher, the docstring, scope declarations,
and new state program are restored in the proper order. Local variables remain
Python locals; closure cells and public reflection boundaries are not rebuilt
arbitrarily.

#### 9.3 Reverse-compiling statement sequences

`_compile_sequence()` processes the body from the end toward the beginning
because each current block needs to know its normal successor. `_compile_statement()`
converts statements into internal blocks:

| Internal block | Real meaning |
| --- | --- |
| `linear` | Run statements, then take one successor |
| `branch` | Evaluate the original condition and choose true/false successor |
| `jump` | Preserve `break`, `continue`, or an explicit jump |
| `terminal` | Preserve the real `return` or `raise` termination |
| `for_init` / `for_head` | Preserve iterator setup, iteration, and exhaustion |
| `relay` | Update real state material, then forward to a successor |
| `exit` | Normal function completion |

The true and false arms of `if`, loop back-edges, `for...else` exhaustion,
and `break`/`continue` targets are established at this stage. Original AST
statements are not turned into strings and executed through `eval()`.

#### 9.4 State IDs and the reachable graph

The implementation first creates an exit state, reverse-compiles statements,
and obtains the entry state. It then adds the exit block, removes unreachable
blocks, expands relay/alias states, and computes case material for each state.
State IDs are random large integers rather than consecutive `0, 1, 2` values,
so a static reader cannot infer order from a simple counter. Every reachable
state must still correspond to a real statement, branch, loop, or state update.

#### 9.5 How edge descriptors encode successors

Every edge receives a descriptor. Its logical fields include:

```text
payload + mask + context + turn + witness
```

The target state is not stored as a plaintext constant. At build time, the
candidate target is combined with the source and, when enabled, the module seal
and initial dataflow witness. A simplified shape is:

```python
encoded_target = candidate ^ source
if module_seal_enabled:
    encoded_target ^= module_seal_secret
if dataflow_witness_enabled:
    encoded_target ^= initial_dataflow_witness
payload = ((encoded_target + mask) & word_mask) ^ context
```

At runtime, source, seal, witness, payload, mask, and context recover the target;
material, epoch, route, or descriptor state then advances. Removing an
authentication or drift input does not merely skip a check; it makes a successor
or later decoder state inconsistent.

#### 9.6 Descriptor-store dialects

`_install_edge_descriptors()` selects a real storage layout based on profile and
seed:

| Dialect | Runtime layout |
| --- | --- |
| `parallel` | Payload, mask, and context are stored separately and read by slot |
| `record-permuted` | Field order inside each record is shuffled and descriptor-driven |
| `ring-record` | Logical slots map to physical ring slots and update ring state |
| `xor-record` | Maximum may split record fields into shares and XOR them on read |

These fields must be read, decoded, rewritten, or used in witness calculations.
They are not filler tables; removing a valid field should break authentication or
the state chain.

#### 9.7 Dispatcher dialects

Python 3.9 has no general `switch` statement, so the dispatcher uses nested
`while` and conditional chains. `_build_dispatcher()` can generate:

- `bucket-chain`: select a bucket, then compare cases within it;
- `bucket-tree`: use a binary condition tree to narrow candidates;
- `bucket-fanout`: fan out to several local case chains;
- `bucket-rotated`: rotate tag/bucket material before routing in `maximum`.

The abstract runtime flow is:

```mermaid
flowchart TD
    A["function AST"] --> B["feature safety scan"]
    B --> C["reverse-compile statement sequence"]
    C --> D["linear / branch / loop / terminal blocks"]
    D --> E["random large-integer state IDs"]
    E --> F["reachable-graph cleanup and relay expansion"]
    F --> G["edge descriptors + witness"]
    G --> H["bucket-chain/tree/fanout/rotated dispatcher"]
    H --> I["while state != exit"]
    I --> J["decode successor and execute current block"]
    J --> H
```

The dispatcher is not a failure-only state machine. Business statements,
ordinary branches, loop back-edges, exception termination, and returns all have
to travel through the graph. Unsupported structures are reported as skipped by
CFF rather than being lowered incorrectly.

#### Source entry points

`ControlFlowFlattener`, `_compile_sequence()`, `_compile_statement()`,
`_expand_state_graph()`, `_install_edge_descriptors()`, and `_build_dispatcher()`
in `pyobfuscator/transforms/control_flow/flatten.py`.

### 10. Opaque Predicate Engine

`OpaquePredicateEngine` creates conditions based on real variables, witnesses, or
provable identities so that some edge choices are not represented as direct
constants. It must preserve the original result, short-circuit behavior, and
side-effect order; it is not a universal un-simplifiable predicate. If its
materials are not reliable, or the rewrite could change exception behavior, the
predicate should not be used. The source entry point is
`pyobfuscator/transforms/control_flow/opaque.py`.

### 11. Integrity: Source Binding Is Not Secret Protection

With `--seal-bind`, the integrity pass creates a source-token/normalized-code
fingerprint. At runtime, the output reads its own code, normalizes tokens under
the agreed rules, computes a BLAKE2s digest, and feeds a seal, mask, multiple
drift anchors, and derived local state into real protection paths.

```mermaid
flowchart TD
    A["source tokens"] --> E["BLAKE2s fingerprint"]
    B["ZIP/Raw anchor commitment"] --> F["joint root"]
    C["handoff witness"] --> F
    D["native reader witness"] --> F
    E --> G["seal + drift"]
    F --> G
    G --> H["Vault / CFF / capability / route / record key"]
    H --> I["continue current module or state"]
```

The integrity values are consumed by Vault, CFF, capability, project-route, or
record-key logic. Deleting a single `raise`, changing only one `expected/mask`,
or replacing one route should not restore the original execution chain.
`--no-seal-bind` disables the source/archive Binder only; ZIP/Marshal handoff,
descriptors, tags, Sector commitments, and record authentication remain.

This protects against low-cost tampering and local check bypass. It does not
prevent dynamic extraction by someone who controls the interpreter and can
observe plaintext, function results, and native calls on a valid path.

#### Source entry point

`pyobfuscator/transforms/security/integrity.py`, plus packaging-time handling of
`ProtectedModuleArtifact` and project seals.

### 12. Project Graph and ProtectedModuleArtifact

#### Project discovery

ZIP project mode is not simply a `.py` placed inside a compressed file.
`resolve_project()` derives a source root from the entry point, resolves static
`import`, `from ... import ...`, relative imports, and parent packages, and
organizes local modules and resources into a `ProjectGraph`.

```mermaid
flowchart TD
    A["entry file"] --> B["source-root selection"]
    B --> C["static import closure"]
    C --> D["module and parent-package nodes"]
    A --> E["resource-path scan"]
    E --> F["ResourceSource nodes"]
    D --> G["ProjectGraph"]
    F --> G
    G --> H["per-module AST transformations"]
    H --> I["ProtectedModuleArtifact"]
```

`ModuleSource` represents a source module, `ResourceSource` a resource,
`ProjectGraph` the discovered closure, `ProtectedModuleArtifact` the transformed
module payload plus metadata and seal context, and `PackageBuildResult` the
layer, record, shard, and diagnostic summary.

#### Why dynamic imports fail

Static closure analysis cannot know which module name a runtime string will
construct. The builder therefore reports:

```text
dynamic import ... requires explicit --include-module entries
```

After `--include-module package.module` explicitly adds the candidate, discovery
can continue. Resources are added with `--include-resource PATH`. This is a
diagnosable build-time error rather than a missing dependency silently hidden in
the release.

### 13. ZIP: Legal Startup Facade and Ordinary Layers

#### Ordinary ZIP layer

`-z` or a `zip` item in `--layers` turns the current payload into an executable
ZIP application. The layer generates a bootstrap, descriptors, authenticated
archive entries, a witness root, and optional handoff. The outer file remains a
valid ZIP that Python can run; it does not rely on corrupt ZIPs, multiple EOCDs,
overlapping entries, or parser discrepancies as its primary protection.

The ordinary layer is:

```text
current payload
 -> archive entries
 -> descriptor / witness root
 -> tag and handoff validation
 -> bootstrap recovers the next layer
 -> execute the next layer
```

Entry names, descriptor fields, and witness material are generated with
deterministic naming support. Name randomization is not the security boundary;
the real constraint is that descriptor, payload, archive digest, and handoff
participate in authentication together.

#### Raw Prefix / Sector Ledger path

Project packaging can use a legal ZIP facade plus a preceding Raw Ledger. In
that form, the ZIP Central Directory mainly locates the bootstrap and a small
set of anchors, while module/resource records live in a private record graph in
the raw prefix. The bootstrap should not scan every entry with
`ZipFile.infolist()` to locate business payload; it uses authenticated anchors
and a raw-directory route instead.

```mermaid
flowchart TD
    A["output.py"] --> B["artistic comment prefix"]
    B --> C["Raw Prefix"]
    C --> D["Stage-0 / ledger / record fragments"]
    A --> E["legal ZIP facade"]
    E --> F["bootstrap + small anchor set"]
    F --> G["ZIP anchor root"]
    D --> H["Raw Ledger root"]
    G --> I["joint authentication"]
    H --> I
    I --> J["route-only module/resource lookup"]
    J --> K["lazy current-module or resource opening"]
```

Raw records contain route, offset/length, predecessor/successor, epoch, nonce,
tag, commitment, and ratchet material that genuinely participate in lookup or
authentication. `cursor-chain`, `keyed-bucket`, `rotating-ring`, and `split-bank`
are different record-graph parsers. They must read and update real records; they
must not add dead sectors that can be deleted without changing execution.

Raw Ledger v2 stores each member of the protected inner ZIP as an independent
authenticated frame. At startup, the facade decrypts only the member manifest
and private directory, then verifies every frame tag, ciphertext commitment,
route, epoch, physical range, and predecessor/successor link. This startup pass
reads ciphertext but does not decrypt member payloads. It then exposes an
authenticated archive view to the existing inner bootstrap:

```text
ZIP anchors + Raw Ledger
 -> verify joint root and encrypted member manifest
 -> verify all ciphertext frames and the complete chain
 -> create authenticated archive view
 -> decrypt __main__.py only
 -> inner bootstrap requests individual members from the view
```

The facade no longer concatenates Raw Ledger chunks into a complete legacy ZIP,
does not open such a reconstructed byte string with `ZipFile(BytesIO(...))`, and
does not publish it through `__PYOBF_ARCHIVE__`. The archive view preserves the
ZIP metadata consumed by the existing witness logic, caches only members that
were actually read, and drops those cached references on close. This is a
member-level lazy boundary; an inner legacy bootstrap can still request several
authenticated members while recovering its current payload.

Raw Ledger archive views also reject `infolist()` and `namelist()`. The inner
bootstrap discovers witness records, descriptor banks, and payload records
through one authenticated `resolve_routes(prefix, key, tokens)` boundary. The
view hashes authenticated manifest names with the supplied domain prefix and
route key, returns only the members matching the ordered 16-byte token set, and
never returns the unmatched inventory. The caller independently recomputes each
returned name-to-token mapping and rejects missing, duplicated, replayed,
swapped, malformed, or `__main__.py` results before reading member plaintext.
An ordinary `zipfile.ZipFile` still uses a private compatibility scan inside the
same helper, preserving nested and legacy ZIP execution without exposing that
scan through the Raw Ledger view.

This removes startup-time full member inventory exposure from the protected
archive-view path. It does not yet make the legacy compressed payload itself a
module- or function-level store: the current inner bootstrap may still decrypt
all authenticated payload fragments required to reconstruct its one current
compressed stage. Project module/resource laziness is a separate layer handled
by the route-only project catalog described below.

Historical SGR3 artifacts use a second, project-level route catalog. Current
Android hybrid releases use SGR4, with the same route-only catalog objective:
`adaptive` splits the encrypted module/resource catalog into 2-4 nonempty
shards and `maximum` uses 4-8. Startup verifies the global graph root and every
shard ciphertext commitment without decrypting names. `exists()` and `read()`
derive a keyed route and decrypt only its selected shard; resource traversal
opens shards one at a time and wipes each temporary plaintext view before
continuing. Record payloads remain unopened until the selected module or
resource is read. SGR3 remains read-compatible for historical artifacts.

#### Joint ZIP/Raw root

The anchor root and Raw Ledger root jointly derive project/joint material that
feeds locator keys, record keys, handoff tokens, native-reader material, and
module seals. Extracting only the ZIP or only the Raw Prefix should not produce
an independent executable business chain. Changing an anchor, offset, tag, route,
fragment order, or epoch should break authentication or the state chain before
business output.

This raises the cost of container enumeration, whole-bundle decoding, and
single-point tampering. It is not a guarantee against dynamic debugging. On
first import, the current module's plaintext may still briefly exist as the
`compile()` input.

#### Source entry points

Ordinary-layer and facade/ledger construction lives in
`pyobfuscator/packaging/zip_container.py`; project records and loaders live in
`pyobfuscator/packaging/project.py`. Raw Ledger construction centers on
`_legacy_archive_members()`, `_raw_archive_manifest()`, `_build_raw_ledger()`,
`_encode_raw_directory()`, and `_raw_ledger_runtime_source()`.

### 14. Lazy Module and Resource Loading

#### Modules

Project runtime code registers a finder/loader. Python's import system supplies
the module name; the finder asks the authenticated route-only catalog whether
the module exists and obtains only minimal package metadata. Only when
`exec_module()` needs the current module does the loader open its record,
validate descriptor/tag/epoch, decrypt the current payload, and call
`compile()`/execute.

```mermaid
sequenceDiagram
    participant I as "importlib"
    participant F as "project finder"
    participant R as "route-only reader"
    participant L as "record ledger"

    I->>F: "find_spec(name)"
    F->>R: "module_exists(name)"
    R->>L: "keyed route lookup"
    L-->>R: "exists + package flag"
    R-->>F: "minimal metadata"
    I->>F: "exec_module(name)"
    F->>R: "read_module(name)"
    R-->>F: "only current module payload"
    F->>F: "compile and execute current module"
```

Each module record has an independent key, descriptor, nonce, epoch, and record
chain. Its state advances independently, so valid conditional imports, circular
imports, repeated imports, and `reload()` do not change business semantics based
on import order.

#### Resources

The resource facade supports the project's `importlib.resources` paths:
`files()`, `iterdir()`, `joinpath()`, and text/binary reads. Resource-name lookup
is route-backed like module lookup. `read_text()` or `read_bytes()` opens and
authenticates only the current resource record and advances its epoch; it does
not turn every resource into a plaintext startup dictionary.

#### Cost and limits

Lazy loading narrows startup plaintext and the scope of one `compile()` hook,
which makes one-shot whole-project dumping less efficient. An attacker can still
import every module and request every resource, observing each item eventually.
Lazy loading reduces exposure at once; it does not make secrets disappear.

### 15. Marshal Capsules and Layer Handoffs

`-m` creates a Marshal capsule bound to the CPython minor version; it is not a
portable cross-version bytecode format. Runtime code checks Python version before
consuming handoff material, validates descriptors/tags, and only then permits
`marshal.loads()`. Version/platform mismatch is an environment diagnostic; other
protection failures use the uniform runtime failure path instead of exposing
release tracebacks.

For `--layers zip,marshal,zip`, the order is outermost to innermost. Each
adjacent boundary gets an independent token: an outer layer authenticates before
handing the token to the next layer, and the next layer consumes it once. The
token participates in descriptor keys, record chains, payload opening, and the
final tag. Layering is therefore not simply “strip everything and decode one
bundle”; an extracted inner layer cannot run independently without its handoff
context.

```mermaid
flowchart LR
    A["outer ZIP authentication"] --> B["handoff token"]
    B --> C["Marshal version check"]
    C --> D["inner descriptor/tag"]
    D --> E["next handoff"]
    E --> F["project root or final source"]
```

The non-layered legacy `-m` behavior remains compatible; the corresponding
boundary handoff is added only when adjacent layers actually exist.

#### Source entry points

Layer parsing, project construction, and handoff orchestration live in
`pyobfuscator/packaging/project.py`; ZIP descriptor and handoff logic lives in
`pyobfuscator/packaging/zip_container.py`.

### 16. Native Sector Reader: What Enters `.pyd`/`.so`

A native target does not automatically compile the whole Python project into a
C extension. The Windows `.pyd` and Android `.so` primarily handle:

- Stage-0 and Main Reader loading plus cross-region handoff;
- opening the Sector Graph/Raw Ledger, route derivation, and record selection;
- startup verification of all catalog ciphertext commitments without catalog
  plaintext;
- query-time decryption of one keyed route shard and short-lived sequential
  shard views for resource traversal;
- catalog, descriptor, tag, commitment, and epoch/ratchet validation;
- XChaCha20-Poly1305 record decryption and memory cleanup;
- a controlled native-core boundary and restricted Function IR executor.

Ordinary Python business code, functions that cannot be safely lowered, third-
party modules, and most Python semantics remain with the Python runtime. After
the native reader authenticates a record, the project loader gives only the
current module to `compile()`. The `.pyd`/`.so` is therefore part of the sealed
container/runtime, not a claim that all source was automatically compiled and
became safe.

For a module containing lowered functions, the authenticated `PYO_MOD4` module
envelope carries the private bridge identifier and a 32-byte module ticket.
The loader injects only that identifier as a bound native transaction before
compiling the current module. Bridge identifiers are deterministically
collision-checked against source bindings; they are not a public
per-business-function API. `PYO_MOD3` remains a legacy read path for older
artifacts.

```mermaid
flowchart TD
    A["ZIP bootstrap"] --> B["Stage-0 native adapter"]
    B --> C["cross-region descriptor / witness"]
    C --> D["Main Reader"]
    D --> E["Sector route + authenticated record"]
    E --> F["lazy current-module/resource opening"]
    F --> G["Python loader compiles current payload"]
```

The Windows target is `win-x64-abi3`, intended for CPython 3.9+ through the
limited ABI. The Android target is `android-arm64-api24`; a C-ABI `.so` handles
sector opening, while Pydroid device execution still needs separate target-
environment acceptance. Missing MSVC, Python headers, Android NDK, target ABI,
or a pinned LLVM toolchain must produce a clear build failure rather than an
automatic substitute.

Native backends are:

- `internal`: auditable, reproducible native-variant generation in the project;
- `llvm`: strict opt-in, requiring `--llvm-toolchain` validation of absolute
  paths, SHA-256, version, target flags, pass probe, and ABI probe; failure must
  not silently fall back to `internal`.

The external LLVM backend is limited to generated route/parser/handoff helpers.
It must not transform Monocypher, BLAKE2s, XChaCha20-Poly1305, the Python ABI
adapter, or cleanup paths.

#### Android Maximum hybrid release

Android Maximum can additionally publish an authenticated hybrid runtime when
the O-MVLL, Android CPython ABI SDK, and Cython manifests are all pinned and
validated. This is function-selective rather than a claim that arbitrary Python
was compiled to C:

- a statically proven Native IR v2 function can win the AOT candidate and run
  as a dedicated native transaction;
- a separately audited, fixed Cython candidate can win where its restricted
  CPython contract is valid;
- dynamic or unsupported functions remain in the protected Python module.

Each function has one final backend only. Candidate generation is not a release
claim: the publication report distinguishes eligible, compiled, validated,
selected, published, and routed functions. A winner's Python body is replaced
by a small authenticated facade, so the original winning body does not pass to
Python `compile()`. The Sector record, opaque route, module ticket, epoch,
ratchet, ABI, image digest, and backend manifest digest are bound together.

Current hybrid output uses Prefix V5 and SGR4:

```text
output.py
  1  clear, authenticated Stage-0 gate bootstrap
  2  encrypted Main Sector Reader image
  3  encrypted SGR4 Sector graph / raw ledger
  4  encrypted AOT ELF image, when an AOT winner exists
  5  encrypted Cython ELF image, when a Cython winner exists
```

The Stage-0 gate is the one clear image because it is the authenticated V5
bootstrap. Every other section is independently compressed with deterministic
STORE, raw DEFLATE, or LZMA selection, then protected with
XChaCha20-Poly1305. Descriptor metadata binds the codec, raw/packed/cipher
sizes, digests, nonce, tag, ordinal, target, profile, variant, and header
coverage. Replacing, copying, deleting, or downgrading a section, route,
record, ticket, epoch, manifest, or anchor must fail before business success.

For V5, Python writes and loads only `libpyo_gate.so`. It does not receive or
directly `CDLL` the Sector, AOT, or Cython plaintext images. The gate verifies
the V5 joint binding, opens a current record, issues a short-lived lease, and
then authenticates, stages, rechecks, and loads the required image. Standard
Android `ctypes` cannot portably load encrypted in-memory ELF, so the gate uses
a private temporary file when needed. It validates its path, permissions,
device/inode, size, digest, and `/proc/self/maps` relationship before and after
loading, and cleans up staged material on failure and close.

Gate and Sector runtime images are ARM64 API 24 `ET_DYN` objects with narrow
export allowlists and hidden non-ABI symbols. The Android build verifies
RELRO, immediate binding, a non-executable stack, stripped debug sections,
FORTIFY/stack-protector flags, and build-path remapping. The reports expose
path-free facts for the actual embedded gate and Sector images under
`runtime_images.stage0` and `runtime_images.sector`, including SHA-256, size,
ELF type/machine, exported symbols, needed libraries, section names, API
level, and RELRO/NOW/NX checks. Those records occur in both
`--native-publication-report` and `--native-size-report`.

Release ELF sanitization is mandatory, not best-effort cleanup. The pinned
Android CPython ABI SDK manifest includes an absolute `llvm-objcopy` path and
its SHA-256; every final linker output is processed with
`llvm-objcopy --remove-section=.comment` before it can be published. Final
ELF inspection runs after that stage and rejects debug or `.comment` sections,
Windows absolute build-path evidence, and any explicitly supplied prohibited
plaintext value. Sanitization and inspection facts are included in the
verified release inputs and protection fingerprint. This is a concrete leak
reduction policy, not a claim that selective AOT/Cython lowering converts
arbitrary Python or can automatically eliminate every possible plaintext.

The Android gate guard is deliberately limited. In `strict` mode it fails
closed on a nonzero tracer PID, unexpected preload state, known injection
runtime mapping markers, or invalid staged-image mapping/permission facts. In
`audit` mode it records diagnostic state for a non-release build. Guard stages
are bound to gate open, lease issue, post-Sector acquire, dispatch, and ratchet
commit. This is local anti-analysis friction, not a trusted execution
environment or an assurance against an attacker who owns the process.

#### Source entry points

`pyobfuscator/packaging/native_sector.py`; native C sources, adapters, vendored
crypto, and build notes are under `native/`. Protocol details are in
`native/SECTOR_GRAPH_V3.md` and `native/SECTOR_GRAPH_V4.md`.

### 17. Native Function IR v2: Implemented Boundary

Native-target builds perform conservative automatic lowering before the ordinary
AST protection pipeline. The analyser lowers a function only when its signature,
reads, value types, and control flow can be proven to fit the restricted native
executor. An eligible function retains its Python name, signature, and
annotations, but its body becomes a small facade. That facade sends an opaque
24-byte route, a private module ticket, and the argument tuple to the native
bridge. For the generic Native IR compatibility path, the protected body is
encoded as `PYOFIR2`, stored as an independently authenticated kind-`2` record,
and not placed in Python module source. Current Android V5 hybrid winners take
the backend-bound AOT/Cython transaction path instead: kind-`3`/kind-`4`
metadata binds their ELF image and manifest, while the original winning body is
not stored as `PYOFIR2` in module source.

`PYOFIR1` / `PYOARG1` / `PYORES1` remain reader compatibility formats for old
artifacts. New lowering emits `PYOFIR2` / `PYOARG2` / `PYORES2`; a rejected v2
candidate is kept as protected Python, not silently downgraded to a weaker IR.

```mermaid
sequenceDiagram
    participant P as Python caller
    participant F as Compiled facade
    participant R as Native Sector Reader
    participant I as C IR executor

    P->>F: call typed function
    F->>R: execute_bound(route, module ticket, arguments)
    R->>R: route lookup + kind-2 authentication
    R->>R: verify PYOFNC2 route + ticket binding
    R->>R: decrypt only this IR record
    R->>I: validate PYOFIR2 + PYOARG2
    I-->>R: typed PYORES2 result
    R->>R: ratchet record after success, wipe IR
    R-->>F: converted Python result
    F-->>P: return
```

#### Module-bound native transaction

Current module records use `PYO_MOD4`: alongside protected source and seal
metadata, each contains a deterministic 32-byte ticket derived from the project
token, target, profile, variant, module identity, module seal/drift metadata,
and exact protected source bytes. A v2 function record is a `PYOFNC2` envelope
containing the same ticket, its opaque route, and the `PYOFIR2` program. Native
`execute_bound(route, ticket, args)` requires constant-time ticket equality and
exact route equality before handing the program to the executor.

This is a release-artifact integrity relationship, not a device, identity,
account, or license check. With `--seal-bind`, the ticket also incorporates the
real module seal/drift context. With `--no-seal-bind`, only that source/archive
Binder relation is removed: Sector root authentication, record tags, routes,
epochs, ratchets, `PYOFNC2`, and native record authentication remain active.

#### v2 lowering contract

| Property | Required shape |
| --- | --- |
| Definition | Top-level synchronous `def`; no decorator or type comment |
| Signature | Ordinary positional parameters only; no positional-only, keyword-only, defaults, `*args`, or `**kwargs` |
| Types | Arguments are exact `bool`, `int`, `str`, or `bytes`; return is one supported exact type or `None` |
| Statements | Local assignment, `pass`, typed return paths, and structured control flow only |
| Reads | Parameters, proven locals, encoded constants, and the fixed capability forms below |
| Expressions | Unary `not/+/-/~`, arithmetic/bitwise operators, comparisons, same-type text/bytes concatenation or repetition, and short-circuit `and` / `or` |
| Control flow | `if` / `elif` / `else`; nested `for name in range(...)`; structured `while`; `break`, `continue`, and loop `else` |
| Effects | No general callable bridge, mutation, imports, exceptions, Python containers, or unmodelled side effect |

`for` accepts only statically recognized `range(stop)`, `range(start, stop)`,
and `range(start, stop, step)` forms, including negative steps, without
materialising a Python `range`. `while` is permitted only when condition and
body fit the same local-only subset. The compiler lowers this into authenticated
basic blocks, local loads/stores, comparisons, and jumps; it does not recreate a
Python function or implement the Python iterator protocol. A zero range step,
malformed program, invalid edge, an explicit execution bound, or resource
failure fails closed before success or ratcheting.

#### Arbitrary-precision integers and transaction resource semantics

V2 integers use canonical signed-magnitude encoding and a native base-2^32 limb
representation, rather than signed-64-bit truncation. The executor implements
Python-style floor division/modulo, comparisons, shifts, and two's-complement
conversion for negative bitwise operations. New v2 lowering emits
`max_steps = 0` and `max_value_bytes = 0`. The fields remain authenticated
compatibility metadata for old records, but V5 never treats either zero or a
nonzero legacy value as a runtime execution or encoded-value policy limit.

| Constraint | Limit / rule | Failure behavior |
| --- | ---: | --- |
| Arguments | 32 | bare `RuntimeError()`, never Python fallback |
| Constants / instructions | authenticated `u32` counts and exact image framing | reject malformed IR or checked-allocation failure |
| Operand stack / locals | authenticated `u16` counts and exact CFG/type validation | reject malformed IR or checked-allocation failure |
| Wire framing | authenticated `u32` lengths; exact parse and no trailing data | reject before execution |
| Encoded value | no V5 policy cap; `max_value_bytes` is compatibility metadata | fail closed; never truncate or wrap |
| Temporary allocation | checked `size_t` arithmetic, allocator result, and OS/process limits | fail closed and wipe owned memory |
| Transaction work | no V5 policy work budget; `max_steps` is compatibility metadata | malformed/authentication/runtime failure does not ratchet |

The V5 native reader and Android AOT runtime preserve `max_steps`,
`max_value_bytes`, and `max_temporary_bytes` in authenticated compatibility
metadata, including record/header equality checks. They do not impose a
strategy work, value, or temporary-memory policy. The physical boundary is the
exact parsed image plus checked `size_t` arithmetic, allocation results, and
process/OS limits. Malformed data, overflow, allocation, authentication, guard,
and native runtime failures still fail closed and do not update the current
record epoch.

Text and bytes support concatenation and repetition subject to the same framing
and physical resource constraints; Python-compatible negative repetition returns
an empty sequence. A zero left shift returns zero without forcing an enormous
non-negative shift count through a fixed-size conversion. Negative shifts,
division by zero, invalid bigint encodings, explicit-bound failures, and resource
exhaustion use bare `RuntimeError()` and never silently switch to Python. V1
records retain their historical `1 MiB` value and `8 MiB` blob limits.

#### Fixed native capabilities

The executor is not a general Python-call bridge. Capability IDs are
authenticated within the IR and are limited to these fixed forms:

| Capability | Accepted Python shape | Native contract |
| --- | --- | --- |
| Constant-time comparison | `hmac.compare_digest(left, right)` | same-type `str` or `bytes`; native text comparison is ASCII-only |
| BLAKE2s | `hashlib.blake2s(data, key=optional_key, digest_size=32).digest()` | bytes input; optional bounded bytes key; exactly a 32-byte digest |
| Big-endian decode | `int.from_bytes(data, "big", signed=False)` | bytes input exactly 2, 4, or 8 bytes |
| Big-endian encode | `value.to_bytes(width, "big", signed=False)` | non-negative value, width exactly 2, 4, or 8, and value must fit |

Dynamic algorithm names, arbitrary methods/functions, dynamic attributes, and
general Python object lifetimes are not capabilities. They cause an explicit
Python fallback rather than an imitation VM.

#### Exact fallback and diagnostics

Methods, nested/decorated functions, defaults, untyped parameters, closures,
generators, async functions, arbitrary calls, dynamic imports, globals/locals,
attributes, subscripts, containers, complex exceptions, context managers,
reflection, frame/`inspect`/`__code__` use, recursion, and unsupported loops
remain protected Python. Build logs report module, function, line,
classification, and reason, such as `dynamic-call`, `closure`,
`unsupported-loop`, `unbounded-value`, or `resource-budget`. Pass
`--native-ir-report PATH` for lowered/fallback records, capability totals,
maximum loop depth, instruction count, bigint width, and budget data.

#### Native-only record boundary

Kind `2` records have zero flags and are inaccessible through ordinary
module/resource `read`, `exists`, and `children` APIs. Only `execute_bound` can
query current v2 records. Under the reader lock it authenticates and decrypts
one record, verifies the `PYOFNC2` ticket/route envelope, then validates exact
lengths, value types, operands, CFG reachability, stack/local shapes,
capabilities, and every typed return path. Legacy `PYOFIR1` is available only
through its unbound compatibility entry point; a bare `PYOFIR2` record is
rejected.

The record epoch advances only after execution and result encoding both
succeed. Malformed arguments/IR, arithmetic failure, missing routes, and all
other failed calls do not ratchet. Plaintext IR, envelopes, bigint limbs,
temporary values, validator state, execution stack, and native result buffers
are wiped on cleanup. Windows exposes `execute_bound` through the abi3 reader;
Android exposes `pyo_android_sector_execute_bound` through its C ABI. Neither
target reconstructs a Python code object for a lowered body.

This boundary matters, but it is not a trusted execution environment. A process
controller can observe arguments/results, repeatedly call the transaction,
trace native behavior, dump a record while in use, or reverse-engineer the
executor. Native IR v2 removes the lowered body from Python `compile()` and
moves it into an authenticated native path; it does not promise absolute
confidentiality. Android Maximum adds the limited native guard described above,
but does not add device binding, licensing, account management, network
authorization, or a trusted execution environment.

### 18. Configuration, Profiles, and Determinism

`adaptive` and `maximum` implement the same semantics and fallback rules. They
differ mainly in state-graph budgets, Vault shard/dialect counts, ZIP/ledger
dialects, record-fragment density, and native cold-path cost. `adaptive` targets
normal interaction and smaller outputs; `maximum` accepts larger artifacts and
longer builds while still requiring semantic validation.

`seed` and `--variant-id` drive names, state IDs, Vault shards, CFF
dispatcher/descriptor layouts, ZIP grammar, Sector record layouts, and native
helper variants. With identical input, profile, target, variant, pinned toolchain,
and key inputs, builds should be byte-reproducible. Changing seed or variant
changes the build variant; it is not the sole security measure.

```text
same input + seed + profile + target + variant + toolchain
    -> same AST transformation result
    -> same descriptor/record layout
    -> same native variant
    -> same output bytes
```

### 19. Logs, Heartbeats, Budgets, and Verification

Build logs tell developers which real protections were enabled, which structures
were skipped, and how long they took. They should not expose internal structure
in a release runtime. Important statistics include:

- pass duration, node growth, and validation result;
- CFF function count, dispatcher dialect, descriptor store, edge/state counts,
  and fallback reasons;
- Vault entries, lanes, shards, dialects, tickets, and epoch rewrites;
- project modules, resources, catalog, ledger fragments, record chains, and
  handoffs;
- native target, backend, variant, toolchain fingerprint, and output size;
- failure reasons, skip reasons, and current heartbeat.

Conversion and native-build phases retain progress reporting, interruptibility,
and profile budgets. Generated AST, Marshal, ZIP, and native records should pass
syntax, authentication, target-version, and semantic smoke checks before being
written as a successful output; a failed build should not leave a misleading
half-product.

Use four verification layers:

1. **Structural**: `py_compile`, AST recompilation, readable ZIP, and correct
   native ABI/ELF/target metadata.
2. **Semantic**: compare original, transformed, packaged, and final execution for
   stdout, stderr, exit code, exception type, global state, reflection, and
   resource access.
3. **Integrity negatives**: after changing an anchor, route, descriptor, tag,
   epoch, record, handoff, native reader, or source fingerprint, fail before
   business output.
4. **Coverage**: confirm that an unimported module is not fully plaintext at
   startup, and that dynamic imports/resources are either explicitly discovered
   or explicitly rejected.

### 20. How to Read Generated `output.py`

For ordinary source output, use this order instead of reading from line one:

1. Locate the outer integrity and runtime helpers and confirm whether
   `--seal-bind` is enabled.
2. Separate module initialization, Vault decoders, Dataflow witnesses, CFF
   dispatcher code, and business blocks; they have different responsibilities.
3. Start from the `exit` state, dispatcher conditions, and edge descriptors to
   reconstruct the state graph.
4. Follow the ticket, context, witness, route, and epoch at a concrete call site
   instead of searching for one universal `decode` function.
5. For ZIP output, identify the facade/bootstrap first, then descriptors,
   anchors, handoff, and Raw Ledger; do not treat the Central Directory as a
   complete business catalog.
6. For native output, confirm target/ABI first, then trace Stage-0, Main Reader,
   Sector routes, record authentication, and the lazy-read boundary.

This reading order also reflects the maintenance boundary: AST passes own
semantics, packaging owns payloads and records, and the native reader owns
container authentication and lazy access. No layer should use “harder to read” as
a reason to skip semantic validation.

### 21. Runtime Helpers, Optional Passes, and Compatibility Shims

The main pipeline is intentionally smaller than the complete `transforms/`
directory. The repository contains experimental, legacy, and compatibility
implementations because they are useful for regression comparisons and older
imports. Their presence in the source tree does not mean that every pass runs
for every CLI invocation.

#### 21.1 Actual default pass order

For ordinary source transformation, `pyobfuscator/core/pipeline.py` performs
this high-level sequence. A pass can still skip an individual node after it is
entered:

```text
parse source
  -> optional local-secret audit/lowering
  -> builtin literal normalization
  -> integer/literal rewriting
  -> docstring removal and type-hint removal
  -> import indirection, unless imports are preserved for project packaging
  -> optional exception tracing
  -> scope-aware variable rename
  -> seal binding allocation
  -> builtin capability indirection and main-guard rewrite
  -> Dataflow Shield
  -> String Vault
  -> production ControlFlowFlattener
  -> integer rewriting and ConstantPoolBuilder
  -> AST validation and unparse
  -> source-token or code-object integrity binding
```

The order is part of the semantics. Names must be classified before rename;
preserved cross-module imports must be reserved before local rename; and seal
or drift names must be allocated before Vault, CFF, and capability consumers
are generated. Every `_apply()` step fixes locations and compiles the
intermediate AST, so invalid syntax is not accepted as a successful pass.

| Component | Default status | Responsibility | Typical skip or fallback |
| --- | --- | --- | --- |
| `core/pipeline.py` | default entry | orchestrates passes, validation, logs, integrity, and output | rejects invalid configuration |
| `core/config.py` | default policy | profile budgets and feature switches | unsupported profile is rejected |
| `core/security_audit.py` | optional audit | finds source-evaluable input/password comparisons | reports findings, not confidentiality |
| `runtime/builtins.py` | default | rewrites safe `True`, `False`, and `None` forms | scope-sensitive names stay unchanged |
| `runtime/imports.py` | default when enabled | converts simple imports to runtime import expressions | preserved for project packaging or unsafe cases |
| `runtime/injectors.py` | mixed | metadata stripping, capability helpers, optional injectors | each helper has its own safety checks |
| `runtime/side_effects.py` | optional/legacy | synthetic initialization-like effects | not a default security boundary |
| `structure/rename.py` | default | scope-aware private identifier rename | preserves reserved/public/reflective names |
| `data/literals.py` | default | integer and literal expression rewriting | skips unsafe values |
| `data/constant_pool.py` | default | splits and reconstructs literal material | keeps unsupported constants |
| `data/string_vault.py` | default | sharded runtime string recovery | skips unsafe strings |
| `data/dataflow_shield.py` | default | stateful dataflow material for real values | skips unsafe scope/side-effect patterns |
| `data/portable_vm.py` | explicit/reference | lowers a restricted function subset to AST IR | reports unsupported syntax |
| `control_flow/flatten.py` | default | production CFF and descriptor dispatcher | skips unsafe functions |
| `control_flow/opaque.py` | supporting | predicates used by real guards and routes | does not protect code alone |
| `control_flow/anti_analysis.py` | optional/legacy | opaque-predicate pyramids | not enabled by default |
| `control_flow/tiered.py` | legacy | older layered literal and state-machine pass | `ENABLE_LEGACY_TIERED=False` |
| `control_flow/apocalypse.py` | legacy/experimental | older junk and chain state machine | `ENABLE_LEGACY_APOCALYPSE=False` |
| `control_flow/junk_blocks.py` | helper/legacy | synthetic computation templates | not a primary mechanism |
| `security/integrity.py` | default when enabled | source/code binding and seal/drift material | `--no-seal-bind` disables binder layer |
| `security/secret_verifier.py` | optional | narrow local password-comparison lowering | refuses ambiguous or reflective shapes |
| `packaging/project.py` | ZIP/project path | resolves modules/resources and assembles layers | dynamic imports need explicit inclusion |
| `packaging/zip_container.py` | ZIP path | authenticated facade, handoff, and ledger | invalid layer metadata fails the build |
| `packaging/native_sector.py` | native path | target, reader, sector, and backend orchestration | missing toolchain/ABI fails closed |
| `utils/log.py`, `utils/names.py` | supporting | progress/heartbeat and deterministic names | do not provide protection alone |

#### 21.2 Metadata helpers

`DocstringStripper` removes a leading string expression from modules, functions,
and classes. `TypeHintStripper` removes function annotations and turns
value-bearing annotated assignments into ordinary assignments. These steps
reduce readable documentation and declaration metadata, but they are not
encryption and can affect code that inspects `__doc__`, `__annotations__`, or
related public reflection values. Such code needs semantic tests and may need
to stay out of this path.

`SnippetPool` harvests simple statements and can give deep-copied material to
an injector. It rejects snippets containing `yield`, `await`, and related
asynchronous constructs. Harvesting alone has no runtime effect; it matters
only when an optional injector consumes the pool.

#### 21.3 Runtime capability indirection

`MainDisguiser` is the active runtime helper in the default path. It performs
two related jobs:

1. A `__name__ == '__main__'` guard is moved into a generated selector/state
   machine. The generated code obtains the module namespace through a runtime
   expression instead of retaining one stable tuple route.
2. Configured direct builtin calls, by default `print`, `input`, and `open`,
   become per-callsite helpers. Each helper reconstructs its builtin name from
   shuffled key shares, validates ticket/descriptor state, updates its epoch
   and codebooks, and resolves the callable from the current builtin namespace.

The helper is conservative. `globals`, `locals`, `vars`, `eval`, `exec`,
`compile`, `__import__`, and `getattr` are scope-sensitive or unsafe and are
not automatically redirected as ordinary capabilities. A local or global
binding that shadows a builtin also prevents redirection. `--capability NAME`
can add an allowed portable callable builtin, but its behavior still requires
testing.

When seal binding is active, module drift values are read by capability state,
so the helper participates in the integrity graph rather than being a cosmetic
wrapper. With `--no-seal-bind`, capability routing remains, but the optional
source/archive seal and drift context is not injected.

#### 21.4 Import indirection and its boundary

`ImportDynamicer` changes simple `import x` and `from x import y` statements
into assignments driven by `__import__`. This removes a stable static import
shape for standalone source output. Project packaging normally preserves
imports while resolving the local graph, because package identity, relative
imports, cycles, and cross-module names must remain correct. Dynamic imports
that cannot be proven from source are not guessed; the build requires explicit
`--include-module` entries.

Import rewriting is not module encryption and cannot discover a name assembled
at runtime. A packaged project must explicitly cover every dynamic module and
resource it needs.

#### 21.5 Optional exception tracing

`ExceptionInjector` is controlled by `EXCEPTION_TRACE_ENABLED`, disabled in the
default configuration. When enabled, it wraps selected assignments and
expressions that may raise, updates a rolling trace in `except`, `else`, and
`finally`, and re-raises the original exception. It avoids generators and
async statements and applies a conservative candidate check.

The trace makes real execution state available to integrity logic; it is not
an exception hijacker, traceback-hiding system, or binder replacement. Code
that depends on exception identity, traceback shape, or unusual `finally`
behavior must test those contracts before enabling it.

#### 21.6 Side-effect and fake-structure helpers

`SideEffectInjector` can insert attribute writes or a small fake logger class.
`FakeImportTrap`, `FakeClassInjector`, and `FakeDecryptRoutine` in
`runtime/injectors.py` are helper/experimental surfaces, not proof of a
stronger release boundary. A generated operation is meaningful only when its
deletion changes real authentication, routing, output, or required state. If
deleting it has no effect, it is analysis noise.

The same rule applies to `CryptoFakeInjector`. Its S-boxes, modular-power
expressions, and byte tables may resemble cryptography, but they do not replace
the authenticated cryptography used by ZIP/Sector records. They must not be
described as encryption or secret storage.

#### 21.7 Legacy control-flow passes

`AntiDecompile` creates deep opaque-predicate pyramids and synthetic branches.
`TieredObfuscator` is an older layered string/integer and simple state-machine
pass. `ApocalypseObfuscator` combines older fake predicates, live junk, dead
blocks, and a chain state machine. `junk_blocks.py` supplies synthetic
templates involving classes, iterators, context managers, fake file/socket
operations, and cipher-like loops.

These modules explain historical samples and support targeted experiments, but
the production pipeline does not enable them by default. The switches are
`ENABLE_LEGACY_TIERED` and `ENABLE_LEGACY_APOCALYPSE`, both `False` by default.
They are not native protection, cryptography, anti-debugging, or a trusted
execution environment. They can increase size, startup cost, static noise,
and semantic risk. Release builds should prefer the production
`ControlFlowFlattener`, Vault, Dataflow Shield, integrity graph, and
authenticated packaging.

#### 21.8 Portable VM / IR reference path

`data/portable_vm.py` contains a restricted AST-to-IR compiler and generated
runtime. It scans for nested definitions, generators, `async`/`await`, `try`,
`with`, `nonlocal`, frame inspection, and other dynamic features; those become
explicit skip reasons. Supported assignments, expressions, branches, loops,
calls, returns, and selected targets become structured records. The runtime
decodes, interprets, and re-packs records with a per-record epoch token.

This is not a complete Python implementation. It does not automatically
preserve every descriptor, closure, traceback, reflection, import, generator,
coroutine, or metaclass detail. `lowered` means only that this restricted
compiler accepted a function; `skipped` with a reason is the safe outcome.

The native Sector Reader has a separate native-core/IR boundary. A function
accepted by the Python reference helper is not automatically compiled into a
`.pyd` or `.so`; native build logs are authoritative.

#### 21.9 Compatibility shims and duplicate paths

The grouped paths are canonical:

```text
pyobfuscator.core.pipeline
pyobfuscator.transforms.control_flow.flatten
pyobfuscator.transforms.runtime.builtins
pyobfuscator.transforms.data.portable_vm
pyobfuscator.transforms.security.integrity
pyobfuscator.packaging.project
pyobfuscator.packaging.zip_container
pyobfuscator.packaging.native_sector
```

Older imports remain thin `sys.modules` redirects, including
`pyobfuscator.pipeline`, `pyobfuscator.transforms.flatten`, and
`pyobfuscator.transforms.builtins`. The redirect changes the import location,
not the algorithm. New code should use grouped paths so ownership and tests
remain clear.

Top-level convenience modules such as `pyobfuscator/native_sector.py`,
`pyobfuscator/zip_container.py`, and `pyobfuscator/portable_vm.py` are also
compatibility entry points, not independent security engines. Running a helper
file directly can therefore be a narrow experiment rather than the supported
root CLI.

#### 21.10 Choosing an optional pass for release

Before enabling a non-default helper, check:

1. Does deleting it change a real authenticated value, route, state transition,
   output, or required side effect?
2. Does it preserve scope, import order, exception type, traceback requirements,
   reflection, generator, and async behavior?
3. Does the build log report transformed nodes and skip reasons?
4. Do tests cover success, failure, malformed input, and repeated calls?

If the first answer is no, the structure is noise. If the second is uncertain,
keep the original form or use a documented fallback. More bytes do not prove a
stronger security boundary.

## Security Notes

- Obfuscation is a layer of software hardening, not cryptographic
  confidentiality for code that executes on an untrusted device.
- A local attacker can observe arguments, return values, decrypted modules,
  native calls, and control flow at the point of execution.
- The native reader narrows default Python-level exposure and raises reverse
  engineering cost; it does not create a trusted execution environment.
- Put real authorization, revocation, and secret validation outside this
  repository when they must remain under your control.

## License

PyObfuscator is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

You may use, modify, distribute, sublicense, and sell copies of the project and derivative works, subject to the license conditions. Apache-2.0 includes an express patent license from contributors and requires preservation of applicable notices and marking modified files.

Third-party components retain their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and the license files under `native/vendor/`.
