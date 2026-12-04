# Implementation Package

This package contains the Python implementation used by the root
`obfuscator.py` CLI. Its internal layout is organized by responsibility:

```text
core/                   configuration, pipeline orchestration, security audit
packaging/              project assembly, ZIP container, native Sector Reader
transforms/
  control_flow/         CFG flattening, opaque predicates, legacy flow passes
  data/                 literal, constant-pool, vault, and portable-IR passes
  runtime/              builtin, import, injector, and side-effect passes
  security/             integrity and local-secret verification passes
  structure/            source-structure and rename passes
utils/                  logging and deterministic private-name helpers
```

The former flat paths, such as `pyobfuscator.pipeline` and
`pyobfuscator.transforms.flatten`, remain compatibility shims. New internal
code should import from the grouped directories above.

Keep generated protected programs outside this package. The package is source
code, not a runtime output directory.
