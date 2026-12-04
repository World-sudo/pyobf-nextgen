# Security and Sensitive-Data Audit

**Date:** 2026-12-04

## Actions taken

- Removed `.git/` history, backup snapshots, generated outputs, and caches from the release archive.
- Removed developer-specific Windows drive paths from source and documentation. Android and Visual Studio toolchain paths use explicit CLI parameters, environment variables, Android SDK roots, or `vswhere` discovery.
- Removed the project-specific author branding, embedded author identity checks, signed identity manifest, detached signature, and release-signing utility.
- Kept third-party vendor files and their original license notices intact.
- Excluded signing private keys and local secrets from the release archive.

## Scan summary

| Pattern | Findings in first-party text files |
|---|---:|
| PEM private-key blocks | 0 |
| Common AWS access-key pattern | 0 |
| Common GitHub token pattern | 0 |
| OpenAI-style secret-key pattern | 0 |
| E-mail-address pattern | 0 |
| IPv4-address pattern | 0 |
| Developer-specific Windows workstation path pattern | 0 |
| Author-brand references | 0 |

Generic path fragments used by Android runtime path-validation logic and synthetic test paths are not actual machine paths. Numeric values in test vectors and cryptographic constants were retained as program data.

## Limits

This is a static pattern scan, not proof that every possible secret or personal datum has been identified. Third-party vendor sources were preserved and are not claimed to have been independently audited. Review locally supplied credentials and toolchain manifests before publishing.
