# PyObfuscator Refactor Report

**Date:** 2026-12-04  
**Project:** PyObfuscator

## Summary

This release is a cleaned source distribution retaining the Python transformation pipeline, VM, packaging, ZIP container, integrity logic, Native Stage0/Sector/AOT sources, Android and Windows build sources, tests, and third-party license notices.

## Removed

- Historical backup snapshots, nested ZIP archives, and Git history.
- Python caches, generated Native probe outputs, and temporary build files.
- Unreferenced duplicate files and stale generated examples identified during the original cleanup.
- The author branding and its distributed identity-verification system, including injected Python hooks, Native identity checks, signed manifests, signatures, signing scripts, and signing-only dependency declarations.

## Preserved

- Core obfuscation pipeline, transforms, VM, packaging, ZIP container, and source-integrity features used by generated artifacts.
- Native Stage0, Sector, AOT, Android, Windows, and project-owned headers.
- Current tests and regression fixtures.
- Third-party vendor sources and their original license notices.

## Open-source licensing

Project-owned material is released under Apache-2.0. Third-party components retain their original licenses. No project author branding or author-identity enforcement mechanism remains.

## Build environment changes

Machine-specific Android/Visual Studio paths use CLI parameters, environment variables, Android SDK discovery, and `vswhere` discovery.
