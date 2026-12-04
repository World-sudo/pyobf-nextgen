# Native Sources

This directory contains the optional native Sector Reader sources, headers,
vendor code, and target adapters. It is a build input boundary; generated
`.obj`, `.pyd`, `.so`, and other native outputs do not belong here.

The pure-Python CLI remains usable when a native toolchain is unavailable.
