#!/usr/bin/env python3
"""Compile and inspect a minimal Android Cython extension for one pinned ABI."""

from __future__ import annotations
# Add the repository root when this tool is executed directly.
import sys as _project_sys
from pathlib import Path as _ProjectPath
_project_root = str(_ProjectPath(__file__).resolve().parents[1])
if _project_root not in _project_sys.path:
    _project_sys.path.insert(0, _project_root)
del _project_root, _project_sys, _ProjectPath

import argparse
import sys
import tempfile
from pathlib import Path
from typing import Sequence

# A tool invoked as ``python tools\\...`` has ``tools`` rather than the
# repository root on sys.path. Keep this explicit so the verifier remains a
# direct command-line tool and does not depend on the caller's PYTHONPATH.
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pyobfuscator.packaging.android_cython import (
    build_android_cython_sanitize_command,
    compose_android_cython_commands,
    execute_android_cython_command,
    generate_android_cython_source,
    inspect_android_cython_elf,
    validate_android_cython_toolchains,
)

SOURCE = '''\
def add(left: int, right: int) -> int:
    return left + right
'''

def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python-abi', choices=('cp39', 'cp313'), required=True)
    parser.add_argument('--cython-toolchain', type=Path, required=True)
    parser.add_argument('--android-python-sdk', type=Path, required=True)
    return parser.parse_args(argv)

def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    toolchains = validate_android_cython_toolchains(
        args.cython_toolchain,
        args.android_python_sdk,
        python_abi=args.python_abi,
        probe_versions=True,
    )
    generated = generate_android_cython_source(
        SOURCE,
        module_name='pyobfuscator.sdk_probe',
        python_abi=args.python_abi,
        extension_module_name='_pyo_sdk_probe',
    )
    with tempfile.TemporaryDirectory(prefix='pyo-android-cython-') as directory:
        root = Path(directory)
        pyx = root / '_pyo_sdk_probe.pyx'
        c_file = root / '_pyo_sdk_probe.c'
        obj = root / '_pyo_sdk_probe.o'
        extension = root / '_pyo_sdk_probe.so'
        pyx.write_text(generated.source, encoding='utf-8')
        commands = compose_android_cython_commands(
            generated, toolchains, pyx, c_file, obj, extension,
        )
        for command in commands.commands:
            execute_android_cython_command(command)
        execute_android_cython_command(
            build_android_cython_sanitize_command(toolchains.sdk, extension),
        )
        inspected = inspect_android_cython_elf(
            extension, generated, sdk=toolchains.sdk, require_python_library=True,
        )
        print('ELF_OK {}'.format(inspected.sha256))
        print('EXPORTS {}'.format(','.join(inspected.inspection.exports)))
        print('NEEDED {}'.format(','.join(inspected.inspection.needed_libraries)))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
