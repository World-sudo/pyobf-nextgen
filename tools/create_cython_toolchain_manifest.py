#!/usr/bin/env python3
"""Write a strict manifest for one explicitly selected Cython executable."""

from __future__ import annotations
# Add the repository root when this tool is executed directly.
import sys as _project_sys
from pathlib import Path as _ProjectPath
_project_root = str(_ProjectPath(__file__).resolve().parents[1])
if _project_root not in _project_sys.path:
    _project_sys.path.insert(0, _project_root)
del _project_root, _project_sys, _ProjectPath

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Sequence

class ManifestError(RuntimeError):
    """The requested Cython executable cannot be pinned safely."""

def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()

def _version(executable: Path) -> str:
    try:
        completed = subprocess.run(
            (str(executable), '--version'), check=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ManifestError('Cython version probe failed') from exc
    output = (completed.stdout + completed.stderr).decode('utf-8', 'replace')
    for line in output.splitlines():
        if line.startswith('Cython version '):
            return line.strip()
    raise ManifestError('Cython version probe did not return a Cython version')

def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--executable', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    return parser.parse_args(argv)

def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    executable = args.executable.resolve()
    if not executable.is_file():
        raise ManifestError('Cython executable is unavailable: {}'.format(executable))
    version = _version(executable)
    output = args.output.resolve()
    if output.exists():
        raise ManifestError('refusing to overwrite manifest: {}'.format(output))
    output.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        'schema': 'pyobfuscator-cython-toolchain-v1',
        'backend': 'cython',
        'executable': str(executable),
        'executable_sha256': _sha256(executable),
        'version_substring': version,
        'cython_args': ['--3str'],
    }
    output.write_text(
        json.dumps(payload, sort_keys=True, ensure_ascii=True, indent=2) + '\n',
        encoding='ascii',
    )
    print(output)
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except ManifestError as exc:
        print('create_cython_toolchain_manifest: {}'.format(exc), file=sys.stderr)
        raise SystemExit(1)
