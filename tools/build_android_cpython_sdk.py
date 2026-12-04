#!/usr/bin/env python3
"""Build a pinned Android CPython ABI SDK in a Linux Docker container.

The resulting SDK is suitable for compiling the project's Android Cython
extensions.  It is deliberately labelled ``self-built-cpython`` in its
provenance: ABI compatibility with a third-party Android Python distribution
must be established by a real-device extension-load test.

The build host is Linux because CPython's cross-build path depends on its
Autoconf configure scripts.  The emitted manifest points at the caller's
Windows NDK clang and sysroot, while the CPython library itself is compiled
with the matching Linux NDK revision.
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
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_ROOT = ROOT.parent / 'toolchains' / 'cpython-android'
DEFAULT_NDK_ROOT = os.environ.get('ANDROID_NDK_HOME') or os.environ.get('ANDROID_NDK_ROOT')
ABI_CONFIG = {
    'cp39': {
        'python_version': '3.9.20',
        'library': 'libpython3.9.so',
        'tag': 'v3.9.20',
    },
    'cp313': {
        'python_version': '3.13.5',
        'library': 'libpython3.13.so',
        'tag': 'v3.13.5',
    },
}
ANDROID_API = 24
NDK_REVISION = 'r29'
NDK_URL = 'https://dl.google.com/android/repository/android-ndk-r29-linux.zip'
SDK_SCHEMA = 'pyobfuscator-android-python-sdk-v1'
ANDROID_TARGETS = {
    'android-arm64-api24': {
        'triple': 'aarch64-linux-android24',
        'configure_host': 'aarch64-linux-android',
    },
    'android-x86_64-api24': {
        'triple': 'x86_64-linux-android24',
        'configure_host': 'x86_64-linux-android',
    },
}

class SdkBuildError(RuntimeError):
    """The SDK cannot be built or verified."""

def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()

def _tree_sha256(root: Path) -> str:
    digest = hashlib.sha256(b'pyobfuscator-directory-tree-v1\0')
    for path in sorted(root.rglob('*'), key=lambda item: item.relative_to(root).as_posix()):
        if path.is_symlink():
            raise SdkBuildError('SDK sysroot may not contain symlinks: {}'.format(path))
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix().encode('utf-8')
        digest.update(struct.pack('>I', len(relative)))
        digest.update(relative)
        digest.update(struct.pack('>Q', path.stat().st_size))
        digest.update(bytes.fromhex(_sha256(path)))
    return digest.hexdigest()

def _require_file(path: Path, label: str) -> Path:
    if not path.is_file():
        raise SdkBuildError('{} is unavailable: {}'.format(label, path))
    return path.resolve()

def _require_directory(path: Path, label: str) -> Path:
    if not path.is_dir():
        raise SdkBuildError('{} is unavailable: {}'.format(label, path))
    return path.resolve()

def _run(argv: Sequence[str], *, cwd: Path | None = None) -> None:
    try:
        subprocess.run(list(argv), cwd=str(cwd) if cwd else None, check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SdkBuildError('command failed: {}'.format(' '.join(map(str, argv)))) from exc

def _docker_mount(path: Path) -> str:
    return str(path.resolve())

def _inside_script(abi: str, config: dict[str, str], target_name: str) -> str:
    """Return the Linux-only build program, with no interpolated user input."""

    target = ANDROID_TARGETS[target_name]
    return """set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates curl make xz-utils unzip file patchelf python3 \\
  build-essential pkg-config zlib1g-dev libffi-dev libssl-dev libbz2-dev liblzma-dev \\
  libsqlite3-dev libreadline-dev libncursesw5-dev uuid-dev >/dev/null

mkdir -p /cache /work /output
NDK_ZIP=/cache/android-ndk-r29-linux.zip
if [ ! -s "$NDK_ZIP" ]; then
  curl --fail --location --retry 8 --retry-all-errors --retry-delay 3 \\
    --connect-timeout 30 --continue-at - --output "$NDK_ZIP" \\
    https://dl.google.com/android/repository/android-ndk-r29-linux.zip
fi
unzip -tq "$NDK_ZIP" >/dev/null
# The NDK contains header names that differ only by case.  A Windows bind
# mount cannot represent those faithfully, so extraction must stay on the
# container's case-sensitive Linux filesystem.
rm -rf /work/android-ndk-r29
unzip -q "$NDK_ZIP" -d /work
NDK=/work/android-ndk-r29
TOOLBIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
SYSROOT="$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot"

SOURCE_TGZ=/cache/Python-{version}.tgz
if [ ! -s "$SOURCE_TGZ" ]; then
  curl --fail --location --retry 8 --retry-all-errors --retry-delay 3 \\
    --connect-timeout 30 --continue-at - --output "$SOURCE_TGZ" \\
    https://www.python.org/ftp/python/{version}/Python-{version}.tgz
fi
tar -tzf "$SOURCE_TGZ" >/dev/null
rm -rf /work/Python-{version} /work/build-{abi}
tar -C /work -xzf "$SOURCE_TGZ"
# CPython cross builds require a build interpreter from the same Python
# major/minor release. Debian Bookworm's system Python is 3.11, so build a
# small native bootstrap interpreter from the pinned CPython source first.
rm -rf /work/build-python
mkdir -p /work/build-python
cd /work/build-python
/work/Python-{version}/configure --without-ensurepip >/dev/null
make -j"$(nproc)" python >/dev/null
BUILD_PYTHON=/work/build-python/python
test -x "$BUILD_PYTHON"

mkdir -p /work/build-{abi}
cd /work/build-{abi}

export CC="$TOOLBIN/clang --target={triple}"
export CXX="$TOOLBIN/clang++ --target={triple}"
export AR="$TOOLBIN/llvm-ar"
export RANLIB="$TOOLBIN/llvm-ranlib"
export READELF="$TOOLBIN/llvm-readelf"
export STRIP="$TOOLBIN/llvm-strip"
export CPP="$TOOLBIN/clang -E --target={triple}"
export CFLAGS="--sysroot=$SYSROOT -fPIC -O2 -fvisibility=hidden"
export LDFLAGS="--sysroot=$SYSROOT -Wl,-z,relro -Wl,-z,now"
export PKG_CONFIG=/bin/false
export ac_cv_file__dev_ptmx=no
export ac_cv_file__dev_ptc=no
export ac_cv_func_getentropy=no
export ac_cv_func_getrandom=no
export ac_cv_func_posix_spawn=no
export ac_cv_buggy_getaddrinfo=no
export ac_cv_working_tzset=yes
export ac_cv_little_endian_double=yes

/work/Python-{version}/configure \\
  --build=x86_64-pc-linux-gnu --host={configure_host} \\
  --prefix=/opt/python-{abi} --enable-shared --without-ensurepip \\
  --disable-test-modules --with-build-python="$BUILD_PYTHON"
make -j"$(nproc)" libpython{major_minor}.so
# The package linker contract pins the exact file name given in the SDK
# manifest. CPython emits a versioned SONAME by default, while Android Python
# distributions conventionally expose the unversioned filename to extensions.
# Patch the finished ELF because CPython Makefile conditionals omit SONAME if
# the library and installed SONAME values are equal.
patchelf --set-soname libpython{major_minor}.so libpython{major_minor}.so
test "$(readelf -d libpython{major_minor}.so | sed -n 's/.*SONAME.*\\[\\([^]]*\\)\\].*/\\1/p')" = "libpython{major_minor}.so"

rm -rf /output/include /output/lib /output/provenance
mkdir -p /output/include /output/lib /output/provenance
cp -a /work/Python-{version}/Include/. /output/include/
cp -a /work/build-{abi}/pyconfig.h /output/include/pyconfig.h
cp -a /work/build-{abi}/libpython{major_minor}.so /output/lib/libpython{major_minor}.so
cp -a "$SOURCE_TGZ" /output/provenance/Python-{version}.tgz
sha256sum "$SOURCE_TGZ" "$NDK_ZIP" /output/lib/libpython{major_minor}.so \\
  > /output/provenance/sha256sums.txt
""".format(
        abi=abi,
        version=config['python_version'],
        major_minor='.'.join(config['python_version'].split('.')[:2]),
        **ANDROID_TARGETS[target_name],
    )

def _build(abi: str, target_name: str, output_root: Path, cache: Path) -> Path:
    config = ABI_CONFIG[abi]
    destination = output_root / target_name / abi
    destination.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    script = _inside_script(abi, config, target_name)
    _run((
        'docker', 'run', '--rm',
        # Docker Desktop may inject a stale host proxy into Linux containers.
        # SDK downloads must use the container's direct network path so a
        # local proxy that is no longer running cannot break reproducible
        # Android SDK generation.
        '--env', 'HTTP_PROXY=', '--env', 'HTTPS_PROXY=', '--env', 'ALL_PROXY=',
        '--env', 'http_proxy=', '--env', 'https_proxy=', '--env', 'all_proxy=',
        '--mount', 'type=bind,src={},dst=/output'.format(_docker_mount(destination)),
        '--mount', 'type=bind,src={},dst=/cache'.format(_docker_mount(cache)),
        'debian:bookworm-slim', 'sh', '-lc', script,
    ))
    return destination

def _write_manifest(
    abi: str,
    target_name: str,
    destination: Path,
    ndk_root: Path,
    cache: Path,
) -> Path:
    config = ABI_CONFIG[abi]
    clang = _require_file(
        ndk_root / 'toolchains' / 'llvm' / 'prebuilt' / 'windows-x86_64' / 'bin' / 'clang.exe',
        'Windows Android clang',
    )
    llvm_objcopy = _require_file(
        ndk_root / 'toolchains' / 'llvm' / 'prebuilt' / 'windows-x86_64' / 'bin' / 'llvm-objcopy.exe',
        'Windows Android llvm-objcopy',
    )
    sysroot = _require_directory(
        ndk_root / 'toolchains' / 'llvm' / 'prebuilt' / 'windows-x86_64' / 'sysroot',
        'Windows Android sysroot',
    )
    header = _require_file(destination / 'include' / 'Python.h', 'CPython Python.h')
    library = _require_file(destination / 'lib' / config['library'], 'CPython shared library')
    provenance = _require_directory(destination / 'provenance', 'SDK provenance')
    source_archive = _require_file(
        provenance / 'Python-{}.tgz'.format(config['python_version']), 'CPython source archive',
    )
    ndk_properties = _require_file(ndk_root / 'source.properties', 'NDK source.properties')

    payload = {
        'schema': SDK_SCHEMA,
        'python_abi': abi,
        'python_version': '.'.join(config['python_version'].split('.')[:2]),
        'android_target': ANDROID_TARGETS[target_name]['triple'],
        'android_api': ANDROID_API,
        'clang': str(clang),
        'clang_sha256': _sha256(clang),
        'clang_version_substring': 'clang version 21.0.0',
        'llvm_objcopy': str(llvm_objcopy),
        'llvm_objcopy_sha256': _sha256(llvm_objcopy),
        'sysroot': str(sysroot),
        'sysroot_sha256': _tree_sha256(sysroot),
        'python_include': str(header.parent),
        'python_header_sha256': _sha256(header),
        'python_library': str(library),
        'python_library_sha256': _sha256(library),
        'compile_args': ['-DPYO_ANDROID_CYTHON=1'],
        'link_args': ['-Wl,--gc-sections'],
    }
    manifest = destination / 'manifest.json'
    manifest.write_text(
        json.dumps(payload, sort_keys=True, ensure_ascii=True, indent=2) + '\n',
        encoding='ascii',
    )
    provenance_payload = {
        'distribution': 'self-built-cpython',
        'ndk_linux_archive_sha256': _sha256(
            _require_file(cache / 'android-ndk-r29-linux.zip', 'Linux NDK archive'),
        ),
        'ndk_revision_file_sha256': _sha256(ndk_properties),
        'ndk_revision': NDK_REVISION,
        'python_source_sha256': _sha256(source_archive),
        'python_source_tag': config['tag'],
        'python_version_full': config['python_version'],
        'target': ANDROID_TARGETS[target_name]['triple'],
        'api': ANDROID_API,
        'abi_compatibility': 'unverified-third-party-runtime',
        'note': (
            'This SDK can compile Android extensions. Validate loading on the '
            'target Python distribution before release use.'
        ),
    }
    (destination / 'provenance' / 'build.json').write_text(
        json.dumps(provenance_payload, sort_keys=True, ensure_ascii=True, indent=2) + '\n',
        encoding='ascii',
    )
    return manifest

def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--abi', choices=tuple(ABI_CONFIG), default='cp39')
    parser.add_argument(
        '--android-target', choices=tuple(ANDROID_TARGETS),
        default='android-arm64-api24',
        help='native output ABI; ARM64 remains the default',
    )
    parser.add_argument('--output-root', type=Path, default=DEFAULT_OUTPUT_ROOT)
    parser.add_argument('--cache', type=Path, default=DEFAULT_OUTPUT_ROOT / '.cache')
    parser.add_argument('--ndk-root', type=Path, default=Path(DEFAULT_NDK_ROOT) if DEFAULT_NDK_ROOT else None,
                        help='Windows Android NDK root (or ANDROID_NDK_HOME)')
    return parser.parse_args(argv)

def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    if shutil.which('docker') is None:
        raise SdkBuildError('Docker CLI is unavailable')
    if args.ndk_root is None:
        raise SdkBuildError('Windows Android NDK root is required; pass --ndk-root or set ANDROID_NDK_HOME')
    ndk_root = _require_directory(args.ndk_root, 'Windows Android NDK')
    destination = _build(
        args.abi, args.android_target, args.output_root.resolve(), args.cache.resolve(),
    )
    manifest = _write_manifest(
        args.abi, args.android_target, destination, ndk_root, args.cache.resolve(),
    )
    print(manifest)
    return 0

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except SdkBuildError as exc:
        print('build_android_cpython_sdk: {}'.format(exc), file=sys.stderr)
        raise SystemExit(1)
