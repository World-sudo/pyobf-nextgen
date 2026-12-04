#!/usr/bin/env python3
"""Pinned Docker transport for the Linux O-MVLL Android LLVM plugin.

The O-MVLL Android plugin is a Linux ELF built against the exact LLVM ABI
inside the official r29d build environment.  Windows clang cannot load that
plugin.  This intentionally narrow wrapper performs only one operation:
compile a single authenticated C source into a single Android object using
the matching compiler in a named Docker volume.  Linking remains on the
normal pinned Android NDK path.

All host paths come from the packaging layer after it has authenticated the
manifest.  This wrapper nevertheless validates them again, maps each one to
an explicit mount, and does not accept positional sources, response files,
or arbitrary Docker options.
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
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Optional

TARGETS = {
    "aarch64-linux-android24",
    "x86_64-linux-android24",
}
TOOLCHAIN_CLANG = "/toolchain/bin/clang"
_SEED_OPTION_PREFIX = "--pyo-omvll-seed="
_SEED_PATTERN = re.compile(r"-?(?:0|[1-9][0-9]*)\Z")

class WrapperError(RuntimeError):
    pass

_DOCKER_DIRECT_NETWORK = (
    "--env", "HTTP_PROXY=", "--env", "HTTPS_PROXY=", "--env", "ALL_PROXY=",
    "--env", "http_proxy=", "--env", "https_proxy=", "--env", "all_proxy=",
)

def _path(
    value: str,
    label: str,
    *,
    file: bool = False,
    directory: bool = False,
    allow_relative: bool = False,
) -> Path:
    path = Path(value)
    if allow_relative and not path.is_absolute():
        # The packaging layer invokes this wrapper with cwd fixed to the
        # authenticated build directory.  Resolving only source/output here
        # keeps host paths out of compiler arguments while retaining a strict
        # boundary for toolchain and configuration inputs.
        path = Path.cwd() / path
    if not path.is_absolute() or (file and not path.is_file()) or (directory and not path.is_dir()):
        raise WrapperError("{} is unavailable".format(label))
    return path.resolve()

def _mount(host: Path, guest: str, *, read_only: bool) -> list[str]:
    return ["-v", "{}:{}{}".format(host, guest, ":ro" if read_only else "")]

def _replace_source_args(arguments: Iterable[str]) -> tuple[
    list[str], Path, Path, Path, Path, list[tuple[Path, str]], str,
]:
    values = list(arguments)
    target = None
    source = output = plugin = None
    sysroot = None
    seed = None
    include_mounts: list[tuple[Path, str]] = []
    mapped: list[str] = []
    index = 0
    while index < len(values):
        item = values[index]
        if item.startswith("@"):
            raise WrapperError("response files are not allowed")
        if item.startswith(_SEED_OPTION_PREFIX):
            if seed is not None:
                raise WrapperError("multiple O-MVLL seeds are not allowed")
            seed = item[len(_SEED_OPTION_PREFIX):]
            if not _SEED_PATTERN.fullmatch(seed):
                raise WrapperError("O-MVLL seed is invalid")
            index += 1
            continue
        if item == "-c":
            if source is not None or index + 1 >= len(values):
                raise WrapperError("invalid source argument")
            source = _path(values[index + 1], "source", file=True, allow_relative=True)
            mapped.extend(("-c", "/src/" + source.name))
            index += 2
            continue
        if item == "-o":
            if output is not None or index + 1 >= len(values):
                raise WrapperError("invalid output argument")
            output = _path(values[index + 1], "output", allow_relative=True)
            if not output.parent.is_dir() or output.suffix.lower() != ".o":
                raise WrapperError("output directory or object suffix is invalid")
            mapped.extend(("-o", "/out/" + output.name))
            index += 2
            continue
        if item.startswith("-fpass-plugin="):
            if plugin is not None:
                raise WrapperError("multiple pass plugins are not allowed")
            plugin = _path(item.partition("=")[2], "pass plugin", file=True)
            mapped.append("-fpass-plugin=/plugin/" + plugin.name)
            index += 1
            continue
        if item.startswith("--sysroot="):
            if sysroot is not None:
                raise WrapperError("multiple sysroots are not allowed")
            sysroot = _path(item.partition("=")[2], "sysroot", directory=True)
            mapped.append("--sysroot=/sysroot")
            index += 1
            continue
        if item.startswith("-I") and len(item) > 2:
            include = _path(item[2:], "include directory", directory=True)
            guest = "/include{}".format(len(include_mounts))
            include_mounts.append((include, guest))
            mapped.append("-I" + guest)
            index += 1
            continue
        if item == "-I":
            if index + 1 >= len(values):
                raise WrapperError("include directory is missing")
            include = _path(values[index + 1], "include directory", directory=True)
            guest = "/include{}".format(len(include_mounts))
            include_mounts.append((include, guest))
            mapped.extend(("-I", guest))
            index += 2
            continue
        if item in ("-target", "--target"):
            if index + 1 >= len(values) or values[index + 1] not in TARGETS:
                raise WrapperError("Android target is invalid")
            if target is not None and target != values[index + 1]:
                raise WrapperError("multiple Android targets are not allowed")
            target = values[index + 1]
            mapped.extend(("-target", target))
            index += 2
            continue
        if item.startswith(("-L", "-l", "-B", "-include", "-imacros", "-isystem", "-idirafter", "-Xclang", "-fplugin")):
            raise WrapperError("linker and alternate include inputs are not allowed")
        if not item.startswith("-"):
            raise WrapperError("unexpected positional compiler input")
        mapped.append(item)
        index += 1
    if source is None or output is None or plugin is None or sysroot is None or seed is None:
        raise WrapperError("source, output, pass plugin, sysroot, and O-MVLL seed are required")
    if target is None:
        raise WrapperError("Android target is required")
    return mapped, source, output, plugin, sysroot, include_mounts, seed

def _auxiliary_args(
    mapped: Iterable[str],
    output: str,
    *,
    emit_llvm: bool,
    with_plugin: bool,
) -> list[str]:
    """Render one fixed audit-only compile from the authenticated argument set."""

    values = list(mapped)
    result: list[str] = []
    index = 0
    while index < len(values):
        item = values[index]
        if item.startswith("-fpass-plugin=") and not with_plugin:
            index += 1
            continue
        if item == "-c":
            result.append("-S")
            index += 1
            continue
        if item == "-o":
            if index + 1 >= len(values):
                raise WrapperError("invalid mapped output argument")
            result.extend(("-o", output))
            index += 2
            continue
        result.append(item)
        index += 1
    if emit_llvm:
        result.append("-emit-llvm")
    return result

def _run_container(
    namespace: argparse.Namespace,
    *,
    source: Path,
    output: Path,
    plugin: Path,
    sysroot: Path,
    include_mounts: list[tuple[Path, str]],
    config: Path,
    pythonpath: Path,
    seed: str,
    mapped: list[str],
    audit_dir: Optional[Path],
    diagnostics: bool,
) -> int:
    command = ["docker", "run", "--rm", *_DOCKER_DIRECT_NETWORK]
    command += _mount(source.parent, "/src", read_only=True)
    command += _mount(output.parent, "/out", read_only=False)
    command += _mount(plugin, "/plugin/" + plugin.name, read_only=True)
    command += _mount(sysroot, "/sysroot", read_only=True)
    command += _mount(config.parent, "/config", read_only=True)
    command += _mount(pythonpath, "/python310", read_only=True)
    if audit_dir is not None:
        command += _mount(audit_dir, "/audit", read_only=False)
    for include, guest in include_mounts:
        command += _mount(include, guest, read_only=True)
    command += ["-v", "{}:/toolchain:ro".format(namespace.toolchain_volume)]
    command += ["-e", "OMVLL_CONFIG=/config/" + config.name]
    command += ["-e", "OMVLL_PYTHONPATH=/python310"]
    command += ["-e", "PYO_OBF_OMVLL_SEED=" + seed]
    if diagnostics:
        command += ["-e", "PYO_OBF_OMVLL_DIAGNOSTICS=/audit/omvll-diagnostics.json"]
    command += [namespace.image, TOOLCHAIN_CLANG, *mapped]
    return subprocess.run(command, check=False).returncode

def _compile(namespace: argparse.Namespace, clang_args: list[str]) -> int:
    mapped, source, output, plugin, sysroot, include_mounts, seed = _replace_source_args(clang_args)
    config = _path(os.environ.get("OMVLL_CONFIG", ""), "OMVLL_CONFIG", file=True)
    pythonpath = _path(os.environ.get("OMVLL_PYTHONPATH", ""), "OMVLL_PYTHONPATH", directory=True)
    audit_dir = None
    if namespace.audit_dir is not None:
        audit_dir = _path(namespace.audit_dir, "audit directory", directory=True)
        auxiliary = (
            ("/audit/pre_transform.ll", True, False),
            ("/audit/post_transform.ll", True, True),
            ("/audit/transformed.s", False, True),
        )
        for audit_output, emit_llvm, with_plugin in auxiliary:
            status = _run_container(
                namespace,
                source=source,
                output=output,
                plugin=plugin,
                sysroot=sysroot,
                include_mounts=include_mounts,
                config=config,
                pythonpath=pythonpath,
                seed=seed,
                mapped=_auxiliary_args(
                    mapped, audit_output,
                    emit_llvm=emit_llvm,
                    with_plugin=with_plugin,
                ),
                audit_dir=audit_dir,
                diagnostics=False,
            )
            if status:
                return status
    status = _run_container(
        namespace,
        source=source,
        output=output,
        plugin=plugin,
        sysroot=sysroot,
        include_mounts=include_mounts,
        config=config,
        pythonpath=pythonpath,
        seed=seed,
        mapped=mapped,
        audit_dir=audit_dir,
        diagnostics=audit_dir is not None,
    )
    if status or audit_dir is None:
        return status
    diagnostics_path = audit_dir / "omvll-diagnostics.json"
    if not diagnostics_path.exists():
        # Compatibility plugins predate the authenticated-business pass.  The
        # placeholder is intentionally explicit so audit consumers cannot
        # mistake the absence of a pass report for a successful pass hit.
        with diagnostics_path.open("w", encoding="ascii", newline="") as handle:
            handle.write(json.dumps({
                "schema_version": 1,
                "pass": "unavailable",
                "functions": [],
            }, sort_keys=True, separators=(",", ":")))
    return 0

def _toolchain_sha256(namespace: argparse.Namespace) -> int:
    command = [
        "docker", "run", "--rm", *_DOCKER_DIRECT_NETWORK, "-v",
        "{}:/toolchain:ro".format(namespace.toolchain_volume),
        namespace.image, "/bin/sh", "-c",
        "sha256sum {} | awk '{{print $1}}'".format(TOOLCHAIN_CLANG),
    ]
    completed = subprocess.run(command, check=False, stdout=subprocess.PIPE)
    if completed.returncode:
        return int(completed.returncode)
    value = completed.stdout.decode("ascii", "strict").strip().lower()
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise WrapperError("toolchain clang digest output is invalid")
    print(value)
    return 0

def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--image", required=True)
    parser.add_argument("--toolchain-volume", required=True)
    parser.add_argument("--audit-dir")
    parser.add_argument("--android-target", choices=sorted(TARGETS), default=None)
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--print-toolchain-sha256", action="store_true")
    namespace, clang_args = parser.parse_known_args(argv)
    if not namespace.image.startswith("openobfuscator/omvll-build@sha256:"):
        raise WrapperError("Docker image must be an immutable O-MVLL digest")
    if not namespace.toolchain_volume or any(char.isspace() for char in namespace.toolchain_volume):
        raise WrapperError("toolchain volume is invalid")
    if namespace.version and namespace.print_toolchain_sha256:
        raise WrapperError("only one wrapper query may be selected")
    if namespace.audit_dir is not None and (
        namespace.version or namespace.print_toolchain_sha256
    ):
        raise WrapperError("--audit-dir requires a compiler invocation")
    if namespace.version:
        if clang_args:
            raise WrapperError("--version does not accept compiler arguments")
        return subprocess.run([
            "docker", "run", "--rm", *_DOCKER_DIRECT_NETWORK, "-v",
            "{}:/toolchain:ro".format(namespace.toolchain_volume),
            namespace.image, TOOLCHAIN_CLANG, "--version",
        ], check=False).returncode
    if namespace.print_toolchain_sha256:
        if clang_args:
            raise WrapperError("--print-toolchain-sha256 does not accept compiler arguments")
        return _toolchain_sha256(namespace)
    if namespace.android_target is not None:
        clang_args = [*clang_args, "-target", namespace.android_target]
    return _compile(namespace, clang_args)

if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except WrapperError as error:
        print("omvll docker compiler: {}".format(error), file=sys.stderr)
        raise SystemExit(2)
