#!/usr/bin/env python3

import argparse
import ast
import json
import os
import sys
import tempfile
import time
from pyobfuscator.pipeline import _resolve_bind_seal, obfuscate
from pyobfuscator.packaging import build_layered_output, resolve_layer_options
from pyobfuscator.packaging.android_aot import (
    ANDROID_AOT_BACKEND_OMVLL,
    ANDROID_AOT_BACKENDS,
    validate_android_aot_backend,
)
from pyobfuscator.packaging.android_cython import (
    ANDROID_CYTHON_ABIS,
    validate_android_cython_toolchains,
)
from pyobfuscator.packaging.android_targets import ANDROID_TARGET_NAMES
from pyobfuscator.security_audit import audit_local_secrets
from pyobfuscator.transforms.secret_verifier import LocalSecretVerifierLowering
from pyobfuscator import config
from pyobfuscator.utils.log import get_logger

def _fmt(size: int) -> str:
    if size >= 1024 * 1024: return f'{size / (1024 * 1024):.1f} MB'
    if size >= 1024: return f'{size / 1024:.1f} KB'
    return f'{size:,d} B'

def _atomic_write_text(destination: str, content) -> None:

    if not isinstance(content, (str, bytes)):
        raise TypeError('output content must be str or bytes')
    destination = os.path.abspath(destination)
    directory = os.path.dirname(destination) or '.'
    os.makedirs(directory, exist_ok=True)
    temporary = None
    try:
        options = dict(
            mode='w+b' if isinstance(content, bytes) else 'w',
            delete=False, dir=directory, prefix='.pyobf-', suffix='.tmp',
        )
        if isinstance(content, str):
            options.update(encoding='utf-8', newline='\n')
        with tempfile.NamedTemporaryFile(**options) as handle:
            temporary = handle.name
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        temporary = None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass

def _package_fingerprint_digest(package_result):
    digest = getattr(package_result, 'protection_fingerprint_digest', None)
    if digest is not None:
        return digest
    fingerprint = getattr(package_result, 'protection_fingerprint', None)
    return getattr(fingerprint, 'digest', None)

def _android_aot_report(package_result, args, output):
    if package_result is None or package_result.native_target not in ANDROID_TARGET_NAMES:
        raise RuntimeError('Android AOT report requested without an Android native build')
    aot = getattr(package_result, 'native_aot_report', None)
    if aot is None:
        raise RuntimeError('Android AOT report requested but no AOT build report is available')
    return {
        'aot': dict(aot),
        'backend': getattr(package_result, 'native_aot_backend', None),
        'image_digest': getattr(package_result, 'native_aot_image_digest', None),
        'linkage': dict(
            getattr(package_result, 'native_prefix_v4_sector_linkage', None) or {}
        ),
        'manifest_digest': getattr(package_result, 'native_aot_manifest_digest', None),
        'ndk_fingerprint': getattr(package_result, 'native_aot_ndk_fingerprint', None),
        'output': os.path.abspath(output),
        'profile': args.profile,
        'profile_digest': getattr(package_result, 'native_aot_profile_digest', None),
        'protection_fingerprint': _package_fingerprint_digest(package_result),
        'schema_version': 1,
        'target': package_result.native_target,
        'variant_id': args.variant_id,
    }

def _android_analysis_report(package_result, args, output):
    if package_result is None or package_result.native_target not in ANDROID_TARGET_NAMES:
        raise RuntimeError(
            'Android analysis report requested without an Android native build',
        )
    guard_mode = getattr(package_result, 'native_guard_mode', None)
    if guard_mode is None:
        raise RuntimeError(
            'Android analysis report requested but no guard build report is available',
        )
    return {
        'backend': getattr(package_result, 'native_aot_backend', None),
        'guard_mode': guard_mode,
        'image_digest': getattr(package_result, 'native_aot_image_digest', None),
        'linkage': dict(
            getattr(package_result, 'native_prefix_v4_sector_linkage', None) or {}
        ),
        'manifest_digest': getattr(package_result, 'native_aot_manifest_digest', None),
        'non_release': guard_mode == 'audit',
        'output': os.path.abspath(output),
        'profile': args.profile,
        'protection_fingerprint': _package_fingerprint_digest(package_result),
        'schema_version': 1,
        'target': package_result.native_target,
        'variant_id': args.variant_id,
    }

def _android_publication_report(package_result, args, output):
    if package_result is None or package_result.native_target not in ANDROID_TARGET_NAMES:
        raise RuntimeError(
            'Android publication report requested without an Android native build',
        )
    publication = getattr(package_result, 'native_publication_report', None)
    if publication is None:
        raise RuntimeError(
            'Android publication report requested but no hybrid publication data is available',
        )
    report = dict(publication)
    report.update({
        'output': os.path.abspath(output),
        'profile': args.profile,
        'protection_fingerprint': _package_fingerprint_digest(package_result),
        'schema_version': 1,
        'target': package_result.native_target,
        'variant_id': args.variant_id,
    })
    return report

def _native_size_report(package_result, args, output):
    if package_result is None or package_result.native_target not in ANDROID_TARGET_NAMES:
        raise RuntimeError(
            'Native size report requested without an Android native build',
        )
    size_report = getattr(package_result, 'native_size_report', None)
    if size_report is None:
        raise RuntimeError(
            'Native size report requested but no packaging size data is available',
        )
    report = dict(size_report)
    report.update({
        'output': os.path.abspath(output),
        'profile': args.profile,
        'protection_fingerprint': _package_fingerprint_digest(package_result),
        'schema_version': 1,
        'target': package_result.native_target,
        'variant_id': args.variant_id,
    })
    return report

def _android_v6_report(package_result, attribute, description):
    if package_result is None or package_result.native_target not in ANDROID_TARGET_NAMES:
        raise RuntimeError(
            '{} requested without an Android native build'.format(description),
        )
    report = getattr(package_result, attribute, None)
    if report is None:
        raise RuntimeError(
            '{} requested but no V6 planning data is available'.format(description),
        )
    # V6 reports are intentionally anonymous build evidence.  In particular,
    # do not append the local output path as the legacy report wrappers do.
    return dict(report)

def _android_anti_hook_report(package_result, args, kind):
    """Return anonymous, build-time anti-hook evidence.

    Runtime decisions remain inside the authenticated native chain; these
    reports are diagnostics only and are never embedded in the release.
    """
    if package_result is None or package_result.native_target not in ANDROID_TARGET_NAMES:
        raise RuntimeError('{} requested without an Android native build'.format(kind))
    report = getattr(package_result, kind, None)
    if report is None:
        report = {}
    result = dict(report)
    result.setdefault('schema', 'android-anti-hook-report-v1')
    result.setdefault('non_release', True)
    result.setdefault('abi', getattr(args, 'android_python_abi', None))
    result.setdefault('native_target', package_result.native_target)
    result.setdefault('images_discovered', 0)
    result.setdefault('images_allowlisted', 0)
    result.setdefault('unknown_executable_images', 0)
    result.setdefault('elf_segments_checked', 0)
    result.setdefault('code_pages_checked', 0)
    result.setdefault('entrypoints_checked', 0)
    result.setdefault('trampolines_detected', 0)
    result.setdefault('got_plt_entries_checked', 0)
    result.setdefault('unexpected_relocations', 0)
    result.setdefault('strict_failures', 0)
    return result

def _write_json_report(destination, report):
    def _json_default(value):
        # Native reports contain binary digests/IDs internally.  Keep their
        # representation deterministic and explicit instead of dropping them
        # or making the report writer depend on a particular report producer.
        if isinstance(value, bytes):
            return value.hex()
        raise TypeError(
            'Object of type {} is not JSON serializable'.format(
                type(value).__name__,
            ),
        )

    _atomic_write_text(
        destination,
        json.dumps(
            report,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            default=_json_default,
        ) + '\n',
    )

def main():
    p = argparse.ArgumentParser(description='High-intensity Python obfuscator')
    p.add_argument('input', help='Input .py file')
    p.add_argument('-o', '--output', default=None, help='Output file (default: <input>_obf.py)')
    p.add_argument('-s', '--seed', type=int, default=None, help='Random seed')
    p.add_argument(
        '--variant-id', default=None,
        help='Deterministic build-variant label; changes structure without changing semantics',
    )
    p.add_argument(
        '--fail-on-local-secret', action='store_true',
        help='Refuse builds containing a high-confidence local password/key flow',
    )
    p.add_argument(
        '--no-secret-audit', action='store_true',
        help='Disable the local hard-coded-secret audit warning',
    )
    p.add_argument(
        '--lower-local-secrets', action='store_true',
        help=(
            'Lower strictly eligible input/password comparisons to a salted '
            'scrypt verifier and encrypt accepted-branch static responses'
        ),
    )
    p.add_argument(
        '--capability', action='append', default=[], metavar='NAME',
        help=(
            'Also indirect a direct, unshadowed standard builtin call; repeat '
            'for multiple names (scope-sensitive builtins are refused)'
        ),
    )
    seal_group = p.add_mutually_exclusive_group()
    seal_group.add_argument(
        '--seal-bind', dest='bind_seal', action='store_true',
        help='Bind Vault/CFF/capability and packaging keys to output integrity (default)',
    )
    seal_group.add_argument(
        '--no-seal-bind', dest='bind_seal', action='store_false',
        help='Disable source/code-object binding; packaging uses an unbound key',
    )
    p.set_defaults(bind_seal=None)
    p.add_argument('-q', '--quiet', action='store_true', help='Quiet mode')
    p.add_argument(
        '-m', '--marshal', action='store_true',
        help='Wrap final code in a sealed CPython-version-bound marshal capsule',
    )
    p.add_argument(
        '-z', '--zip', action='store_true', dest='use_zip',
        help='Wrap a local project in an authenticated executable ZIP-app container',
    )
    p.add_argument(
        '--layers', metavar='ORDER',
        help='Outer-to-inner layer order, for example zip,marshal,zip (maximum 6)',
    )
    p.add_argument(
        '--native-target',
        choices=('win-x64-abi3', *sorted(ANDROID_TARGET_NAMES)),
        help=(
            'Build a target-specific native Sector Reader release; requires '
            'ZIP packaging, or --layers marshal,zip for an outer marshal capsule'
        ),
    )
    p.add_argument(
        '--native-backend',
        choices=('internal', 'llvm'),
        default=None,
        help=(
            'Native reader backend (internal by default; llvm requires a pinned '
            'toolchain manifest)'
        ),
    )
    p.add_argument(
        '--llvm-toolchain',
        metavar='PATH',
        help='Pinned LLVM/OLLVM toolchain JSON; valid only with --native-backend llvm',
    )
    p.add_argument(
        '--native-ir-report',
        metavar='PATH',
        help='Write the native IR v2 lowering and fallback report as JSON',
    )
    p.add_argument(
        '--tigress-toolchain',
        metavar='PATH',
        help=(
            'Pinned Tigress toolchain JSON for Android API 24 maximum-profile '
            'AOT builds'
        ),
    )
    p.add_argument(
        '--omvll-toolchain',
        metavar='PATH',
        help=(
            'Pinned O-MVLL clang/pass-plugin manifest for Android API 24 '
            'native and hybrid builds'
        ),
    )
    p.add_argument(
        '--native-obfuscation-backend',
        choices=ANDROID_AOT_BACKENDS,
        default=None,
        help=(
            'Android native obfuscation backend '
            '(default: omvll for Android targets)'
        ),
    )
    p.add_argument(
        '--native-analysis-guard',
        choices=('strict', 'audit'),
        default=None,
        help=(
            'Android AOT native-analysis guard mode: strict rejects analysis; '
            'audit records it'
        ),
    )
    p.add_argument(
        '--native-analysis-report',
        metavar='PATH',
        help='Write the Android native-analysis guard report as JSON',
    )
    p.add_argument(
        '--native-aot-report',
        metavar='PATH',
        help='Write the Android AOT build report as JSON',
    )
    p.add_argument(
        '--native-audit-dir',
        metavar='PATH',
        help=(
            'Write sanitized Android maximum native compiler audit artifacts; '
            'build-only and never embedded in the release output'
        ),
    )
    p.add_argument(
        '--android-python-abi',
        choices=ANDROID_CYTHON_ABIS,
        metavar='{cp39,cp313}',
        help='Select the pinned Android Python ABI for a hybrid release',
    )
    p.add_argument(
        '--android-python-sdk',
        metavar='PATH',
        help='Pinned Android Python ABI SDK manifest for a hybrid release',
    )
    p.add_argument(
        '--cython-toolchain',
        metavar='PATH',
        help='Pinned Cython toolchain manifest for a hybrid release',
    )
    p.add_argument(
        '--native-cython-report',
        metavar='PATH',
        help='Write the Android Cython candidate and toolchain report as JSON',
    )
    p.add_argument(
        '--native-publication-report',
        metavar='PATH',
        help='Write the Android function publication decision report as JSON',
    )
    p.add_argument(
        '--native-size-report',
        metavar='PATH',
        help='Write the Android Maximum package size breakdown as JSON',
    )
    p.add_argument(
        '--native-island-report',
        metavar='PATH',
        help='Write the anonymous Android Native V6 island plan as JSON',
    )
    p.add_argument(
        '--native-top-level-report',
        metavar='PATH',
        help='Write the anonymous Android Native V6 top-level analysis as JSON',
    )
    p.add_argument(
        '--native-guard-report', metavar='PATH',
        help='Write the anonymous Android anti-hook guard report as JSON',
    )
    p.add_argument(
        '--native-boundary-report', metavar='PATH',
        help='Write the anonymous Python/native boundary report as JSON',
    )
    p.add_argument(
        '--native-integrity-report', metavar='PATH',
        help='Write the anonymous native image integrity report as JSON',
    )
    p.add_argument(
        '--vm-mode', choices=('auto', 'required', 'off'), default='auto',
        help='Android native VM policy: auto, required, or off',
    )
    p.add_argument(
        '--native-python-executor', action='store_true',
        help='Emit a Python executor for the native IR into the artifact, so lowered '
             'functions run without the shared object (a build-time choice: it never '
             'falls back at run time)',
    )
    p.add_argument(
        '--native-vm-report', metavar='PATH',
        help='Write the anonymous native VM report as JSON',
    )
    p.add_argument(
        '--source-root', metavar='PATH',
        help='Override the automatically selected local project source root',
    )
    p.add_argument(
        '--include-module', action='append', default=[], metavar='DOTTED_NAME',
        help='Explicitly include a local module; repeat for dynamic imports',
    )
    p.add_argument(
        '--include-resource', action='append', default=[], metavar='PATH',
        help='Include an in-memory resource below source root; repeat as needed',
    )
    p.add_argument(
        '--profile',
        choices=tuple(sorted(config.CFG_PROFILES)),
        default=config.DEFAULT_PROFILE,
        help='CFG strength profile (default: %(default)s)',
    )
    args = p.parse_args()
    seal_binding_enabled = _resolve_bind_seal(args.bind_seal)

    try:
        layered = resolve_layer_options(
            use_zip=args.use_zip,
            use_marshal=args.marshal,
            layers=args.layers,
        )
    except (TypeError, ValueError) as exc:
        p.error(str(exc))
    if layered is None and (
        args.source_root is not None
        or args.include_module
        or args.include_resource
    ):
        p.error('--source-root/--include-module/--include-resource require -z or --layers')
    if args.native_target is not None:
        if layered is None:
            p.error('--native-target requires -z, --layers zip,..., or --layers marshal,zip')
        if layered[0] != 'zip' and layered != ('marshal', 'zip'):
            p.error(
                '--native-target requires ZIP as the outermost layer, or the '
                'supported outer-marshal shape --layers marshal,zip'
            )
        native_backend = args.native_backend or 'internal'
        if native_backend == 'llvm' and args.llvm_toolchain is None:
            p.error('--native-backend llvm requires --llvm-toolchain')
        if native_backend == 'internal' and args.llvm_toolchain is not None:
            p.error('--llvm-toolchain requires --native-backend llvm')
    elif args.native_backend is not None or args.llvm_toolchain is not None:
        p.error('--native-backend/--llvm-toolchain require --native-target')

    android_hybrid_arguments = (
        args.android_python_abi is not None
        or args.android_python_sdk is not None
        or args.cython_toolchain is not None
        or args.native_cython_report is not None
        or args.native_publication_report is not None
        or args.native_island_report is not None
        or args.native_top_level_report is not None
        or args.native_vm_report is not None
    )
    if args.vm_mode != 'auto' and args.native_target not in ANDROID_TARGET_NAMES:
        p.error('--vm-mode requires --native-target <android-target>')
    if args.native_vm_report is not None and args.native_target not in ANDROID_TARGET_NAMES:
        p.error('--native-vm-report requires --native-target <android-target>')
    if android_hybrid_arguments:
        if args.native_target not in ANDROID_TARGET_NAMES:
            p.error(
                '--android-python-abi/--android-python-sdk/--cython-toolchain/'
                '--native-cython-report/--native-publication-report/'
                '--native-island-report/--native-top-level-report require '
                '--native-target <android-target>',
            )
        if args.android_python_abi is None:
            p.error('Android hybrid options require --android-python-abi')
        if args.android_python_sdk is None:
            p.error('Android hybrid options require --android-python-sdk')
        if args.cython_toolchain is None:
            p.error('Android hybrid options require --cython-toolchain')

    android_aot_arguments = (
        args.native_obfuscation_backend is not None
        or args.tigress_toolchain is not None
        or args.omvll_toolchain is not None
        or args.native_analysis_guard is not None
        or args.native_analysis_report is not None
        or args.native_aot_report is not None
        or args.native_audit_dir is not None
        or args.native_size_report is not None
        or args.native_island_report is not None
        or args.native_top_level_report is not None
        or args.native_guard_report is not None
        or args.native_boundary_report is not None
        or args.native_integrity_report is not None
    )
    android_aot_profile_arguments = (
        args.native_analysis_guard is not None
        or args.native_analysis_report is not None
        or args.native_aot_report is not None
        or args.native_audit_dir is not None
        or args.native_publication_report is not None
        or args.native_size_report is not None
        or args.native_island_report is not None
        or args.native_top_level_report is not None
        or args.native_guard_report is not None
        or args.native_boundary_report is not None
        or args.native_integrity_report is not None
        or args.tigress_toolchain is not None
        or (
            args.native_obfuscation_backend is not None and
            args.native_obfuscation_backend != ANDROID_AOT_BACKEND_OMVLL
        )
    )
    if args.profile == 'adaptive' and (
        (android_aot_arguments and not android_hybrid_arguments)
        or android_aot_profile_arguments
    ):
        p.error(
            '--native-obfuscation-backend/--tigress-toolchain/'
            '--native-analysis-guard/--native-analysis-report/'
            '--native-aot-report/--native-audit-dir/--native-publication-report/'
            '--native-size-report/--native-island-report/'
            '--native-top-level-report/--native-guard-report/'
            '--native-boundary-report/--native-integrity-report require '
            '--profile maximum',
        )
    if args.native_target not in ANDROID_TARGET_NAMES and (
        android_aot_arguments or android_hybrid_arguments or
        args.omvll_toolchain is not None
    ):
        p.error(
            '--native-obfuscation-backend/--omvll-toolchain/--tigress-toolchain/'
            '--android-python-abi/--android-python-sdk/--cython-toolchain/'
            '--native-analysis-guard/--native-analysis-report/'
            '--native-aot-report/--native-audit-dir/--native-cython-report/'
            '--native-publication-report/--native-size-report/'
            '--native-island-report/--native-top-level-report require '
            '--native-target <android-target>',
        )
    if args.native_target in ANDROID_TARGET_NAMES:
        android_native_backend = (
            args.native_obfuscation_backend or ANDROID_AOT_BACKEND_OMVLL
        )
        if android_native_backend != ANDROID_AOT_BACKEND_OMVLL:
            p.error(
                'Android releases require '
                '--native-obfuscation-backend omvll',
            )
        if args.tigress_toolchain is not None or args.omvll_toolchain is None:
            p.error(
                'Android releases require only --omvll-toolchain with '
                'the O-MVLL backend (default: omvll)',
            )
        try:
            validate_android_aot_backend(
                args.omvll_toolchain,
                backend=ANDROID_AOT_BACKEND_OMVLL,
                target=args.native_target,
            )
        except Exception as exc:
            p.error('invalid Android AOT toolchain: {}'.format(exc))
    else:
        android_native_backend = None

    if android_hybrid_arguments:
        try:
            validate_android_cython_toolchains(
                args.cython_toolchain,
                args.android_python_sdk,
                python_abi=args.android_python_abi,
                target=args.native_target,
            )
        except Exception as exc:
            p.error('invalid Android hybrid toolchain: {}'.format(exc))

    with open(args.input, 'r', encoding='utf-8') as f:
        source = f.read()
    if not args.no_secret_audit:
        try:
            findings = audit_local_secrets(source, filename=args.input)
        except SyntaxError:

            findings = []
        if findings and args.lower_local_secrets:

            probe = LocalSecretVerifierLowering(
                seed=args.seed, profile=args.profile,
            )
            probe_tree = probe.visit(ast.parse(source))
            ast.fix_missing_locations(probe_tree)
            findings = audit_local_secrets(
                ast.unparse(probe_tree), filename=args.input,
            )
            if not findings:
                print(
                    '  [i] local-secret audit: eligible findings will be lowered to verifier-only form',
                    file=sys.stderr,
                )
        if findings:
            for finding in findings:
                print(
                    '  [!] local-secret audit: {} at {}:{} ({})'.format(
                        finding.category, args.input, finding.line, finding.detail,
                    ),
                    file=sys.stderr,
                )
            if args.fail_on_local_secret:
                print(
                    '  [ERROR] refusing output: {} high-confidence local-secret finding(s)'.format(
                        len(findings),
                    ),
                    file=sys.stderr,
                )
                sys.exit(2)
    orig_size = len(source)
    out = args.output
    if out is None:
        base, ext = os.path.splitext(args.input)
        out = "{}_obf{}".format(base, ext)
    if os.path.abspath(out) == os.path.abspath(args.input):
        p.error('output must not overwrite the input file')

    logger = get_logger(verbose=not args.quiet)
    t0 = time.perf_counter()

    try:
        package_result = None
        if layered is None:
            result = obfuscate(
                source,
                seed=args.seed,
                logger=logger,
                use_marshal=args.marshal,
                profile=args.profile,
                logical_filename=out,
                variant_id=args.variant_id,
                capabilities=args.capability,
                lower_local_secrets=args.lower_local_secrets,
                bind_seal=args.bind_seal,
            )
        else:
            layered_options = dict(
                seed=args.seed,
                profile=args.profile,
                logger=logger,
                logical_filename=out,
                variant_id=args.variant_id,
                capabilities=args.capability,
                lower_local_secrets=args.lower_local_secrets,
                source_root=args.source_root,
                include_modules=args.include_module,
                include_resources=args.include_resource,
                bind_seal=args.bind_seal,
                native_target=args.native_target,
                native_python_executor=getattr(args, 'native_python_executor', False),
                native_backend=args.native_backend or 'internal',
                llvm_toolchain=args.llvm_toolchain,
            )
            if args.native_target in ANDROID_TARGET_NAMES:
                layered_options.update(
                    tigress_toolchain=args.tigress_toolchain,
                    omvll_toolchain=args.omvll_toolchain,
                    native_obfuscation_backend=android_native_backend,
                    native_analysis_guard=args.native_analysis_guard,
                    native_analysis_report=args.native_analysis_report,
                    native_aot_report=args.native_aot_report,
                    native_audit_dir=args.native_audit_dir,
                    native_publication_report=args.native_publication_report,
                    native_size_report=args.native_size_report,
                    native_island_report=args.native_island_report,
                    native_top_level_report=args.native_top_level_report,
                    native_guard_report=args.native_guard_report,
                    native_boundary_report=args.native_boundary_report,
                    native_integrity_report=args.native_integrity_report,
                    vm_mode=args.vm_mode,
                    native_vm_report=args.native_vm_report,
                )
                if android_hybrid_arguments:
                    layered_options.update(
                        android_python_abi=args.android_python_abi,
                        android_python_sdk=args.android_python_sdk,
                        cython_toolchain=args.cython_toolchain,
                        native_cython_report=args.native_cython_report,
                    )
            package_result = build_layered_output(
                args.input,
                layered,
                **layered_options,
            )
            result = package_result.source
    except Exception as e:
        logger.error('Obfuscation failed', e)
        import traceback; traceback.print_exc()
        sys.exit(1)

    elapsed = (time.perf_counter() - t0) * 1000

    _atomic_write_text(out, result)

    if args.native_ir_report is not None:
        report = (
            dict(package_result.native_ir_report)
            if package_result is not None and package_result.native_ir_report is not None
            else {
                'ir_version': None,
                'lowered_records': (),
                'fallbacks': (),
                'capability_calls': 0,
                'maximum_loop_depth': 0,
                'maximum_step_budget': 0,
                'maximum_value_budget': 0,
                'native_target': None,
            }
        )
        report['native_target'] = (
            package_result.native_target if package_result is not None else None
        )
        report['profile'] = args.profile
        report['variant_id'] = args.variant_id
        report['output'] = os.path.abspath(out)
        _write_json_report(args.native_ir_report, report)
        print('  Native IR report: {}'.format(args.native_ir_report))

    if args.native_aot_report is not None:
        _write_json_report(
            args.native_aot_report,
            _android_aot_report(package_result, args, out),
        )
        print('  Native AOT report: {}'.format(args.native_aot_report))

    if args.native_analysis_report is not None:
        _write_json_report(
            args.native_analysis_report,
            _android_analysis_report(package_result, args, out),
        )
        print('  Native analysis report: {}'.format(args.native_analysis_report))

    if args.native_publication_report is not None:
        _write_json_report(
            args.native_publication_report,
            _android_publication_report(package_result, args, out),
        )
        print(
            '  Native publication report: {}'.format(
                args.native_publication_report,
            ),
        )

    if args.native_size_report is not None:
        _write_json_report(
            args.native_size_report,
            _native_size_report(package_result, args, out),
        )
        print('  Native size report: {}'.format(args.native_size_report))

    if args.native_island_report is not None:
        _write_json_report(
            args.native_island_report,
            _android_v6_report(
                package_result,
                'native_island_report',
                'Android V6 island report',
            ),
        )
        print('  Native island report: {}'.format(args.native_island_report))

    if args.native_top_level_report is not None:
        _write_json_report(
            args.native_top_level_report,
            _android_v6_report(
                package_result,
                'native_top_level_report',
                'Android V6 top-level report',
            ),
        )
        print('  Native top-level report: {}'.format(args.native_top_level_report))

    if args.native_vm_report is not None:
        _write_json_report(
            args.native_vm_report,
            _android_v6_report(package_result, 'native_vm_report', 'Native VM report'),
        )
        print('  Native VM report: {}'.format(args.native_vm_report))

    for option_name, report_kind, label in (
        ('native_guard_report', 'native_guard_report', 'Native guard report'),
        ('native_boundary_report', 'native_boundary_report', 'Native boundary report'),
        ('native_integrity_report', 'native_integrity_report', 'Native integrity report'),
    ):
        destination = getattr(args, option_name)
        if destination is not None:
            _write_json_report(
                destination,
                _android_anti_hook_report(package_result, args, report_kind),
            )
            print('  {}: {}'.format(label, destination))

    obf_size = os.path.getsize(out)
    growth = (obf_size / max(orig_size, 1) - 1) * 100
    print(f'\n  Input:  {args.input}')
    print(f'  Output: {out}')
    print(f'  Original:  {_fmt(orig_size)}')
    print(f'  Obfuscated: {_fmt(obf_size)}')
    print(f'  Growth:    {_fmt(obf_size - orig_size)} ({growth:+.0f}%)')
    print(f'  Profile:   {args.profile}')
    if args.variant_id is not None:
        print('  Variant:   supplied (structure diversified)')
    if args.capability:
        print('  Capabilities: {} additional requested'.format(len(args.capability)))
    if args.lower_local_secrets:
        print('  Local secrets: eligible input/password checks lowered to verifier-only form')
    if package_result is not None:
        print('  Layers:    {} (outer -> inner)'.format(' -> '.join(package_result.layers)))
        print('  Project:   {} modules, {} resources'.format(
            package_result.modules, package_result.resources,
        ))
        if package_result.protection_fingerprint is not None:
            fingerprint = package_result.protection_fingerprint
            project_stats = package_result.project_stats
            if project_stats is not None:
                record_count = (
                    project_stats.module_records + project_stats.resource_records
                )
                shard_count = project_stats.shards
                ratchet_count = project_stats.ratchet_records
            else:
                record_count = fingerprint.native_sector_records
                shard_count = fingerprint.native_catalog_shards
                ratchet_count = fingerprint.native_sector_records
            print('  Protection fingerprint: {}'.format(
                package_result.protection_fingerprint_digest,
            ))
            print(
                '  Protection budget: layers={}, handoffs={}, records={}, '
                'shards={}, ratchets={}, lanes={}'.format(
                    len(fingerprint.layers),
                    fingerprint.handoff_count,
                    record_count,
                    shard_count,
                    ratchet_count,
                    sum(fingerprint.descriptor_lane_counts),
                )
            )
            if fingerprint.native_function_records or fingerprint.native_function_fallbacks:
                print(
                    '  Native function budget: records={}, fallbacks={}'.format(
                        fingerprint.native_function_records,
                        fingerprint.native_function_fallbacks,
                    )
                )
            for index, capsule in enumerate(package_result.capsule_stats, 1):
                print(
                    '  ZIP capsule {} budget: real={}, decoy={}, witnesses={}, '
                    'descriptor-banks={}, anchors={}, raw-ledger-records={}, binder={}'.format(
                        index,
                        capsule.real_records,
                        capsule.decoy_records,
                        capsule.active_witnesses,
                        capsule.descriptor_banks,
                        capsule.facade_anchors,
                        capsule.raw_ledger_records,
                        'enabled' if capsule.binder_enabled else 'disabled',
                    )
                )
            for metric in package_result.compression_metrics:
                print(
                    '  Compression: {} {} {} B -> {} B (saved={} B, elapsed={:.2f} ms)'.format(
                        metric.name,
                        metric.codec,
                        _fmt(metric.plain_size),
                        _fmt(metric.packed_size),
                        _fmt(metric.saved_bytes),
                        metric.elapsed_ms,
                    )
                )
        if package_result.native_target is not None:
            print('  Native:    {} (Stage-0 {}, Main Reader {}, Sector Graph {})'.format(
                package_result.native_target,
                _fmt(package_result.native_stage0_bytes),
                _fmt(package_result.native_reader_bytes),
                _fmt(package_result.native_sector_bytes),
            ))
            print('  Sector reader backend: {}'.format(
                getattr(package_result, 'native_backend', None) or 'internal',
            ))
            if getattr(package_result, 'native_variant_word', None) is not None:
                print('  Native variant: 0x{:08x}'.format(package_result.native_variant_word))
            if getattr(package_result, 'native_toolchain_fingerprint', None):
                print('  LLVM toolchain: {}'.format(package_result.native_toolchain_fingerprint))
            if package_result.native_target in ANDROID_TARGET_NAMES:
                hybrid_backend = getattr(package_result, 'native_aot_backend', None) or 'none'
                print('  Android hybrid backend: {}'.format(hybrid_backend))
                if getattr(package_result, 'native_guard_mode', None) is not None:
                    print('  Android guard: {}'.format(package_result.native_guard_mode))
                publication = getattr(package_result, 'native_publication_report', None) or {}
                backend_counts = publication.get('backend_counts', {})
                lifecycle_counts = publication.get('lifecycle_counts', {})
                if backend_counts:
                    print(
                        '  AOT/Cython publication: AOT={}, Cython typed={}, '
                        'Cython bridge={}, Python fallback={}'.format(
                            backend_counts.get('aot', 0),
                            backend_counts.get('cython-typed', 0),
                            backend_counts.get('cython-fixed-bridge', 0),
                            backend_counts.get('python', 0),
                        )
                    )
                if lifecycle_counts:
                    print(
                        '  Native lifecycle: eligible={}, compiled={}, '
                        'validated={}, published={}, routed={}'.format(
                            lifecycle_counts.get('eligible', 0),
                            lifecycle_counts.get('compiled', 0),
                            lifecycle_counts.get('validated', 0),
                            lifecycle_counts.get('published', 0),
                            lifecycle_counts.get('routed', 0),
                        )
                    )
                if getattr(package_result, 'native_aot_image_digest', None):
                    print('  AOT image: authenticated')
                if getattr(package_result, 'native_cython_image_digest', None):
                    print('  Cython image: authenticated')
    print('  Seal bind: {}'.format(
        'enabled' if seal_binding_enabled else 'disabled (unbound packaging key)',
    ))
    if seal_binding_enabled:
        integrity_description = (
            'source-token outer seal + same CPython minor capsule'
            if (package_result is not None and package_result.version_bound)
            else 'code-object / same CPython minor (-m)'
            if args.marshal and package_result is None
            else 'source-token / Python 3.9+'
        )
    elif package_result is not None and package_result.version_bound:
        integrity_description = 'disabled / unbound capsule / same CPython minor'
    elif args.marshal and package_result is None:
        integrity_description = 'disabled / unbound capsule / same CPython minor (-m)'
    elif package_result is not None:
        integrity_description = 'disabled / unbound capsule key'
    else:
        integrity_description = 'disabled'
    print('  Integrity: {}'.format(integrity_description))
    print(f'  Duration:  {elapsed:.0f} ms')

if __name__ == '__main__':
    main()
