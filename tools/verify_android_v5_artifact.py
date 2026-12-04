"""Statically authenticate an Android Prefix V5 hybrid release artifact.

This verifier deliberately never imports or executes the protected artifact.
It reconstructs the native ZIP facade token from the supplied source/build
inputs, authenticates the V5 prefix, and inspects only decoded ELF files in a
temporary directory.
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
import ast
import hashlib
import json
import random
import struct
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Tuple

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from pyobfuscator.packaging.android_aot import (
    AndroidElfInspectionError,
    inspect_android_aot_elf,
)
from pyobfuscator.packaging.android_cython import ANDROID_CYTHON_NOTE_MAGIC
from pyobfuscator.packaging.native_sector import (
    ANDROID_STAGE0_ABI_EXPORTS,
    NATIVE_PREFIX_MAGIC_V5,
    NATIVE_PREFIX_V5_FIXED_HEADER_SIZE,
    NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE,
    _NATIVE_PREFIX_V5_DESCRIPTOR_FORMAT,
    _NATIVE_PREFIX_V5_FIXED_FORMAT,
    parse_native_prefix_v5,
)
from pyobfuscator.packaging.project import (
    _project_interface_names,
    _zip_layer_dialects,
    resolve_project,
)
from pyobfuscator.packaging.zip_container import (
    archive_graph_digest,
    prepare_native_zip_facade,
)
from pyobfuscator.utils.names import private_name

NATIVE_FACADE_DOMAIN = 0x4E41544956454641
MANDATORY_PREFIX_KINDS = (1, 2, 3)
PREFIX_KINDS_AOT_ONLY = MANDATORY_PREFIX_KINDS + (4,)
PREFIX_KINDS_CYTHON_ONLY = MANDATORY_PREFIX_KINDS + (5,)
PREFIX_KINDS_AOT_AND_CYTHON = MANDATORY_PREFIX_KINDS + (4, 5)
ALLOWED_PREFIX_KIND_SEQUENCES = frozenset((
    PREFIX_KINDS_AOT_ONLY,
    PREFIX_KINDS_CYTHON_ONLY,
    PREFIX_KINDS_AOT_AND_CYTHON,
))
PUBLICATION_BACKENDS = frozenset((
    'aot',
    'cython-fixed-bridge',
    'cython-typed',
    'ir',
    'python',
))
CYTHON_PUBLICATION_BACKENDS = frozenset((
    'cython-fixed-bridge',
    'cython-typed',
))
PYTHON_ABI_LIBRARIES = {
    'cp39': 'libpython3.9.so',
    'cp313': 'libpython3.13.so',
}

class VerificationError(RuntimeError):
    """Raised when a release artifact fails a static verification invariant."""

def _require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)

def _load_json(path: Path) -> Mapping[str, Any]:
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise VerificationError('cannot read JSON report {}'.format(path)) from exc
    _require(isinstance(value, dict), 'JSON report {} is not an object'.format(path))
    return value

def _string_field(mapping: Mapping[str, Any], key: str, label: str) -> str:
    value = mapping.get(key)
    _require(isinstance(value, str) and value, '{} is missing {}'.format(label, key))
    return value

def _rebuild_project_token(source: Path, seed: int, profile: str, variant_word: int) -> bytes:
    graph = resolve_project(source)
    interface_names = _project_interface_names(graph)
    layers = ('zip',)
    handoff_rng = random.Random(seed ^ 0x48414E444F46465F)
    handoff_slots = []
    used_handoff_slots = set(interface_names)
    for _ in layers:
        while True:
            slot = private_name(16, 24, handoff_rng)
            if slot not in used_handoff_slots:
                used_handoff_slots.add(slot)
                handoff_slots.append(slot)
                break
    plan = prepare_native_zip_facade(
        layers=layers,
        handoff_slots=handoff_slots,
        seed=seed,
        profile=profile,
        domain=NATIVE_FACADE_DOMAIN,
        target_code=2,
        profile_code=2,
        variant_word=variant_word,
        zip_dialects=_zip_layer_dialects(layers, seed, profile),
    )
    return plan.project_token

def _find_v5_prefix(artifact: bytes) -> Tuple[int, bytes, int]:
    _require(artifact.count(NATIVE_PREFIX_MAGIC_V5) == 1, 'V5 prefix magic must occur once')
    start = artifact.index(NATIVE_PREFIX_MAGIC_V5)
    fixed_start = start + len(NATIVE_PREFIX_MAGIC_V5)
    fixed_end = start + NATIVE_PREFIX_V5_FIXED_HEADER_SIZE
    _require(fixed_end <= len(artifact), 'V5 fixed header is truncated')
    try:
        (
            _version, _target, _profile, _flags, variant_word, _marker,
            _section_count, _descriptor_size, _header_size, total_size,
        ) = struct.unpack(_NATIVE_PREFIX_V5_FIXED_FORMAT, artifact[fixed_start:fixed_end])
    except struct.error as exc:
        raise VerificationError('V5 fixed header cannot be decoded') from exc
    _require(type(total_size) is int and total_size >= NATIVE_PREFIX_V5_FIXED_HEADER_SIZE,
             'V5 total size is invalid')
    end = start + total_size
    _require(end <= len(artifact), 'V5 prefix exceeds artifact bounds')
    return start, artifact[start:end], variant_word

def _precheck_v5_layout(prefix: bytes) -> None:
    fixed_start = len(NATIVE_PREFIX_MAGIC_V5)
    fixed_end = NATIVE_PREFIX_V5_FIXED_HEADER_SIZE
    try:
        (
            version, target_code, profile_code, flags, variant_word, _marker,
            section_count, descriptor_size, header_size, total_size,
        ) = struct.unpack(_NATIVE_PREFIX_V5_FIXED_FORMAT, prefix[fixed_start:fixed_end])
    except struct.error as exc:
        raise VerificationError('V5 fixed header cannot be decoded') from exc
    _require(version == 5 and target_code == 2 and profile_code == 2 and flags == 0,
             'V5 target/profile header is invalid')
    _require(variant_word != 0, 'V5 variant word is invalid')
    _require(section_count in (4, 5), 'V5 must contain one or two native payload sections')
    _require(descriptor_size == NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE,
             'V5 descriptor size is invalid')
    expected_header_size = (
        NATIVE_PREFIX_V5_FIXED_HEADER_SIZE +
        section_count * NATIVE_PREFIX_V5_SECTION_DESCRIPTOR_SIZE + 16
    )
    _require(header_size == expected_header_size and total_size == len(prefix),
             'V5 header or total size is inconsistent')

    cursor = header_size
    kinds = []
    descriptor_start = NATIVE_PREFIX_V5_FIXED_HEADER_SIZE
    for ordinal in range(section_count):
        start = descriptor_start + ordinal * descriptor_size
        end = start + descriptor_size
        try:
            (
                kind, section_flags, codec, reserved, stored_ordinal, offset,
                raw_size, packed_size, cipher_size, raw_digest, packed_digest,
                cipher_digest, nonce, tag,
            ) = struct.unpack(_NATIVE_PREFIX_V5_DESCRIPTOR_FORMAT, prefix[start:end])
        except struct.error as exc:
            raise VerificationError('V5 descriptor {} cannot be decoded'.format(ordinal)) from exc
        _require(reserved == 0 and stored_ordinal == ordinal, 'V5 descriptor ordinal is invalid')
        _require(offset == cursor and raw_size and packed_size and cipher_size,
                 'V5 section layout is non-contiguous')
        _require(offset + cipher_size <= total_size, 'V5 section exceeds prefix bounds')
        payload = prefix[offset:offset + cipher_size]
        _require(hashlib.blake2s(payload, digest_size=32).digest() == cipher_digest,
                 'V5 ciphertext digest mismatch before authentication')
        if ordinal == 0:
            _require(
                kind == 1 and section_flags == 0x03 and codec == 0 and
                raw_size == packed_size == cipher_size and
                nonce == b'\0' * 24 and tag == b'\0' * 16 and
                raw_digest == packed_digest == cipher_digest,
                'V5 clear stage0 descriptor is invalid',
            )
        else:
            _require(kind in (2, 3, 4, 5) and section_flags in (0, 1),
                     'V5 section kind or flags are invalid')
            _require(codec in (0, 1, 2) and cipher_size == packed_size,
                     'V5 encrypted section codec or size is invalid')
            _require(nonce != b'\0' * 24 and tag != b'\0' * 16,
                     'V5 encrypted section nonce or tag is invalid')
        kinds.append(kind)
        cursor += cipher_size
    _require(tuple(kinds) in ALLOWED_PREFIX_KIND_SEQUENCES and cursor == total_size,
             'V5 section sequence is invalid')

def _call_arguments(tree: ast.AST, callable_name: str) -> Sequence[ast.expr]:
    calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and
        node.func.attr == callable_name
    ]
    _require(len(calls) == 1, 'facade must contain exactly one {} call'.format(callable_name))
    _require(len(calls[0].args) >= 1, '{} call has no path argument'.format(callable_name))
    return calls[0].args

def _verify_facade_source(source: str) -> None:
    try:
        tree = ast.parse(source, filename='__main__.py')
    except SyntaxError as exc:
        raise VerificationError('ZIP facade __main__.py is invalid') from exc
    cdll_argument = _call_arguments(tree, 'CDLL')[0]
    pydll_argument = _call_arguments(tree, 'PyDLL')[0]
    _require(
        ast.dump(cdll_argument, include_attributes=False) ==
        ast.dump(pydll_argument, include_attributes=False),
        'CDLL and PyDLL must load the same stage0 path',
    )
    _require('pyo_android_gate_open_v5_prefix' in source,
             'facade does not use the V5 gate-owned open ABI')
    for marker in (
        '_pz_v5_stage',
        'pyo_android_stage0_unlock_v5_prefix_section_file',
        '_pz_validate_staged_payload',
    ):
        _require(marker not in source,
                 'facade retains Python-owned V5 payload staging: {}'.format(marker))
    _require('pyo_android_sector_' not in source,
             'facade directly references Sector ABI symbols')

def _publication_entries(publication: Mapping[str, Any]) -> Sequence[Mapping[str, Any]]:
    publication_body = publication.get('publication')
    _require(isinstance(publication_body, dict), 'publication plan is missing')
    entries = publication_body.get('entries')
    _require(isinstance(entries, list) and entries, 'publication entries are invalid')
    _require(all(isinstance(entry, dict) for entry in entries),
             'publication entry is invalid')
    return tuple(entries)

def _published_payloads(publication: Mapping[str, Any]) -> Tuple[bool, bool]:
    """Return the payload classes actually routed by the publication plan."""

    entries = _publication_entries(publication)
    has_aot = any(
        entry.get('backend') == 'aot' and entry.get('published') is True and
        entry.get('routed') is True
        for entry in entries
    )
    has_cython = any(
        entry.get('backend') in CYTHON_PUBLICATION_BACKENDS and
        entry.get('published') is True and entry.get('routed') is True
        for entry in entries
    )
    _require(has_aot or has_cython,
             'maximum Android release does not publish a native payload')
    return has_aot, has_cython

def _expected_prefix_kinds(*, has_aot: bool, has_cython: bool) -> Tuple[int, ...]:
    if has_aot and has_cython:
        return PREFIX_KINDS_AOT_AND_CYTHON
    if has_aot:
        return PREFIX_KINDS_AOT_ONLY
    if has_cython:
        return PREFIX_KINDS_CYTHON_ONLY
    raise VerificationError('maximum Android release does not publish a native payload')

def _verify_reports(
    publication: Mapping[str, Any],
    aot_report: Mapping[str, Any],
    cython_report: Mapping[str, Any],
    *,
    target: str,
    profile: str,
    variant_id: str,
    python_abi: str,
    parsed: Any,
    prefix_sha256: str,
    has_aot: bool,
    has_cython: bool,
    aot_sha256: Optional[str],
    cython_sha256: Optional[str],
    stage0_sha256: str,
    main_reader_sha256: str,
    sector_sha256: str,
) -> None:
    for name, report in (
        ('publication report', publication),
        ('AOT report', aot_report),
        ('Cython report', cython_report),
    ):
        _require(report.get('target') == target, '{} target is inconsistent'.format(name))
        _require(report.get('profile') == profile, '{} profile is inconsistent'.format(name))
        _require(report.get('variant_id') == variant_id, '{} variant is inconsistent'.format(name))
    _require(publication.get('backend') == 'omvll', 'publication backend is not O-MVLL')
    _require(publication.get('guard_mode') == 'strict', 'publication guard is not strict')
    report_linkage = publication.get('linkage', {})
    _require(report_linkage.get('native_prefix_version') == 5,
             'publication does not describe Prefix V5')
    expected_kinds = list(_expected_prefix_kinds(
        has_aot=has_aot,
        has_cython=has_cython,
    ))
    _require(report_linkage.get('native_prefix_section_kinds') == expected_kinds,
             'publication V5 section kinds are missing or invalid')
    _require(
        report_linkage.get('native_prefix_section_kinds') ==
        report_linkage.get('native_prefix_v4_section_kinds'),
        'publication canonical and compatibility section kinds diverge',
    )
    _require(
        report_linkage.get('native_prefix_section_digest') ==
        report_linkage.get('native_prefix_v4_section_digest'),
        'publication canonical and compatibility section digests diverge',
    )
    canonical_sections = report_linkage.get('native_prefix_sections')
    legacy_sections = report_linkage.get('native_prefix_v4_sections')
    _require(
        isinstance(canonical_sections, list) and canonical_sections == legacy_sections,
        'publication canonical and compatibility section layouts diverge',
    )

    publication_body = publication['publication']
    entries = _publication_entries(publication)
    backend_counts = publication_body.get('backend_counts')
    _require(isinstance(backend_counts, dict) and set(backend_counts) == PUBLICATION_BACKENDS,
             'publication backend counts are invalid')
    _require(
        backend_counts == {
            backend: sum(1 for entry in entries if entry.get('backend') == backend)
            for backend in sorted(PUBLICATION_BACKENDS)
        },
        'publication backend counts are inconsistent',
    )
    for entry in entries:
        backend = entry.get('backend')
        _require(backend in PUBLICATION_BACKENDS, 'publication backend is invalid')
        if backend == 'python':
            _require(
                all(entry.get(state) is False for state in (
                    'compiled', 'validated', 'selected', 'published', 'routed',
                )) and entry.get('state') == 'ineligible',
                'Python fallback carries native publication state',
            )
        else:
            _require(
                all(entry.get(state) is True for state in (
                    'eligible', 'compiled', 'validated', 'selected', 'published', 'routed',
                )) and entry.get('state') == 'routed',
                'publication entry is not fully routed',
            )
            _require(
                isinstance(entry.get('function_id'), str) and
                isinstance(entry.get('image_digest'), str) and
                isinstance(entry.get('manifest_digest'), str) and
                isinstance(entry.get('route_sha256'), str),
                'native publication entry is incomplete',
            )
    actual_has_aot, actual_has_cython = _published_payloads(publication)
    _require((actual_has_aot, actual_has_cython) == (has_aot, has_cython),
             'publication payload classification is inconsistent')

    aot_entries = tuple(entry for entry in entries if entry.get('backend') == 'aot')
    cython_entries = tuple(
        entry for entry in entries
        if entry.get('backend') in CYTHON_PUBLICATION_BACKENDS
    )

    aot_body = aot_report.get('aot')
    cython_body = cython_report.get('cython')
    _require(isinstance(aot_body, dict) and isinstance(cython_body, dict),
             'native report body is missing')
    _require(aot_report.get('backend') == 'omvll' and aot_body.get('backend') == 'omvll',
             'AOT report backend is inconsistent')
    _require(cython_body.get('backend') == 'cython', 'Cython report backend is inconsistent')
    if has_aot:
        _require(aot_sha256 is not None, 'AOT ELF was not inspected')
        _require(_string_field(aot_body, 'so_sha256', 'AOT report') == aot_sha256,
                 'AOT ELF does not match its report')
        _require(all(entry.get('image_digest') == aot_sha256 for entry in aot_entries),
                 'AOT publication image digest is inconsistent')
        _require(
            all(entry.get('manifest_digest') == aot_report.get('manifest_digest')
                for entry in aot_entries),
            'AOT publication manifest digest is inconsistent',
        )
    else:
        _require(aot_sha256 is None and not aot_entries,
                 'AOT report and Prefix payload disagree')

    if has_cython:
        _require(cython_sha256 is not None, 'Cython ELF was not inspected')
        cython_generated = cython_body.get('generated_report')
        _require(isinstance(cython_generated, dict), 'Cython generated report is missing')
        _require(cython_body.get('python_abi') == python_abi,
                 'Cython release does not target {}'.format(python_abi.upper()))
        _require(_string_field(cython_body, 'so_sha256', 'Cython report') == cython_sha256,
                 'Cython ELF does not match its report')
        _require(all(entry.get('image_digest') == cython_sha256 for entry in cython_entries),
                 'Cython publication image digest is inconsistent')
        _require(
            all(entry.get('manifest_digest') == cython_generated.get('manifest_sha256')
                for entry in cython_entries),
            'Cython publication manifest digest is inconsistent',
        )
    else:
        _require(cython_sha256 is None and not cython_entries and
                 cython_body.get('disabled') is True and
                 cython_body.get('published_candidate_ids') == [],
                 'Cython report and Prefix payload disagree')

    linkage = publication.get('linkage')
    _require(isinstance(linkage, dict), 'publication linkage is missing')
    sections = {section.kind: section for section in parsed.sections}
    _require(linkage.get('android_hybrid_prefix_sha256') == prefix_sha256,
             'publication prefix digest is inconsistent')
    _require(
        linkage.get('android_hybrid_prefix_aot_raw_digest') == (
            sections[4].raw_digest.hex() if has_aot else None
        ), 'AOT raw prefix digest is inconsistent',
    )
    _require(
        linkage.get('android_hybrid_prefix_cython_raw_digest') == (
            sections[5].raw_digest.hex() if has_cython else None
        ), 'Cython raw prefix digest is inconsistent',
    )
    _require(linkage.get('android_hybrid_aot_image_sha256') == aot_sha256,
             'AOT linkage image digest is inconsistent')
    _require(linkage.get('android_hybrid_cython_image_sha256') == cython_sha256,
             'Cython linkage image digest is inconsistent')
    _require(linkage.get('android_hybrid_sector_sha256') == sector_sha256,
             'Sector linkage digest is inconsistent')
    runtime_images = publication.get('runtime_images')
    _require(isinstance(runtime_images, dict), 'runtime image report is missing')
    _require(runtime_images.get('stage0', {}).get('sha256') == stage0_sha256,
             'stage0 image digest is inconsistent')
    _require(runtime_images.get('sector', {}).get('sha256') == main_reader_sha256,
             'main reader image digest is inconsistent')

def verify_artifact(arguments: argparse.Namespace) -> Mapping[str, Any]:
    artifact_path = Path(arguments.artifact).resolve()
    source_path = Path(arguments.source).resolve()
    _require(artifact_path.is_file(), 'artifact does not exist')
    _require(source_path.is_file(), 'source input does not exist')
    artifact = artifact_path.read_bytes()
    artifact_sha256 = hashlib.sha256(artifact).hexdigest()

    try:
        with zipfile.ZipFile(artifact_path, 'r') as archive:
            comment = archive.comment
            _require(len(comment) >= 36 and comment[:4] == b'PZA2',
                     'ZIP graph digest comment is invalid')
            _require(archive_graph_digest(artifact) == comment[4:36],
                     'ZIP graph digest authentication failed')
            facade_source = archive.read('__main__.py').decode('utf-8')
    except (OSError, UnicodeError, zipfile.BadZipFile, KeyError, ValueError) as exc:
        raise VerificationError('cannot statically read ZIP facade') from exc
    _verify_facade_source(facade_source)

    _prefix_start, prefix_bytes, variant_word = _find_v5_prefix(artifact)
    _precheck_v5_layout(prefix_bytes)
    project_token = _rebuild_project_token(
        source_path, int(arguments.seed), arguments.profile, variant_word,
    )
    try:
        parsed = parse_native_prefix_v5(
            prefix_bytes,
            project_token,
            expected_target=arguments.target,
            expected_profile=arguments.profile,
            expected_variant_word=variant_word,
        )
    except (TypeError, ValueError) as exc:
        raise VerificationError('Prefix V5 authentication failed') from exc
    publication = _load_json(Path(arguments.publication_report).resolve())
    aot_report = _load_json(Path(arguments.aot_report).resolve())
    cython_report = _load_json(Path(arguments.cython_report).resolve())
    has_aot, has_cython = _published_payloads(publication)
    expected_kinds = _expected_prefix_kinds(
        has_aot=has_aot,
        has_cython=has_cython,
    )
    _require(parsed.section_kinds == expected_kinds,
             'authenticated V5 kinds disagree with the publication plan')
    sections = {section.kind: section for section in parsed.sections}
    with tempfile.TemporaryDirectory(prefix='pyobf-v5-verify-') as directory:
        temporary = Path(directory)
        stage0_path = temporary / 'stage0.so'
        stage0_path.write_bytes(sections[1].data)
        try:
            stage0 = inspect_android_aot_elf(
                stage0_path,
                expected_exports=ANDROID_STAGE0_ABI_EXPORTS,
                expected_api=None,
                require_metadata_note=False,
            )
            aot = None
            if has_aot:
                aot_path = temporary / 'aot.so'
                aot_path.write_bytes(sections[4].data)
                aot = inspect_android_aot_elf(
                    aot_path,
                    expected_exports=aot_report['aot']['exports'],
                    expected_api=24,
                    expected_manifest_digest=aot_report['manifest_digest'],
                )
            cython = None
            if has_cython:
                cython_path = temporary / 'cython.so'
                cython_path.write_bytes(sections[5].data)
                cython = inspect_android_aot_elf(
                    cython_path,
                    expected_exports=cython_report['cython']['expected_exports'],
                    expected_api=24,
                    expected_manifest_digest=(
                        cython_report['cython']['generated_report']['manifest_sha256']
                    ),
                    expected_metadata_magic=ANDROID_CYTHON_NOTE_MAGIC,
                )
        except (KeyError, TypeError, AndroidElfInspectionError) as exc:
            raise VerificationError('decoded Android ELF verification failed: {}'.format(exc)) from exc

    if cython is not None:
        expected_python_library = PYTHON_ABI_LIBRARIES[arguments.python_abi]
        _require(
            expected_python_library in cython.needed_libraries,
            'Cython ELF is not linked against the pinned {} runtime'.format(
                arguments.python_abi.upper()
            ),
        )
    _verify_reports(
        publication,
        aot_report,
        cython_report,
        target=arguments.target,
        profile=arguments.profile,
        variant_id=arguments.variant_id,
        python_abi=arguments.python_abi,
        parsed=parsed,
        prefix_sha256=hashlib.sha256(prefix_bytes).hexdigest(),
        has_aot=has_aot,
        has_cython=has_cython,
        aot_sha256=aot.sha256 if aot is not None else None,
        cython_sha256=cython.sha256 if cython is not None else None,
        stage0_sha256=stage0.sha256,
        main_reader_sha256=hashlib.sha256(sections[2].data).hexdigest(),
        sector_sha256=hashlib.sha256(sections[3].data).hexdigest(),
    )
    return {
        'artifact': str(artifact_path),
        'artifact_sha256': artifact_sha256,
        'prefix': {
            'offset': artifact.index(NATIVE_PREFIX_MAGIC_V5),
            'size': len(prefix_bytes),
            'section_kinds': list(parsed.section_kinds),
        },
        'python_abi': arguments.python_abi,
        'elf_sha256': {
            'stage0': stage0.sha256,
            'aot': aot.sha256 if aot is not None else None,
            'cython': cython.sha256 if cython is not None else None,
        },
        'status': 'verified',
    }

def _parse_arguments(argv: Iterable[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact', required=True, type=Path)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--seed', required=True, type=int)
    parser.add_argument('--variant-id', required=True)
    parser.add_argument('--publication-report', required=True, type=Path)
    parser.add_argument('--aot-report', required=True, type=Path)
    parser.add_argument('--cython-report', required=True, type=Path)
    parser.add_argument('--target', default='android-arm64-api24')
    parser.add_argument('--profile', default='maximum', choices=('adaptive', 'maximum'))
    parser.add_argument('--python-abi', default='cp39', choices=tuple(PYTHON_ABI_LIBRARIES))
    return parser.parse_args(tuple(argv))

def main(argv: Iterable[str] | None = None) -> int:
    arguments = _parse_arguments(sys.argv[1:] if argv is None else argv)
    try:
        summary = verify_artifact(arguments)
    except VerificationError as exc:
        print('verification failed: {}'.format(exc), file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True, separators=(',', ':')))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
