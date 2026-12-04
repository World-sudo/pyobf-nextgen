import ast
import codecs
import copy
import importlib
import inspect
import re
from typing import Any, List, Optional, Sequence
import base64
import hashlib
import marshal
import random
import sys
import threading
import time
import zlib
from ..transforms.control_flow.opaque import OpaquePredicateEngine
from ..transforms.runtime.builtins import BuiltinObfuscator
from ..transforms.structure.rename import (
    PublicFunctionAliasLowering,
    VariableRenamer,
)
from ..transforms.data.literals import IntegerObfuscator
from ..transforms.data.string_vault import StringObfuscator
from ..transforms.data.dataflow_shield import DataflowShield
from ..transforms.control_flow.flatten import ControlFlowFlattener
from ..transforms.security.secret_verifier import LocalSecretVerifierLowering
from ..transforms.runtime.injectors import (
    DocstringStripper, TypeHintStripper, SnippetPool, ExceptionInjector,
    MainDisguiser,
)
from ..transforms.control_flow.anti_analysis import AntiDecompile
from ..transforms.data.constant_pool import ConstantPoolBuilder
from ..transforms.data.function_vm import FunctionPrivateVM
from ..transforms.generated import merge_generated_metrics, tree_metrics
from ..transforms.security.integrity import (
    SealBinding,
    allocate_seal_binding,
    bind_module_code,
    bind_module_source_tokens,
)
from ..transforms.runtime.imports import ImportDynamicer
from ..transforms.runtime.side_effects import SideEffectInjector
from ..transforms.control_flow.tiered import TieredObfuscator
from ..transforms.control_flow.apocalypse import ApocalypseObfuscator
from ..utils.log import Logger, get_logger
from ..utils.names import private_name
from . import config

sys.setrecursionlimit(10000)

# Side modules shipped next to the package.  Every lookup is optional: when the
# module cannot be imported the pipeline keeps working with its built-in
# integrity implementation instead of failing at import time.
_INTEGRITY_MODULE_CANDIDATES = (
    '..transforms.zako_integrity',
    '..transforms.security.zako_integrity',
    '.zako_integrity',
    'zako_integrity',
)
_PACK_MODULE_CANDIDATES = (
    '..transforms.zako_pack',
    '..transforms.security.zako_pack',
    '.zako_pack',
    'zako_pack',
)

def _load_side_module(candidates: Sequence[str]):
    for name in candidates:
        try:
            return importlib.import_module(name, __package__)
        except (ImportError, AttributeError, TypeError, ValueError):
            continue
    return None

_ZAKO_INTEGRITY = _load_side_module(_INTEGRITY_MODULE_CANDIDATES)
_ZAKO_PACK = _load_side_module(_PACK_MODULE_CANDIDATES)

INTEGRITY_BACKEND = (
    'zako_integrity' if _ZAKO_INTEGRITY is not None
    else 'transforms.security.integrity'
)

_ENCODING_COOKIE = re.compile(r"^[ \t]*#.*?coding[:=][ \t]*([-_.a-zA-Z0-9]+)")

def module_encoding(source: str) -> str:
    """Encoding declared by the module's coding cookie; defaults to utf-8."""

    for line in source.split('\n', 2)[:2]:
        match = _ENCODING_COOKIE.match(line)
        if match:
            try:
                return codecs.lookup(match.group(1)).name
            except LookupError:
                break
    return 'utf-8'

def module_bytes(source: str) -> bytes:
    """Encode a produced module exactly as it has to hit the disk."""

    encoding = module_encoding(source)
    try:
        return source.encode(encoding)
    except UnicodeEncodeError:
        return source.encode('utf-8')

def write_module_source(source: str, path: str) -> str:
    """Write a produced module honouring its coding cookie.

    Packed / calibrated products carry ``# coding: latin-1``; hashing or writing
    them as plain UTF-8 silently invalidates the embedded token digest.
    """

    module = _ZAKO_INTEGRITY
    if module is not None and hasattr(module, 'write_module'):
        return module.write_module(source, path)
    encoding = module_encoding(source)
    try:
        payload = source.encode(encoding)
    except UnicodeEncodeError:
        encoding = 'utf-8'
        payload = source.encode(encoding)
    with open(path, 'wb') as handle:
        handle.write(payload)
    return encoding

def read_module_source(path: str) -> str:
    """Read a produced module honouring its coding cookie."""

    module = _ZAKO_INTEGRITY
    if module is not None and hasattr(module, 'read_module'):
        return module.read_module(path)
    with open(path, 'rb') as handle:
        raw = handle.read()
    for line in raw.split(b'\n', 2)[:2]:
        match = _ENCODING_COOKIE.match(line.decode('latin-1'))
        if match:
            try:
                return raw.decode(codecs.lookup(match.group(1)).name)
            except (LookupError, UnicodeDecodeError):
                break
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('latin-1')

def _call_supported(func, source: str, kwargs: dict):
    """Call a binding entry point with only the keywords it actually declares."""

    try:
        parameters = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return func(source, **kwargs)
    if any(
        parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in parameters.values()
    ):
        return func(source, **kwargs)
    accepted = {
        name for name, parameter in parameters.items()
        if parameter.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    }
    return func(source, **{key: value for key, value in kwargs.items() if key in accepted})

def _pack_enabled() -> bool:
    return bool(getattr(config, 'PACK_SOURCE_ENABLED', False))

def _resolve_pack_source(pack_source: Optional[bool]) -> bool:
    return _pack_enabled() if pack_source is None else bool(pack_source)

def _pack_source_text(source: str, logger: Logger) -> str:
    """Compact + LZMA-pack the unparsed module into a dense latin-1 container.

    小文件会被外壳（≈1KB）吃回去：实测 712 字节的源码打包后是原来的 167%、965 字节是 123%。
    所以打包后如果没比原文小，就只做重排、不套外壳——"压缩"不该把产物变大。
    """

    if _ZAKO_PACK is None:
        raise RuntimeError(
            'source packing requested but the zako_pack module is not importable'
        )
    logger.info('packing obfuscated source (compact + lzma dense container)...')
    t0 = time.perf_counter()
    before_chars = len(source)
    stats = {}
    packed = _ZAKO_PACK.pack(source, stats)
    text = packed[0] if isinstance(packed, tuple) else packed
    packed_bytes = stats.get('packed_bytes', len(text))
    source_bytes = stats.get('source_bytes', before_chars)
    if packed_bytes >= source_bytes:
        small, faithful = _ZAKO_PACK.compact(source)
        if faithful and len(small.encode('utf-8')) < source_bytes:
            text = small
        else:
            text = source
        logger.info(
            'packing skipped: container {} bytes >= source {} bytes -> emitting {} chars '
            '(compacted={}, container={})'.format(
                packed_bytes, source_bytes, len(text), faithful,
                stats.get('container', '?'),
            )
        )
    logger.info(
        'packed source: {} chars -> {} chars (encoding={})'.format(
            before_chars, len(text), module_encoding(text),
        )
    )
    logger.step(
        'pack_source', len(text) - before_chars, (time.perf_counter() - t0) * 1000,
    )
    return text

def _bind_module_source_tokens(source: str, **kwargs) -> str:
    """Route the source-token channel to the shipped integrity backend."""

    module = _ZAKO_INTEGRITY
    if module is not None and hasattr(module, 'bind_module_source_tokens'):
        kwargs['seed'] = 0 if kwargs.get('seed') is None else int(kwargs['seed'])
        return _call_supported(module.bind_module_source_tokens, source, dict(kwargs))
    return _call_supported(bind_module_source_tokens, source, dict(kwargs))

def _bind_module_code(source: str, **kwargs) -> str:
    """Route the marshal code-object channel to the shipped integrity backend."""

    module = _ZAKO_INTEGRITY
    if module is not None and hasattr(module, 'bind_module_code'):
        kwargs['seed'] = 0 if kwargs.get('seed') is None else int(kwargs['seed'])
        return _call_supported(module.bind_module_code, source, dict(kwargs))
    return _call_supported(bind_module_code, source, dict(kwargs))

def _embed_integrity_payload(
    source: str, binding: SealBinding, seed: Optional[int],
) -> str:
    """Route the embedded channel (payload authentication, no ``__file__``)."""

    module = _ZAKO_INTEGRITY
    if module is None or not hasattr(module, 'embed_integrity_context'):
        return _embed_integrity_context(source, binding)
    return _call_supported(
        module.embed_integrity_context,
        source,
        {
            'binding': binding,
            'seed': 0 if seed is None else int(seed),
            'layer': int(getattr(binding, 'layer', 0)),
            'seal_name': binding.name,
            'seal_secret': binding.secret,
            'drift_names': tuple(binding.drift_names),
        },
    )

def _external_binding_context(source: str, binding: SealBinding):
    """Route the external channel: produce the credential for the project loader."""

    module = _ZAKO_INTEGRITY
    if module is None or not hasattr(module, 'external_context'):
        return binding
    return _call_supported(
        module.external_context,
        source,
        {'binding': binding, 'path': ''},
    )

def _external_loader_source(modules):
    """Delegate loader generation to the shipped backend when available."""

    module = _ZAKO_INTEGRITY
    if module is None or not hasattr(module, 'make_external_loader'):
        raise RuntimeError('external loader generation requires the zako integrity module')
    return module.make_external_loader(modules)

def _node_count(tree: ast.AST) -> int:
    return sum(1 for _ in ast.walk(tree))

_NATIVE_FACADE_BODY_TRANSFORMS = (
    'dataflow_shield',
    'string_vault',
    'flatten',
    'obf_integers',
    'obf_integers_2',
    'obf_integers_3',
    'constant_pool',
)

_NATIVE_FACADE_STRUCTURAL_TRANSFORMS = (
    'builtin_obf',
    'strip_docstrings',
    'strip_types',
    'import_dynamic',
    'rename',
    'runtime_indirection',
    'integrity_bind',
)

def _mark_structural_native_facades(
    tree: ast.Module,
    routes: Sequence[bytes],
) -> int:
    """Mark explicitly published bridge functions for structural protection.

    Routes are supplied by the authenticated native publication plan.  The
    marker is an in-memory AST attribute and therefore cannot leak into the
    generated Python source.
    """

    selected = tuple(routes)
    if any(type(route) is not bytes or not route or len(route) > 65535 for route in selected):
        raise ValueError('structural native facade routes must be non-empty bytes')
    if len(set(selected)) != len(selected):
        raise ValueError('structural native facade routes must be unique')
    if not selected:
        return 0
    pending = set(selected)
    marked = 0
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or len(node.body) != 1:
            continue
        statement = node.body[0]
        if not isinstance(statement, ast.Return) or not isinstance(statement.value, ast.Call):
            continue
        call = statement.value
        if len(call.args) != 2 or call.keywords:
            continue
        route_node = call.args[0]
        if not isinstance(route_node, ast.Constant) or type(route_node.value) is not bytes:
            continue
        route = route_node.value
        if route not in pending:
            continue
        node._pyobf_structural_native_facade = True
        node._pyobf_structural_native_route = route
        pending.remove(route)
        marked += 1
    if pending:
        raise ValueError(
            'structural native facade routes no longer match rewritten source',
        )
    return marked

def _integrity_enabled() -> bool:

    enabled = bool(getattr(config, 'INTEGRITY_ENABLED', True))
    legacy = getattr(config, 'CODE_OBJECT_INTEGRITY_ENABLED', None)
    return enabled and (legacy is None or bool(legacy))

def _resolve_bind_seal(bind_seal: Optional[bool]) -> bool:

    return _integrity_enabled() if bind_seal is None else bool(bind_seal)

def _embed_integrity_context(source: str, binding: SealBinding) -> str:

    tree = ast.parse(source)
    index = 0
    if (
        tree.body
        and isinstance(tree.body[0], ast.Expr)
        and isinstance(getattr(tree.body[0], 'value', None), ast.Constant)
        and isinstance(tree.body[0].value.value, str)
    ):
        index = 1
    while (
        index < len(tree.body)
        and isinstance(tree.body[index], ast.ImportFrom)
        and tree.body[index].module == '__future__'
    ):
        index += 1
    assignments = [
        ast.Assign(
            targets=[ast.Name(id=binding.name, ctx=ast.Store())],
            value=ast.Constant(value=int(binding.secret)),
        )
    ]
    assignments.extend(
        ast.Assign(
            targets=[ast.Name(id=name, ctx=ast.Store())],
            value=ast.Constant(value=0),
        )
        for name in binding.drift_names
    )
    tree.body[index:index] = assignments
    ast.fix_missing_locations(tree)
    result = ast.unparse(tree)
    compile(result, '<pyobfuscator-embedded-integrity>', 'exec')
    return result

def _embed_unbound_runtime_key(source: str, binding: SealBinding) -> str:

    tree = ast.parse(source)
    index = 0
    if (
        tree.body
        and isinstance(tree.body[0], ast.Expr)
        and isinstance(getattr(tree.body[0], 'value', None), ast.Constant)
        and isinstance(tree.body[0].value.value, str)
    ):
        index = 1
    while (
        index < len(tree.body)
        and isinstance(tree.body[index], ast.ImportFrom)
        and tree.body[index].module == '__future__'
    ):
        index += 1
    tree.body.insert(
        index,
        ast.Assign(
            targets=[ast.Name(id=binding.name, ctx=ast.Store())],
            value=ast.Constant(value=int(binding.secret)),
        ),
    )
    ast.fix_missing_locations(tree)
    result = ast.unparse(tree)
    compile(result, '<pyobfuscator-unbound-key>', 'exec')
    return result

def _module_binding_names(tree: ast.Module) -> Sequence[str]:
    """Return bindings that cannot be safely rewritten by this module alone.

    Import statements retain their normal syntax in sealed project modules, but
    :class:`VariableRenamer` already updates explicit import aliases and their
    direct ``Name`` references.  The previous implementation reserved every
    function, class, assignment and local loop variable in the module, which
    made function-name obfuscation ineffective.  Project-level public names
    are now handled precisely by ``_project_name_visibility`` in the packager.
    """

    del tree
    return ()

def _heartbeat(
    name: str,
    input_measure: int,
    logger: Logger,
    measure_name: str = 'input_nodes',
):

    interval = float(getattr(config, 'PIPELINE_HEARTBEAT_SECONDS', 2.0))
    if not logger.verbose or interval <= 0:
        return lambda: None

    stopped = threading.Event()
    started = time.perf_counter()

    def _report() -> None:
        next_report = started + interval
        while not stopped.is_set():
            delay = max(0.0, next_report - time.perf_counter())
            if stopped.wait(delay):
                return
            elapsed = time.perf_counter() - started
            logger.info(
                'still running {} ({:.1f}s, {}={})'.format(
                    name, elapsed, measure_name, input_measure,
                )
            )
            next_report = max(next_report + interval, time.perf_counter() + interval)

    worker = threading.Thread(
        target=_report,
        name='pyobfuscator-{}'.format(name),
        daemon=True,
    )
    worker.start()

    def _stop() -> None:
        stopped.set()
        worker.join(timeout=max(0.1, interval + 0.1))

    return _stop

def _marshal_wrap(
    obfuscated_source: str,
    seed: Optional[int],
    profile: str,
    logical_filename: Optional[str] = None,
    runtime_seal_name: Optional[str] = None,
    runtime_seal_secret: Optional[int] = None,
    required_handoff: Optional[bytes] = None,
    required_handoff_slot: Optional[str] = None,
    emitted_handoff: Optional[bytes] = None,
    emitted_handoff_slot: Optional[str] = None,
) -> str:

    if runtime_seal_name is None or runtime_seal_secret is None:
        raise ValueError('sealed marshal wrapper requires an active runtime seal')
    if not runtime_seal_name.isidentifier() or not 0 < int(runtime_seal_secret) < (1 << 61):
        raise ValueError('invalid marshal runtime seal')
    if (required_handoff is None) != (required_handoff_slot is None):
        raise ValueError('marshal required handoff and slot must be supplied together')
    if required_handoff is not None:
        if len(required_handoff) != 32:
            raise ValueError('marshal required handoff token must contain 32 bytes')
        if not required_handoff_slot.isidentifier():
            raise ValueError('marshal required handoff slot must be an identifier')
    if (emitted_handoff is None) != (emitted_handoff_slot is None):
        raise ValueError('marshal emitted handoff and slot must be supplied together')
    if emitted_handoff is not None:
        if len(emitted_handoff) != 32:
            raise ValueError('marshal emitted handoff token must contain 32 bytes')
        if not emitted_handoff_slot.isidentifier():
            raise ValueError('marshal emitted handoff slot must be an identifier')
    rng = random.Random((0 if seed is None else int(seed)) ^ (
        0x4D41525348414C if profile == 'maximum' else 0x5041434B
    ))
    target_version = tuple(sys.version_info[:2])
    filename = logical_filename or '<pyobfuscator-marshal>'
    compressed_code = zlib.compress(
        marshal.dumps(compile(obfuscated_source, filename, 'exec')),
        level=rng.randrange(6, 10),
    )
    emitted_slot = b'' if emitted_handoff_slot is None else emitted_handoff_slot.encode('ascii')
    compressed = (
        bytes((len(emitted_slot),)) + emitted_slot + (emitted_handoff or b'') +
        compressed_code
    )
    encode = base64.b85encode if rng.getrandbits(1) else base64.b64encode
    decode_method = 'b85decode' if encode is base64.b85encode else 'b64decode'
    secret = int(runtime_seal_secret)
    seal_material = secret.to_bytes(8, 'big')
    seal_bytes = (
        hashlib.blake2s(
            b'pyobfuscator-marshal-handoff-input-v1\0' + seal_material +
            required_handoff,
            digest_size=32,
        ).digest()
        if required_handoff is not None else seal_material
    )
    nonce = bytes(rng.getrandbits(8) for _ in range(16))
    chain = hashlib.blake2s(nonce, key=seal_bytes, digest_size=32).digest()
    records = []
    cursor = 0
    slot = 0
    while cursor < len(compressed):
        plain = compressed[cursor:cursor + rng.randrange(89, 193)]

        pad = b''.join(
            hashlib.blake2s(
                chain + slot.to_bytes(4, 'big') + block.to_bytes(4, 'big'),
                key=seal_bytes, digest_size=32,
            ).digest()
            for block in range((len(plain) + 31) // 32)
        )
        cipher = bytes(value ^ pad[index] for index, value in enumerate(plain))
        tag = hashlib.blake2s(
            slot.to_bytes(4, 'big') + plain, key=seal_bytes, digest_size=16,
        ).digest()
        records.append((encode(cipher), tag))
        chain = hashlib.blake2s(chain + cipher + tag, key=seal_bytes, digest_size=32).digest()
        cursor += len(plain)
        slot += 1
    final_tag = hashlib.blake2s(compressed, key=seal_bytes, digest_size=16).digest()
    permutation = list(range(len(records)))
    rng.shuffle(permutation)
    stored = [records[index] for index in permutation]
    order = [permutation.index(index) for index in range(len(records))]

    try:
        source_tree = ast.parse(obfuscated_source)
        used = {node.id for node in ast.walk(source_tree) if isinstance(node, ast.Name)}
        used.update(node.arg for node in ast.walk(source_tree) if isinstance(node, ast.arg))
    except SyntaxError:
        used = set()
    used.add(runtime_seal_name)
    def fresh() -> str:
        while True:
            candidate = private_name(11, 19, rng)
            if candidate not in used:
                used.add(candidate)
                return candidate
    names = {role: fresh() for role in (
        'runtime', 'marshal', 'codec', 'compressor', 'hasher', 'records',
        'order', 'nonce', 'final', 'seal', 'chain', 'chunks', 'slot', 'pick',
        'record', 'blob', 'tag', 'cipher', 'pad', 'plain', 'candidate', 'index',
        'value', 'block', 'joined', 'code',
        'handoff_input', 'handoff_slot', 'handoff_size', 'handoff_output',
        'seal_material',
    )}
    record_list = ',\n    '.join('({}, {})'.format(repr(blob), repr(tag)) for blob, tag in stored) + ','
    order_list = ', '.join(str(index) for index in order)
    return """import sys as {runtime}, marshal as {marshal}, base64 as {codec}, zlib as {compressor}, hashlib as {hasher}
if {runtime}.version_info[:2] != {target_version!r}:
    raise RuntimeError('marshal capsule requires Python {major}.{minor}; regenerate it for this interpreter')
{handoff_slot} = {required_handoff_slot!r}
if {handoff_slot} is None:
    {handoff_input} = None
else:
    {handoff_input} = globals().pop({handoff_slot}, None)
    if type({handoff_input}) is not bytes or len({handoff_input}) != 32:
        raise RuntimeError()
{records} = (
    {record_list}
)
{order} = ({order_list},)
{nonce} = {nonce_value!r}
{final} = {final_tag!r}
{seal_material} = int({runtime_seal_name}).to_bytes(8, 'big')
{seal} = (
    {hasher}.blake2s(
        b'pyobfuscator-marshal-handoff-input-v1\\0' + {seal_material} +
        {handoff_input}, digest_size=32,
    ).digest()
    if {handoff_input} is not None else {seal_material}
)
{chain} = {hasher}.blake2s({nonce}, key={seal}, digest_size=32).digest()
{chunks} = []
for {slot}, {pick} in enumerate({order}):
    {record} = {records}[{pick}]
    {blob}, {tag} = {record}
    {cipher} = {codec}.{decode_method}({blob})
    {pad} = b''.join(
        {hasher}.blake2s(
            {chain} + {slot}.to_bytes(4, 'big') + {block}.to_bytes(4, 'big'),
            key={seal}, digest_size=32,
        ).digest()
        for {block} in range((len({cipher}) + 31) // 32)
    )
    {plain} = bytes({value} ^ {pad}[{index}] for {index}, {value} in enumerate({cipher}))
    {candidate} = {hasher}.blake2s(
        {slot}.to_bytes(4, 'big') + {plain}, key={seal}, digest_size=16,
    ).digest()
    if {candidate} != {tag}:
        raise RuntimeError()
    {chunks}.append({plain})
    {chain} = {hasher}.blake2s({chain} + {cipher} + {tag}, key={seal}, digest_size=32).digest()
{joined} = b''.join({chunks})
if {hasher}.blake2s({joined}, key={seal}, digest_size=16).digest() != {final}:
    raise RuntimeError()
{handoff_size} = {joined}[0]
if {handoff_size}:
    try:
        {handoff_slot} = {joined}[1:1 + {handoff_size}].decode('ascii')
    except UnicodeError:
        raise RuntimeError() from None
    if not {handoff_slot}.isidentifier():
        raise RuntimeError()
    {handoff_output} = {joined}[1 + {handoff_size}:33 + {handoff_size}]
    {joined} = {joined}[33 + {handoff_size}:]
    if len({handoff_output}) != 32 or {handoff_slot} in globals():
        raise RuntimeError()
else:
    {joined} = {joined}[1:]
{code} = {marshal}.loads({compressor}.decompress({joined}))
if {handoff_size}:
    globals()[{handoff_slot}] = {handoff_output}
exec({code}, globals(), globals())
if {handoff_size} and {handoff_slot} in globals():
    raise RuntimeError()
""".format(
        runtime=names['runtime'], marshal=names['marshal'], codec=names['codec'],
        compressor=names['compressor'], hasher=names['hasher'], records=names['records'],
        order=names['order'], nonce=names['nonce'], nonce_value=nonce, final=names['final'],
        final_tag=final_tag, seal=names['seal'], chain=names['chain'], chunks=names['chunks'],
        slot=names['slot'], pick=names['pick'], record=names['record'],
        blob=names['blob'], tag=names['tag'], cipher=names['cipher'], pad=names['pad'],
        plain=names['plain'], candidate=names['candidate'], index=names['index'],
        value=names['value'], block=names['block'], joined=names['joined'], code=names['code'],
        handoff_input=names['handoff_input'], handoff_slot=names['handoff_slot'],
        handoff_size=names['handoff_size'], handoff_output=names['handoff_output'],
        seal_material=names['seal_material'],
        runtime_seal_name=runtime_seal_name, target_version=target_version,
        major=target_version[0], minor=target_version[1], decode_method=decode_method,
        record_list=record_list, order_list=order_list,
        required_handoff_slot=required_handoff_slot,
    )

def obfuscate(
    source_code: str,
    seed: Optional[int] = None,
    logger: Optional[Logger] = None,
    use_marshal: bool = False,
    profile: str = config.DEFAULT_PROFILE,
    logical_filename: Optional[str] = None,
    variant_id: Optional[str] = None,
    capabilities: Optional[Sequence[str]] = None,
    lower_local_secrets: bool = False,
    integrity_mode: str = 'normal',
    preserve_imports: bool = False,
    reserved_names: Optional[Sequence[str]] = None,
    public_function_names: Optional[Sequence[str]] = None,
    bind_seal: Optional[bool] = None,
    pack_source: Optional[bool] = None,
    integrity_context_out: Optional[List[Any]] = None,
    transform_metrics_out: Optional[List[dict]] = None,
    transform_audit_metrics_out: Optional[List[dict]] = None,
    structural_native_facade_routes: Sequence[bytes] = (),
) -> str:
    if logger is None:
        logger = get_logger(verbose=False)
    cfg_profile = config.get_cfg_profile(profile)
    if integrity_mode not in ('normal', 'embedded', 'external', 'none'):
        raise ValueError('unknown integrity mode {!r}'.format(integrity_mode))
    if use_marshal and integrity_mode != 'normal':
        raise ValueError('marshal packaging requires normal integrity mode')
    if _resolve_pack_source(pack_source) and integrity_mode == 'external':
        raise ValueError('external integrity mode keeps the product untouched; packing is not applicable')
    if integrity_mode == 'external' and integrity_context_out is None:
        raise ValueError('external integrity mode requires an output context list')
    if integrity_mode != 'external' and integrity_context_out is not None:
        raise ValueError('integrity context output is only valid in external mode')
    integrity_active = _resolve_bind_seal(bind_seal)
    logger.info(
        'seal binding: {}'.format('enabled' if integrity_active else 'disabled')
    )
    if integrity_active:
        logger.info('integrity backend: {}'.format(INTEGRITY_BACKEND))
    effective_seed = seed
    if variant_id is not None:
        if not isinstance(variant_id, str) or not variant_id:
            raise ValueError('variant_id must be a non-empty string when supplied')
        base = 'none' if seed is None else str(int(seed))
        digest = hashlib.blake2s(
            ('pyobfuscator-variant-v1\0' + base + '\0' + variant_id).encode('utf-8'),
            digest_size=8,
        ).digest()
        effective_seed = int.from_bytes(digest, 'big') & ((1 << 63) - 1)
        logger.info('build variant: id supplied; deriving independent structure seed')
    _s = lambda n: effective_seed + n * 10000 if effective_seed is not None else None

    def _apply(name: str, xform: ast.NodeTransformer):
        nonlocal tree, current_nodes
        logger.info('starting {}...'.format(name))
        t0 = time.perf_counter()
        before_metrics = tree_metrics(tree)
        before = before_metrics['total_nodes']
        before_source_chars = len(ast.unparse(tree))
        after = before
        after_metrics = before_metrics
        stop_heartbeat = _heartbeat(name, before, logger)
        try:
            tree = xform.visit(tree)
            ast.fix_missing_locations(tree)
            compile(tree, '<pyobfuscator:{}>'.format(name), 'exec')
            after_metrics = tree_metrics(tree)
            after = after_metrics['total_nodes']
            current_nodes = after
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if transform_metrics_out is not None:
                raw_stats = getattr(xform, 'stats', None)
                stats = merge_generated_metrics(
                    copy.deepcopy(raw_stats) if isinstance(raw_stats, dict) else {},
                    tree,
                )
                stats.update({
                    'before_total_nodes': before_metrics['total_nodes'],
                    'after_total_nodes': after_metrics['total_nodes'],
                    'before_generated_nodes': before_metrics['generated_nodes'],
                    'after_generated_nodes': after_metrics['generated_nodes'],
                    'before_original_or_business_nodes': (
                        before_metrics['original_or_business_nodes']
                    ),
                    'after_original_or_business_nodes': (
                        after_metrics['original_or_business_nodes']
                    ),
                    'before_generated_by_owner': before_metrics['generated_by_owner'],
                    'after_generated_by_owner': after_metrics['generated_by_owner'],
                    'before_generated_claims': before_metrics['generated_claims'],
                    'after_generated_claims': after_metrics['generated_claims'],
                    'before_source_chars': before_source_chars,
                    'after_source_chars': len(ast.unparse(tree)),
                })
                transform_metrics_out.append({
                    'label': name,
                    'stats': stats,
                })
            if transform_audit_metrics_out is not None:
                transform_audit_metrics_out.append({
                    'label': name,
                    'stats': {'elapsed_ms': elapsed_ms},
                })
        finally:
            stop_heartbeat()
        logger.step(name, max(after - before, 0), (time.perf_counter() - t0) * 1000)

    logger.info('parsing...')
    stop_heartbeat = _heartbeat(
        'parse', len(source_code), logger, measure_name='source_chars'
    )
    try:
        tree = ast.parse(source_code)
        structural_native_facade_count = _mark_structural_native_facades(
            tree, structural_native_facade_routes,
        )
        current_nodes = _node_count(tree)
    finally:
        stop_heartbeat()
    logger.info(f'{len(tree.body)} top-level nodes parsed')
    if structural_native_facade_count:
        logger.info(
            'native facade policy: structural maximum for {} published bridge(s)'.format(
                structural_native_facade_count,
            )
        )
        if transform_metrics_out is not None:
            business_functions = sum(
                1 for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and
                not getattr(node, '_pyobf_structural_native_facade', False)
            )
            transform_metrics_out.append({
                'label': 'native_facade_policy',
                'stats': {
                    'business_functions': business_functions,
                    'native_facades': structural_native_facade_count,
                    'business_body_transforms': _NATIVE_FACADE_BODY_TRANSFORMS,
                    'facade_structural_transforms': _NATIVE_FACADE_STRUCTURAL_TRANSFORMS,
                    'non_applicable_body_transforms': {
                        name: structural_native_facade_count
                        for name in _NATIVE_FACADE_BODY_TRANSFORMS
                    },
                },
            })
    logger.info(
        'CFG profile={} real<={} states>={} extra<={} loop-extra<={} descriptors={}x codebook={} buckets={} heartbeat={:.1f}s'.format(
            cfg_profile.name,
            cfg_profile.max_real_blocks,
            cfg_profile.min_states,
            cfg_profile.max_extra_states,
            cfg_profile.loop_extra_states,
            cfg_profile.descriptor_copies,
            cfg_profile.codebook_words,
            cfg_profile.dispatch_buckets,
            float(getattr(config, 'PIPELINE_HEARTBEAT_SECONDS', 2.0)),
        )
    )

    opaque = OpaquePredicateEngine(effective_seed)

    if capabilities is not None and isinstance(capabilities, str):
        raise ValueError('capabilities must be a sequence of builtin names, not one string')
    configured_capabilities = tuple(
        getattr(config, 'RUNTIME_INDIRECT_BUILTINS', ('print', 'input', 'open'))
    )
    requested_capabilities = configured_capabilities + tuple(capabilities or ())
    capability_names = MainDisguiser.normalize_builtin_names(requested_capabilities)

    if lower_local_secrets:
        local_secret_lowering = LocalSecretVerifierLowering(
            _s(23),
            profile=cfg_profile.name,
            progress=lambda message: logger.info('local-secret: ' + message),
        )
        _apply('local_secret_verifier', local_secret_lowering)
        logger.info(
            'local-secret verifier: comparisons={}, response-aliases={}, '
            'response-literals={}, skipped-shadowed-input={}, skipped-non-unique={}, '
            'skipped-unsafe-reflection={}'.format(
                local_secret_lowering.stats['comparisons'],
                local_secret_lowering.stats['protected_response_aliases'],
                local_secret_lowering.stats['protected_response_literals'],
                local_secret_lowering.stats['skipped_input_shadowed'],
                local_secret_lowering.stats['skipped_non_unique_secret'],
                local_secret_lowering.stats['skipped_unsafe_reflection'],
            )
        )
    _apply('builtin_obf', BuiltinObfuscator(_s(0)))
    _apply(
        'obf_integers',
        # 锚点异或 `_nzi ^ expr ^ _nzi` 是**代数恒等**（`_nzi` 本身还是模块级字面量）：maximum
        # 产物里 41/41 个锚点站点一条常量传播即可折叠，字符账 1414/7339847 = 0.019%，即
        # "零抗性却占体积"。内层整数编码（`(a << s) | r` 之类）保留——它同样可折叠，但至少
        # 不让常数以字面量出现。证据：<PROJECT_ROOT>\probe_fold_cancel.py（符号消去）、
        # <PROJECT_ROOT>\probe_foldable_deep3.py（保守常量传播）。
        IntegerObfuscator(_s(1), pass_name='obf_integers', anchor=False),
    )
    _apply('strip_docstrings', DocstringStripper())
    _apply('strip_types', TypeHintStripper())

    snippet_pool = SnippetPool()
    snippet_pool.harvest(tree)
    logger.info(f'{len(snippet_pool._pool)} snippets harvested')

    if getattr(config, 'IMPORT_OBFUSCATE', True) and not preserve_imports:
        _apply('import_dynamic', ImportDynamicer(_s(14)))
    elif preserve_imports:
        logger.info('preserving import statements for sealed project module semantics')

    if getattr(config, 'EXCEPTION_TRACE_ENABLED', False):
        _apply('exception_trace', ExceptionInjector(opaque, _s(3)))
    module_bindings = _module_binding_names(tree) if preserve_imports else ()
    project_bindings = tuple(reserved_names or ())
    public_function_bindings = tuple(public_function_names or ())
    if any(not isinstance(name, str) or not name.isidentifier() for name in project_bindings):
        raise ValueError('reserved names must be valid identifier strings')
    if any(
        not isinstance(name, str) or not name.isidentifier()
        for name in public_function_bindings
    ):
        raise ValueError('public function names must be valid identifier strings')
    if public_function_bindings:
        public_aliases = PublicFunctionAliasLowering(
            public_function_bindings, seed=_s(4),
        )
        _apply('public_function_aliases', public_aliases)
        logger.info(
            'function implementation aliases: {} public bindings'.format(
                len(public_aliases.lowered_names),
            )
        )
    _apply(
        'rename',
        VariableRenamer(
            _s(4),
            reserved_names=tuple(
                set(module_bindings).union(project_bindings).union(
                    public_function_bindings,
                )
            ),
            rename_class_members=(profile == 'maximum'),
        ),
    )
    if preserve_imports:
        logger.info(
            'project module API: preserved {} cross-module identifiers'.format(
                len(
                    set(module_bindings).union(project_bindings).union(
                        public_function_bindings,
                    )
                ),
            )
        )
    seal_binding = None
    if integrity_active and integrity_mode != 'none':

        seal_binding = allocate_seal_binding(
            tree, seed=effective_seed, layer=0, profile=cfg_profile.name,
        )
        logger.info(
            'allocated integrity context: anchors={}, active consumers=vault/cff/capability'.format(
                len(seal_binding.drift_names),
            )
        )

    if getattr(config, 'RUNTIME_INDIRECTION_ENABLED', True):
        runtime_indirection = MainDisguiser(
            opaque,
            _s(21),
            capability_names,
            profile=cfg_profile.name,
            module_drift_names=(
                seal_binding.drift_names if seal_binding is not None else ()
            ),
        )
        _apply(
            'runtime_indirection',
            runtime_indirection,
        )
        logger.info(
            'capability indirection: requested={}, sites={}, shards={}, '
            'descriptor-rings={}, descriptor-slots={}, descriptor-rewrites={}, '
            'key-shares={}, '
            'drift-consumers={}'.format(
                len(capability_names),
                runtime_indirection.stats['sites'],
                runtime_indirection.stats['shards'],
                runtime_indirection.stats['descriptor_rings'],
                runtime_indirection.stats['descriptor_slots'],
                runtime_indirection.stats['descriptor_rewrites'],
                runtime_indirection.stats['key_shares'],
                runtime_indirection.stats['drift_consumers'],
            )
        )
    _apply(
        'dataflow_shield',
        DataflowShield(
            _s(22),
            profile=profile,
            progress=lambda message: logger.info('dataflow: ' + message),
            module_seal_name=(
                seal_binding.name if seal_binding is not None else None
            ),
            module_seal_secret=(
                seal_binding.secret if seal_binding is not None else None
            ),
            module_drift_names=(
                seal_binding.drift_names if seal_binding is not None else ()
            ),
        ),
    )

    _apply(
        'string_vault',
        StringObfuscator(
            _s(9),
            profile=profile,
            progress=lambda message: logger.info('string-vault: ' + message),
            module_seal_name=(
                seal_binding.name if seal_binding is not None else None
            ),
            module_seal_secret=(
                seal_binding.secret if seal_binding is not None else None
            ),
            module_drift_names=(
                seal_binding.drift_names if seal_binding is not None else ()
            ),
        ),
    )

    _apply(
        'flatten',
        ControlFlowFlattener(
            opaque,
            _s(5),
            profile=profile,
            progress=lambda message: logger.info('flatten: ' + message),
            module_seal_name=(
                seal_binding.name if seal_binding is not None else None
            ),
            module_seal_secret=(
                seal_binding.secret if seal_binding is not None else None
            ),
            module_drift_names=(
                seal_binding.drift_names if seal_binding is not None else ()
            ),
        ),
    )

    _apply(
        'obf_integers_2',
        # 见 obf_integers 处的说明：锚点异或是代数恒等，审计证明 41/41 站点可折叠（0.019%
        # 体积买零抗性）。内层编码保留（阻止常数以字面量出现）。
        IntegerObfuscator(_s(18), pass_name='obf_integers_2', anchor=False),
    )

    _apply(
        'obf_integers_3',
        IntegerObfuscator(_s(20), pass_name='obf_integers_3', anchor=False),
    )
    _apply('constant_pool', ConstantPoolBuilder(_s(12)))
    if profile == 'maximum' and getattr(config, 'FUNCTION_PRIVATE_VM_ENABLED', True):
        _apply(
            'function_private_vm',
            FunctionPrivateVM(seed=effective_seed or 0, profile='maximum'),
        )
    if getattr(config, 'ENABLE_LEGACY_TIERED', False):
        _apply('tiered_legacy', TieredObfuscator(seed=effective_seed))
    if getattr(config, 'ENABLE_LEGACY_APOCALYPSE', False):
        _apply('apocalypse_legacy', ApocalypseObfuscator(seed=effective_seed))
    logger.info('unparsing...')
    t0 = time.perf_counter()
    stop_heartbeat = _heartbeat('unparse', current_nodes, logger)
    try:
        result = ast.unparse(tree)
    finally:
        stop_heartbeat()
    logger.step('unparse', len(result), (time.perf_counter() - t0) * 1000)

    if integrity_active and integrity_mode == 'normal':
        if seal_binding is None:
            raise RuntimeError('normal integrity mode requires an active context')
        if use_marshal:
            logger.info('binding strict inner code-object integrity for marshal capsule...')
        else:
            logger.info('binding portable source-token integrity (target Python 3.9+)...')
        t0 = time.perf_counter()
        before_size = len(result)
        stop_heartbeat = _heartbeat(
            'integrity_bind', before_size, logger, measure_name='source_chars'
        )
        try:
            if use_marshal:
                result = _bind_module_code(
                    result,
                    seed=effective_seed,
                    layer=0,
                    filename=logical_filename or '<pyobfuscator-module>',
                    seal_name=seal_binding.name,
                    seal_secret=seal_binding.secret,
                    drift_names=seal_binding.drift_names,
                    runtime_version=tuple(sys.version_info[:2]),
                )
            else:
                result = _bind_module_source_tokens(
                    result,
                    seed=effective_seed,
                    layer=0,
                    seal_name=seal_binding.name,
                    seal_secret=seal_binding.secret,
                    drift_names=seal_binding.drift_names,
                )
        finally:
            stop_heartbeat()
        logger.step(
            'integrity_bind',
            len(result) - before_size,
            (time.perf_counter() - t0) * 1000,
        )
    elif integrity_active and integrity_mode == 'embedded':
        if seal_binding is None:
            raise RuntimeError('embedded integrity mode requires an active context')
        logger.info('sealing container payload with authenticated integrity context...')
        t0 = time.perf_counter()
        before_size = len(result)
        stop_heartbeat = _heartbeat(
            'integrity_embed', before_size, logger, measure_name='source_chars'
        )
        try:
            result = _embed_integrity_payload(result, seal_binding, effective_seed)
        finally:
            stop_heartbeat()
        logger.step(
            'integrity_embed',
            len(result) - before_size,
            (time.perf_counter() - t0) * 1000,
        )
    elif integrity_active and integrity_mode == 'external':
        if seal_binding is None or integrity_context_out is None:
            raise RuntimeError('external integrity mode requires an active context')
        integrity_context_out.append(_external_binding_context(result, seal_binding))
        if transform_metrics_out is not None:
            transform_metrics_out.append({
                'label': 'integrity_binding',
                'stats': {
                    'active': True,
                    'mode': integrity_mode,
                    'backend': INTEGRITY_BACKEND,
                    'anchors': len(seal_binding.drift_names),
                },
            })
        logger.info(
            'deferring integrity context to authenticated project loader: anchors={}'.format(
                len(seal_binding.drift_names),
            )
        )

    # Packing always runs last: the container executes its payload in an
    # isolated namespace, so anything the integrity channel injects at module
    # level (runtime seal, drift anchors) is only visible when the channel sits
    # inside the packed payload, never outside it.
    if _resolve_pack_source(pack_source):
        if use_marshal:
            logger.info(
                'packing is enabled together with the marshal capsule: the packed '
                'container will be nested inside the capsule'
            )
        result = _pack_source_text(result, logger)
    if use_marshal:

        marshal_seal_binding = allocate_seal_binding(
            ast.parse(result), seed=effective_seed, layer=1, profile=cfg_profile.name,
        )
        logger.info(
            'allocated {} marshal capsule key'.format(
                'bound' if integrity_active else 'unbound',
            )
        )
        logger.info('applying sealed marshal capsule wrapper...')
        t0 = time.perf_counter()
        stop_heartbeat = _heartbeat(
            'marshal', len(result), logger, measure_name='source_chars'
        )
        try:
            result = _marshal_wrap(
                result,
                seed=effective_seed,
                profile=cfg_profile.name,
                logical_filename=logical_filename,
                runtime_seal_name=marshal_seal_binding.name,
                runtime_seal_secret=marshal_seal_binding.secret,
            )
        finally:
            stop_heartbeat()
        logger.step('marshal', len(result), (time.perf_counter() - t0) * 1000)

        if integrity_active:

            logger.info('binding marshal loader code-object integrity...')
            t0 = time.perf_counter()
            before_size = len(result)
            stop_heartbeat = _heartbeat(
                'integrity_bind_loader',
                before_size, logger, measure_name='source_chars',
            )
            try:
                result = bind_module_code(
                    result,
                    seed=effective_seed,
                    layer=1,
                    filename=logical_filename or '<pyobfuscator-marshal>',
                    seal_name=marshal_seal_binding.name,
                    seal_secret=marshal_seal_binding.secret,
                    drift_names=marshal_seal_binding.drift_names,
                    runtime_version=tuple(sys.version_info[:2]),
                )
            finally:
                stop_heartbeat()
            logger.step(
                'integrity_bind_loader',
                len(result) - before_size,
                (time.perf_counter() - t0) * 1000,
            )
        else:
            logger.info('embedding unbound marshal capsule key...')
            result = _embed_unbound_runtime_key(result, marshal_seal_binding)

    if transform_metrics_out is not None:
        payload = module_bytes(result)
        transform_metrics_out.append({
            'label': 'transformed_source',
            'stats': {
                'bytes': len(payload),
                'encoding': module_encoding(result),
                'sha256': hashlib.sha256(payload).hexdigest(),
            },
        })

    return result
