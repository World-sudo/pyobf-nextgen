import ast
import hashlib
import random
import tokenize
import types
from dataclasses import dataclass
from typing import Dict, Optional, Sequence, Set, Tuple

from ...utils.names import private_name

_DIGEST_SIZE = 16
_SEAL_BITS = 61

@dataclass(frozen=True)
class SealBinding:

    name: str
    secret: int
    drift_names: Tuple[str, ...] = ()

def _normalized_markers(
    expected: int,
    mask: Optional[int],
    anchors: Sequence[int] = (),
) -> Tuple[Tuple[int, bytes], ...]:

    markers = [(expected, b'X')]
    if mask is not None:
        if mask == expected:
            raise ValueError('integrity mask must differ from expected digest')
        markers.append((mask, b'Y'))
    for index, anchor in enumerate(anchors):
        if not isinstance(anchor, int):
            raise TypeError('integrity anchor must be an integer')
        markers.append((anchor, b'A' + index.to_bytes(2, 'big')))
    values = [value for value, _ in markers]
    if len(values) != len(set(values)):
        raise ValueError('integrity marker literals must be distinct')
    return tuple(markers)

def _pack_value(
    value,
    expected: int,
    mask: Optional[int] = None,
    anchors: Sequence[int] = (),
) -> bytes:

    def atom(tag: bytes, payload: bytes) -> bytes:
        return tag + len(payload).to_bytes(8, 'big') + payload

    markers = _normalized_markers(expected, mask, anchors)
    value_type = type(value)
    if value is None:
        return b'N'
    if value is Ellipsis:
        return b'E'
    if value_type is bool:
        return b'T' if value else b'F'
    if value_type is int:
        for normalized, marker in markers:
            if value == normalized:
                return marker
        return atom(b'I', str(value).encode('ascii'))
    if value_type is float:
        return atom(b'R', repr(value).encode('ascii'))
    if value_type is complex:
        return atom(b'J', repr(value).encode('ascii'))
    if value_type is bytes:
        return atom(b'B', value)
    if value_type is str:
        return atom(b'S', value.encode('utf-8', 'surrogatepass'))
    if value_type is tuple:
        return atom(
            b'Q',
            b''.join(_pack_value(item, expected, mask, anchors) for item in value),
        )
    if value_type is frozenset:
        return atom(
            b'Z',
            b''.join(sorted(
                _pack_value(item, expected, mask, anchors) for item in value
            )),
        )
    if value_type is types.CodeType:
        fields = (
            value.co_name,
            value.co_argcount,
            getattr(value, 'co_posonlyargcount', 0),
            value.co_kwonlyargcount,
            value.co_nlocals,
            value.co_stacksize,
            value.co_flags,
            value.co_code,
            value.co_consts,
            value.co_names,
            value.co_varnames,
            value.co_freevars,
            value.co_cellvars,
        )
        return atom(b'C', _pack_value(fields, expected, mask, anchors))
    raise TypeError('unsupported code constant {}'.format(value_type.__name__))

def normalized_code_fingerprint(
    code: types.CodeType,
    expected: int,
    mask: Optional[int] = None,
    anchors: Sequence[int] = (),
    domain: Optional[int] = None,
) -> int:

    image = _pack_value(code, expected, mask, anchors)
    if domain is not None:
        image = int(domain).to_bytes(8, 'big', signed=False) + image
    return int.from_bytes(
        hashlib.blake2s(image, digest_size=_DIGEST_SIZE).digest(),
        'big',
    )

def _used_names(tree: ast.AST) -> Set[str]:
    names = {
        node.id for node in ast.walk(tree) if isinstance(node, ast.Name)
    }
    names.update(
        node.arg for node in ast.walk(tree) if isinstance(node, ast.arg)
    )
    names.update(
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    return names

def _binding_names(source: str, seed: Optional[int], layer: int) -> Dict[str, str]:
    tree = ast.parse(source)
    used = _used_names(tree)
    seed_value = 0 if seed is None else int(seed)
    rng = random.Random(seed_value ^ 0x494E544547524954 ^ (layer * 0x9E3779B1))

    def fresh() -> str:
        while True:
            candidate = private_name(11, 19, rng)
            if candidate not in used:
                used.add(candidate)
                return candidate

    return {
        role: fresh()
        for role in (
            'checker', 'expected', 'frame', 'code', 'code_type',
            'value', 'value_type', 'atom', 'pack', 'fields', 'image',
            'digest', 'candidate', 'mask', 'anchors', 'anchor', 'index',
            'drifts', 'domain',
        )
    }

def allocate_seal_binding(
    tree: ast.AST,
    seed: Optional[int] = None,
    layer: int = 0,
    profile: str = 'adaptive',
) -> SealBinding:

    used = _used_names(tree)
    seed_value = 0 if seed is None else int(seed)
    rng = random.Random(
        seed_value ^ 0x5345414C5F42494E ^ (layer * 0x9E3779B1)
    )
    def fresh() -> str:
        while True:
            candidate = private_name(11, 19, rng)
            if candidate not in used:
                used.add(candidate)
                return candidate

    name = fresh()
    if profile not in ('adaptive', 'maximum'):
        raise ValueError('unknown integrity profile {!r}'.format(profile))
    drift_count = 2 if profile == 'adaptive' else 4
    drifts = tuple(fresh() for _ in range(drift_count))
    secret = rng.randrange(1 << (_SEAL_BITS - 2), 1 << _SEAL_BITS) | 1
    return SealBinding(name=name, secret=secret, drift_names=drifts)

def _binding_block(
    names: Dict[str, str],
    expected_placeholder: int,
    mask_placeholder: Optional[int] = None,
    seal_name: Optional[str] = None,
    drift_names: Sequence[str] = (),
    anchor_placeholders: Sequence[int] = (),
    runtime_version: Optional[Tuple[int, int]] = None,
    function_scope: bool = False,
) -> str:

    frame_level = 0 if function_scope else 1

    version_gate = ''
    if runtime_version is not None:
        if len(runtime_version) != 2:
            raise ValueError('runtime version must contain major and minor')
        major, minor = (int(runtime_version[0]), int(runtime_version[1]))
        version_gate = (
            "if __import__('sys').version_info[:2] != ({}, {}):\n"
            "    raise RuntimeError('protected output requires Python {}.{}; regenerate it for this interpreter')\n"
        ).format(major, minor, major, minor)
    if seal_name is None:
        return '''{version_gate}def {checker}({expected}):
    {frame} = __import__('sys')._getframe({frame_level})
    {code} = {frame}.f_code
    {code_type} = type({code})
    def {atom}({value}, {image}):
        return {value} + len({image}).to_bytes(8, 'big') + {image}
    def {pack}({value}):
        {value_type} = type({value})
        if {value} is None:
            return b'N'
        if {value} is Ellipsis:
            return b'E'
        if {value_type} is bool:
            return b'T' if {value} else b'F'
        if {value_type} is int:
            if {value} == {expected}:
                return b'X'
            return {atom}(b'I', str({value}).encode('ascii'))
        if {value_type} is float:
            return {atom}(b'R', repr({value}).encode('ascii'))
        if {value_type} is complex:
            return {atom}(b'J', repr({value}).encode('ascii'))
        if {value_type} is bytes:
            return {atom}(b'B', {value})
        if {value_type} is str:
            return {atom}(b'S', {value}.encode('utf-8', 'surrogatepass'))
        if {value_type} is tuple:
            return {atom}(b'Q', b''.join({pack}({image}) for {image} in {value}))
        if {value_type} is frozenset:
            return {atom}(b'Z', b''.join(sorted({pack}({image}) for {image} in {value})))
        if {value_type} is {code_type}:
            {fields} = ({value}.co_name, {value}.co_argcount, getattr({value}, 'co_posonlyargcount', 0), {value}.co_kwonlyargcount, {value}.co_nlocals, {value}.co_stacksize, {value}.co_flags, {value}.co_code, {value}.co_consts, {value}.co_names, {value}.co_varnames, {value}.co_freevars, {value}.co_cellvars)
            return {atom}(b'C', {pack}({fields}))
        raise TypeError()
    {image} = {pack}({code})
    {digest} = __import__('hashlib').blake2s({image}, digest_size=16).digest()
    {candidate} = int.from_bytes({digest}, 'big')
    if {candidate} != {expected}:
        raise RuntimeError()
{checker}({placeholder})
del {checker}
'''.format(placeholder=expected_placeholder, version_gate=version_gate,
           frame_level=frame_level, **names)

    if mask_placeholder is None:
        raise ValueError('sealed integrity binding needs a mask placeholder')
    if len(drift_names) != len(anchor_placeholders):
        raise ValueError('drift names and anchor placeholders must match')
    if any(not name.isidentifier() for name in drift_names):
        raise ValueError('drift names must be valid identifiers')
    has_anchors = bool(drift_names)
    anchor_parameter = ', ' + names['anchors'] if has_anchors else ''
    anchor_marker = '''
            for {index}, {anchor} in enumerate({anchors}):
                if {value} == {anchor}:
                    return b'A' + {index}.to_bytes(2, 'big')'''.format(**names) if has_anchors else ''
    anchor_drift = '''
    {drifts} = tuple(
        {candidate} ^ {expected} ^ int.from_bytes(
            __import__('hashlib').blake2s(
                ({index} + 1).to_bytes(8, 'big') + {image}, digest_size=16,
            ).digest(), 'big'
        ) ^ {anchor}
        for {index}, {anchor} in enumerate({anchors})
    )
'''.format(**names) if has_anchors else ''
    anchor_check = ' or any({})'.format(names['drifts']) if has_anchors else ''
    return_value = (
        '({candidate} ^ {mask}, *{drifts})'.format(**names)
        if has_anchors else '{candidate} ^ {mask}'.format(**names)
    )
    call_anchor = (
        ', ({})'.format(', '.join(str(value) for value in anchor_placeholders))
        if has_anchors else ''
    )
    assignment_targets = ', '.join((seal_name, *drift_names))
    return '''{version_gate}def {checker}({expected}, {mask}{anchor_parameter}):
    {frame} = __import__('sys')._getframe({frame_level})
    {code} = {frame}.f_code
    {code_type} = type({code})
    def {atom}({value}, {image}):
        return {value} + len({image}).to_bytes(8, 'big') + {image}
    def {pack}({value}):
        {value_type} = type({value})
        if {value} is None:
            return b'N'
        if {value} is Ellipsis:
            return b'E'
        if {value_type} is bool:
            return b'T' if {value} else b'F'
        if {value_type} is int:
            if {value} == {expected}:
                return b'X'
            if {value} == {mask}:
                return b'Y'
{anchor_marker}
            return {atom}(b'I', str({value}).encode('ascii'))
        if {value_type} is float:
            return {atom}(b'R', repr({value}).encode('ascii'))
        if {value_type} is complex:
            return {atom}(b'J', repr({value}).encode('ascii'))
        if {value_type} is bytes:
            return {atom}(b'B', {value})
        if {value_type} is str:
            return {atom}(b'S', {value}.encode('utf-8', 'surrogatepass'))
        if {value_type} is tuple:
            return {atom}(b'Q', b''.join({pack}({image}) for {image} in {value}))
        if {value_type} is frozenset:
            return {atom}(b'Z', b''.join(sorted({pack}({image}) for {image} in {value})))
        if {value_type} is {code_type}:
            {fields} = ({value}.co_name, {value}.co_argcount, getattr({value}, 'co_posonlyargcount', 0), {value}.co_kwonlyargcount, {value}.co_nlocals, {value}.co_stacksize, {value}.co_flags, {value}.co_code, {value}.co_consts, {value}.co_names, {value}.co_varnames, {value}.co_freevars, {value}.co_cellvars)
            return {atom}(b'C', {pack}({fields}))
        raise TypeError()
    {image} = {pack}({code})
    {digest} = __import__('hashlib').blake2s({image}, digest_size=16).digest()
    {candidate} = int.from_bytes({digest}, 'big')
{anchor_drift}    if {candidate} != {expected}{anchor_check}:
        raise RuntimeError()
    return {return_value}
{assignment_targets} = {checker}({expected_placeholder}, {mask_placeholder}{call_anchor})
del {checker}
'''.format(
        expected_placeholder=expected_placeholder,
        mask_placeholder=mask_placeholder,
        anchor_parameter=anchor_parameter,
        anchor_marker=anchor_marker,
        anchor_drift=anchor_drift,
        anchor_check=anchor_check,
        return_value=return_value,
        assignment_targets=assignment_targets,
        call_anchor=call_anchor,
        version_gate=version_gate,
        frame_level=frame_level,
        **names
    )

def _insertion_offset(source: str) -> int:

    tree = ast.parse(source)
    body = tree.body
    index = 0
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(getattr(body[0], 'value', None), ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        index = 1
    while (
        index < len(body)
        and isinstance(body[index], ast.ImportFrom)
        and body[index].module == '__future__'
    ):
        index += 1
    if index == 0:
        return 0
    end_line = getattr(body[index - 1], 'end_lineno', body[index - 1].lineno)
    lines = source.splitlines(keepends=True)
    return sum(len(line) for line in lines[:end_line])

def _placeholder(source: str, seed: Optional[int], layer: int) -> int:

    seed_value = 0 if seed is None else int(seed)
    rng = random.Random(seed_value ^ 0x504C414345484F4C ^ (layer * 0x85EBCA6B))
    while True:
        candidate = (1 << 127) | rng.getrandbits(127)
        if str(candidate) not in source:
            return candidate

def bind_module_code(
    source: str,
    seed: Optional[int] = None,
    layer: int = 0,
    filename: str = '<pyobfuscator-integrity>',
    seal_name: Optional[str] = None,
    seal_secret: Optional[int] = None,
    drift_names: Sequence[str] = (),
    runtime_version: Optional[Tuple[int, int]] = None,
    function_scope: bool = False,
) -> str:

    if (seal_name is None) != (seal_secret is None):
        raise ValueError('seal name and secret must be supplied together')
    if seal_name is not None:
        if not seal_name.isidentifier():
            raise ValueError('seal name must be a valid identifier')
        if seal_secret is None or not 0 < int(seal_secret) < (1 << _SEAL_BITS):
            raise ValueError('seal secret must be a non-zero {}-bit value'.format(_SEAL_BITS))
    if seal_name is None and drift_names:
        raise ValueError('drifts require an active seal binding')
    if len(set(drift_names)) != len(tuple(drift_names)):
        raise ValueError('drift names must be unique')

    names = _binding_names(source, seed, layer)
    expected_placeholder = _placeholder(source, seed, layer)
    mask_placeholder = (
        _placeholder(source + str(expected_placeholder), seed, layer + 0x51)
        if seal_name is not None else None
    )
    anchor_placeholders = []
    marker_source = source + str(expected_placeholder) + str(mask_placeholder)
    for index, _ in enumerate(drift_names):
        placeholder = _placeholder(marker_source, seed, layer + 0xA1 + index)
        anchor_placeholders.append(placeholder)
        marker_source += str(placeholder)
    block = _binding_block(
        names,
        expected_placeholder,
        mask_placeholder,
        seal_name,
        tuple(drift_names),
        tuple(anchor_placeholders),
        runtime_version,
        function_scope,
    )
    offset = _insertion_offset(source)
    staged = source[:offset] + ('\n' if offset else '') + block + source[offset:]
    staged_code = compile(staged, filename, 'exec')

    def target_code(module_code: types.CodeType) -> types.CodeType:
        if not function_scope:
            return module_code
        for value in module_code.co_consts:
            if isinstance(value, types.CodeType) and value.co_name == names['checker']:
                return value
        raise RuntimeError('integrity checker code object was not emitted')

    expected = normalized_code_fingerprint(
        target_code(staged_code),
        expected_placeholder,
        mask_placeholder,
        tuple(anchor_placeholders),
    )
    anchors = tuple(
        normalized_code_fingerprint(
            target_code(staged_code),
            expected_placeholder,
            mask_placeholder,
            tuple(anchor_placeholders),
            domain=index + 1,
        )
        for index in range(len(anchor_placeholders))
    )
    final_source = staged.replace(
        str(expected_placeholder), str(expected), 1,
    )
    mask = None
    if mask_placeholder is not None:
        mask = expected ^ int(seal_secret)
        final_source = final_source.replace(
            str(mask_placeholder), str(mask), 1,
        )
    marker_values = (expected, *anchors)
    if mask is not None:
        marker_values = (expected, mask, *anchors)
    if len(marker_values) != len(set(marker_values)):
        raise RuntimeError('integrity marker generation collided')
    for placeholder, anchor in zip(anchor_placeholders, anchors):
        final_source = final_source.replace(str(placeholder), str(anchor), 1)
    final_code = compile(final_source, filename, 'exec')
    final_target = target_code(final_code)
    if normalized_code_fingerprint(final_target, expected, mask, anchors) != expected:
        raise RuntimeError('integrity binding did not converge')
    for index, anchor in enumerate(anchors):
        if normalized_code_fingerprint(
            final_target, expected, mask, anchors, domain=index + 1,
        ) != anchor:
            raise RuntimeError('integrity anchor did not converge')
    return final_source

def _source_token_image(
    source: str,
    expected: int,
    mask: Optional[int] = None,
    anchors: Sequence[int] = (),
) -> bytes:

    if mask is not None and mask == expected:
        raise ValueError('integrity mask must differ from expected digest')
    markers = {str(expected): b'X'}
    if mask is not None:
        markers[str(mask)] = b'Y'
    for index, anchor in enumerate(anchors):
        key = str(anchor)
        if key in markers:
            raise ValueError('integrity source marker literals must be distinct')
        markers[key] = b'A' + index.to_bytes(2, 'big')
    ignored = {tokenize.COMMENT, tokenize.NL}
    structural = {tokenize.INDENT, tokenize.DEDENT}
    image = bytearray()
    reader = __import__('io').StringIO(source).readline
    for token in tokenize.generate_tokens(reader):
        if token.type in ignored:
            continue
        kind = tokenize.tok_name[token.type].encode('ascii')
        if token.type in structural:
            # 缩进**宽度**不是语义：zako_pack 的缩进归一化会把 `'    '` 换成 `' '`（块结构
            # 由 INDENT/DEDENT 的出现与顺序保证）。这里只保留类型与顺序、值留空，否则
            # 打包产物会在运行期判定自己"源码被改过"并 raise RuntimeError。
            value = b''
        else:
            value = markers.get(token.string)
            if value is None:
                value = token.string.encode('utf-8', 'surrogatepass')
        image.extend(len(kind).to_bytes(2, 'big'))
        image.extend(kind)
        image.extend(len(value).to_bytes(8, 'big'))
        image.extend(value)
    return bytes(image)

def normalized_source_token_fingerprint(
    source: str,
    expected: int,
    mask: Optional[int] = None,
    anchors: Sequence[int] = (),
    domain: Optional[int] = None,
) -> int:

    image = _source_token_image(source, expected, mask, anchors)
    if domain is not None:
        image = int(domain).to_bytes(8, 'big', signed=False) + image
    return int.from_bytes(
        hashlib.blake2s(image, digest_size=_DIGEST_SIZE).digest(),
        'big',
    )

def _source_binding_names(source: str, seed: Optional[int], layer: int) -> Dict[str, str]:

    tree = ast.parse(source)
    used = _used_names(tree)
    seed_value = 0 if seed is None else int(seed)
    rng = random.Random(seed_value ^ 0x534F55524345544B ^ (layer * 0x9E3779B1))

    def fresh() -> str:
        while True:
            candidate = private_name(11, 19, rng)
            if candidate not in used:
                used.add(candidate)
                return candidate

    return {
        role: fresh()
        for role in (
            'checker', 'expected', 'mask', 'path', 'handle', 'text', 'reader',
            'token', 'kind', 'value', 'image', 'digest', 'candidate', 'markers',
            'ignored', 'tokenize', 'io', 'anchors', 'anchor', 'index', 'drifts',
            'domain',
        )
    }

def _source_binding_block(
    names: Dict[str, str],
    expected_placeholder: int,
    mask_placeholder: Optional[int] = None,
    seal_name: Optional[str] = None,
    drift_names: Sequence[str] = (),
    anchor_placeholders: Sequence[int] = (),
) -> str:

    if seal_name is None:
        return """def {checker}({expected}):
    {path} = globals().get('__file__')
    if not isinstance({path}, str):
        raise RuntimeError()
    try:
        {tokenize} = __import__('tokenize')
        {io} = __import__('io')
        {handle} = {tokenize}.open({path})
        try:
            {text} = {handle}.read()
        finally:
            {handle}.close()
        {reader} = {io}.StringIO({text}).readline
        {image} = bytearray()
        {markers} = {{str({expected}): b'X'}}
        {ignored} = {{{tokenize}.COMMENT, {tokenize}.NL}}
        for {token} in {tokenize}.generate_tokens({reader}):
            if {token}.type in {ignored}:
                continue
            {kind} = {tokenize}.tok_name[{token}.type].encode('ascii')
            {value} = {markers}.get({token}.string)
            if {value} is None:
                {value} = ({token}.string if {token}.type not in ({tokenize}.INDENT, {tokenize}.DEDENT) else '').encode('utf-8', 'surrogatepass')
            {image}.extend(len({kind}).to_bytes(2, 'big'))
            {image}.extend({kind})
            {image}.extend(len({value}).to_bytes(8, 'big'))
            {image}.extend({value})
        {digest} = __import__('hashlib').blake2s(bytes({image}), digest_size=16).digest()
        {candidate} = int.from_bytes({digest}, 'big')
    except (OSError, UnicodeError, SyntaxError, {tokenize}.TokenError):
        raise RuntimeError() from None
    if {candidate} != {expected}:
        raise RuntimeError()
{checker}({placeholder})
del {checker}
""".format(placeholder=expected_placeholder, **names)

    if mask_placeholder is None:
        raise ValueError('sealed source-token integrity binding needs a mask placeholder')
    if len(drift_names) != len(anchor_placeholders):
        raise ValueError('drift names and anchor placeholders must match')
    if any(not name.isidentifier() for name in drift_names):
        raise ValueError('drift names must be valid identifiers')
    has_anchors = bool(drift_names)
    anchor_parameter = ', ' + names['anchors'] if has_anchors else ''
    anchor_markers = '''
        for {index}, {anchor} in enumerate({anchors}):
            {markers}[str({anchor})] = b'A' + {index}.to_bytes(2, 'big')
'''.format(**names) if has_anchors else ''
    anchor_drift = '''
    {drifts} = tuple(
        {candidate} ^ {expected} ^ int.from_bytes(
            __import__('hashlib').blake2s(
                ({index} + 1).to_bytes(8, 'big') + bytes({image}), digest_size=16,
            ).digest(), 'big'
        ) ^ {anchor}
        for {index}, {anchor} in enumerate({anchors})
    )
'''.format(**names) if has_anchors else ''
    anchor_check = ' or any({})'.format(names['drifts']) if has_anchors else ''
    return_value = (
        '({candidate} ^ {mask}, *{drifts})'.format(**names)
        if has_anchors else '{candidate} ^ {mask}'.format(**names)
    )
    call_anchor = (
        ', ({})'.format(', '.join(str(value) for value in anchor_placeholders))
        if has_anchors else ''
    )
    assignment_targets = ', '.join((seal_name, *drift_names))
    return """def {checker}({expected}, {mask}{anchor_parameter}):
    {path} = globals().get('__file__')
    if not isinstance({path}, str):
        raise RuntimeError()
    try:
        {tokenize} = __import__('tokenize')
        {io} = __import__('io')
        {handle} = {tokenize}.open({path})
        try:
            {text} = {handle}.read()
        finally:
            {handle}.close()
        {reader} = {io}.StringIO({text}).readline
        {image} = bytearray()
        {markers} = {{str({expected}): b'X', str({mask}): b'Y'}}
{anchor_markers}        {ignored} = {{{tokenize}.COMMENT, {tokenize}.NL}}
        {ignored} = {{{tokenize}.COMMENT, {tokenize}.NL}}
        for {token} in {tokenize}.generate_tokens({reader}):
            if {token}.type in {ignored}:
                continue
            {kind} = {tokenize}.tok_name[{token}.type].encode('ascii')
            {value} = {markers}.get({token}.string)
            if {value} is None:
                {value} = ({token}.string if {token}.type not in ({tokenize}.INDENT, {tokenize}.DEDENT) else '').encode('utf-8', 'surrogatepass')
            {image}.extend(len({kind}).to_bytes(2, 'big'))
            {image}.extend({kind})
            {image}.extend(len({value}).to_bytes(8, 'big'))
            {image}.extend({value})
        {digest} = __import__('hashlib').blake2s(bytes({image}), digest_size=16).digest()
        {candidate} = int.from_bytes({digest}, 'big')
    except (OSError, UnicodeError, SyntaxError, {tokenize}.TokenError):
        raise RuntimeError() from None
{anchor_drift}    if {candidate} != {expected}{anchor_check}:
        raise RuntimeError()
    return {return_value}
{assignment_targets} = {checker}({expected_placeholder}, {mask_placeholder}{call_anchor})
del {checker}
""".format(
        expected_placeholder=expected_placeholder,
        mask_placeholder=mask_placeholder,
        anchor_parameter=anchor_parameter,
        anchor_markers=anchor_markers,
        anchor_drift=anchor_drift,
        anchor_check=anchor_check,
        return_value=return_value,
        assignment_targets=assignment_targets,
        call_anchor=call_anchor,
        **names
    )

def bind_module_source_tokens(
    source: str,
    seed: Optional[int] = None,
    layer: int = 0,
    seal_name: Optional[str] = None,
    seal_secret: Optional[int] = None,
    drift_names: Sequence[str] = (),
) -> str:

    if (seal_name is None) != (seal_secret is None):
        raise ValueError('seal name and secret must be supplied together')
    if seal_name is not None:
        if not seal_name.isidentifier():
            raise ValueError('seal name must be a valid identifier')
        if seal_secret is None or not 0 < int(seal_secret) < (1 << _SEAL_BITS):
            raise ValueError('seal secret must be a non-zero {}-bit value'.format(_SEAL_BITS))
    if seal_name is None and drift_names:
        raise ValueError('drifts require an active seal binding')
    if len(set(drift_names)) != len(tuple(drift_names)):
        raise ValueError('drift names must be unique')

    names = _source_binding_names(source, seed, layer)
    expected_placeholder = _placeholder(source, seed, layer)
    mask_placeholder = (
        _placeholder(source + str(expected_placeholder), seed, layer + 0x91)
        if seal_name is not None else None
    )
    anchor_placeholders = []
    marker_source = source + str(expected_placeholder) + str(mask_placeholder)
    for index, _ in enumerate(drift_names):
        placeholder = _placeholder(marker_source, seed, layer + 0xC1 + index)
        anchor_placeholders.append(placeholder)
        marker_source += str(placeholder)
    block = _source_binding_block(
        names,
        expected_placeholder,
        mask_placeholder,
        seal_name,
        tuple(drift_names),
        tuple(anchor_placeholders),
    )
    offset = _insertion_offset(source)
    staged = source[:offset] + ('\n' if offset else '') + block + source[offset:]
    expected = normalized_source_token_fingerprint(
        staged, expected_placeholder, mask_placeholder, tuple(anchor_placeholders),
    )
    anchors = tuple(
        normalized_source_token_fingerprint(
            staged,
            expected_placeholder,
            mask_placeholder,
            tuple(anchor_placeholders),
            domain=index + 1,
        )
        for index in range(len(anchor_placeholders))
    )
    final_source = staged.replace(str(expected_placeholder), str(expected), 1)
    mask = None
    if mask_placeholder is not None:
        mask = expected ^ int(seal_secret)
        final_source = final_source.replace(str(mask_placeholder), str(mask), 1)
    marker_values = (expected, *anchors)
    if mask is not None:
        marker_values = (expected, mask, *anchors)
    if len(marker_values) != len(set(marker_values)):
        raise RuntimeError('integrity marker generation collided')
    for placeholder, anchor in zip(anchor_placeholders, anchors):
        final_source = final_source.replace(str(placeholder), str(anchor), 1)
    if normalized_source_token_fingerprint(final_source, expected, mask, anchors) != expected:
        raise RuntimeError('source-token integrity binding did not converge')
    for index, anchor in enumerate(anchors):
        if normalized_source_token_fingerprint(
            final_source, expected, mask, anchors, domain=index + 1,
        ) != anchor:
            raise RuntimeError('source-token integrity anchor did not converge')
    compile(final_source, '<pyobfuscator-source-integrity>', 'exec')
    return final_source
