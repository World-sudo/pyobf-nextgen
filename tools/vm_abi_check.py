#!/usr/bin/env python3
"""Conformance check for a generated VM artifact against the runtime ABI.

An artifact is a *payload* plus a runtime that reads it.  The payload is the
interface a second interpreter -- the planned native one, or any port -- has to
consume, so the artifact must be checkable without trusting the builder that wrote
it.  This tool parses the artifact's own module-level constants, decodes the payload
independently (chunked mask, integrity tag, JSON), and then verifies the contract:

* the ABI and target-version fields, against this interpreter;
* the instruction-id space: ``_VM_SELECTOR`` is a permutation of ``0..n-1`` and
  ``_VM_SHARD_OF`` names a shard for every slot, with the shard table complete;
* every id a program entry stores is inside the selector;
* every handler key the payload uses is one the artifact's dispatch can reach;
* frame records carry the fields the ABI defines, and every jump target, exception
  table index and step-over slot is inside its program;
* fused instructions (superoperators) name a pair the payload declared, and each
  declared pair has a body in the artifact.

Usage::

    python tools/vm_abi_check.py artifact.py
    python tools/vm_abi_check.py artifact.py --json report.json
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
import sys
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pyobfuscator.vm import handlers as handler_module  # noqa: E402
from pyobfuscator.vm import strength  # noqa: E402
from pyobfuscator.vm.runtime_abi import (  # noqa: E402
    ABI_LITERAL_CONSTANTS,
    RUNTIME_ABI_VERSION,
)

# ``schema`` is the payload's own version of the *frame record* layout, independent of
# the runtime ABI number.
PAYLOAD_SCHEMA = 1

FRAME_FIELDS = (
    'name', 'qualname', 'filename', 'first_line', 'is_module', 'is_class_body',
    'argcount', 'posonly', 'kwonly', 'flags', 'stacksize', 'program',
    'lines', 'consts', 'names', 'varnames', 'freevars', 'cellvars',
    # ABI 13: each frame numbers its instructions through its own keyed permutation
    # (``perm``) of the shared id space, and stores its operands XORed with a mask that
    # depends on each operand's position (``opmask``).
    'perm', 'opmask',
    # ABI 16: the unwinder's table is a per-slot array (``handler_at`` indexes ``handlers``,
    # ``-1`` for a slot no region covers) because a permuted program has no ranges left, the
    # frame says where it starts (``entry_slot``), and the old ``skip``/``exctable`` pair is
    # gone with the placeholders it described.
    'handlers', 'handler_at', 'entry_slot',
)

CONSTANT_NAMES = ABI_LITERAL_CONSTANTS

def read_constants(text: str) -> dict:
    """Module-level constants of the artifact, read without executing it."""

    tree = ast.parse(text, filename='<artifact>')
    values = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name) or target.id not in CONSTANT_NAMES:
            continue
        try:
            values[target.id] = ast.literal_eval(node.value)
        except ValueError:
            continue
    missing = [name for name in CONSTANT_NAMES if name not in values]
    if missing:
        raise SystemExit('artifact is missing {}'.format(', '.join(missing)))
    return values

def structural_table(tree: ast.Module, name: str) -> list:
    """The names a declared table holds, read structurally rather than by spelling.

    ABI 8 renames every one of the runtime's own identifiers per build, so a table of
    *functions* can no longer be a tuple of strings: the entries are references.  Reading
    them back from the syntax tree is also the stronger check -- it names the functions
    the artifact actually binds, not the ones it happens to mention in a comment.
    """

    found: list = []
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name) or target.id != name:
            continue
        value = node.value
        if isinstance(value, ast.List):
            value = ast.Tuple(elts=value.elts)
        if not isinstance(value, ast.Tuple):
            continue
        names = []
        for element in value.elts:
            if isinstance(element, ast.Name):
                names.append(element.id)
            elif isinstance(element, ast.Constant) and isinstance(element.value, str):
                # ABI 7 spelled these as strings; ABI 8 binds them.  Accepting both keeps
                # the reader honest about *older* artifacts instead of reporting them as
                # having no shard table at all.
                names.append(element.value)
        if names:
            # The header seeds the table with placeholders and the engine rebinds it to
            # the functions, so the last binding that names anything is the effective one.
            found = names
    return found

def defined_functions(tree: ast.Module) -> dict:
    """Module-level ``name -> argument count`` for every function the artifact defines."""

    found = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found[node.name] = len(node.args.posonlyargs) + len(node.args.args)
    return found

def shard_table(*trees: ast.Module) -> tuple:
    """``(shard_count, candidate_names)`` from the artifact's ``_VM_SHARDS`` binding.

    A table element is either a plain name (one implementation per shard) or
    ``(f0, f1, ...)[选择]`` -- S3's "N equivalent implementations per shard, pick one at
    load time".  **Every candidate is collected**: each one is really defined in the
    artifact, so the "a shard is a five-argument function" check has to cover all of them,
    not just the one this build happens to bind.  The shard *count* is the number of
    elements, not the number of candidate functions (which is shards x variants).
    """

    count = 0
    names: list = []
    for tree in trees:
        if tree is None:
            continue
        for node in tree.body:
            if not isinstance(node, ast.Assign) or len(node.targets) != 1:
                continue
            target = node.targets[0]
            if not isinstance(target, ast.Name) or target.id != '_VM_SHARDS':
                continue
            value = node.value
            if isinstance(value, ast.List):
                value = ast.Tuple(elts=value.elts)
            if not isinstance(value, ast.Tuple):
                continue
            here = 0
            found = []
            for element in value.elts:
                candidates = []
                if isinstance(element, ast.Name):
                    candidates.append(element.id)
                elif isinstance(element, ast.Constant) and isinstance(element.value, str):
                    candidates.append(element.value)
                elif isinstance(element, ast.Subscript):
                    # `(f0, f1)[选择]`：候选在 **value** 位置（tuple），不是 slice。
                    inner = element.value
                    if isinstance(inner, ast.Tuple):
                        candidates.extend(
                            item.id for item in inner.elts if isinstance(item, ast.Name))
                if candidates:
                    here += 1
                    found.extend(candidates)
            if here:
                count, names = here, found
    return count, names

def decode_payload(constants: dict) -> dict:
    """Recover the payload the way an independent loader would.

    The compressed stream is stored in shuffled parts with at least one decoy, so the
    order table is what makes it readable at all -- the same table a second interpreter
    has to honour.

    ABI 17 起顺序是**先解掩码、再解压**（构建期"先压后掩"，否则 zlib 是在压随机字节），
    并且明文布局是 ``[json 长度(8)][json][引擎源码]``——引擎（分片函数/超算子/helper）
    不再躺在外壳里，独立的校验器要读到它也必须走同一条路。
    """

    parts = constants['_VM_PAYLOAD_PARTS']
    order = constants['_VM_PAYLOAD_ORDER']
    if sorted(order) != list(range(len(parts) - 1)) or len(order) + 1 != len(parts):
        raise SystemExit('payload part order is not a permutation of the parts')
    stored = bytes.fromhex(''.join(parts[index] for index in order))
    if constants.get('_VM_ABI', 0) >= 17:
        blob = bytes(strength.unmask_payload(stored, constants['_VM_KEY'],
                                            strength.CHUNK_BYTES))
        raw = zlib.decompress(blob)
    else:
        blob = zlib.decompress(stored)
        raw = bytes(strength.unmask_payload(blob, constants['_VM_KEY'],
                                           strength.CHUNK_BYTES))
    tag = hashlib.blake2s(raw, digest_size=16).hexdigest()
    return raw, tag

def decode_meta(value, key):
    """Decode one payload metadata string (ABI 9), tolerating an older artifact.

    The frame's ``name``/``qualname``/``filename`` and the payload's ``entry_name`` are
    stored XORed rather than as text, so a reader that wants to *label* a frame has to run
    the same derivation the loader does.  An artifact from before ABI 9 stores plain text,
    and a plain string is returned unchanged rather than mangled.
    """

    if not isinstance(value, str):
        return value
    try:
        return strength.decode_meta(value, key)
    except (ValueError, UnicodeDecodeError):
        return value

def decode_ops(value, mask, counter):
    """Undo a frame's operand encoding.

    Each integer carries the mask for its *position* in the frame, and the position keeps
    counting through the whole program -- the same walk the loader does once per frame -- so
    a reader that restarted the counter per instruction would decode every operand after the
    first wrongly and then report a jump target or a constant slot as out of range.
    """

    if isinstance(value, list):
        return [decode_ops(item, mask, counter) for item in value]
    if isinstance(value, int) and not isinstance(value, bool):
        word = strength.operand_word(mask, counter[0])
        counter[0] += 1
        return value ^ word
    return value

def decode_frame_ops(entries, mask):
    """A whole frame's operands, in the loader's own order.

    Since ABI 16 an entry is ``[id, operands, next]`` and the successor carries a mask of its
    own, taken from the same running position -- so the walk counts through an entry's operands
    *and* its successor before moving to the next instruction, exactly as the loader does.
    Returning only the operands would leave every later instruction decoded with the wrong
    position, which reports jump targets and constant slots as out of range.
    """

    counter = [0]
    return [(decode_ops(entry[1], mask, counter),
             decode_ops(entry[2], mask, counter) if len(entry) > 2 else None)
            for entry in entries]

def check(text: str) -> dict:
    constants = read_constants(text)
    tree = ast.parse(text, filename='<artifact>')
    functions = defined_functions(tree)
    problems = []
    notes = {}

    if constants['_VM_ABI'] != RUNTIME_ABI_VERSION:
        problems.append('artifact ABI {} but this build implements {}'.format(
            constants['_VM_ABI'], RUNTIME_ABI_VERSION))
    if tuple(constants['_VM_VERSION']) != tuple(sys.version_info[:2]):
        problems.append('artifact targets Python {} but this interpreter is {}'.format(
            '.'.join(str(part) for part in constants['_VM_VERSION']),
            '.'.join(str(part) for part in sys.version_info[:2])))

    raw, tag = decode_payload(constants)
    if tag != constants['_VM_PAYLOAD_TAG']:
        problems.append('payload integrity tag does not match its contents')
        return {'ok': False, 'problems': problems, 'notes': notes}
    # ABI 17：明文 = [json 长度(8)][json][引擎源码]。引擎（分片函数/超算子/helper）从这里
    # 读出来，而不是从外壳里——S1b 之后外壳里不该再有它们。
    engine_text = ''
    if int(constants.get('_VM_ABI', 0)) >= 17 and len(raw) >= 8:
        split_at = int.from_bytes(raw[:8], 'big')
        engine_text = raw[8 + split_at:].decode('utf-8', 'replace')
        raw = raw[8:8 + split_at]
    notes['engine_bytes'] = len(engine_text)
    engine_tree = None
    if int(constants.get('_VM_ABI', 0)) >= 17:
        # ABI 17（S1b）：解释器语义在载荷里，外壳不该再是"可读的 ISA"。静态检查要同时看
        # 两棵树——分片函数、`_VM_SHARDS` 绑定、融合体都搬到引擎源码里去了。
        if engine_text.strip():
            try:
                engine_tree = ast.parse(engine_text)
            except SyntaxError as error:
                problems.append('engine source in the payload does not parse: %s' % (error,))
        for _name, _arity in defined_functions(engine_tree).items() if engine_tree else ():
            functions.setdefault(_name, _arity)

    def _table(name):
        found = structural_table(tree, name)
        if not found and engine_tree is not None:
            found = structural_table(engine_tree, name)
        return found

    if int(constants.get('_VM_ABI', 0)) >= 17:
        # S1b 断言：解释器语义必须在载荷里，外壳不该再是"可读的 ISA"。
        if not engine_text:
            problems.append('ABI 17 artifact carries no engine source in the payload')
        else:
            try:
                compile(engine_text, '<vm-engine>', 'exec')
            except SyntaxError as error:
                problems.append('engine source in the payload does not compile: %s' % (error,))
            # 分片函数体在引擎里，而且**参数名也被改名过**，所以不能拿字面签名去数；
            # 用 AST 数"五个位置参数"的函数（分片函数就是 `(frame, target, stack, code, ops)`）。
            engine_shards = 0
            if engine_tree is not None:
                for _node in engine_tree.body:
                    if isinstance(_node, ast.FunctionDef) and \
                            len(_node.args.posonlyargs) + len(_node.args.args) == 5:
                        engine_shards += 1
            if engine_shards < 2:
                problems.append('engine source holds no shard functions (%d)' % engine_shards)
            notes['engine_shards'] = engine_shards
        shell_defs = defined_functions(tree)
        notes['shell_functions'] = len(shell_defs)
        if len(shell_defs) >= 120:
            problems.append(
                'shell still defines %d functions: the engine was not payloadized'
                % len(shell_defs))
    payload = json.loads(raw.decode('utf-8'))
    # ABI 11 rewrites the payload's own schema per build, so the keys are decoded before
    # anything is read -- including the ABI and schema fields checked just below.
    payload = strength.decode_keys(payload, constants['_VM_KEY'])
    notes['payload_bytes'] = len(raw)
    notes['payload_tag_ok'] = True

    if payload.get('abi') != constants['_VM_ABI']:
        problems.append('payload ABI {} disagrees with the runtime {}'.format(
            payload.get('abi'), constants['_VM_ABI']))
    if payload.get('schema') != PAYLOAD_SCHEMA:
        problems.append('payload schema {} is not {}'.format(
            payload.get('schema'), PAYLOAD_SCHEMA))
    if list(payload.get('version') or ()) != list(constants['_VM_VERSION']):
        problems.append('payload version disagrees with the runtime')

    keys = handler_module.handler_keys()
    # A binary verb shares ``BINARY_OP``'s branch, so it needs no branch of its own;
    # everything else must be reachable through the dispatch tables.
    branch_slots = set()
    for key in keys:
        if key in handler_module.IMPLEMENTED_OPS:
            branch_slots.add(keys.index(key))

    # The dispatch tables are stored sealed: a conforming reader undoes the seal before
    # it can use them, which is exactly what the loader does at run time.
    seal = int(constants['_VM_SEAL'])
    selector = [int(value) ^ seal for value in constants['_VM_SELECTOR']]
    shard_of = [int(value) ^ seal for value in constants['_VM_SHARD_OF']]
    notes['sealed_tables'] = bool(seal)
    if sorted(selector) != list(range(len(keys))):
        problems.append('selector is not a permutation of the handler id space')
    shard_count, shards = shard_table(tree, engine_tree)
    if len(shard_of) != len(keys):
        problems.append('shard table covers {} slots, vocabulary has {}'.format(
            len(shard_of), len(keys)))
    if not shards:
        problems.append('no shard functions are declared')
    else:
        if shard_count < 2:
            problems.append('only {} shard function(s) declared'.format(shard_count))
        for slot, shard in enumerate(shard_of):
            if not 0 <= int(shard) < shard_count:
                problems.append('slot {} names shard {}, table has {}'.format(
                    slot, shard, shard_count))
                break
    notes['shards'] = shard_count
    notes['shard_candidates'] = len(shards)
    for name in shards:
        if name not in functions:
            problems.append('shard {} has no function in the artifact'.format(name))
        elif functions[name] != 5:
            problems.append('shard {} takes {} arguments, not 5'.format(
                name, functions[name]))

    # ABI 9 stores the fused groups as their *lengths*: the vocabulary they were built from
    # is not listed in the payload any more, and a reader who wants the names has to
    # reconstruct them from the ids the programs use.
    superops = [int(length) for length in payload.get('superops') or ()]
    notes['superops'] = len(superops)
    if len(superops) > handler_module.SUPEROP_COUNT:
        problems.append('{} fused groups declared, vocabulary has {}'.format(
            len(superops), handler_module.SUPEROP_COUNT))
    longest = int(getattr(handler_module, 'SUPEROP_MAX_GROUP', 3) or 3)
    for index, length in enumerate(superops):
        if not 2 <= length <= longest:
            problems.append('fused group {} covers {} instructions, not 2..{}'.format(
                index, length, longest))
    bodies = _table('_VM_SUPEROP_BODIES')
    if len(bodies) < len(superops):
        problems.append('{} fused pairs declared, {} bodies in the artifact'.format(
            len(superops), len(bodies)))
    for index, name in enumerate(bodies[:len(superops)]):
        if name not in functions:
            problems.append('fused pair {} has no body in the artifact'.format(index))
        elif functions[name] != 5:
            problems.append('fused pair {} body takes {} arguments, not 5'.format(
                index, functions[name]))

    frames = payload.get('frames') or []
    notes['frames'] = len(frames)
    if not 0 <= payload.get('entry', -1) < len(frames):
        problems.append('entry frame {} is out of range'.format(payload.get('entry')))
    used_wild = set()

    jump_keys = {'POP_JUMP_IF_FALSE', 'POP_JUMP_IF_TRUE', 'POP_JUMP_IF_NONE',
                 'POP_JUMP_IF_NOT_NONE', 'JUMP_FORWARD', 'JUMP_BACKWARD',
                 'JUMP_BACKWARD_NO_INTERRUPT', 'JUMP_ABSOLUTE', 'FOR_ITER',
                 'SEND', 'JUMP_IF_FALSE_OR_POP', 'JUMP_IF_TRUE_OR_POP',
                 'SETUP_FINALLY', 'SETUP_WITH', 'SETUP_ASYNC_WITH', 'SETUP_LOOP'}
    for number, frame in enumerate(frames):
        label = 'frame {} ({})'.format(number, decode_meta(frame.get('name'), key))
        missing = [field for field in FRAME_FIELDS if field not in frame]
        if missing:
            problems.append('{} is missing {}'.format(label, ', '.join(missing)))
            continue
        program = frame['program']
        size = len(program)
        if not int(frame['opmask']):
            problems.append('{} has no operand mask'.format(label))
        # ABI 15 masks the structure tables per position, keyed with the frame's own operand
        # mask; ABI 14 masked the stepped-over slot list with the build key -- ABI 16 dropped
        # that list with the placeholders it described.  Both decodes are keyed on the
        # artifact's own ABI, and the keys come from the constants rather than from locals: a
        # loop above rebinds ``key`` to a handler name, which ``int()`` then refuses.
        opmask = int(frame['opmask'])
        if int(constants['_VM_ABI']) >= 15:
            frame['perm'] = strength.decode_table(frame['perm'], opmask)
            if int(constants['_VM_ABI']) >= 16:
                frame['handlers'] = strength.decode_table(frame['handlers'], opmask)
                frame['handler_at'] = strength.decode_table(frame['handler_at'], opmask)
            else:
                frame['exctable'] = strength.decode_table(frame['exctable'], opmask)
        # Each frame stores its own permutation of the shared id space.  The checker inverts it
        # to name the slot a stored id stands for -- the loader instead builds a table whose
        # *index* is the stored id, which is why the dispatch loop needs no arithmetic.
        permutation = frame['perm']
        inverse = {}
        if (not isinstance(permutation, list) or len(permutation) != len(selector)
                or sorted(int(item) for item in permutation) != list(range(len(selector)))):
            problems.append('{} does not carry a permutation of the id space'.format(label))
            continue
        for plain, stored in enumerate(permutation):
            inverse[int(stored)] = plain
        if int(constants['_VM_ABI']) >= 16:
            # The unwinder's per-slot array: every entry either names a row or says there is
            # none, and every row's handler is a slot of this program.
            handlers = frame['handlers']
            at = frame['handler_at']
            if len(at) != size:
                problems.append('{} carries {} handler slots for {} instructions'.format(
                    label, len(at), size))
            elif any(not -1 <= int(index) < len(handlers) for index in at):
                problems.append('{} maps a slot to a handler row that does not exist'.format(
                    label))
            elif any(not 0 <= int(row[0]) < size for row in handlers if row):
                problems.append('{} has a handler outside its program'.format(label))
            elif not 0 <= (int(frame['entry_slot']) ^ strength.operand_word(opmask, 0)) < size:
                # The entry slot carries the first word of the frame's own operand schedule,
                # so a reader has to decode it the way the loader does.
                problems.append('{} starts execution outside its program'.format(label))
        else:
            for slot in [int(item) for item in frame['skip']]:
                if not 0 <= slot < size:
                    problems.append('{} steps over slot {} of {}'.format(label, slot, size))
                    break
        # Decode the whole frame's operands in one walk: the position that picks each operand's
        # mask counts through the program, not per instruction.
        decoded = decode_frame_ops(program, int(frame['opmask']))
        wide = int(constants['_VM_ABI']) >= 16
        for pc, entry in enumerate(program):
            want = 3 if wide else 2
            if not isinstance(entry, list) or len(entry) != want:
                problems.append('{} slot {} is not {}'.format(
                    label, pc, '[id, operands, next]' if wide else '[id, operands]'))
                break
            stored = entry[0]
            if not isinstance(stored, int) or not 0 <= stored < len(selector):
                problems.append('{} slot {} stores id {} outside the id space'.format(
                    label, pc, stored))
                break
            # Invert this frame's permutation: the shared selector is indexed by the *plain*
            # slot, the payload stores the permuted one.
            slot = selector[inverse[stored]]
            if wide:
                following = decoded[pc][1]
                if not -1 <= int(following) < size:
                    problems.append('{} slot {} runs next at {} of {}'.format(
                        label, pc, following, size))
                    break
                operands = decoded[pc][0]
            else:
                operands = decoded[pc]
            if slot in branch_slots:
                key = keys[slot]
                used_wild.add(key)
                if key in jump_keys and operands and not 0 <= int(operands[0]) < size:
                    problems.append('{} slot {} jumps to {} of {}'.format(
                        label, pc, operands[0], size))
            elif keys[slot].startswith('SUPEROP_'):
                index = keys[slot].split('_')[1]
                if not index.isdigit() or int(index) >= len(superops):
                    problems.append('{} slot {} uses undeclared fused pair {}'.format(
                        label, pc, keys[slot]))
        if int(constants['_VM_ABI']) < 16:
            for entry in frame['exctable']:
                start, end, target = int(entry[0]), int(entry[1]), int(entry[2])
                if not (0 <= start <= end <= size) or not 0 <= target < size:
                    problems.append('{} has an exception range {}..{} -> {} outside its '
                                    '{} slots'.format(label, start, end, target, size))
                    break
        if len(frame['lines']) != size:
            problems.append('{} has {} line entries for {} slots'.format(
                label, len(frame['lines']), size))

    notes['handler_keys_used'] = len(used_wild)
    notes['handler_keys_available'] = len(keys)
    notes['abi'] = constants['_VM_ABI']
    notes['python'] = list(constants['_VM_VERSION'])
    notes['exception_mode'] = constants['_VM_EXC_MODE']
    return {'ok': not problems, 'problems': problems, 'notes': notes}

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('artifact', help='generated VM artifact (.py)')
    parser.add_argument('--json', dest='report', default=None,
                        help='write the report as JSON to PATH')
    parser.add_argument('-q', '--quiet', action='store_true')
    args = parser.parse_args(argv)

    path = Path(args.artifact)
    if not path.is_file():
        print('artifact not found: {}'.format(path), file=sys.stderr)
        return 2
    report = check(path.read_text(encoding='utf-8'))
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=2, sort_keys=True) + '\n',
                                     encoding='utf-8')
    if not args.quiet:
        print('artifact   : {}'.format(path))
        for name, value in sorted(report['notes'].items()):
            print('{:<11}: {}'.format(name, value))
        if report['problems']:
            print('violations :')
            for problem in report['problems']:
                print('  - {}'.format(problem))
        else:
            print('violations : none')
        print('result     : {}'.format('CONFORMANT' if report['ok'] else 'REJECTED'))
    return 0 if report['ok'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
