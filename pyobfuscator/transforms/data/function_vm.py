"""Function-private pure-Python VM lowering.

This backend is intentionally different from the legacy shared PortableVM:
each selected function receives its own encoded instruction table, payload
decoder, program-counter tags and inline dispatch loop.  There is no shared
public executor or reusable bytecode API in the generated module.
"""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ..generated import mark_generated_tree

_OPS = (
    "NOP", "LOAD_CONST", "LOAD_LOCAL", "STORE_LOCAL", "DUP", "POP",
    "UNARY", "BINARY", "COMPARE", "JUMP", "JUMP_IF_FALSE_POP",
    "JUMP_IF_FALSE", "JUMP_IF_TRUE_OR_POP", "JUMP_IF_FALSE_OR_POP",
    "FOR_NEXT", "ITER", "MAKE_RANGE", "BUILD_TUPLE", "BUILD_LIST",
    "GET_ITEM", "RETURN",
)
_SUBOPS = (
    "UAdd", "USub", "Invert", "Not",
    "Add", "Sub", "Mult", "Div", "FloorDiv", "Mod", "Pow",
    "BitAnd", "BitOr", "BitXor", "LShift", "RShift",
    "Eq", "NotEq", "Lt", "LtE", "Gt", "GtE",
)

class FunctionVmUnsupported(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason

@dataclass(frozen=True)
class FunctionVmReport:
    name: str
    line: int
    status: str
    reason: str
    instructions: int = 0
    payload_bytes: int = 0

def _encode_value(value: Any) -> Any:
    if value is None:
        return ["none"]
    if type(value) is bool:
        return ["bool", value]
    if type(value) is int:
        return ["int", value]
    if type(value) is float:
        return ["float", value]
    if type(value) is str:
        return ["str", value]
    if type(value) is bytes:
        return ["bytes", value.hex()]
    if type(value) is tuple:
        return ["tuple", [_encode_value(item) for item in value]]
    if type(value) is list:
        return ["list", [_encode_value(item) for item in value]]
    raise FunctionVmUnsupported("unsupported-constant")

def _instruction_encoding(
    program: Any,
    seed_bytes: bytes,
) -> Tuple[Mapping[str, int], Mapping[str, int], List[List[int]]]:
    order = list(_OPS)
    state = int.from_bytes(seed_bytes, "big")
    for index in range(len(order) - 1, 0, -1):
        state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 256) - 1)
        swap = state % (index + 1)
        order[index], order[swap] = order[swap], order[index]
    op_ids = {name: index + 1 for index, name in enumerate(order)}
    sub_ids = {name: index + 1 for index, name in enumerate(
        sorted(_SUBOPS, key=lambda item: hashlib.blake2s(
            seed_bytes + item.encode("ascii"), digest_size=8,
        ).digest())
    )}
    encoded = []
    for item in program.instructions:
        arg0 = 0
        arg1 = 0
        if item.op in (
            "LOAD_CONST", "LOAD_LOCAL", "STORE_LOCAL", "JUMP",
            "JUMP_IF_FALSE_POP", "JUMP_IF_FALSE",
            "JUMP_IF_TRUE_OR_POP", "JUMP_IF_FALSE_OR_POP",
            "MAKE_RANGE", "BUILD_TUPLE", "BUILD_LIST",
        ):
            if type(item.arg) is not int:
                raise FunctionVmUnsupported("invalid-instruction-operand")
            arg0 = item.arg
        elif item.op == "FOR_NEXT":
            if (
                not isinstance(item.arg, tuple) or len(item.arg) != 2 or
                any(type(value) is not int for value in item.arg)
            ):
                raise FunctionVmUnsupported("invalid-loop-operand")
            arg0, arg1 = item.arg
        elif item.op in ("UNARY", "BINARY", "COMPARE"):
            try:
                arg0 = sub_ids[str(item.arg)]
            except KeyError:
                raise FunctionVmUnsupported("invalid-subopcode") from None
        encoded.append([op_ids[item.op], arg0, arg1])
    return op_ids, sub_ids, encoded

def _payload(
    program: Any,
    op_ids: Mapping[str, int],
    encoded: Sequence[Sequence[int]],
) -> bytes:
    data = {
        "c": [_encode_value(item) for item in program.constants],
        "i": [list(item) for item in encoded],
        "o": {key: value for key, value in sorted(op_ids.items())},
    }
    return json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("ascii")

def _cipher(payload: bytes, seed_bytes: bytes) -> Tuple[str, Tuple[int, ...], int]:
    key = hashlib.blake2s(
        b"pyobfuscator-function-private-vm-key-v1\0" + seed_bytes,
        digest_size=32,
    ).digest()
    salt = int.from_bytes(seed_bytes[:4], "big") & 0xff
    encrypted = bytes(
        value ^ key[index % len(key)] ^ ((index * 29 + salt) & 0xff)
        for index, value in enumerate(payload)
    )
    return encrypted.hex(), tuple(key), salt

def _fresh_names(function_id: bytes) -> Dict[str, str]:
    digest = hashlib.blake2s(
        b"pyobfuscator-function-private-vm-names-v1\0" + function_id,
        digest_size=32,
    ).hexdigest()
    roles = (
        "runner", "cipher", "decode", "payload", "key", "salt", "index", "inputs",
        "plain", "program", "constants", "instructions", "pc", "tag",
        "opcode", "arg0", "arg1", "stack", "locals", "iterator", "value",
        "left", "right", "result", "unbound", "item", "count",
    )
    return {
        role: "_pyo_" + role + "_" + digest[index:index + 12]
        for index, role in enumerate(roles)
    }

def _runner_source(
    program: Any,
    *,
    function_id: bytes,
    seed: int,
) -> Tuple[str, str]:
    seed_bytes = hashlib.blake2s(
        b"pyobfuscator-function-private-vm-layout-v1\0" +
        function_id + str(int(seed)).encode("ascii"),
        digest_size=32,
    ).digest()
    op_ids, sub_ids, encoded = _instruction_encoding(program, seed_bytes)
    plain = _payload(program, op_ids, encoded)
    cipher_hex, key_words, salt = _cipher(plain, seed_bytes)
    names = _fresh_names(function_id)
    runner = names["runner"]
    # An odd multiplier makes PC tags injective over the bounded instruction
    # range while hiding the source-order switch values.
    multiplier = (int.from_bytes(seed_bytes[8:12], "big") | 1) & 0xffffffff
    pc_xor = int.from_bytes(seed_bytes[12:16], "big")
    pc_tags = [
        ((index * multiplier) ^ pc_xor) & 0xffffffff
        for index in range(len(encoded))
    ]
    while len(set(pc_tags)) != len(pc_tags):
        multiplier = (multiplier + 2) & 0xffffffff
        pc_tags = [
            ((index * multiplier) ^ pc_xor) & 0xffffffff
            for index in range(len(encoded))
        ]

    def q(value: Any) -> str:
        return repr(value)

    branch_lines: List[str] = []
    for index, tag in enumerate(pc_tags):
        branch_lines.append("        if {tag} == {value}:".format(
            tag=names["tag"], value=tag,
        ))
        branch_lines.append("            {opcode} = {instructions}[{index}][0]".format(
            opcode=names["opcode"], instructions=names["instructions"], index=index,
        ))
        branch_lines.append("            {arg0} = {instructions}[{index}][1]".format(
            arg0=names["arg0"], instructions=names["instructions"], index=index,
        ))
        branch_lines.append("            {arg1} = {instructions}[{index}][2]".format(
            arg1=names["arg1"], instructions=names["instructions"], index=index,
        ))
        for op_name, op_id in sorted(op_ids.items(), key=lambda item: item[1]):
            body: List[str] = [
                "            if {opcode} == {op_id}:".format(
                    opcode=names["opcode"], op_id=op_id,
                ),
            ]
            if op_name == "NOP":
                body.append("                {pc} += 1".format(pc=names["pc"]))
            elif op_name == "LOAD_CONST":
                body.extend((
                    "                if {arg0} >= len({constants}): raise RuntimeError()".format(**names),
                    "                {stack}.append({constants}[{arg0}])".format(**names),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "LOAD_LOCAL":
                body.extend((
                    "                {value} = {locals}[{arg0}]".format(**names),
                    "                if {value} is {unbound}: raise UnboundLocalError()".format(**names),
                    "                {stack}.append({value})".format(**names),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "STORE_LOCAL":
                body.extend((
                    "                {locals}[{arg0}] = {stack}.pop()".format(**names),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "DUP":
                body.extend((
                    "                {stack}.append({stack}[-1])".format(**names),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "POP":
                body.extend((
                    "                {stack}.pop()".format(**names),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "UNARY":
                body.extend((
                    "                {value} = {stack}.pop()".format(**names),
                    "                {stack}.append(+{value} if {arg0} == {uadd} else -{value} if {arg0} == {usub} else ~{value} if {arg0} == {invert} else not {value})".format(
                        uadd=sub_ids["UAdd"], usub=sub_ids["USub"],
                        invert=sub_ids["Invert"], **names,
                    ),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "BINARY":
                body.extend((
                    "                {right} = {stack}.pop()".format(**names),
                    "                {left} = {stack}.pop()".format(**names),
                    "                {stack}.append({left} + {right} if {arg0} == {add} else {left} - {right} if {arg0} == {sub} else {left} * {right} if {arg0} == {mult} else {left} / {right} if {arg0} == {div} else {left} // {right} if {arg0} == {floordiv} else {left} % {right} if {arg0} == {mod} else {left} ** {right} if {arg0} == {pow} else {left} & {right} if {arg0} == {bitand} else {left} | {right} if {arg0} == {bitor} else {left} ^ {right} if {arg0} == {bitxor} else {left} << {right} if {arg0} == {lshift} else {left} >> {right})".format(
                        add=sub_ids["Add"], sub=sub_ids["Sub"],
                        mult=sub_ids["Mult"], div=sub_ids["Div"],
                        floordiv=sub_ids["FloorDiv"], mod=sub_ids["Mod"],
                        pow=sub_ids["Pow"], bitand=sub_ids["BitAnd"],
                        bitor=sub_ids["BitOr"], bitxor=sub_ids["BitXor"],
                        lshift=sub_ids["LShift"], rshift=sub_ids["RShift"],
                        **names,
                    ),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "COMPARE":
                body.extend((
                    "                {right} = {stack}.pop()".format(**names),
                    "                {left} = {stack}.pop()".format(**names),
                    "                {stack}.append({left} == {right} if {arg0} == {eq} else {left} != {right} if {arg0} == {ne} else {left} < {right} if {arg0} == {lt} else {left} <= {right} if {arg0} == {le} else {left} > {right} if {arg0} == {gt} else {left} >= {right})".format(
                        eq=sub_ids["Eq"], ne=sub_ids["NotEq"],
                        lt=sub_ids["Lt"], le=sub_ids["LtE"],
                        gt=sub_ids["Gt"], ge=sub_ids["GtE"],
                        **names,
                    ),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "JUMP":
                body.append("                {pc} = {arg0}".format(**names))
            elif op_name == "JUMP_IF_FALSE_POP":
                body.extend((
                    "                {value} = {stack}.pop()".format(**names),
                    "                {pc} = {arg0} if not {value} else {pc} + 1".format(**names),
                ))
            elif op_name == "JUMP_IF_FALSE":
                body.append("                {pc} = {arg0} if not {stack}[-1] else {pc} + 1".format(**names))
            elif op_name == "JUMP_IF_TRUE_OR_POP":
                body.extend((
                    "                if {stack}[-1]: {pc} = {arg0}".format(**names),
                    "                else: {stack}.pop(); {pc} += 1".format(**names),
                ))
            elif op_name == "JUMP_IF_FALSE_OR_POP":
                body.extend((
                    "                if not {stack}[-1]: {pc} = {arg0}".format(**names),
                    "                else: {stack}.pop(); {pc} += 1".format(**names),
                ))
            elif op_name == "FOR_NEXT":
                body.extend((
                    "                try: {item} = next({stack}[-1])".format(**names),
                    "                except StopIteration: {stack}.pop(); {pc} = {arg1}".format(**names),
                    "                else: {locals}[{arg0}] = {item}; {pc} += 1".format(**names),
                ))
            elif op_name == "ITER":
                body.extend((
                    "                {stack}[-1] = iter({stack}[-1])".format(**names),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "MAKE_RANGE":
                body.extend((
                    "                {count} = {arg0}".format(**names),
                    "                {value} = {stack}[-{count}:]".format(**names),
                    "                del {stack}[-{count}:]".format(**names),
                    "                {stack}.append(range(*{value}))".format(**names),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name in ("BUILD_TUPLE", "BUILD_LIST"):
                ctor = "tuple" if op_name == "BUILD_TUPLE" else "list"
                body.extend((
                    "                {count} = {arg0}".format(**names),
                    "                {value} = {stack}[-{count}:] if {count} else []".format(**names),
                    "                del {stack}[-{count}:]".format(**names),
                    "                {stack}.append({ctor}({value}))".format(ctor=ctor, **names),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "GET_ITEM":
                body.extend((
                    "                {value} = {stack}.pop()".format(**names),
                    "                {stack}[-1] = {stack}[-1][{value}]".format(**names),
                    "                {pc} += 1".format(**names),
                ))
            elif op_name == "RETURN":
                body.append("                return {stack}.pop()".format(**names))
            else:
                raise FunctionVmUnsupported("unsupported-generated-op")
            branch_lines.extend(body)
        branch_lines.append("            continue")

    source = """
def {runner}({args}):
    {cipher} = bytes.fromhex({cipher_hex!r})
    {key} = bytes({key_words!r})
    {plain} = bytearray()
    for {index}, {value} in enumerate({cipher}):
        {plain}.append({value} ^ {key}[{index} % len({key})] ^ (({index} * 29 + {salt}) & 255))
    {program} = __import__('json').loads(bytes({plain}).decode('ascii'))
    def {decode}(value):
        {kind} = value[0]
        if {kind} == 'none': return None
        if {kind} == 'bool': return bool(value[1])
        if {kind} == 'int': return int(value[1])
        if {kind} == 'float': return float(value[1])
        if {kind} == 'str': return str(value[1])
        if {kind} == 'bytes': return bytes.fromhex(value[1])
        if {kind} == 'tuple': return tuple({decode}(item) for item in value[1])
        if {kind} == 'list': return [{decode}(item) for item in value[1]]
        raise RuntimeError()
    {constants} = [{decode}(item) for item in {program}['c']]
    {instructions} = {program}['i']
    {unbound} = object()
    {locals} = [{unbound}] * {local_count}
    {locals}[:{arg_count}] = list({args})
    {stack} = []
    {pc} = 0
    while True:
        {tag} = (({pc} * {multiplier}) ^ {pc_xor}) & 4294967295
{branches}
        raise RuntimeError()
""".format(
        runner=runner,
        args=names["inputs"],
        cipher=names["cipher"],
        cipher_hex=cipher_hex,
        key=names["key"],
        key_words=key_words,
        plain=names["plain"],
        index=names["index"],
        value=names["item"],
        salt=salt,
        program=names["program"],
        decode=names["decode"],
        kind="_pyo_kind_" + hashlib.blake2s(function_id, digest_size=8).hexdigest(),
        constants=names["constants"],
        instructions=names["instructions"],
        unbound=names["unbound"],
        locals=names["locals"],
        local_count=len(program.local_names),
        arg_count=len(program.arg_names),
        stack=names["stack"],
        pc=names["pc"],
        tag=names["tag"],
        multiplier=multiplier,
        pc_xor=pc_xor,
        branches="\n".join(branch_lines),
    )
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    return source, digest

class FunctionPrivateVM(ast.NodeTransformer):
    """Replace eligible module-level functions with private VM facades."""

    def __init__(self, *, seed: int = 0, profile: str = "maximum") -> None:
        self.seed = int(seed)
        self.profile = profile
        self.reports: List[FunctionVmReport] = []
        self._runners: List[ast.AST] = []

    def _function_id(self, node: ast.FunctionDef) -> bytes:
        source = ast.dump(node, annotate_fields=True, include_attributes=False)
        return hashlib.blake2s(
            b"pyobfuscator-function-private-vm-id-v1\0" +
            source.encode("utf-8") + str(self.seed).encode("ascii"),
            digest_size=16,
        ).digest()

    def _facade(self, node: ast.FunctionDef, runner: str) -> ast.FunctionDef:
        if (
            node.decorator_list or node.args.vararg or node.args.kwarg or
            node.args.kwonlyargs or node.args.defaults or node.args.kw_defaults or
            node.args.posonlyargs
        ):
            raise FunctionVmUnsupported("function-signature")
        args = tuple(node.args.args)
        call = ast.Call(
            func=ast.Name(id=runner, ctx=ast.Load()),
            args=[ast.Tuple(
                elts=[ast.Name(id=item.arg, ctx=ast.Load()) for item in args],
                ctx=ast.Load(),
            )],
            keywords=[],
        )
        facade = ast.FunctionDef(
            name=node.name,
            args=node.args,
            body=[ast.Return(value=call)],
            decorator_list=[],
            returns=None,
            type_comment=None,
        )
        return ast.copy_location(facade, node)

    def visit_Module(self, node: ast.Module) -> ast.Module:
        from ...packaging.python_vm import compile_vm_function, verify_vm_semantics

        output: List[ast.stmt] = []
        insert_at = 0
        if node.body and isinstance(node.body[0], ast.Expr) and isinstance(
            getattr(node.body[0], "value", None), ast.Constant
        ) and isinstance(node.body[0].value.value, str):
            output.append(node.body[0])
            insert_at = 1
        while (
            insert_at < len(node.body) and
            isinstance(node.body[insert_at], ast.ImportFrom) and
            node.body[insert_at].module == "__future__"
        ):
            output.append(node.body[insert_at])
            insert_at += 1
        for item in node.body[insert_at:]:
            if not isinstance(item, ast.FunctionDef):
                output.append(self.visit(item))
                continue
            function_id = self._function_id(item)
            try:
                program = compile_vm_function(
                    item, function_id=function_id, seed=self.seed,
                )
                verify_vm_semantics(item, program)
                runner_source, _ = _runner_source(
                    program, function_id=function_id, seed=self.seed,
                )
                runner_nodes = ast.parse(runner_source).body
                runner = runner_nodes[0]
                runner_name = runner.name
                for generated in runner_nodes:
                    mark_generated_tree(
                        generated,
                        "function-private-vm",
                        blocked_passes=(
                            "function-private-vm", "portable_vm",
                            "string_vault", "dataflow_shield",
                            "constant_pool", "flatten",
                        ),
                    )
                    output.append(generated)
                output.append(self._facade(item, runner_name))
                self.reports.append(FunctionVmReport(
                    name=item.name,
                    line=int(getattr(item, "lineno", 0) or 0),
                    status="lowered",
                    reason="function-private-dialect",
                    instructions=len(program.instructions),
                    payload_bytes=len(runner_source.encode("utf-8")),
                ))
            except (FunctionVmUnsupported, TypeError, ValueError) as exc:
                output.append(item)
                self.reports.append(FunctionVmReport(
                    name=item.name,
                    line=int(getattr(item, "lineno", 0) or 0),
                    status="skipped",
                    reason=str(exc) or type(exc).__name__,
                ))
        node.body = output
        return node

__all__ = (
    "FunctionPrivateVM", "FunctionVmReport", "FunctionVmUnsupported",
)
