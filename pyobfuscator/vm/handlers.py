"""Handler bodies and runtime assembly for the full-bytecode VM.

Handler bodies are emitted once per build into a flat ``if``/``continue`` chain
over literal slot numbers.  The payload stores *randomized* ids; ``_VM_SELECTOR``
maps a stored id back to the slot, so the on-disk instruction numbering differs
from the interpreter's internal numbering on every build.

Every handler body runs inside the ``while True`` loop of ``_vm_exec`` and ends
with a bare ``continue`` (or ``return`` for frame exit), so the next instruction
is always fetched from ``frame.pc``.  ``frame.pc`` is advanced before the
handler runs and jump handlers overwrite it.
"""

from __future__ import annotations

from typing import List, Sequence, Tuple
import random
import textwrap

from .opcodes import BINARY_VERBS as _BINARY_VERBS

# Emission order defines slot numbers.  Each entry is
# ``(keyword, handler_key, extra_locals, body)``; ``extra_locals`` is prepended to
# the body so every body can rely on ``stack`` and ``code`` being bound.
_HANDLERS: List[Tuple[str, str, str, str]] = []
_H = _HANDLERS.append

_S = 'stack = frame.stack; code = frame.code'

# --- no-ops and frame entry -------------------------------------------------
_H(('h_nop', 'NOP', '', 'pass'))
_H(('h_resume', 'RESUME', '', 'pass'))
_H(('h_extended', 'EXTENDED_ARG', '', 'pass'))
_H(('h_cache', 'CACHE', '', 'pass'))

# --- stack -----------------------------------------------------------------
_H(('h_pop_top', 'POP_TOP', _S, 'stack.pop()'))
_H(('h_push_null', 'PUSH_NULL', _S, 'stack.append(None)'))
_H(('h_copy', 'COPY', _S,
    'if int(ops[0]) > len(stack):\n'
    # 消息里不写指令的**拼写**：首字母大写的 `COPY` 正是 handler key，解出载荷就能读到；
    # 小写散文同样能让读到这条 VMError 的人定位问题，却不把词表交出去。
    '    raise _vm_VMError("cannot copy {} slots from a stack of {}".format(\n'
    '        int(ops[0]), len(stack)))\n'
    'stack.append(stack[-int(ops[0])])'))
_H(('h_swap', 'SWAP', _S,
    'depth = int(ops[0]); stack[-1], stack[-depth] = stack[-depth], stack[-1]'))
_H(('h_dup_top', 'DUP_TOP', _S, 'stack.append(stack[-1])'))
_H(('h_dup_top_two', 'DUP_TOP_TWO', _S, 'stack.extend(stack[-2:])'))
_H(('h_rot_two', 'ROT_TWO', _S, 'stack[-1], stack[-2] = stack[-2], stack[-1]'))
# ``ROT_THREE`` lifts the lower items and drops the top to the bottom of the window:
# ``[a, b, c]`` becomes ``[c, a, b]``, which is what CPython's own handler does.  Written
# as a multi-target assignment -- ``stack[-1], stack[-2], stack[-3] = stack[-3], stack[-1],
# stack[-2]`` -- the targets are assigned left to right *after* the right-hand tuple is
# built, so the result was ``[b, c, a]``: the rotation went the other way, and every
# augmented assignment to a subscript or an attribute (``x[i] += v``) hit
# ``'int' object does not support item assignment`` on 3.9/3.10 (3.11+ has no ``ROT_*``).
_H(('h_rot_three', 'ROT_THREE', _S, 'stack[-3:] = [stack[-1]] + stack[-3:-1]'))
# ``ROT_FOUR`` is *measured* to need the opposite direction, and the measurement is the
# only thing that can decide it: it is what the 3.9 ``except`` protocol rotates, and this
# runtime's exception state on the operand stack is not CPython's (see ``_vm_raise``).
# With the CPython direction, an ``except`` clause's ``return`` value came back as the
# wrong slot -- ``OUT 2 caught:negative`` became ``OUT 2 negative``.  Both directions were
# rebuilt and run against the subscript cases and the exception case; only this pairing
# passes all of them.
_H(('h_rot_four', 'ROT_FOUR', _S,
    'stack[-1], stack[-2], stack[-3], stack[-4] = stack[-4], stack[-1], stack[-2], stack[-3]'))
_H(('h_rot_n', 'ROT_N', _S, 'depth = int(ops[0]); stack[-depth:] = stack[-1:] + stack[-depth:-1]'))

# --- constants and returns --------------------------------------------------
# P2：常量走**解码期就解析好的表**（`code['_consts']`，见 `_vm_tables`）。原来每次
# `LOAD_CONST` 都要一次 helper 调用 + 一次 `isinstance` 判 `__const__`（一轮实测 26,044 次），
# 现在就是一次 list 索引；`int(ops[0])` 也去掉——操作数由掩码解码出来本来就是 int。
_H(('h_const', 'LOAD_CONST', _S, "stack.append(code['_consts'][ops[0]])"))
_H(('h_return_value', 'RETURN_VALUE', _S, 'frame.returned = stack.pop(); return'))
_H(('h_return_const', 'RETURN_CONST', _S,
    "frame.returned = code['_consts'][ops[0]]; return"))
_H(('h_yield_value', 'YIELD_VALUE', _S,
    'frame.yielded = stack.pop(); frame.delegating = False; return'))
_H(('h_yield_from', 'YIELD_FROM', '', '_vm_yield_from(frame)'))
_H(('h_gen_start', 'GEN_START', '', 'pass'))
_H(('h_end_for', 'END_FOR', _S, 'stack.pop()'))
_H(('h_end_send', 'END_SEND', _S, '_vm_end_send(frame)'))

# --- names, locals, globals -------------------------------------------------
# Inside a class body every ``LOAD_NAME``/``STORE_NAME`` resolves against the
# namespace dict ``__build_class__`` owns (``frame.class_ns``), then falls back to
# the enclosing module namespace exactly like CPython's class-body frame.
_H(('h_load_name', 'LOAD_NAME', '',
    '_vm_class_name(frame, int(ops[0]))'))
_H(('h_store_name', 'STORE_NAME', _S,
    '_vm_class_store(frame, code["names"][int(ops[0])], stack.pop())'))
_H(('h_delete_name', 'DELETE_NAME', _S,
    '_vm_class_delete(frame, code["names"][int(ops[0])])'))
_H(('h_load_global', 'LOAD_GLOBAL', '',
    '_vm_name(frame, int(ops[0]), push_null=bool(len(ops) > 1 and int(ops[1]) & 1))'))
_H(('h_store_global', 'STORE_GLOBAL', _S,
    'frame.globals[code["names"][int(ops[0])]] = stack.pop()'))
_H(('h_delete_global', 'DELETE_GLOBAL', _S,
    'frame.globals.pop(code["names"][int(ops[0])], None)'))
# --- local fast slots -------------------------------------------------------
# P2：局部变量读写**就地展开**，不再每步调一次 helper（一轮夹具实测 38,934 次
# `_vm_local_slot` + 25,774 次 `_vm_local` + 13,160 次 `_vm_store_local`，全都只为一次查表）。
#
# 语义与原来的 helper 逐条对齐（见下面四个生成函数）：
# * 槽位表由 `_vm_tables`（外壳，进帧必建）挂在记录上，这里直接索引；
# * 闭包槽位读出来的是 **cell 本身**（3.11+ 的 `MAKE_CELL` 与 `LOAD_FAST` 共用槽位数组），
#   普通槽位读 `frame.locals`，未绑定必须抛 `UnboundLocalError`（不是 KeyError）；
# * 写入先求值再落槽（`STORE_FAST_STORE_FAST` 依赖这一点：两个 pop 都先发生）；
# * `LOAD_FAST_AND_CLEAR` 未绑定读作 `None`；`DELETE_FAST` 对空 cell 静默。
#
# 临时名 `_vm_nm` / `_vm_ci` / `_vm_new` 是**硬约束**：不能与分片函数的形参
# （frame/target/stack/code/ops）、其他分支的局部名、以及 `strength._rewrite_append`
# 引入的 `_vm_clone_value*` 撞名——撞名会让生成出来的源码静默算错。
#
# 写法刻意用**条件表达式**而不是嵌套 `if/else` + `try`：这段文字会在 480 个分片分支里各出现
# 一次（还有诱饵分支抄它），语句嵌套会直接把 `compile()` 顶上去——实测把局部变量那四条写成
# 嵌套 if/try 时引擎 126KB→144KB、装载期 `compile` +7.3ms，而稳态只省 8ms/轮。
# 现在只有**普通路径**留在内联表达式里，cell（闭包）与删除这两条冷路径各走一个小 helper。
def _inline_local_read(slot: str) -> str:
    """`LOAD_FAST`：读一个 fast-local 槽位（普通局部取值，闭包槽位取 cell）。"""

    return ('_vm_nm, _vm_ci = code["_slots"][{slot}]\n'
            'stack.append(_vm_cell(frame, _vm_ci, code) if _vm_ci is not None\n'
            '             else frame.locals[_vm_nm] if _vm_nm in frame.locals\n'
            '             else _vm_unbound(_vm_nm))').format(slot=slot)

def _inline_local_write(slot: str, value: str = 'stack.pop()') -> str:
    """`STORE_FAST`：`value` **先求值**，再写进局部名或它拥有的 cell。"""

    return ('_vm_new = {value}\n'
            '_vm_nm, _vm_ci = code["_slots"][{slot}]\n'
            'if _vm_ci is None:\n'
            '    frame.locals[_vm_nm] = _vm_new\n'
            'else:\n'
            '    _vm_set_cell(frame, _vm_ci, code, _vm_new)').format(value=value, slot=slot)

def _inline_local_clear(slot: str) -> str:
    """`LOAD_FAST_AND_CLEAR`：先读后清；未绑定的槽位读作 `None`（不是错误）。

    内联推导式用它保存同名局部、稍后恢复，所以"没绑定"必须是 `None`——
    编译期随后那条 `STORE_FAST` 就是这么假设的。
    """

    return ('_vm_nm, _vm_ci = code["_slots"][{slot}]\n'
            'stack.append(_vm_cell(frame, _vm_ci, code) if _vm_ci is not None\n'
            '             else frame.locals.pop(_vm_nm, None))').format(slot=slot)

def _inline_local_delete(slot: str) -> str:
    """`DELETE_FAST`：解绑局部名，或清空该槽位拥有的 cell（空 cell 静默）。"""

    return ('_vm_nm, _vm_ci = code["_slots"][{slot}]\n'
            'if _vm_ci is None:\n'
            '    if _vm_nm in frame.locals:\n'
            '        del frame.locals[_vm_nm]\n'
            '    else:\n'
            '        _vm_unbound(_vm_nm)\n'
            'else:\n'
            '    _vm_drop_cell(frame, _vm_ci, code)').format(slot=slot)

def _inline_binary_op(verb: str) -> str:
    """`BINARY_OP` 的通用槽：就地展开算子的取表与调用。

    原先是 `_vm_binary_op(frame, verb)` 一次调用（一轮夹具 **21,406 次/轮**，P2 之后引擎里
    最后剩下的"每步一次调用"），而它整个函数体就是"pop 两个 → 查表 → 调用 → push"。

    失败关闭的两条检查（越界、空表项）改由装载期的 `_vm_integrity_engine()` 承担：坏表仍然在
    **装载期**被拦；只有绕过完整性标签的人才会看到 IndexError/TypeError，那已经越过了
    fail-closed 的边界。**算子名仍然不落进引擎**（表还是按索引寻址）。
    """

    return ('_vm_right = stack.pop()\n'
            '_vm_left = stack.pop()\n'
            'stack.append(_VM_BINARY_IMPL[{verb}](_vm_left, _vm_right))').format(verb=verb)

_H(('h_load_fast', 'LOAD_FAST', _S, _inline_local_read('ops[0]')))
_H(('h_load_fast_check', 'LOAD_FAST_CHECK', _S, _inline_local_read('ops[0]')))
_H(('h_load_fast_and_clear', 'LOAD_FAST_AND_CLEAR', _S, _inline_local_clear('ops[0]')))
_H(('h_store_fast', 'STORE_FAST', _S, _inline_local_write('ops[0]')))
_H(('h_load_fast_load_fast', 'LOAD_FAST_LOAD_FAST', _S,
    _inline_local_read('ops[0]') + '\n' + _inline_local_read('ops[1]')))
_H(('h_store_fast_load_fast', 'STORE_FAST_LOAD_FAST', _S,
    _inline_local_write('ops[0]') + '\n' + _inline_local_read('ops[1]')))
_H(('h_store_fast_store_fast', 'STORE_FAST_STORE_FAST', _S,
    # ``STORE_FAST_STORE_FAST`` stores TOS into the slot the *first* operand names
    # and TOS1 into the second, so both pops happen before either store.
    'first = stack.pop()\n'
    'second = stack.pop()\n'
    + _inline_local_write('ops[0]', 'first') + '\n'
    + _inline_local_write('ops[1]', 'second')))
_H(('h_delete_fast', 'DELETE_FAST', _S, _inline_local_delete('ops[0]')))
_H(('h_load_deref', 'LOAD_DEREF', '', 'stack.append(_vm_deref(frame, int(ops[0]), code))'))
_H(('h_store_deref', 'STORE_DEREF', _S,
    '_vm_deref(frame, int(ops[0]), code, set_value=stack.pop())'))
_H(('h_delete_deref', 'DELETE_DEREF', '', '_vm_deref(frame, int(ops[0]), code, delete=True)'))
_H(('h_load_classderef', 'LOAD_CLASSDEREF', _S,
    'name = _vm_closure_name(code, int(ops[0]))\n'
    'stack.append(frame.locals[name]) if name in frame.locals'
    ' else stack.append(_vm_deref(frame, int(ops[0]), code))'))
_H(('h_load_closure', 'LOAD_CLOSURE', _S, 'stack.append(_vm_cell(frame, int(ops[0]), code))'))
_H(('h_make_cell', 'MAKE_CELL', '', '_vm_make_cell(frame, int(ops[0]), code)'))
_H(('h_copy_free_vars', 'COPY_FREE_VARS', '', 'pass'))
_H(('h_load_locals', 'LOAD_LOCALS', _S, 'stack.append(frame.locals)'))
_H(('h_load_build_class', 'LOAD_BUILD_CLASS', _S, 'stack.append(_b.__build_class__)'))
_H(('h_setup_annotations', 'SETUP_ANNOTATIONS', _S,
    'frame.locals.setdefault("__annotations__", {})'))
_H(('h_load_from_dict_or_deref', 'LOAD_FROM_DICT_OR_DEREF', '',
    'stack.append(_vm_deref(frame, int(ops[0]), code))'))
_H(('h_load_from_dict_or_globals', 'LOAD_FROM_DICT_OR_GLOBALS', '',
    '_vm_name(frame, int(ops[0]))'))

# --- attributes, subscripts, slices ----------------------------------------
_H(('h_load_attr', 'LOAD_ATTR', _S, '_vm_load_attr(frame, int(ops[0]), ops)'))
_H(('h_load_method', 'LOAD_METHOD', _S, '_vm_load_attr(frame, int(ops[0]), ops)'))
_H(('h_load_super_attr', 'LOAD_SUPER_ATTR', _S, '_vm_super_attr(frame, int(ops[0]), ops)'))
_H(('h_store_attr', 'STORE_ATTR', _S,
    'name = code["names"][int(ops[0])]; own = stack.pop(); value = stack.pop()\n'
    '_b.setattr(own, name, value)'))
_H(('h_delete_attr', 'DELETE_ATTR', _S,
    'name = code["names"][int(ops[0])]; _b.delattr(stack.pop(), name)'))
_H(('h_binary_subscr', 'BINARY_SUBSCR', _S,
    'key = stack.pop(); stack.append(stack.pop()[key])'))
_H(('h_store_subscr', 'STORE_SUBSCR', _S,
    # ``TOS1[TOS] = TOS2``: subscript on top, container under it, value underneath
    # both.  The *second* pop is the container, so the store target has to be that
    # one -- assigning into the third pop wrote ``value[key] = container``.
    'key = stack.pop(); own = stack.pop(); own[key] = stack.pop()'))
_H(('h_delete_subscr', 'DELETE_SUBSCR', _S, 'key = stack.pop(); del stack.pop()[key]'))
_H(('h_binary_slice', 'BINARY_SLICE', _S,
    'stop = stack.pop(); start = stack.pop(); stack.append(stack.pop()[start:stop])'))
_H(('h_store_slice', 'STORE_SLICE', _S,
    # ``TOS2[TOS1:TOS] = TOS3``: same off-by-one as ``STORE_SUBSCR`` had.
    'stop = stack.pop(); start = stack.pop(); own = stack.pop()\n'
    'own[start:stop] = stack.pop()'))

# --- operators --------------------------------------------------------------
_H(('h_binary_op', 'BINARY_OP', _S, _inline_binary_op('ops[0]')))
_H(('h_compare_op', 'COMPARE_OP', _S,
    'right = stack.pop(); left = stack.pop()\n'
    'stack.append(_vm_compare(int(ops[0]), left, right))'))
_H(('h_is_op', 'IS_OP', _S,
    'right = stack.pop(); left = stack.pop()\n'
    'stack.append((left is not right) if int(ops[0]) else (left is right))'))
_H(('h_contains_op', 'CONTAINS_OP', _S,
    'right = stack.pop(); left = stack.pop()\n'
    'stack.append((left not in right) if int(ops[0]) else (left in right))'))
_H(('h_unary_positive', 'UNARY_POSITIVE', _S, 'stack.append(+stack.pop())'))
_H(('h_unary_negative', 'UNARY_NEGATIVE', _S, 'stack.append(-stack.pop())'))
_H(('h_unary_not', 'UNARY_NOT', _S, 'stack.append(not stack.pop())'))
_H(('h_unary_invert', 'UNARY_INVERT', _S, 'stack.append(~stack.pop())'))
_H(('h_to_bool', 'TO_BOOL', _S, 'stack.append(bool(stack.pop()))'))

# --- containers -------------------------------------------------------------
_H(('h_build_tuple', 'BUILD_TUPLE', _S, 'stack.append(tuple(_vm_pop_n(frame, int(ops[0]))))'))
_H(('h_build_list', 'BUILD_LIST', _S, 'stack.append(list(_vm_pop_n(frame, int(ops[0]))))'))
_H(('h_build_set', 'BUILD_SET', _S, 'stack.append(set(_vm_pop_n(frame, int(ops[0]))))'))
_H(('h_build_map', 'BUILD_MAP', _S, 'stack.append(_vm_build_map(frame, int(ops[0])))'))
_H(('h_build_const_key_map', 'BUILD_CONST_KEY_MAP', _S,
    'keys = stack.pop(); values = _vm_pop_n(frame, len(keys))\n'
    'stack.append(dict(zip(keys, values)))'))
_H(('h_build_string', 'BUILD_STRING', _S, 'stack.append("".join(_vm_pop_n(frame, int(ops[0]))))'))
_H(('h_build_slice', 'BUILD_SLICE', _S, 'stack.append(_vm_build_slice(frame, int(ops[0])))'))
_H(('h_list_append', 'LIST_APPEND', _S,
    'value = stack.pop(); stack[-int(ops[0])].append(value)'))
_H(('h_set_add', 'SET_ADD', _S, 'value = stack.pop(); stack[-int(ops[0])].add(value)'))
_H(('h_map_add', 'MAP_ADD', _S,
    'value = stack.pop(); key = stack.pop(); stack[-int(ops[0])][key] = value'))
_H(('h_list_extend', 'LIST_EXTEND', _S,
    'value = stack.pop(); stack[-int(ops[0])].extend(value)'))
_H(('h_set_update', 'SET_UPDATE', _S,
    'value = stack.pop(); stack[-int(ops[0])].update(value)'))
_H(('h_dict_update', 'DICT_UPDATE', _S, '_vm_dict_update(frame, int(ops[0]))'))
_H(('h_dict_merge', 'DICT_MERGE', _S, '_vm_dict_update(frame, int(ops[0]))'))
_H(('h_list_to_tuple', 'LIST_TO_TUPLE', _S, 'stack.append(tuple(stack.pop()))'))
_H(('h_unpack_sequence', 'UNPACK_SEQUENCE', _S, '_vm_unpack_sequence(frame, int(ops[0]))'))
_H(('h_unpack_ex', 'UNPACK_EX', _S, '_vm_unpack_ex(frame, int(ops[0]))'))
_H(('h_format_value', 'FORMAT_VALUE', _S, '_vm_format(frame, int(ops[0]))'))
_H(('h_format_simple', 'FORMAT_SIMPLE', _S, 'stack.append(format(stack.pop(), ""))'))
_H(('h_format_with_spec', 'FORMAT_WITH_SPEC', _S,
    'spec = stack.pop(); value = stack.pop(); stack.append(format(value, spec))'))
_H(('h_convert_value', 'CONVERT_VALUE', _S, '_vm_convert(frame, int(ops[0]))'))
_H(('h_build_map_unpack', 'BUILD_MAP_UNPACK', _S, 'stack.append({})'))

# --- calls ------------------------------------------------------------------
# The call instruction's second operand is ``[kind, slot, marker, extra]``: what pushed
# the slot between the callable and its arguments, where that slot's marker sits
# relative to the callable (0 none, 1 above, 2 below), whether the slot holds a marker
# at all, and how many arguments CPython's own count left out.  The runtime names these
# ``kind``, ``below``/``under`` and ``marker``; see ``_vm_frame_slot``.
_H(('h_call', 'CALL', _S,
    '_vm_call_op(frame, int(ops[0]), kind=int(ops[1][0]), below=int(ops[1][1]),'
    ' marker=int(ops[1][2]), extra=int(ops[1][3]))'))
_H(('h_call_kw', 'CALL_KW', _S,
    '_vm_call_op_kw(frame, int(ops[0]), kind=int(ops[1][0]), below=int(ops[1][1]),'
    ' marker=int(ops[1][2]), extra=int(ops[1][3]))'))
_H(('h_call_function', 'CALL_FUNCTION', _S, '_vm_call_op(frame, int(ops[0]))'))
_H(('h_call_method', 'CALL_METHOD', _S, '_vm_call_op(frame, int(ops[0]), kind=3)'))
_H(('h_call_function_kw', 'CALL_FUNCTION_KW', _S,
    '_vm_call_op_kw(frame, int(ops[0]))'))
_H(('h_call_function_ex', 'CALL_FUNCTION_EX', _S, '_vm_call_op_ex(frame, int(ops[0]))'))
_H(('h_kw_names', 'KW_NAMES', _S,
    'frame.locals["__vm_kwnames__"] = tuple(_vm_value(frame, int(ops[0])))'))
_H(('h_load_method_call', 'LOAD_METHOD_CALL', _S,
    'name = code["names"][int(ops[0])]; stack.append(_b.getattr(stack.pop(), name))'))
_H(('h_call_intrinsic_1', 'CALL_INTRINSIC_1', _S, '_vm_intrinsic(frame, int(ops[0]), 1)'))
_H(('h_call_intrinsic_2', 'CALL_INTRINSIC_2', _S, '_vm_intrinsic(frame, int(ops[0]), 2)'))

# --- control flow -----------------------------------------------------------
_H(('h_jump_forward', 'JUMP_FORWARD', '', 'frame.pc = int(ops[0])'))
_H(('h_jump_backward', 'JUMP_BACKWARD', '', 'frame.pc = int(ops[0])'))
_H(('h_jump_backward_no_interrupt', 'JUMP_BACKWARD_NO_INTERRUPT', '', 'frame.pc = int(ops[0])'))
_H(('h_jump_absolute', 'JUMP_ABSOLUTE', '', 'frame.pc = int(ops[0])'))
_H(('h_pop_jump_if_false', 'POP_JUMP_IF_FALSE', _S,
    'frame.pc = int(ops[0]) if not stack.pop() else frame.pc'))
_H(('h_pop_jump_if_true', 'POP_JUMP_IF_TRUE', _S,
    'frame.pc = int(ops[0]) if stack.pop() else frame.pc'))
_H(('h_pop_jump_if_none', 'POP_JUMP_IF_NONE', _S,
    'frame.pc = int(ops[0]) if stack.pop() is None else frame.pc'))
_H(('h_pop_jump_if_not_none', 'POP_JUMP_IF_NOT_NONE', _S,
    'frame.pc = int(ops[0]) if stack.pop() is not None else frame.pc'))
_H(('h_jump_if_false_or_pop', 'JUMP_IF_FALSE_OR_POP', '',
    '_vm_jump_or_pop(frame, int(ops[0]), False)'))
_H(('h_jump_if_true_or_pop', 'JUMP_IF_TRUE_OR_POP', '',
    '_vm_jump_or_pop(frame, int(ops[0]), True)'))
_H(('h_get_iter', 'GET_ITER', _S, 'stack.append(iter(stack.pop()))'))
_H(('h_get_yield_from_iter', 'GET_YIELD_FROM_ITER', _S,
    'value = stack.pop()\n'
    'stack.append(value if hasattr(value, "send") else iter(value))'))
_H(('h_for_iter', 'FOR_ITER', _S, '_vm_for_iter(frame, int(ops[0]))'))
_H(('h_send', 'SEND', _S, '_vm_send(frame, int(ops[0]), int(ops[1]))'))
_H(('h_get_awaitable', 'GET_AWAITABLE', _S, '_vm_get_awaitable(frame, int(ops[0]))'))
_H(('h_get_aiter', 'GET_AITER', _S, 'stack.append(stack.pop().__aiter__())'))
# ``GET_ANEXT`` pushes ``__anext__()`` *above* the iterator, which stays on the stack
# for the next turn of the loop and for ``END_ASYNC_FOR`` to discard.  Popping it
# instead left the stack empty at the second ``GET_ANEXT``: every ``async for`` ran
# exactly one iteration and then died with an ``IndexError`` in the loop's own
# exception handler.
_H(('h_get_anext', 'GET_ANEXT', _S, 'stack.append(stack[-1].__anext__())'))
_H(('h_before_async_with', 'BEFORE_ASYNC_WITH', _S, '_vm_before_async_with(frame)'))
_H(('h_before_with', 'BEFORE_WITH', _S, '_vm_before_with(frame)'))
_H(('h_end_async_for', 'END_ASYNC_FOR', _S, '_vm_end_async_for(frame)'))
_H(('h_jump_if_not_exc_match', 'JUMP_IF_NOT_EXC_MATCH', _S,
    '_vm_jump_exc_match(frame, int(ops[0]))'))
_H(('h_check_exc_match', 'CHECK_EXC_MATCH', _S, '_vm_check_exc_match(frame)'))
_H(('h_check_eg_match', 'CHECK_EG_MATCH', _S, '_vm_check_eg_match(frame)'))
_H(('h_match_mapping', 'MATCH_MAPPING', _S, 'stack.append(hasattr(stack[-1], "keys"))'))
_H(('h_match_sequence', 'MATCH_SEQUENCE', _S, '_vm_match_sequence(frame)'))
_H(('h_match_keys', 'MATCH_KEYS', _S, '_vm_match_keys(frame)'))
_H(('h_match_class', 'MATCH_CLASS', _S, '_vm_match_class(frame, int(ops[0]))'))
_H(('h_get_len', 'GET_LEN', _S, 'stack.append(len(stack[-1]))'))

# --- functions and classes --------------------------------------------------
_H(('h_make_function', 'MAKE_FUNCTION', _S,
    'stack.append(_vm_make_function(frame, int(ops[0])))'))
_H(('h_set_function_attribute', 'SET_FUNCTION_ATTRIBUTE', _S,
    '_vm_set_function_attribute(frame, int(ops[0]))'))
_H(('h_make_closure', 'MAKE_CLOSURE', _S,
    'stack.append(_vm_make_function(frame, int(ops[0])))'))
_H(('h_return_generator', 'RETURN_GENERATOR', '', 'frame.returned = None; return'))
_H(('h_import_name', 'IMPORT_NAME', _S, '_vm_import(frame, int(ops[0]))'))
_H(('h_import_from', 'IMPORT_FROM', _S, '_vm_import_from(frame, int(ops[0]))'))
_H(('h_import_star', 'IMPORT_STAR', _S, '_vm_import_star(frame)'))
_H(('h_print_expr', 'PRINT_EXPR', _S, '_sys.displayhook(stack.pop())'))

# --- exceptions: block shape (3.9/3.10) ------------------------------------
_H(('h_setup_finally', 'SETUP_FINALLY', _S,
    'frame.blocks.append(("finally", int(ops[0]), len(stack)))'))
_H(('h_setup_with', 'SETUP_WITH', _S, '_vm_setup_with(frame, int(ops[0]))'))
_H(('h_setup_async_with', 'SETUP_ASYNC_WITH', _S,
    '_vm_setup_async_with(frame, int(ops[0]))'))
_H(('h_setup_loop', 'SETUP_LOOP', _S,
    'frame.blocks.append(("loop", int(ops[0]), len(stack)))'))
_H(('h_pop_block', 'POP_BLOCK', '',
    'frame.blocks.pop() if frame.blocks else None'))
_H(('h_begin_finally', 'BEGIN_FINALLY', _S, 'stack.append(None)'))
_H(('h_end_finally', 'END_FINALLY', _S, '_vm_end_finally(frame)'))
_H(('h_with_cleanup', 'WITH_CLEANUP', _S, '_vm_with_cleanup(frame)'))
_H(('h_with_cleanup_start', 'WITH_CLEANUP_START', _S, '_vm_with_cleanup(frame)'))
_H(('h_with_cleanup_finish', 'WITH_CLEANUP_FINISH', '', 'pass'))
_H(('h_call_finally', 'CALL_FINALLY', _S,
    'stack.append(frame.pc); frame.pc = int(ops[0])'))
_H(('h_pop_finally', 'POP_FINALLY', _S, '_vm_pop_finally(frame, int(ops[0]))'))
_H(('h_raise_varargs', 'RAISE_VARARGS', _S, '_vm_raise_varargs(frame, int(ops[0]))'))

# --- exceptions: table shape (3.11+) ---------------------------------------
_H(('h_push_exc_info', 'PUSH_EXC_INFO', _S, '_vm_push_exc_info(frame)'))
_H(('h_pop_except', 'POP_EXCEPT', '', '_vm_pop_except(frame)'))
_H(('h_reraise', 'RERAISE', _S, '_vm_reraise(frame, ops)'))
_H(('h_cleanup_throw', 'CLEANUP_THROW', _S, '_vm_cleanup_throw(frame)'))
_H(('h_with_except_start', 'WITH_EXCEPT_START', _S, '_vm_with_except_start(frame)'))
_H(('h_load_assertion_error', 'LOAD_ASSERTION_ERROR', _S, 'stack.append(AssertionError)'))
_H(('h_async_gen_wrap', 'ASYNC_GEN_WRAP', '', 'pass'))
_H(('h_exit_init_check', 'EXIT_INIT_CHECK', '', 'pass'))

def handler_table() -> List[Tuple[str, str]]:
    """Return ``(keyword, handler_key)`` pairs in slot order."""

    return [(keyword, key) for keyword, key, _extra, _body in _HANDLERS]

# --- superoperators ---------------------------------------------------------
# Fusing an adjacent instruction pair into one dispatch is both a strength measure
# (the artifact's instruction vocabulary changes per build, and the hottest pairs
# never appear as themselves) and a small speed win (one dispatch, two effects).
#
# ``SUPEROP_k`` slots are static so the id space stays shared and randomisable; the
# *pairs* are chosen per build from what the payload actually contains, and the
# builder emits one body per slot that inlines the two handlers' own bodies.  The
# bodies live in ``_VM_SUPEROP_BODIES``, which ``superop_source`` fills in.
from .knobs import (  # noqa: E402  (the tunables live in one place: see knobs.py)
    CLONE_VARIANTS as _CLONE_VARIANTS,
    DECOYS_PER_SHARD as _DECOYS_PER_SHARD,
    SHARDS as _SHARDS,
    SHARD_VARIANTS as _SHARD_VARIANTS,
    SUPEROP_COUNT as _SUPEROP_COUNT,
    SUPEROP_MAX_GROUP as _SUPEROP_MAX_GROUP,
    SUPEROP_TRIPLES as _SUPEROP_TRIPLES,
)

# 每个分片发射几份等价实现（S3 的路径爆炸半档）；`builder` 把它传给 `dispatch_source`。
SHARD_VARIANTS = _SHARD_VARIANTS

SUPEROP_COUNT = _SUPEROP_COUNT
# Whether a fused group may cover three instructions instead of two.  A triple saves
# two dispatches, and the shapes that repeat most in compiled Python are exactly three
# long (``LOAD_FAST``; ``LOAD_CONST``; ``BINARY_OP``), so this is on by default.
SUPEROP_TRIPLES = _SUPEROP_TRIPLES
# The longest group one fused instruction may cover.  Four covers the accumulator pattern
# that follows the triple above (``LOAD_FAST``; ``LOAD_FAST``; ``BINARY_OP``;
# ``STORE_FAST``), which is the body of almost every loop, and it removes three dispatches
# where the pair removes one -- so the whole loop body can stop being a sequence of
# separately identifiable branches.  ``SUPEROP_TRIPLES`` stays honoured: a caller that
# turns triples off gets pairs, whatever this says.
SUPEROP_MAX_GROUP = _SUPEROP_MAX_GROUP

# Handler keys a fused pair may be built from.  A body that moves the instruction
# pointer, ends the frame or raises would not survive being inlined next to another
# -- the engine could no longer tell which half did it -- so the vocabulary is an
# explicit allow-list of pure stack/namespace/operator work.
FUSABLE_KEYS = frozenset({
    'NOP', 'RESUME', 'POP_TOP', 'PUSH_NULL', 'COPY', 'SWAP', 'DUP_TOP',
    'DUP_TOP_TWO', 'ROT_TWO', 'ROT_THREE', 'ROT_FOUR', 'ROT_N',
    'LOAD_CONST', 'LOAD_NAME', 'LOAD_GLOBAL', 'LOAD_FAST', 'LOAD_FAST_CHECK',
    'LOAD_DEREF', 'LOAD_CLASSDEREF', 'LOAD_CLOSURE', 'LOAD_LOCALS',
    'LOAD_FROM_DICT_OR_DEREF', 'LOAD_FROM_DICT_OR_GLOBALS', 'LOAD_BUILD_CLASS',
    'LOAD_ASSERTION_ERROR', 'STORE_NAME', 'STORE_GLOBAL', 'STORE_FAST',
    'STORE_DEREF', 'STORE_ATTR', 'DELETE_NAME', 'DELETE_GLOBAL', 'DELETE_FAST',
    'DELETE_DEREF', 'DELETE_ATTR',
    'LOAD_ATTR', 'BINARY_SUBSCR', 'STORE_SUBSCR', 'DELETE_SUBSCR',
    'BINARY_SLICE', 'STORE_SLICE', 'BINARY_OP', 'COMPARE_OP', 'IS_OP',
    'CONTAINS_OP', 'UNARY_POSITIVE', 'UNARY_NEGATIVE', 'UNARY_NOT',
    'UNARY_INVERT', 'TO_BOOL',
    'BUILD_TUPLE', 'BUILD_LIST', 'BUILD_SET', 'BUILD_MAP', 'BUILD_CONST_KEY_MAP',
    'BUILD_STRING', 'BUILD_SLICE', 'LIST_APPEND', 'SET_ADD', 'MAP_ADD',
    'LIST_EXTEND', 'SET_UPDATE', 'DICT_UPDATE', 'DICT_MERGE', 'LIST_TO_TUPLE',
    'GET_ITER', 'GET_LEN', 'GET_YIELD_FROM_ITER',
    'MAKE_FUNCTION', 'SET_FUNCTION_ATTRIBUTE', 'MAKE_CELL', 'COPY_FREE_VARS',
    'CALL', 'CALL_KW', 'CALL_FUNCTION', 'CALL_FUNCTION_KW', 'CALL_FUNCTION_EX',
    'CALL_METHOD', 'CALL_INTRINSIC_1',
    'FORMAT_VALUE', 'FORMAT_SIMPLE', 'FORMAT_WITH_SPEC', 'CONVERT_VALUE',
    'IMPORT_NAME', 'IMPORT_FROM',
}) | set(_BINARY_VERBS.values())

def _register_superops() -> None:
    for index in range(SUPEROP_COUNT):
        # P2：直接调融合体，不再经 `_vm_superop` 那一层。原先一次融合指令要走
        # "分片分支 → `_vm_superop` → 融合体" 两次调用（一轮夹具 17,347 次/轮），
        # 而 `_vm_superop` 除了取表项什么也没做。表项**可调用**这条检查挪到装载期的
        # `_vm_integrity_engine()`：语义不变，代价从每步一次变成每次装载一次。
        _H(('h_superop_{}'.format(index), 'SUPEROP_{}'.format(index), _S,
            '_VM_SUPEROP_BODIES[{}](frame, target, stack, code, ops)'.format(index)))

_register_superops()

def superop_body_source(pairs, seed: int = 0) -> str:
    """Emit one fused body per instruction group, plus the tuple of them.

    A group is executed by running each handler's body in turn, with every body seeing
    its own operand list: they are inlined rather than called, so a fused instruction
    is genuinely one dispatch.  Groups of two and three are both supported -- a triple
    removes two dispatches, and the shapes that repeat most (``LOAD_CONST``; ``LOAD_FAST``;
    ``BINARY_OP``) are exactly the ones a ``for`` loop or an accumulator produces.
    The bodies are the *same text* the shard branches use -- cloned with the build seed
    like any other handler -- so a fused instruction and its parts cannot drift apart.
    """

    from . import strength

    bodies = {slot: body for slot, _extra, body in slot_table()}
    keys = handler_keys()
    slot_of = {key: index for index, key in enumerate(keys)}
    lines = []
    for index, group in enumerate(pairs):
        lines.append('def _vm_super_body_{}(frame, target, stack, code, ops):'.format(index))
        names = []
        for position in range(len(group)):
            names.append('_vm_ops_{}'.format(position))
        lines.append('    {} = {}'.format(
            ', '.join(names), ', '.join('ops[{}]'.format(position)
                                        for position in range(len(group)))))
        for position, key in enumerate(group):
            body = _fused_body(bodies[slot_of[key]], position, seed, index)
            for line in body.split('\n'):
                if line.strip():
                    # The body's own relative indentation is preserved: a multi-line
                    # handler such as ``COPY`` has a nested ``raise``, and stripping
                    # each line flat made the emitted source an IndentationError.
                    lines.append('    ' + line.rstrip())
        lines.append('    return True')
        lines.append('')
    lines.append('_VM_SUPEROP_BODIES = ({})'.format(
        ', '.join('_vm_super_body_{}'.format(index) for index in range(len(pairs)))
        + (',' if len(pairs) == 1 else '')))
    return '\n'.join(lines)

def _fused_body(body: str, position: int, seed: int, index: int) -> str:
    """One part of a fused body, with ``ops`` bound to that part's operands.

    The rebinding is a whole-word substitution, because a body hands its operand list
    on as a *value* as well as indexing it -- ``_vm_load_attr(frame, int(ops[0]),
    ops)`` -- and rewriting only ``ops[`` left those calls reading the fused
    ``[first, second]`` pair as if it were one instruction's operands.
    """

    import re
    import textwrap

    from . import strength

    text = textwrap.dedent(body).strip('\n')
    if not text.strip() or text.strip() == 'pass':
        return ''
    text = strength.clone_body(
        text, seed=(int(seed) * 1000003 + index * 4 + position) & 0xFFFFFFFF)
    return re.sub(r'\bops\b', '_vm_ops_{}'.format(position), text)

def _binary_verb_keys() -> List[str]:
    """Binary verbs that need their own id, in the order they take their slots.

    A verb whose name is already a handler key keeps that key's slot, exactly as
    ``handler_keys`` decides.  Both the id space (``isa``) and the dispatch tables
    consume this one list, so a slot index can never name a different branch in
    one than it does in the other.
    """

    known = {key for _keyword, key, _extra, _body in _HANDLERS}
    verbs: List[str] = []
    for verb in sorted(set(_BINARY_VERBS.values())):
        if verb not in known:
            known.add(verb)
            verbs.append(verb)
    return verbs

def handler_keys() -> List[str]:
    """Every handler key the runtime understands, including binary verbs.

    Binary verbs are not separate branches (one branch serves them all via
    ``_VM_BINARY_IMPL``), but they are individually remappable instruction ids.
    """

    return [key for _keyword, key, _extra, _body in _HANDLERS] + _binary_verb_keys()

# Opcodes that carry no operand but still need a handler.
IMPLEMENTED_OPS = frozenset(handler_keys())

# --- intrinsics -------------------------------------------------------------
# ``CALL_INTRINSIC_*`` names its operation by number, and those numbers are
# CPython's: the two tables below are the union of 3.12's and 3.13's, and the
# *slot* is this module's index into them.  The encoder translates the running
# interpreter's own number into a slot, so a payload does not depend on which of
# the two numbering schemes built it.
INTRINSIC_1_NAMES: Tuple[str, ...] = (
    'INTRINSIC_1_INVALID',
    'INTRINSIC_PRINT',
    'INTRINSIC_IMPORT_STAR',
    'INTRINSIC_STOPITERATION_ERROR',
    'INTRINSIC_ASYNC_GEN_WRAP',
    'INTRINSIC_UNARY_POSITIVE',
    'INTRINSIC_LIST_TO_TUPLE',
    'INTRINSIC_TYPEVAR',
    'INTRINSIC_PARAMSPEC',
    'INTRINSIC_TYPEVARTUPLE',
    'INTRINSIC_SUBSCRIPT_GENERIC',
    'INTRINSIC_TYPEALIAS',
)
INTRINSIC_2_NAMES: Tuple[str, ...] = (
    'INTRINSIC_2_INVALID',
    'INTRINSIC_PREP_RERAISE_STAR',
    'INTRINSIC_TYPEVAR_WITH_BOUND',
    'INTRINSIC_TYPEVAR_WITH_CONSTRAINTS',
    'INTRINSIC_SET_FUNCTION_TYPE_PARAMS',
    'INTRINSIC_SET_TYPEPARAM_DEFAULT',
)
INTRINSIC_NAMES = {1: INTRINSIC_1_NAMES, 2: INTRINSIC_2_NAMES}

# The ones with an implementation in the emitted runtime.  Everything else is
# refused by the encoder: an intrinsic that is silently treated as a no-op is a
# wrong result with no error, which is far worse than a build that says no.
IMPLEMENTED_INTRINSICS = frozenset((
    'INTRINSIC_STOPITERATION_ERROR',
    'INTRINSIC_UNARY_POSITIVE',
    'INTRINSIC_LIST_TO_TUPLE',
    'INTRINSIC_ASYNC_GEN_WRAP',
    'INTRINSIC_PREP_RERAISE_STAR',
))

def intrinsic_slot(arity: int, name: str):
    """Stable operand index for intrinsic ``name``, or ``None`` if unsupported."""

    names = INTRINSIC_NAMES.get(int(arity))
    if names is None or name not in IMPLEMENTED_INTRINSICS:
        return None
    return names.index(name)

def _branch_statements(extra: str, body: str, seed: int, slot: int) -> List[str]:
    """The statements one dispatch branch runs, dedented and clone-selected."""

    from . import strength

    statements: List[str] = []
    for chunk in (extra, body):
        if not chunk or not chunk.strip() or chunk.strip() == 'pass':
            continue
        if chunk is body:
            # Clone per (handler, slot) so the choice is stable for a build and
            # independent between handlers.
            chunk = strength.clone_body(
                textwrap.dedent(chunk).strip('\n'),
                seed=(int(seed) * 1000003 + slot) & 0xFFFFFFFF)
        for statement in chunk.split('\n'):
            if statement.strip():
                statements.append(statement.rstrip())
    return statements or ['pass']

def _emit_chain(branches, indent: str, rng) -> List[str]:
    """``if``/``elif`` chain: the shape every previous artifact had."""

    lines: List[str] = []
    for position, (key, statements) in enumerate(branches):
        lines.append('{}{} target == {}:'.format(
            indent, 'if' if position == 0 else 'elif', key))
        lines.extend(indent + '    ' + statement for statement in statements)
        lines.append(indent + '    return True')
    return lines

def _emit_nested(branches, indent: str, rng) -> List[str]:
    """Right-leaning ``if``/``else`` tree: same tests, no ``elif`` to pattern-match."""

    lines: List[str] = []
    pad = indent
    for position, (key, statements) in enumerate(branches):
        if position:
            lines.append(pad + 'else:')
            pad += '    '
        lines.append('{}if target == {}:'.format(pad, key))
        lines.extend(pad + '    ' + statement for statement in statements)
        lines.append(pad + '    return True')
    if len(branches) > 1:
        lines.append(pad + 'else:')
        lines.append(pad + '    pass')
    return lines

def _emit_binary(branches, indent: str, rng) -> List[str]:
    """Balanced comparison tree: an order statistic instead of a linear scan.

    The pivot is a key that actually occurs, so the two sides partition the branch set
    exactly; the *rule* the tree uses (``<=`` against a key) says nothing about which
    slot lives where, because the keys are a per-build permutation of the id space.
    """

    lines: List[str] = []

    def split(items, pad):
        if len(items) == 1:
            key, statements = items[0]
            lines.append('{}if target == {}:'.format(pad, key))
            lines.extend(pad + '    ' + statement for statement in statements)
            lines.append(pad + '    return True')
            lines.append(pad + 'else:')
            lines.append(pad + '    pass')
            return
        ordered = sorted(key for key, _ in items)
        # Jitter between the two middles so the tree is balanced but not canonical.
        middle = (len(ordered) - 1) // 2 + rng.randrange(0, 2) if len(ordered) > 2 else 0
        pivot = ordered[middle]
        left = [item for item in items if item[0] <= pivot]
        right = [item for item in items if item[0] > pivot]
        if not left or not right:
            lines.extend(_emit_nested(items, pad, rng))
            return
        lines.append('{}if target <= {}:'.format(pad, pivot))
        split(left, pad + '    ')
        lines.append(pad + 'else:')
        split(right, pad + '    ')

    split(list(branches), indent)
    return lines

_DISPATCH_SHAPES = (_emit_chain, _emit_nested, _emit_binary)

def _render_branches(slots, seed: int = 0, decoys=(), shard: int = 0) -> str:
    """Render one shard's handler bodies as a chain of predicates.

    Each branch returns ``True`` when it handled the instruction, and the caller wraps
    the chain so a handler only has to write the behaviour, never the loop plumbing.

    ``slots`` are ``(slot, extra_locals, body)`` triples in the order the shard tests
    them.  That order comes from ``strength.shard_map`` and is deliberately not the slot
    order, so neighbouring opcodes are not neighbours in the emitted source.

    ``seed`` selects one of each handler's equivalent spellings (see
    ``strength.clone_body``) and one of three equivalent *shapes* for the tests, so two
    builds of the same source share neither branch bodies nor dispatch structure: a
    signature taken from one artifact does not name a branch in the next, and "the
    dispatcher is an if/elif chain" is no longer true of every artifact.

    ``decoys`` are extra ``(key, extra_locals, body)`` branches keyed on slots that no
    instruction can name -- see ``_decoy_branches`` -- so they never run, but a reader
    cannot tell which of several implementations of one instruction is the live one
    without tracing reachability through the shard map.

    ``shard`` salts the random stream, so the shape and the decoy placement differ
    *between shards of one artifact*.  Without it every shard drew from the same seed and
    a build came out structurally uniform -- one artifact, one recognisable pattern.
    """

    rng = random.Random((int(seed) * 104729 + int(shard) * 7919) ^ 0x53484152445F42)
    branches = [(slot, _branch_statements(extra, body, seed, slot))
                for slot, extra, body in slots]
    for key, extra, body in decoys:
        # Interleaved rather than appended: a block of branches that all sit at the end
        # is exactly what marks them as padding.
        position = rng.randrange(len(branches) + 1)
        branches.insert(position, (key, _branch_statements(extra, body, seed, key)))

    shape = _DISPATCH_SHAPES[rng.randrange(len(_DISPATCH_SHAPES))]
    lines = shape(branches, '    ', rng)
    lines.append('    return False')
    return '\n'.join(lines)

# How many unreachable branches each shard carries.  They cost a few lines of source and
# no run time at all, and they are what makes the live implementation of an instruction
# ambiguous from a static reading.
DECOYS_PER_SHARD = _DECOYS_PER_SHARD

def _decoy_branches(table, bucket, seed: int, index: int, shard_of=None):
    """Unreachable branches for one shard, carrying other handlers' real bodies.

    **诱饵的 key 取"别的分片拥有的槽位"，不再取 id 空间之外的值**（P2 的强度修补）。

    旧写法 ``key = size + 1 + rng.randrange(size)`` 是可证明不可达的，但它**一眼就能筛掉**：
    id 空间大小就是 ``len(_VM_SELECTOR)``（``_VM_SEAL`` 封的是值、不是长度），于是
    "key >= size 的分支全是诱饵" —— 本函数原来那句"文本里没有任何东西说明哪一份是活的"
    在旧写法下并不成立，`test_dispatch_evidence.py` 当时也正是按 key 区间分类的。

    新写法同样可证明不可达，而且**形状与活分支完全一致**：分派先算 ``shard_of[target]``
    再进这个分片，所以能走到本分片的 ``target`` 必然属于**本分片的桶**；诱饵 key 属于别的分片
    ⇒ 永远不可能等于 ``target``。于是可达性只能靠"载荷里的 id 清单 + 分片表"去追，
    两者分别在掩码载荷与封表里。构建期还会断言这一点（下面 ``if key in owned`` 与
    ``dispatch_source`` 里的复核），所以它仍然是"由构造保证的死分支"，不是靠运气。
    """

    rng = random.Random((int(seed) * 7919 + index * 104729) & 0xFFFFFFFF)
    size = len(table)
    owned = set(bucket)
    pool = [entry for entry in table if entry[0] not in owned] or list(table)
    if shard_of is None:
        outsiders = [slot for slot in range(size) if slot not in owned]
    else:
        outsiders = [slot for slot in range(size) if int(shard_of[slot]) != int(index)]
    if not outsiders:
        # 只有一个分片（或分片表退化）时退回"桶外槽位"：仍然保证 key 落在 id 空间内。
        outsiders = [slot for slot in range(size) if slot not in owned] or list(range(size))
    decoys = []
    for offset in range(int(DECOYS_PER_SHARD)):
        _slot, extra, body = pool[rng.randrange(len(pool))]
        key = outsiders[rng.randrange(len(outsiders))]
        if key in owned:
            continue
        if any(key == existing for existing, _e, _b in decoys):
            continue
        decoys.append((key, extra, body))
    return decoys

def slot_table() -> List[Tuple[int, str, str]]:
    """``(slot, extra_locals, body)`` for every dispatchable slot, in slot order.

    Binary verbs get their own slots after the table's, because they are individually
    remappable instruction ids even though one implementation serves them all.  The
    order here is exactly ``handler_keys``' order, which is what ``isa`` numbers, so
    ``_VM_SELECTOR[stored_id]`` indexes this table directly.
    """

    table: List[Tuple[int, str, str]] = [
        (slot, extra, body)
        for slot, (_keyword, _key, extra, body) in enumerate(_HANDLERS)
    ]
    # Binary verbs are addressed by their own ids; the branch dispatches on the verb
    # *index*, which is all the shared implementation needs.  These 29 slots share one
    # emitted body (`_vm_binary_slot`) instead of each inlining the same five lines --
    # see that function's docstring for the measured reason.
    base = len(table)
    for offset, verb in enumerate(_binary_verb_keys()):
        # The operator table is indexed, not named: passing the verb's *name* here put
        # the whole operator vocabulary ("BINARY_ADD", "INPLACE_XOR", ...) in the
        # artifact in clear text, which is a map of the arithmetic it performs.
        table.append((base + offset, '', '_vm_binary_slot(frame, {})'.format(offset)))
    return table

# Number of dispatch shards.  Small enough that each shard stays a readable chain and
# large enough that one instruction's branch is not adjacent to its neighbour's.
SHARDS = _SHARDS

def shard_function_name(index: int, variant: int = 0) -> str:
    """Name of the function that owns shard ``index`` (``variant`` 0 is the base name).

    The builder bakes the shard table into the header, before these functions exist,
    so both sides have to agree on the names; they derive them from here rather than
    each spelling the format themselves.

    变体名是基础名的**后缀扩展**（``_vm_shard_7`` / ``_vm_shard_7_v1``），因为 S3 的运行期
    重掷是 ``str.replace('_vm_shard_{i}', ...)``：前缀替换会连带把变体名一起改掉，而这正是
    想要的（同一分片的所有变体用同一个运行期 token）。
    """

    if int(variant) == 0:
        return '_vm_shard_{}'.format(int(index))
    return '_vm_shard_{}_v{}'.format(int(index), int(variant))

def dispatch_source(seed: int = 0, variants: int = 1) -> str:
    """Emit the engine plus the dispatch chain.

    The chain is emitted *inline in the engine loop* (until P2 it lived in a separate
    ``_vm_dispatch`` function, one call per instruction) so a handler body is a plain
    list of statements: it only reaches ``return True`` when it handled the
    instruction, and the engine loops to fetch the next one.

    The frame's value travels back through the **return** channel, not through
    ``frame.returned``: a nested virtual call has its own frame object, and
    reading the attribute after the call raced with the callee's cleanup.
    """

    from . import strength

    table = slot_table()
    shard_of_slot, buckets = strength.shard_map(len(table), seed, SHARDS)
    by_slot = {slot: (extra, body) for slot, extra, body in table}

    # One function per shard (× ``variants`` equivalent implementations), each testing its
    # own slots (plus dead branches keyed on *other* shards' slots -- see `_decoy_branches`)
    # in a permuted order.  A dispatcher then reaches a branch through a look-up rather than
    # by falling through a chain, and the slot order inside a shard is not the slot order.
    #
    # 变体（S3 的"路径爆炸"半档）：同一分片发射 ``variants`` 份**语义等价、文本不同**的实现，
    # 装载期按运行期事实选一份绑定。静态读者因此看到每种指令有 N 份实现，而"这一份是不是这次
    # 活的"不在文本里；运行期一个字节都不多花（没被选中的实现永远不会被调用）。
    variants = max(1, int(variants))
    shard_functions = []
    for index, bucket in enumerate(buckets):
        triples = [(slot, by_slot[slot][0], by_slot[slot][1]) for slot in bucket]
        decoys = _decoy_branches(table, bucket, seed, index, shard_of=shard_of_slot)
        # 构建期复核诱饵的**可达性证明**：key 必须落在 id 空间内（否则静态读者一眼筛掉），
        # 而且必须属于别的分片（本分片只会收到本桶里的 target）。这里炸比运行期错好。
        for key, _extra, _body in decoys:
            if not 0 <= int(key) < len(table) or int(shard_of_slot[int(key)]) == index:
                raise RuntimeError(
                    'decoy branch {} in shard {} is not provably unreachable'.format(
                        key, index))
        for variant in range(variants):
            # 变体之间换的是**拼写与比较结构**，不是语义：句柄体由 `_branch_statements`
            # 按 (handler, slot, 变体盐) 克隆，比较结构由 `_render_branches` 的形状随机流选。
            shard_functions.append(
                'def {}(frame, target, stack, code, ops):\n'.format(
                    shard_function_name(index, variant))
                + _render_branches(triples, seed + variant * 0x5F5F,
                                   decoys=decoys, shard=index + variant * SHARDS)
                + '\n')

    # 装载期选变体：一份**运行期事实**（`hash()` 对 str 每进程随机、`id()` 与对象分配有关）
    # 决定每个分片用哪一份。写成一个表达式，绑定只发生一次，运行期没有额外开销。
    if variants > 1:
        shard_table_body = '[{}]'.format(', '.join(
            '({})[_vm_variant({})]'.format(
                ', '.join(shard_function_name(index, variant)
                          for variant in range(variants)), index)
            for index in range(len(buckets))))
    else:
        shard_table_body = '[{}]'.format(', '.join(
            shard_function_name(index) for index in range(len(buckets))))

    return (
        'def _vm_exec(frame):\n'
        '    code = frame.code\n'
        '    program = _vm_program(code)\n'
        '    frame.program = program\n'
        '    frame.selector = _vm_selector(code)\n'
        '    stack = frame.stack\n'
        '    # P2（热循环，实测基线 4.4x）：分派查表全在**解码那一趟**做掉了（`_vm_program` 把条目\n'
        '    # 补成 [id, 操作数, next, 槽位, 处理器]），这里只把 `stack` 取成局部名：\n'
        '    # `frame.program` / `frame.selector` / `frame.stack` 只在进帧时绑定一次（全仓库只有\n'
        '    # 本函数与帧类 `__init__` 写这三个属性），两张分派表只在装载期被 `_vm_unseal` 换过\n'
        '    # 引用、引擎最后一行绑定分片函数——都早于任何一帧的执行，所以缓存不会失效。\n'
        '    _vm_size = len(program)\n'
        '    if not frame.entered:\n'
        '        # ABI 16: the program is not stored in execution order, so where a frame starts\n'
        '        # is a value of its own -- one word of the frame\'s own operand schedule, so it\n'
        '        # is not simply readable off the table either.  It is placed once, on the very\n'
        '        # first entry: a generator is entered a second time (after ``RETURN_GENERATOR``\n'
        '        # handed out the generator, at the resume point), and an unwinder entry from the\n'
        '        # driver has already chosen the slot to continue at -- resetting either of those\n'
        '        # restarted the frame instead of resuming it.\n'
        '        frame.entered = True\n'
        '        frame.pc = int(code.get("entry_slot") or 0) ^ _vm_operand_word(\n'
        '            int(code.get("opmask") or 0), 0)\n'
        '    if frame.suspended:\n'
        '        # Resuming a suspended generator: the value the caller sent in becomes\n'
        '        # the result of the ``YIELD_VALUE`` that suspended it, exactly as\n'
        '        # CPython does.  A first entry has nothing to push -- a stray ``None``\n'
        '        # here would sit on the stack for the whole frame.\n'
        '        frame.stack.append(frame.resume)\n'
        '        frame.resume = _MISSING\n'
        '        frame.suspended = False\n'
        '    while True:\n'
        '        frame.lasti = frame.pc\n'
        '        entry = program[frame.pc]\n'
        '        # The successor comes from the entry, not from its position: ABI 16 stores the\n'
        '        # frame\'s program in a per-build order, and ``next`` is the slot that runs after\n'
        '        # this one (``-1`` on a terminator, which never asks for one).  A jump or a\n'
        '        # handler entry overwrites the pointer, exactly as it did when the table was in\n'
        '        # execution order.\n'
        '        frame.pc = entry[2]\n'
        '        _vm_fault = None\n'
        '        try:\n'
        '            # 下一条指令的派发（原先是一次 ``_vm_dispatch(frame, entry[1])`` 调用，再后来\n'
        '            # 是循环里现查两张表）。越界检查用的是**新** ``frame.pc``，和原实现一致。\n'
        '            if frame.pc > _vm_size:\n'
        '                raise _vm_VMError(\n'
        '                    "instruction pointer {} ran past {} in {}".format(\n'
        '                        frame.pc, _vm_size, code["name"]))\n'
        '            handler = entry[4]\n'
        '            if handler is not None:\n'
        '                handler(frame, entry[3], stack, code, entry[1])\n'
        '        except _vm_VMError:\n'
        '            raise\n'
        '        except BaseException as _vm_error:\n'
        '            _vm_fault = _vm_error\n'
        '        if _vm_fault is not None:\n'
        '            # An operation raised: route it through this frame\'s own\n'
        '            # handler table, or let it escape when the frame has none.\n'
        '            _vm_raise(frame, _vm_fault)\n'
        '        if frame.yielded is not _MISSING:\n'
        '            # ``YIELD_VALUE`` suspends the frame; the generator driver picks\n'
        '            # the value up and the stack stays exactly as it is now.\n'
        '            return None\n'
        '        if frame.returned is not _MISSING:\n'
        '            value = frame.returned\n'
        '            frame.returned = _MISSING\n'
        '            # The frame is done: a ``return`` out of a handler never reaches\n'
        '            # ``POP_EXCEPT``, so every handler this frame entered stops being\n'
        '            # active here as well.\n'
        '            _vm_handling_drop(frame)\n'
        '            return value\n'
        '\n'
        '\n'
        + '\n'.join(shard_functions)
        + '\n'
        '# 变体选择（S3）：一份运行期事实决定每个分片用哪一份等价实现。\n'
        '# 乘/加与掩码都只是把这个事实摊开，别让相邻分片总落在同一个变体上。\n'
        'def _vm_variant(index):\n'
        '    global _VM_VARIANT_SEED\n'
        '    if _VM_VARIANT_SEED is None:\n'
        '        _VM_VARIANT_SEED = (hash("zako-shard") ^ id(_VM_KEY) ^ _VM_ABI) & 0xFFFFFF\n'
        '    return ((_VM_VARIANT_SEED >> (index % 24)) + index) % {variants}\n'
        '\n'
        '\n'
        '_VM_VARIANT_SEED = None\n'
        '# The header seeds this table with placeholders because it is emitted before these\n'
        '# functions exist; binding it here to the functions themselves keeps the shard\n'
        '# table out of the string namespace entirely, so the names it holds are the ones\n'
        '# the shard functions were actually defined with -- whatever this build called\n'
        '# them (see ``mangle.py``).\n'
        '_VM_SHARDS = {table}\n'.format(variants=variants, table=shard_table_body)
    )

def helper_source() -> str:
    """Runtime helpers referenced by handler bodies."""

    # The intrinsic tables travel with the runtime, because ``_vm_intrinsic`` reads
    # them by name; emitting them from here keeps the artifact and the encoder's
    # translation table the same list rather than two copies of it.
    return (
        'INTRINSIC_1_NAMES = {!r}\n'.format(INTRINSIC_1_NAMES)
        + 'INTRINSIC_2_NAMES = {!r}\n\n\n'.format(INTRINSIC_2_NAMES)
        + r'''
def _vm_unbound(name):
    raise UnboundLocalError(
        "cannot access local variable {!r} where it is not associated with a value".format(name)
    )

def _vm_closure_name(code, index):
    names = list(code['freevars']) + list(code['cellvars'])
    return names[index]

def _vm_cell(frame, index, code):
    """The cell backing closure slot ``index``.

    Cells live in ``frame.cells``, addressed by the frame's flat closure list.  On
    3.9 a parameter is bound *before* the frame's ``MAKE_CELL`` prologue runs, so the
    value may already be sitting in the namespace under the parameter's name; it is
    adopted here rather than lost, which is what would make a captured parameter read
    as unbound.

    This deliberately does *not* publish the cell into the namespace: a parameter
    whose value is still needed by ``LOAD_FAST`` shares this slot, and overwriting it
    with the cell would make the frame read a cell where it expects the value.
    """

    while len(frame.cells) <= index:
        frame.cells.append(_CellType())
    cell = frame.cells[index]
    if _vm_cell_value(cell) is _MISSING:
        holder = frame.locals.get(_vm_closure_name(code, index), _MISSING)
        if holder is not _MISSING and not isinstance(holder, _CellType):
            try:
                cell.cell_contents = holder
            except ValueError:
                pass
    return cell

def _vm_set_cell(frame, index, code, value):
    """把值写进槽位拥有的 cell：空/只读 cell 静默（与 `STORE_DEREF` 的语义一致）。

    P2：`STORE_FAST` 的**普通局部**路径内联在分片分支里，这条 cell 冷路径留给这里——
    让分支体少一层 `try/except`，装载期 `compile()` 便宜很多（见 `_inline_local_write`）。
    """

    try:
        _vm_cell(frame, index, code).cell_contents = value
    except ValueError:
        pass

def _vm_drop_cell(frame, index, code):
    """清空槽位拥有的 cell：空 cell 静默（`DELETE_FAST` 的冷路径，同上）。"""

    try:
        del _vm_cell(frame, index, code).cell_contents
    except ValueError:
        pass

def _vm_binary_slot(frame, verb):
    """按**索引**取算子表并调用：3.9/3.10 的专用算子指令槽走这里。

    P2：3.11+ 的通用 `BINARY_OP` 槽把这三步**内联**进分支体（那是最热的一条，只有一份，
    内联不涨体积）；而 29 个专用算子槽各有一份分支体，逐个内联会让引擎多出约 9KB 源码、
    `compile()` 多花 3–4ms，换来的只是每条二元运算省一次调用——不划算，所以它们留在这
    一个小函数里。两条路径语义完全一致（同一张表、同一套失败关闭检查）。

    **保留的性质**：表按索引寻址，算子名照旧不落进引擎源码。
    """

    stack = frame.stack
    right = stack.pop()
    left = stack.pop()
    table = _VM_BINARY_IMPL
    if not 0 <= verb < len(table):
        raise RuntimeError('binary operator index out of range')
    implementation = table[verb]
    if implementation is None:
        raise RuntimeError('unknown binary operator ' + str(verb))
    stack.append(implementation(left, right))

def _vm_cell_value(cell):
    """Read a closure cell; an empty cell reads as ``_MISSING``.

    Real cells raise ``ValueError`` when read before assignment, which is exactly
    the free-variable-referenced-before-assignment case the VM reports as
    ``NameError``.
    """

    try:
        return cell.cell_contents
    except ValueError:
        return _MISSING

def _vm_make_cell(frame, index, code):
    name = _vm_closure_name(code, index)
    cell = _vm_cell(frame, index, code)
    if name in frame.locals:
        existing = frame.locals[name]
        if isinstance(existing, _CellType):
            return None
        try:
            cell.cell_contents = existing
        except ValueError:
            pass
        frame.locals[name] = cell
    return None

def _vm_deref(frame, index, code, set_value=_MISSING, delete=False):
    name = _vm_closure_name(code, index)
    holder = frame.locals.get(name, _MISSING)
    cell = holder if isinstance(holder, _CellType) else None
    if cell is None:
        cell = _vm_cell(frame, index, code)
    if delete:
        try:
            del cell.cell_contents
        except ValueError:
            pass
        return None
    if set_value is not _MISSING:
        cell.cell_contents = set_value
        return None
    value = _vm_cell_value(cell)
    if value is _MISSING:
        _vm_unbound(name)
    return value

def _vm_pop_n(frame, count):
    stack = frame.stack
    if not count:
        return []
    items = stack[-count:]
    del stack[-count:]
    return items

def _vm_build_map(frame, count):
    pairs = _vm_pop_n(frame, 2 * count)
    result = {}
    for index in range(0, len(pairs), 2):
        result[pairs[index]] = pairs[index + 1]
    return result

def _vm_build_slice(frame, count):
    """``BUILD_SLICE``: pop ``count`` values and build a slice from them.

    Three values are ``start, stop, step``; two are ``start, stop``.  Popping only
    one of the two and defaulting the rest left the stop value on the stack, so the
    following ``DELETE_SUBSCR``/``BINARY_SUBSCR`` read the *stop* as its container --
    ``del xs[1:3]`` became ``del 1[3]``.
    """

    stack = frame.stack
    if int(count) == 3:
        step = stack.pop()
        stop = stack.pop()
        start = stack.pop()
        return slice(start, stop, step)
    stop = stack.pop()
    start = stack.pop()
    return slice(start, stop)

def _vm_dict_update(frame, level):
    stack = frame.stack
    value = stack.pop()
    target = stack[-level]
    for key in (value.keys() if hasattr(value, 'keys') else value):
        target[key] = value[key]

def _vm_unpack_sequence(frame, count):
    stack = frame.stack
    items = list(stack.pop())
    if len(items) != count:
        if len(items) < count:
            raise ValueError(
                'not enough values to unpack (expected {}, got {})'.format(count, len(items))
            )
        raise ValueError('too many values to unpack (expected {})'.format(count))
    for item in reversed(items):
        stack.append(item)

def _vm_unpack_ex(frame, spec):
    stack = frame.stack
    items = list(stack.pop())
    before = spec & 0xFF
    after = spec >> 8
    if len(items) < before + after:
        raise ValueError(
            'not enough values to unpack (expected at least {}, got {})'.format(
                before + after, len(items))
        )
    head = items[:before]
    tail = items[len(items) - after:] if after else []
    middle = items[before:len(items) - after] if after else items[before:]
    for item in reversed(tail):
        stack.append(item)
    stack.append(middle)
    for item in reversed(head):
        stack.append(item)

def _vm_format(frame, flags):
    stack = frame.stack
    spec = stack.pop() if flags & 0x04 else None
    value = stack.pop()
    conversion = flags & 0x03
    if conversion == 1:
        value = str(value)
    elif conversion == 2:
        value = repr(value)
    elif conversion == 3:
        value = ascii(value)
    stack.append(str(value) if spec is None else format(value, spec))

def _vm_convert(frame, opcode):
    stack = frame.stack
    value = stack.pop()
    if opcode == 1:
        stack.append(str(value))
    elif opcode == 2:
        stack.append(repr(value))
    elif opcode == 3:
        stack.append(ascii(value))
    else:
        stack.append(value)

def _vm_load_attr(frame, index, ops):
    """``LOAD_ATTR``: push the attribute, followed by ``NULL`` when it is a call.

    Since 3.12 CPython encodes "this attribute is called immediately" as a flag and
    pushes the ``NULL`` marker itself.  The order matters and is measured: the value
    comes first and the marker above it, giving ``[attribute, NULL]`` -- the same
    ``[callable, marker]`` arrangement a plain call has, which is what the call geometry
    assumes.  Pushing the marker first makes the following ``CALL`` read the marker as
    its callable.
    """

    stack = frame.stack
    name = frame.code['names'][int(index)]
    flagged = bool(len(ops) > 1 and int(ops[1]) & 1)
    target = stack.pop()
    value = _b.getattr(target, name)
    stack.append(value)
    if flagged:
        stack.append(None)

def _vm_frame_slot(stack, count, kind, extra=0, under=0, slot=None, marker=0):
    """``(start, callable, arguments)`` for one call instruction.

    CPython's ``_CALL`` macro is declared ``(callable, self_or_null, args[oparg]
    -- res)``: the callable sits below its argument slot, and that slot holds either
    the ``NULL`` marker -- also the receiver of an attributed call -- or a genuine
    operand.  The decorator form is the second shape: ``@dec def f`` compiles to
    ``[dec, f] + CALL 0`` and ``_CALL`` promotes the non-``NULL`` slot into the first
    argument, which is why that call means ``dec(f)``.

    ``slot`` is the encoder's reading of the region, and it is what places the callable.
    It cannot be inferred here, because a ``NULL`` marker is stored as ``None`` and is
    indistinguishable from a genuine ``None`` argument such as ``f(None)``:

    ``0``  no marker between the callable and its arguments -- the decorator form and
           ``WITH_EXCEPT_START``, where the callable is the region's bottom::

               [d, g]          count 0  extra 1  callable len-args-1

    ``1``  a marker sits between them, and the count describes the whole region::

               [f, NULL, 5]    count 1  callable len-args-2
               [NULL, m, 3]    count 1  callable len-args-2
               [f, NULL]       count 0  callable len-args-2

    ``2``  no marker, and the count *excludes* the callable -- 3.9's ``CALL_FUNCTION``
           family and its ``CALL_METHOD``::

               [f, 5]          count 1  callable len-count-1
               [m, 3]          count 1  callable len-count-1

    ``extra`` is the argument-count correction for a form whose compiled operand omits
    the argument that occupied the slot, and ``under`` is the pre-``slot`` spelling of
    "marker below the callable", still honoured so ABI v2 payloads decode.
    """

    total = count + extra
    if slot is None:
        slot = 1 if under else 2
    if slot == 3:
        # The *undecided* form: the encoder could not tell whether the slot above the
        # callee holds a ``NULL`` marker or the markerless form's promoted argument,
        # because the two paths that reach this call disagree.  The value itself
        # decides -- a marker is stored as ``None``, and the only other thing that can
        # sit there is the callable a decorator is applied to, which is never
        # ``None``.  Guessing here is not harmless: reading a marker as an argument
        # calls ``append(None, x)`` instead of ``append(x)``.
        candidate = len(stack) - int(count) - 1
        if candidate < 0:
            raise IndexError(
                'VM call stack underflow (count={}, kind={}, slot={}, stack={})'.format(
                    count, kind, slot, len(stack)))
        if stack[candidate] is None:
            # A marker sits between the callable and its arguments.
            return candidate - 1, stack[candidate - 1], stack[candidate + 1:]
        # Not a marker, so the slot holds a real value -- the markerless form's promoted
        # argument, which is what a decorator application looks like.  The callable is
        # the value *below* it and this slot is that call's extra argument; reading it as
        # the callable instead called the decorated function itself with no arguments
        # ("takes an incompatible argument set: missing a required argument: 'self'").
        return candidate - 1, stack[candidate - 1], stack[candidate:]
    if slot == 0 or kind == 0:
        # The callable is the bottom of this call's region.
        index = len(stack) - total - 1
        if index < 0:
            index = 0
        return index, stack[index], stack[index + 1:]
    if slot == 2:
        # The count excludes the callable, which sits directly below the arguments.
        index = len(stack) - total - 1
    else:
        # A marker occupies one slot between the callable and its arguments.
        index = len(stack) - total - 2
    if not 0 <= index < len(stack):
        raise IndexError(
            'VM call stack underflow (count={}, kind={}, slot={}, stack={})'.format(
                count, kind, slot, len(stack)))
    first = index + 2
    return index, stack[index], stack[first:] if first <= len(stack) else []

def _resolve_call_target(frame, stack, count, kind, extra=0):
    """Compatibility helper: locate a call target without executing the call."""

    return _vm_frame_slot(stack, count, int(kind), int(extra))[1]

def _vm_call_op(frame, count, kind=0, below=0, marker=1, extra=0):
    """Perform one CALL instruction.

    The parameters are in the operand's own order -- ``[kind, below, marker, extra]`` --
    so the generated dispatch can pass them straight through positionally.

    ``kind`` records what pushed the slot between the callable and its arguments,
    because since 3.12 a plain call and an attributed call are encoded identically
    and only that origin says whether the callee's owner must be bound to it:

    ``0`` no marker -- the decorator form, and ``WITH_EXCEPT_START``; ``1``
    ``PUSH_NULL`` or a ``LOAD_GLOBAL`` call flag; ``2`` explicit ``LOAD_ATTR`` call;
    ``3`` ``LOAD_ATTR``-with-flag or ``LOAD_METHOD`` (a method call).

    ``below`` says the marker sits *under* the callable, ``marker`` whether the slot is
    a marker at all, and ``extra`` corrects the count for the markerless form.  See
    ``_vm_frame_slot``.

    The callable, its slot and every argument are removed in one slice, so the result
    the call pushes lands exactly where the callable was.
    """

    stack = frame.stack
    start, target, arguments = _vm_frame_slot(
        stack, count, int(kind), int(extra), slot=int(below),
        marker=int(marker))
    del stack[start:]
    kwargs = {}
    names = frame.locals.pop('__vm_kwnames__', ())
    if names and arguments:
        values = arguments[len(arguments) - len(names):]
        arguments = arguments[:len(arguments) - len(names)]
        kwargs = dict(zip(names, values))
    stack.append(_vm_call(frame, target, list(arguments), dict(kwargs),
                          method=(kind == 3)))

def _vm_call_op_kw(frame, count, kind=0, below=0, marker=1, extra=0):
    """``CALL_KW``: the keyword names tuple sits above the arguments.

    The operand counts *all* the arguments -- positional and keyword alike -- so once
    the names tuple is off the stack the layout is exactly the one ``_vm_frame_slot``
    describes and the geometry is shared rather than restated.  The names are then used
    only to split the trailing values back out as keywords.

    The parameters follow the operand's own order, ``[kind, below, marker, extra]``, so
    the generated dispatch passes them straight through positionally, and ``kind`` 3 is
    forwarded as the descriptor-binding request.
    """

    stack = frame.stack
    names = stack.pop()
    start, target, arguments = _vm_frame_slot(
        stack, count, int(kind), int(extra), slot=int(below),
        marker=int(marker))
    kwargs = {}
    if names:
        values = arguments[len(arguments) - len(names):]
        arguments = arguments[:len(arguments) - len(names)]
        kwargs = dict(zip(names, values))
    del stack[start:]
    stack.append(_vm_call(frame, target, list(arguments), kwargs,
                          method=(kind == 3)))

def _vm_call_op_ex(frame, flags):
    """``CALL_FUNCTION_EX``: call with an argument tuple and/or a mapping.

    The positional collection is always on the stack and the mapping only when the
    operand's bit 0 says so; the mapping sits on top.  Both are *single* objects that
    have to be unpacked -- forwarding the collection as one positional argument silently
    calls the target with the wrong arity, which is what made ``f(*args)`` receive an
    empty argument list.

    The tuple is recognised by being a tuple or a list, because a literal ``f(*(a, b))``
    compiles to a tuple while ``f(*args)`` builds a list with ``BUILD_LIST``.
    """

    stack = frame.stack
    kwargs = {}
    if int(flags) & 0x01:
        # With the flag set the keyword mapping is on top, and it is always a mapping: the
        # compiler builds it.  Reading it only when it happened to be a plain ``dict`` left a
        # mapping subclass or a non-mapping in place and shifted every slot below it.
        kwargs = _b.dict(stack.pop())
    # The positional arguments are *any* iterable -- ``f(*gen())``, ``f(*{1, 2})`` -- not just
    # the tuple or list the compiler usually builds.  Requiring one of those two left the
    # iterable on the stack for a generator expression, so the callable was read from the
    # wrong slot and the call went to the generator itself ("'generator' object is not
    # callable").
    args = tuple(stack.pop())
    # The callable, with its ``NULL`` marker above it on every version.
    if stack and stack[-1] is None:
        stack.pop()
    target = stack.pop()
    stack.append(_vm_call(frame, target, list(args), dict(kwargs)))

def _vm_for_iter(frame, target):
    """``FOR_ITER``, including the sentinel the newer shapes push on exhaustion.

    The push lives *here* rather than in the branch body.  As a branch it read
    ``stack.append(None) if _vm_for_iter(...) else None``, and the strength layer's
    clone rewrote the push to ``stack += [None]`` -- which turned the ternary's ``None``
    false-branch into ``stack += None``.  A handler that keeps its stack effects inside
    a function is immune to that class of rewrite, because there is no branch body left
    to rewrite.
    """

    stack = frame.stack
    try:
        stack.append(next(stack[-1]))
    except StopIteration:
        # The two shapes differ at exhaustion, and the compiler emits the matching
        # cleanup:
        #
        # 3.12+
        #     the exhausted iterator stays and a ``None`` sentinel goes on top,
        #     which ``END_FOR`` then consumes.
        # 3.9
        #     the iterator is dropped and the loop's exit instruction is what reads
        #     the result -- a comprehension returns its list that way, so leaving a
        #     ``None`` on top would make it return ``None``.
        if _VM_VERSION[1] >= 12:
            stack.append(None)
            frame.pc = target
            return True
        stack.pop()
        frame.pc = target
    return False

def _vm_send(frame, target, flag):
    """``SEND``: hand a value to a sub-iterator and take back what comes out.

    The receiver stays on the stack while the sub-iterator runs, and ``END_SEND`` is
    what removes it once the sub-iterator is exhausted.  When it finishes -- a
    ``return`` inside it arrives as ``StopIteration`` carrying the value -- the value
    is pushed *above* the receiver and the instruction jumps to its target, which is
    that ``END_SEND``.  Jumping only when the flag was clear sent the frame straight
    into ``YIELD_VALUE`` with the receiver already discarded, and the loop's next
    ``SEND`` then read an empty stack.

    What the receiver *is* decides how it advances.  A generator or coroutine is driven
    with ``send``; a plain iterator -- ``yield from range(3)``, ``yield from [1, 2]`` -- has
    no ``send`` at all and CPython advances it through ``tp_iternext`` when the value being
    sent is ``None``, which it is for every step an ordinary ``for`` or ``list`` takes.
    Calling ``send`` unconditionally is what made ``yield from range(3)`` fail with
    ``'range_iterator' object has no attribute 'send'``, while the 3.9 path
    (``_vm_yield_from``) had always handled both shapes.
    """

    stack = frame.stack
    value = stack.pop()
    receiver = stack[-1]
    try:
        producer = _b.getattr(receiver, 'send', None)
        if producer is not None:
            sent = producer(value)
        elif value is None:
            sent = _b.next(receiver)
        else:
            # Nothing to send to: let the lookup raise what CPython would.
            sent = _b.getattr(receiver, 'send')(value)
    except StopIteration as stop:
        stack.append(stop.value)
        # The send is over, so the frame is no longer waiting on this receiver.
        frame.awaited = _MISSING
        # Always jump.  ``target`` is the delta the compiler resolved to ``END_SEND``, which
        # sits *after* the await loop on every layout -- and the loop body follows the SEND
        # directly, so falling through would run ``YIELD_VALUE`` with the value the sub-iterator
        # just returned and hand it to the event loop.
        #
        # The second operand used to be read as a "jump" flag, with the jump taken only when it
        # was set.  It is not a flag: in 3.12+ the oparg is simply the jump delta, and the
        # operand our encoder records as the flag is that delta's low bit -- so whether the jump
        # happened depended on the *parity of the distance to the target*.  That is why
        # ``async with`` worked on its clean path (delta 3, odd, jumped) and failed on its
        # exception path (delta 4, even, fell into YIELD_VALUE) with
        # ``RuntimeError: Task got bad yield: True``: the value ``__aexit__`` returned was
        # yielded to the event loop instead of being tested by ``TO_BOOL``.
        frame.pc = int(target)
        return
    # The receiver suspended: the frame is now waiting on it, and an exception thrown into
    # this frame while it is suspended here belongs to that receiver first (see ``_vm_exec_gen``).
    # Which instruction that was and where it completes are recorded here too, because the
    # receiver can also finish *while* handling such an exception -- and then the frame has to
    # continue from the ``SEND``'s own slot and target, the only pair that finishes the
    # delegation correctly.
    frame.awaited = receiver
    frame.await_pc = frame.lasti
    frame.await_target = int(target)
    stack.append(sent)

def _vm_end_send(frame):
    """``END_SEND``: drop the exhausted sub-iterator under its final value."""

    stack = frame.stack
    value = stack.pop()
    if stack:
        stack.pop()
    stack.append(value)

def _vm_yield_from(frame):
    """``YIELD_FROM``: 3.9's ``yield from``/``await`` -- its own ``SEND`` plus ``YIELD_VALUE``.

    The sub-iterator sits on the stack with the value to send above it.  The instruction
    has to run *again* for every value the sub-iterator produces, because that is where
    CPython re-enters after the next ``send``: up to 3.7 the compiler passed the
    instruction's own offset as an operand for exactly that jump, and since 3.8 the
    re-entry is implicit.  So a delegation that has not finished puts the frame's own index
    back (the engine has already advanced it past this instruction) and hands the produced
    value to the driver, which is what ``YIELD_VALUE`` does with a value of its own; the
    driver pushes the next sent value and this runs again with it.  When the sub-iterator
    finishes, its return value replaces the iterator on the stack and execution falls
    through to the next instruction -- the same shape ``SEND``/``END_SEND`` have on 3.11+,
    which is why those two are not involved here.
    """

    stack = frame.stack
    value = stack.pop()
    iterator = stack[-1]
    try:
        producer = _b.getattr(iterator, 'send', None)
        if producer is not None:
            # A generator or a coroutine -- including this runtime's own stand-ins, which
            # do not pretend to be iterators for the same reason CPython's coroutines do
            # not: ``next(coro)`` is a ``TypeError`` natively, so sending is the only way
            # to advance one.  Taking the ``next()`` path here is what made every 3.9
            # ``async for`` fail with "'_vm_Coroutine' object is not an iterator".
            produced = producer(value)
        elif value is None:
            # A plain iterator, which CPython advances through ``tp_iternext`` when
            # nothing is being sent.
            produced = _b.next(iterator)
        else:
            # Nothing to send to: let the lookup raise what CPython would.
            produced = _b.getattr(iterator, 'send')(value)
    except _b.StopIteration as stop:
        stack[-1] = stop.value
        # The delegation is over: nothing is being awaited any more.
        frame.awaited = _MISSING
        return
    # Suspended inside the sub-iterator.  Where this instruction is (it runs again on the next
    # send) and where execution continues once the sub-iterator is done are recorded, because an
    # exception thrown into this frame while it is parked here belongs to that sub-iterator
    # first -- see ``_vm_exec_gen``, which needs both slots to finish the delegation correctly.
    # The engine already moved the pointer to this entry's successor, so the successor is what
    # ``frame.pc`` holds and the instruction itself is ``frame.lasti``.
    frame.awaited = iterator
    frame.await_pc = frame.lasti
    frame.await_target = frame.pc
    frame.yielded = produced
    frame.delegating = True
    frame.pc = frame.lasti

def _vm_get_awaitable(frame, flag):
    stack = frame.stack
    value = stack.pop()
    stack.append(value.__await__() if hasattr(value, '__await__') else value)

def _vm_before_with(frame):
    stack = frame.stack
    manager = stack.pop()
    stack.append(_b.getattr(manager, '__exit__'))
    stack.append(_b.getattr(manager, '__enter__')())

def _vm_before_async_with(frame):
    stack = frame.stack
    manager = stack.pop()
    stack.append(_b.getattr(manager, '__aexit__'))
    stack.append(_b.getattr(manager, '__aenter__')())

def _vm_end_async_for(frame):
    """``END_ASYNC_FOR``: the loop's async iterator is exhausted, or the error is not that.

    The unwinder arrives here with the exception on top and the async iterator below it, and
    this handler consumes exactly one copy of the exception plus the iterator.  In block mode
    (3.9/3.10) the exception is pushed several times, the way every block handler receives
    it, so popping a fixed two left the extra copies *above* everything the loop's body had
    built -- and then the frame's ``RETURN_VALUE`` handed back a ``StopAsyncIteration``
    instance instead of the comprehension's list.  That is what made ``[x async for x in ...]``
    evaluate to ``StopAsyncIteration()`` and ``sum([... async for ...])`` fail with
    ``TypeError: 'StopAsyncIteration' object is not iterable`` on 3.9.

    A ``StopAsyncIteration`` means the loop simply finished.  Anything else reached this
    handler through the loop's ``SETUP_FINALLY`` and has to keep propagating: swallowing it
    here would turn a real error inside an ``async for`` into a silent exit.
    """

    stack = frame.stack
    error = stack.pop()
    while stack and stack[-1] is error:
        stack.pop()
    if stack:
        stack.pop()
    if not isinstance(error, _b.StopAsyncIteration):
        _vm_raise(frame, error)

def _vm_jump_exc_match(frame, target):
    stack = frame.stack
    expected = stack.pop()
    if not isinstance(stack[-1], expected):
        frame.pc = target

def _vm_check_exc_match(frame):
    stack = frame.stack
    expected = stack.pop()
    stack.append(isinstance(stack[-1], expected))

def _vm_check_eg_match(frame):
    """``CHECK_EG_MATCH``: split a group by one clause's type.

    Pushes the remainder first and the matched part on top, which is what the compiler's
    ``COPY 1; POP_JUMP_IF_NONE`` tests: ``None`` in the *match* slot means the clause did
    not match and its body is skipped.  Pushing them the other way round made every
    clause run against the remainder instead of against its own match.

    A **plain** exception is not a group, and the two outcomes differ in shape (measured
    against CPython, not derived):

    * its type matches the clause -- the clause's name is bound to a one-member group with
      an empty message, ``ExceptionGroup('', [ValueError('single')])``, so a body that
      reads ``group.exceptions`` works exactly as it does for a real group.  Handing it the
      bare exception instead is what made a plain ``raise ValueError`` inside
      ``try``/``except*`` escape the clause entirely;
    * it does not match -- both slots carry the original exception, so it propagates
      unchanged and no wrapper is visible to the caller.
    """

    stack = frame.stack
    match_type = stack.pop()
    exc = stack.pop()
    if hasattr(exc, 'split'):
        matched, rest = exc.split(match_type)
    elif isinstance(exc, BaseException) and _vm_exc_matches(exc, match_type):
        group = _b.ExceptionGroup
        if not isinstance(exc, Exception):
            group = _b.BaseExceptionGroup
        matched, rest = group('', [exc]), None
    else:
        matched, rest = None, exc
    stack.append(rest)
    stack.append(matched)

def _vm_exc_matches(exc, match_type):
    """``isinstance(exc, match_type)`` with the tuple form and non-class entries allowed."""

    try:
        return isinstance(exc, match_type)
    except TypeError:
        return False

def _vm_match_sequence(frame):
    """``MATCH_SEQUENCE``: is the subject a sequence *for matching purposes*?

    ``str``, ``bytes`` and ``bytearray`` are sequences but are explicitly excluded --
    without that exclusion ``case [x, y]`` matched the string ``'ab'`` and unpacked it
    into characters, so a pattern that CPython skips silently took a branch.
    """

    value = frame.stack[-1]
    frame.stack.append(
        isinstance(value, _abc.Sequence)
        and not isinstance(value, (str, bytes, bytearray)))

def _vm_match_keys(frame):
    """``MATCH_KEYS``: values for a mapping pattern's keys, or ``None``.

    CPython's stack effect is ``(subject, keys -- subject, keys, values_or_none)``: both
    inputs stay and the values go on top.  The slot between the subject and the values is the
    *keys tuple*, and the pattern that also collects the remainder
    (``case {'k': v, **rest}``) reads it back -- it deletes the matched keys from the copy it
    builds.  This used to push a ``None`` marker there instead.  The depth was right, so the
    plain ``case {'k': v}`` pattern still worked and only the ``**rest`` form failed, with the
    object being merged arriving as ``None`` ("'NoneType' object is not iterable").
    """

    stack = frame.stack
    keys = stack[-1]
    subject = stack[-2] if len(stack) > 1 else None
    try:
        values = tuple(subject[key] for key in keys)
    except (KeyError, TypeError):
        values = None
    stack.append(values)

def _vm_match_class(frame, count):
    """``MATCH_CLASS``: positional and keyword attribute extraction.

    Positional sub-patterns are named by the class's ``__match_args__``, and CPython
    raises ``TypeError`` when a class is matched positionally without it -- ignoring the
    attribute silently turned a programming error into "no match".

    The subject is popped and pushed back, with the extracted attributes *above* it:
    ``case str() as s`` compiles to ``MATCH_CLASS 0; COPY 1; POP_JUMP_IF_NONE;
    UNPACK_SEQUENCE 0; STORE_FAST s``, so the value the binding stores is the subject
    itself.  Leaving a marker between the two -- which the ``MATCH_KEYS`` shape needs --
    made the binding store ``None`` and the guard ``len(s)`` fail.
    """

    stack = frame.stack
    names = stack.pop()
    cls = stack.pop()
    subject = stack.pop() if stack else None
    if not isinstance(cls, type) or not isinstance(subject, cls):
        stack.append(subject)
        stack.append(None)
        return
    attrs = ()
    if count:
        match_args = _b.getattr(cls, '__match_args__', None)
        if match_args is None:
            raise TypeError(
                '{}() accepts 0 positional sub-patterns ({} given)'.format(
                    _b.getattr(cls, '__name__', cls), count))
        match_args = tuple(match_args)
        if len(match_args) < count:
            raise TypeError(
                '{}() accepts {} positional sub-patterns ({} given)'.format(
                    _b.getattr(cls, '__name__', cls), len(match_args), count))
        attrs = match_args[:count]
    attrs = tuple(attrs) + tuple(names)
    if len(set(attrs)) != len(attrs):
        raise TypeError('attribute name repeated in class pattern')
    try:
        extracted = tuple(_b.getattr(subject, name) for name in attrs)
    except AttributeError:
        extracted = None
    stack.append(subject)
    stack.append(extracted)

def _vm_set_function_attribute(frame, flag):
    stack = frame.stack
    fn = stack.pop()
    value = stack.pop()
    if flag == 0x01:
        fn.__defaults__ = value
    elif flag == 0x02:
        # Merged, never replaced.  A trampoline's three runtime slots are keyword-only
        # parameters whose defaults live in ``__kwdefaults__``; writing the source's own
        # keyword-only defaults over that dict made the slots *required*, and every caller
        # that is not the VM -- ``type.__call__`` filling ``__init__``, a descriptor,
        # ``sorted(key=...)`` -- then failed with "missing N required keyword-only
        # arguments: 'vm_kwargs', ...".  The free function in the same program kept working,
        # which is what made it look like a class problem.
        merged = dict(getattr(fn, '__kwdefaults__', None) or {})
        merged.update(value or {})
        fn.__kwdefaults__ = merged
    elif flag == 0x04:
        fn.__annotations__ = _vm_annotations(value)
    elif flag == 0x08:
        _vm_state(fn)[_STATE_CELLS] = value
    elif flag == 0x10:
        fn.__dict__.update(value)
    stack.append(fn)

def _vm_annotations(value):
    """Rebuild an annotation dict from CPython's flattened key/value tuple."""

    if isinstance(value, dict):
        return value
    items = list(value)
    if len(items) % 2:
        items = items[:-1]
    return {items[index]: items[index + 1] for index in range(0, len(items), 2)}

def _vm_import(frame, index):
    stack = frame.stack
    name = frame.code['names'][int(index)]
    fromlist = stack.pop()
    level = stack.pop()
    module = _b.__import__(name, frame.globals, frame.locals, fromlist, level)
    if fromlist:
        stack.append(module)
        return
    parts = name.split('.')
    stack.append(_sys.modules[parts[0]] if len(parts) > 1 else module)

def _vm_import_from(frame, index):
    name = frame.code['names'][int(index)]
    module = frame.stack[-1]
    try:
        frame.stack.append(_b.getattr(module, name))
    except AttributeError:
        if name in _sys.modules:
            frame.stack.append(_sys.modules[name])
        else:
            raise ImportError(
                "cannot import name {!r} from {!r}".format(
                    name, getattr(module, '__name__', module))
            ) from None

def _vm_import_star(frame):
    module = frame.stack.pop()
    names = getattr(module, '__all__', None)
    if names is None:
        names = [name for name in dir(module) if not name.startswith('_')]
    for name in names:
        frame.locals[name] = getattr(module, name)

def _vm_setup_with(frame, target):
    stack = frame.stack
    manager = stack.pop()
    exit_method = _b.getattr(manager, '__exit__')
    value = _b.getattr(manager, '__enter__')()
    stack.append(exit_method)
    stack.append(value)
    # The level is recorded *after* those two pushes, because it is what the unwinder
    # truncates back to when the body raises: taking it before them dropped ``__exit__``
    # from the stack, so block mode reached ``WITH_EXCEPT_START`` with nothing but copies
    # of the exception and the cleanup either called the exception or refused to swallow.
    # CPython records the same level -- its ``SETUP_WITH`` pushes the pair and the block
    # keeps them.
    frame.blocks.append(('with', target, len(stack)))

def _vm_setup_async_with(frame, target):
    """``SETUP_ASYNC_WITH`` (3.9): record the cleanup block and nothing else.

    ``BEFORE_ASYNC_WITH`` has already pushed ``__aexit__`` and the awaitable from
    ``__aenter__()``, and the compiled ``YIELD_FROM`` before this instruction has awaited
    it, so both values a cleanup needs are already on the stack.  This instruction only
    says where the handler is and how deep the stack was.  Running it through
    ``_vm_setup_with`` -- which *does* take a manager -- consumed the awaited result as if
    it were one and the cleanup then called ``__exit__`` on whatever the body produced:
    ``AttributeError: 'str' object has no attribute '__exit__'``.  The normal exit path
    calls ``__aexit__(None, None, None)`` itself and the error path goes through
    ``WITH_EXCEPT_START``, so no handler work belongs here either way.
    """

    frame.blocks.append(('async_with', int(target), len(frame.stack)))

def _vm_jump_or_pop(frame, target, jump_if_true):
    """``JUMP_IF_TRUE_OR_POP``/``JUMP_IF_FALSE_OR_POP``: up to 3.11 only.

    One arm jumps and leaves the tested value in place; the other *pops* it and falls
    through.  The pop's own result must not reach the frame's pointer, and writing the pair
    as a single conditional expression -- ``frame.pc = target if stack[-1] else
    stack.pop()`` -- did exactly that: the falling-through path assigned the popped value
    (``0``, for a falsy test) to ``pc``, so the frame jumped to slot 0 instead of
    continuing.  On a module frame that restarts the module body for ever, which is how a
    plain ``a and 1, a or 2`` hung 3.9 and 3.10 while 3.13 was fine: 3.12 removed these
    opcodes in favour of ``TO_BOOL`` plus ``POP_JUMP_IF_*``.
    """

    stack = frame.stack
    if bool(stack[-1]) == bool(jump_if_true):
        frame.pc = int(target)
        return
    stack.pop()

def _vm_with_cleanup(frame):
    stack = frame.stack
    if len(stack) < 2:
        return
    exc = stack.pop()
    exit_method = stack.pop()
    if exc is None:
        exit_method(None, None, None)
        stack.append(None)
        return
    if isinstance(exc, BaseException):
        suppress = exit_method(type(exc), exc, exc.__traceback__)
        if suppress:
            stack.append(None)
            return
    stack.append(exc)

def _vm_end_finally(frame):
    stack = frame.stack
    value = stack.pop()
    if value is None:
        return
    if isinstance(value, BaseException):
        _vm_raise(frame, value)
        return
    if isinstance(value, int):
        frame.pc = value
        return
    _vm_raise(frame, value)

def _vm_pop_finally(frame, preserve):
    stack = frame.stack
    value = stack.pop()
    if preserve:
        stack.append(value)
    if value is None:
        return
    if isinstance(value, BaseException):
        _vm_raise(frame, value)

def _vm_raise_varargs(frame, count):
    """``RAISE_VARARGS``: raise, or re-raise the exception being handled.

    ``count`` 0 is a bare ``raise``, which re-raises whatever handler this frame is
    inside.  ``sys.exc_info()`` cannot answer that here: the VM routes an exception
    through ``_vm_raise`` rather than by letting it propagate, so the interpreter's
    own "current exception" is empty by the time the instruction runs -- every bare
    ``raise`` in an ``except`` block became ``RuntimeError: No active exception``.
    The frame records the exception it is handling instead.
    """

    stack = frame.stack
    cause = stack.pop() if count == 2 else None
    exc = stack.pop() if count >= 1 else None
    if exc is None:
        error = frame.locals.get('__vm_exc_active__')
        if error is None:
            error = frame.locals.get('__vm_exc_prev__')
        if error is None:
            error = _sys.exc_info()[1]
        if error is None:
            raise RuntimeError('No active exception to reraise')
        _vm_raise(frame, error)
        return
    if isinstance(exc, type):
        exc = exc()
    if cause is not None:
        exc.__cause__ = cause() if isinstance(cause, type) else cause
    _vm_raise(frame, exc)

def _vm_push_exc_info(frame):
    """Enter an exception handler body (table mode).

    Semantics, exactly as CPython defines the instruction: the exception is on top of
    the stack; pop it, push the *previous* exception state, push the exception back.  The
    unwinder left ``[.., lasti?, exception]``, so the handler sees
    ``[.., exception?, lasti, previous, exception]`` -- and for a ``with`` statement
    that is precisely the layout ``WITH_EXCEPT_START``'s "position 4" describes.
    """

    stack = frame.stack
    error = stack.pop()
    previous = frame.locals.get('__vm_exc_prev__')
    frame.locals['__vm_exc_prev__'] = error
    stack.append(previous)
    stack.append(error)

def _vm_pop_except(frame):
    """Leave an exception handler body.

    In table mode CPython keeps the active exception on the stack for the whole
    handler body and ``POP_EXCEPT`` is what discards it -- the compiler inserts a
    ``SWAP`` beforehand when the body's own result has to stay underneath.  Popping
    anything else (or reaching for a saved state instead of the stack) shifts the
    frame's result and the handler silently returns the wrong value.

    Block mode (3.9) reaches the same instruction on a cleanup path where the
    exception has already been consumed by ``END_FINALLY``, so the top of the stack
    can be the handler's own result.  Only an exception (or the empty exception
    state) is discarded there, which keeps the result in place.
    """

    stack = frame.stack
    if _VM_EXC_MODE == 'table':
        if stack:
            stack.pop()
    else:
        # Block mode: the unwinder hands a handler several copies of the exception it is
        # entered with, and ``POP_EXCEPT`` pops exactly **one** item -- the "previous
        # exception state" the unwinder put there, which the compiled handler never consumes
        # itself.  How many of the remaining copies the prologue eats depends on the shape,
        # so what is left over is removed by the identity check below, never here.
        #
        # Popping the whole trailing run of copies instead (which is what this did) broke the
        # shape the 3.9 compiler emits for a ``return`` inside ``except X as name``:
        #
        #     ... 70 POP_BLOCK; 72 ROT_FOUR; 74 POP_EXCEPT; <cleanup>;
        #         82 ROT_FOUR; 84 POP_EXCEPT; 86 RETURN_VALUE
        #
        # The first ``POP_EXCEPT`` removed three copies, so the second ``ROT_FOUR`` had only
        # three items to rotate, rotated garbage, and ``RETURN_VALUE`` returned a leftover
        # copy of the *outer* exception instead of the handler's result -- which is why
        # ``str(inner)`` printed the outer ``ValueError``'s message (see the status doc,
        # 23.5).  One item goes, and the result underneath survives.
        error = frame.locals.get('__vm_exc_active__')
        if stack and (stack[-1] is error or stack[-1] is None
                      or isinstance(stack[-1], BaseException)):
            stack.pop()
        level = frame.handler_level
        if error is not None and level is not None and len(stack) > level:
            # Whatever the handler's prologue did not consume is a leftover copy of the
            # exception, and leaving it behind is what made a later ``for`` loop in the same
            # frame call ``next()`` on the leaked exception
            # (``'ValueError' object is not an iterator``).  Only a run that is *entirely*
            # copies goes: anything the body pushed has to stay, because for a shape that
            # returns through the handler that item is the frame's result.
            if all(item is error for item in stack[level:]):
                del stack[level:]
        frame.handler_level = None
        frame.handler_kind = None
    # The handler body is over, so the exception it was running under stops being active:
    # the interpreter clears its own exception state at the same point, and the shim has to
    # stop answering for the VM or a later ``sys.exc_info()`` would report a stale error.
    # One entry goes, not the whole stack: handlers nest, and an inner handler finishing
    # must leave the outer handler's exception in place.
    _vm_handling_pop(frame)
    frame.locals.pop('__vm_exc_prev__', None)

def _vm_reraise(frame, ops):
    """Re-raise the exception on the stack, dropping the operands above it.

    CPython's shape is ``(values[oparg], exc -- )``: the exception is on **top** and the
    ``oparg`` values below it -- the ``lasti`` offset and the saved exception state --
    are discarded.  The exception is searched for rather than assumed, because a
    fall-through into a trailing cleanup path arrives with nothing to re-raise at all:
    that is how a frame's implicit return reaches the end of a ``co_exceptiontable``, and
    returning ``None`` there is the frame's value, not a swallowed error.
    """

    stack = frame.stack
    depth = int(ops[0]) if ops else 0
    index = len(stack) - 1
    while depth > 0 and index >= 0:
        depth -= 1
        if isinstance(stack[index], BaseException):
            depth += 1
            break
        index -= 1
    if index >= 0 and isinstance(stack[index], BaseException):
        error = stack[index]
        del stack[index:]
        _vm_raise(frame, error)
        return
    if not stack or (len(stack) == 1 and stack[-1] is None):
        # A *fall-through* into a trailing cleanup path carries nothing to re-raise:
        # this is how a frame's implicit return reaches the end of a co_exceptiontable,
        # and a generator's implicit return does exactly that.  Returning ``None`` there
        # is the frame's value, not a swallowed error.
        #
        # Only the empty or single-slot case qualifies.  A deeper stack means a real
        # exception is being propagated with its handler frame on top, so replacing it
        # would silently swallow the error.
        stack[:] = []
        frame.returned = None
        return
    raise _vm_VMError(
        're-raise found no exception (stack tail {!r})'.format(
            [type(item).__name__ for item in stack[-3:]]))

def _vm_cleanup_throw(frame):
    stack = frame.stack
    value = stack.pop()
    if isinstance(value, StopIteration):
        stack.append(value.value)
        return
    _vm_raise(frame, value)

def _vm_with_except_start(frame):
    """``WITH_EXCEPT_START``: call ``__exit__`` with the exception being handled.

    The instruction means "call the function in position 4".  After
    ``PUSH_EXC_INFO`` the stack is ``[.., __exit__, lasti, previous, exception]``, so the
    exception is on top and the callable three slots below it.  The result of
    ``__exit__(type, value, traceback)`` is pushed above them: a truthy result sends the
    cleanup down its "swallow" path, a falsy one lets ``RERAISE`` put the exception back.

    Doing nothing here -- which an earlier version did -- meant ``__exit__`` never ran on
    the error path at all: a context manager could not see the exception, could not
    suppress it legitimately, and a test that only checked for "no crash" would still
    have passed because the leftover stack happened to take the swallow branch.
    """

    stack = frame.stack
    if not stack or not isinstance(stack[-1], BaseException):
        stack.append(False)
        return
    error = stack[-1]
    # "The function in position 4" is the table protocol's layout:
    # ``[.., __exit__, lasti, previous, exception]``.  Block mode (3.9/3.10) enters the
    # same handler with the exception repeated instead of that pair, so the callable sits
    # further down -- and reading position 4 there found the *exception*, which the
    # cleanup then called: ``TypeError: 'ValueError' object is not callable``.  The
    # nearest callable at either depth is the right one, and checking for callability is
    # what tells the two layouts apart without guessing a version.
    candidates = []
    for offset in (4, 5, 6, 7):
        index = len(stack) - offset
        if index >= 0 and callable(stack[index]):
            candidates.append(stack[index])
    # A nested ``with`` inside an ``async with`` leaves *two* callables in that window: the
    # outer manager's ``__aexit__`` (still on the stack below) and this handler's own
    # ``__exit__``.  Taking the nearest one called the wrong protocol -- the ``async with``'s
    # ``__aexit__`` was invoked again, returned an un-awaited coroutine, and its truthiness
    # sent the cleanup down the "swallow" path, so the exception never reached the enclosing
    # ``except`` (see the status doc).  The handler's block kind is known (``_vm_raise``
    # records it), and the compiler picked that kind by looking the very same name up, so
    # the protocol name is what decides between the candidates; anything that does not
    # answer to either name still gets the nearest callable, as before.
    exit_fn = None
    wanted = {'with': '__exit__', 'async_with': '__aexit__'}.get(frame.handler_kind)
    if wanted is not None:
        for candidate in candidates:
            if getattr(candidate, '__name__', None) == wanted:
                exit_fn = candidate
                break
    if exit_fn is None and candidates:
        exit_fn = candidates[0]
    if exit_fn is None:
        stack.append(False)
        return
    stack.append(_vm_call(frame, exit_fn,
                          [type(error), error, error.__traceback__], {}))

def _vm_intrinsic(frame, slot, arity):
    """The ``CALL_INTRINSIC_1``/``CALL_INTRINSIC_2`` operations the VM implements.

    The operand is this module's *stable* slot (see ``INTRINSIC_1_NAMES``), not
    CPython's own numbering: 3.12 and 3.13 disagree on the tail of their tables, and
    the encoder translates a name into a slot so the payload means one thing on both.
    It also refuses a name that has no implementation, because the alternative --
    leaving the value on the stack untouched -- is how ``+x`` silently evaluated to
    ``bool(x)`` and then to ``False`` for every truthy operand.
    """

    stack = frame.stack
    if int(arity) == 1:
        name = INTRINSIC_1_NAMES[int(slot)]
        if name == 'INTRINSIC_UNARY_POSITIVE':
            stack.append(+stack.pop())
            return
        if name == 'INTRINSIC_ASYNC_GEN_WRAP':
            # An async generator's yielded value is handed to whoever awaits
            # ``__anext__`` rather than to the frame's caller, so the driver has to be
            # able to tell it apart from an ordinary yield.
            stack.append(_vm_AsyncWrap(stack.pop()))
            return
        if name == 'INTRINSIC_LIST_TO_TUPLE':
            # ``(*a,)`` and a starred return build a list and convert it here.
            stack.append(tuple(stack.pop()))
            return
        if name == 'INTRINSIC_STOPITERATION_ERROR':
            _vm_stopiteration_error(frame)
            return
        raise _vm_VMError('unimplemented intrinsic {}'.format(name))
    name = INTRINSIC_2_NAMES[int(slot)]
    if name == 'INTRINSIC_PREP_RERAISE_STAR':
        # The list is on top and the remainder under it: the compiler builds the list
        # before the first ``CHECK_EG_MATCH`` and leaves it above the group it split.
        excs = stack.pop()
        rest = stack.pop()
        stack.append(_vm_prep_reraise_star(excs, rest))
        return
    raise _vm_VMError('unimplemented intrinsic {}'.format(name))

def _vm_prep_reraise_star(excs, rest):
    """``INTRINSIC_PREP_RERAISE_STAR``: what is left to raise after ``except*`` ran.

    The compiler fills a list, one entry per clause, and hands it over together with the
    original exception.  Measured, not guessed -- every shape was run natively and the
    inputs recorded, which is what showed the rule:

    * an entry is the exception a clause's body raised, the part of the group that
      clause did not match, or ``None`` for a clause that matched and completed
      normally;
    * dropping the ``None`` entries decides everything: nothing left -> nothing is
      re-raised, exactly one -> that exception *as-is* (a ``KeyError`` stays a
      ``KeyError``, a group keeps its message and nesting), several -> a group with an
      empty message holding them in order.

    The second operand is the original exception and is deliberately unused: the same
    measurements showed it never appears in the result.  It stays in the signature
    because the instruction pops it.
    """

    keep = [item for item in (excs or ()) if item is not None]
    if not keep:
        return None
    if len(keep) == 1:
        return keep[0]
    group = _b.ExceptionGroup
    for item in keep:
        if isinstance(item, BaseException) and not isinstance(item, Exception):
            group = _b.BaseExceptionGroup
            break
    return group('', keep)

def _vm_stopiteration_error(frame):
    """``INTRINSIC_STOPITERATION_ERROR``: a generator's escaping ``StopIteration``.

    Every generator and coroutine compiles an exception-table entry over its whole
    body that lands here and then falls into ``RERAISE``.  A ``StopIteration`` that
    reaches the epilogue is reported as ``RuntimeError`` -- chained to the original,
    which stays both its ``__cause__`` and its ``__context__`` -- while every other
    exception passes through unchanged.  The unwinder left the exception on the stack
    (twice, plus ``lasti`` when the table entry asks for it), so the copies are
    replaced in place rather than popped: the stack effect of the instruction is zero.
    """

    stack = frame.stack
    if not stack:
        return
    original = stack[-1]
    if not isinstance(original, StopIteration):
        return
    replacement = RuntimeError('generator raised StopIteration')
    replacement.__context__ = original
    replacement.__cause__ = original
    replacement.__suppress_context__ = True
    index = len(stack)
    while index and stack[index - 1] is original:
        index -= 1
    for position in range(index, len(stack)):
        stack[position] = replacement

def _vm_super_attr(frame, index, ops):
    """``LOAD_SUPER_ATTR``: a ``super()`` attribute, with the receiver pre-bound.

    Stack: ``super, class, self``.  The operand's low bit is the call flag, exactly
    as on ``LOAD_ATTR``: with it the instruction also leaves the marker that tells
    the following ``CALL`` the callee's owner is already bound, which is the shape
    ``_vm_load_attr`` produces.  Reading the operand as a plain name index raised
    ``IndexError`` for every ``super().method()``, because the packed form is larger
    than the name pool.
    """

    stack = frame.stack
    name = frame.code['names'][int(index)]
    flagged = bool(len(ops) > 1 and int(ops[1]) & 1)
    receiver = stack.pop()
    owner = stack.pop()
    stack.pop()
    stack.append(_b.getattr(_b.super(owner, receiver), name))
    if flagged:
        stack.append(None)
'''
    )
