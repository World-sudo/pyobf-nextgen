"""Assemble the self-contained runtime source for a VM build.

The emitted file has no dependency on this package: it carries its own frame
engine, dispatch chain, helper functions, and the (optionally encrypted) payload.
Keeping it self-contained is what makes the same payload consumable later by a
native interpreter.
"""

from __future__ import annotations

import hashlib
import json
import random
import zlib
from typing import Any, Dict, List, Optional, Sequence

from . import handlers as handler_module
from . import isa
from . import mangle as mangle_module
from . import opcodes as op
from . import strength
from .runtime_abi import RUNTIME_ABI_VERSION

HEADER = '# pyobfuscator full-bytecode VM'

_IMPORTS = r'''
import builtins as _b
import collections.abc as _abc
import hashlib as _hashlib
import inspect as _inspect
import json as _json
import sys as _sys
import threading as _threading
import types as _types
import weakref as _wref
import zlib as _zlib

_Function = _types.FunctionType
_CellType = _types.CellType
'''

_CORE = r'''

_VM_ABI = __ABI__
_VM_VERSION = __VERSION__
_VM_EXC_MODE = __EXC_MODE__
_VM_SELECTOR = __SELECTOR__
_VM_SHARD_OF = __SHARD_OF__
_VM_SHARDS = __SHARDS__
_VM_ENTRY = __ENTRY__
_VM_PAYLOAD_PARTS = __PARTS__
_VM_PAYLOAD_ORDER = __ORDER__
_VM_KEY = __KEY__
_VM_CHUNKS = __CHUNKS__
_VM_PAYLOAD_TAG = __TAG__
_VM_SEAL = __SEAL__
_VM_ANTI_TRACE = __ANTI_TRACE__
# 载荷布局：True = ABI 17 的 [json 长度(8)][json][引擎源码]；False = 引擎内联在外壳里、
# 载荷只有 JSON（回退布局，调试/兼容用）。装载期按它分流，回退分支也因此在门禁里被跑到。
_VM_ENGINE_IN_PAYLOAD = __ENGINE_IN_PAYLOAD__
# 拒绝运行时的消息文本。**只在 refuse 档非空**：decoy/off 档构建里这个字面量根本不存在，
# 免得"产物里躺着一句 self-incriminating 的字符串"——门禁会为这条报红。
_VM_REFUSAL = __REFUSAL__
# 运行期档位：0 = 没检测到分析工具；1 = 检测到了、已切到等价路径（见 `_vm_guard` / `_vm_load`）。
_VM_PROFILE = 0
# S3：运行期重掷分片函数名用的字母表（base32，够 6 位随机后缀）。
_REROLL_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567'
# 脚本绑定：非空时，这个环境变量必须在场，它的值参与载荷密钥（不在场或不对 => 载荷解不开，
# 直接失败关闭）。空字符串表示这次构建没有绑定，运行时跳过这一步。
_VM_TICKET_ENV = __TICKET_ENV__
# Selector tables are cached on the frame records themselves (``code['_selector']``), so no
# module-level table is needed here any more.

_MISSING = _b.object()
_VM_CODE_LIST = []
_VM_DATA = None
_VM_BODY_COUNTER = 0

# The two hidden keyword slots a generated trampoline carries, spelled per build.  The
# code that *writes* a trampoline reads them from here, so a name baked into generated
# source and the name the runtime supplies as its default cannot drift apart -- and a
# reader of the artifact does not get the spelling handed to them either.  ``vm_kwargs``
# stays literal because it is only ever a local.
_vm_rt_kw = ('vm_kwargs', __RT_ENTER__, __RT_FN__)

class _vm_VMError(RuntimeError):
    """Raised for VM-internal faults; never routed through handler tables."""

def _vm_dispatch_entry(owner, args, kwargs):
    """VM entry point bound into every virtualized callable."""

    return _vm_invoke(owner, args, kwargs)
'''

# ---------------------------------------------------------------------------
# Builder-side helpers.
#
# A virtualized function must be an ordinary Python function, so its signature is
# rebuilt here from the frame record it will execute.  ``_CORE_TAIL`` restates
# these definitions inside the emitted runtime.
#
# This copy keeps the literal slot spellings: it runs in the *builder*, whose own
# names are never renamed, and nothing here is emitted.  The emitted copy reads its
# spellings from ``_vm_rt_kw`` so they can be drawn per build.
# ---------------------------------------------------------------------------

_vm_rt_kw = ('vm_kwargs', '_vm_enter', '_vm_fn')

# Used when a frame declares no parameters, so only forwarding is needed.
_VM_BARE_TRAMPOLINE_CODE = compile(
    'def _vm_owner(*vm_args, **vm_kwargs):\n'
    '    return {}({}, vm_args, vm_kwargs)\n'.format(_vm_rt_kw[1], _vm_rt_kw[2]),
    '<vm-trampoline>', 'exec').co_consts[0]

def _vm_trampoline_shape(code):
    """``(signature, positional, forward, runtime_keywords)`` for one frame record.

    A virtualized function has to look like an ordinary Python function, and
    "ordinary" is decided by ``co_argcount``: CPython validates arguments against
    it before the body ever runs (``type.__call__`` filling a class's ``__init__``
    slot), and ``function.__get__`` hands ``self`` in positionally.

    The source's declared parameter names are deliberately *not* reused.  They can
    be names Python rejects in a parameter list -- the implicit ``.0`` of a
    comprehension is the obvious one -- or collide with the runtime's own
    parameters.  Each becomes a positional placeholder instead, and ``forward``
    rebuilds the call's argument tuple from those placeholders in order, so the
    frame still receives exactly the arguments its own code object names.

    The three runtime slots (``vm_kwargs``, ``_vm_enter``, ``_vm_fn``) are *not* given
    literal defaults here.  Writing ``vm_kwargs=()`` into a keyword-only parameter list
    is a syntax error, and giving ``_vm_enter``/``_vm_fn`` defaults would place them in
    front of a ``**kwargs`` parameter.  They are declared bare and supplied through
    ``__kwdefaults__`` by ``_vm_make_callable``, which is also what carries the
    callable itself; the returned tuple is those names in declaration order.
    """

    positional = int(code['posonly']) + int(code['argcount'])
    keyword = int(code['kwonly'])
    flags = int(code.get('flags', 0))
    if not positional and not keyword and not (flags & 0x04):
        return None, positional, None, None, ()
    runtime_keywords = _vm_rt_kw
    reserved = set(runtime_keywords) | {'vm_varargs', 'vm_varkwargs'}
    names = list(code.get('varnames') or ())

    def placeholder(index, fallback):
        """The trampoline's name for one source parameter.

        The source's *real* spelling is reused whenever Python accepts it and it does
        not collide with the runtime's own slots, because the trampoline is what CPython
        calls when a virtualized function is reached from the other side --
        ``type.__call__`` on ``__init__``, a descriptor, ``sorted(key=...)`` -- and
        those callers pass arguments *by name*.  A placeholder name made every such
        keyword call fail with "got an unexpected keyword argument", so a class whose
        ``__init__`` had a default could not be constructed with it::

            class Ctx:
                def __init__(self, name, swallow=False): ...

            Ctx('c', swallow=True)      # TypeError before this change

        Names Python rejects in a parameter list (a comprehension's implicit ``.0``) and
        the runtime's own slots keep the old placeholder spelling.
        """

        if 0 <= index < len(names):
            name = names[index]
            if name.isidentifier() and name not in reserved and not name.startswith('vm_'):
                return name
        return fallback

    positional_names = [placeholder(index, 'vm_p{}'.format(index))
                        for index in range(positional)]
    parameters = list(positional_names)
    if flags & 0x04:
        # ``*args`` provides the keyword-only separator on this pass.
        parameters.append('*vm_varargs')
    else:
        parameters.append('*')
    keyword_names = [placeholder(positional + index, 'vm_k{}'.format(index))
                     for index in range(keyword)]
    parameters.extend(keyword_names)
    parameters.extend(runtime_keywords)
    if flags & 0x08:
        # ``**kwargs`` must be last, and it swallows any keyword the trampoline does not
        # name -- including the runtime's own, which is why they are declared before it.
        parameters.append('**vm_varkwargs')
    # Two forwarding expressions, because positional and keyword arguments travel in
    # different containers: ``vm_args`` is a tuple expression and ``vm_kwargs`` a dict.
    # The variadics are *unpacked* -- forwarding ``vm_varargs``/``vm_varkwargs`` as plain
    # values would pass the keyword-only separator itself as the first positional
    # argument, which is what made ``def f(a, *, b)`` and ``def f(a, **kw)`` see ``None``.
    forward = ['{0},'.format(name) for name in positional_names]
    if flags & 0x04:
        forward.append('*vm_varargs,')
    keywords = ["'{0}': {0},".format(name) for name in keyword_names]
    if flags & 0x08:
        # A trailing comma is required: ``(**d)`` is a syntax error, ``(**d,)`` is not.
        keywords.append('**vm_varkwargs,')
    return ', '.join(parameters), positional, forward, keywords, runtime_keywords

def _vm_trampoline_defaults(code, positional):
    """``__defaults__`` for a trampoline of ``code``'s shape.

    Only the source's *real* defaults are published.  Padding the tuple with ``None``
    would make every earlier parameter look optional, and CPython enforces that before
    the trampoline body runs -- a call with the right number of positional arguments
    would then be rejected as "too many positional arguments".  The frame binds its
    arguments from the frame record anyway, so these values are never read.
    """

    return tuple(code.get('__vm_defaults__') or ())

def _vm_make_callable(index, namespace, code=None, closure=None):
    """Build the callable for ``index``.

    The generated body calls ``_vm_enter(_vm_fn, ...)``, so it needs two bindings
    that cannot be written into the source: the runtime entry and the callable
    itself.  They are added as extra keywords to ``__kwdefaults__``.  Python stores
    that dict as-is and uses ``co_kwonlyargcount`` to decide how many entries are
    real parameters, so entries beyond that count are simply carried as hidden
    state -- and because they live in the dict rather than as globals, the callable
    keeps working no matter which namespace the artifact was executed into.
    """

    if code is None:
        fn = _Function(_VM_BARE_TRAMPOLINE_CODE, namespace, 'vm', None, None)
    else:
        parameters, positional, forward, keywords, runtime = _vm_trampoline_shape(code)
        if parameters is None:
            fn = _Function(_VM_BARE_TRAMPOLINE_CODE, namespace, 'vm', None, None)
        else:
            source = 'def _vm_owner({}):\n'.format(parameters)
            source += '    vm_args = ({})\n'.format(' '.join(forward))
            # ``keywords`` already spells the caller's keyword arguments: the named
            # keyword-only parameters, plus ``**vm_varkwargs`` when the source declares
            # ``**kwargs``.  The hidden ``vm_kwargs`` slot must not gate that, because a
            # plain Python call -- ``type.__call__`` reaching ``__init__``, a descriptor,
            # ``sorted(key=...)`` -- leaves the slot at its default and would then throw
            # away every keyword the caller passed.
            source += '    vm_kwargs = {{{}}}\n'.format(' '.join(keywords))
            source += '    return {}({}, vm_args, vm_kwargs)\n'.format(_vm_rt_kw[1], _vm_rt_kw[2])
            module_code = compile(source, '<vm-trampoline>', 'exec')
            body = next(
                const for const in module_code.co_consts if hasattr(const, 'co_code'))
            fn = _Function(
                body, namespace, 'vm',
                _vm_trampoline_defaults(code, positional), None)
    if closure:
        # Carried as hidden state: the trampoline code object declares no free
        # variables, so a real closure tuple would be rejected outright.  The cells
        # a nested frame actually reads are handed to it by ``_vm_invoke``.
        _vm_state(fn)[_STATE_CELLS] = tuple(closure)
    # Every trampoline declares the three runtime slots as keyword-only
    # parameters, so all three defaults must be present and in declaration order.
    # Assigning ``__kwdefaults__`` wholesale replaces the code object's own
    # keyword defaults, so the dict is rebuilt rather than extended.
    fn.__kwdefaults__ = {
        'vm_kwargs': (),
        _vm_rt_kw[1]: _vm_dispatch_entry,
        _vm_rt_kw[2]: fn,
    }
    return fn

# ---------------------------------------------------------------------------
# The same helpers, restated for the emitted runtime.
# ---------------------------------------------------------------------------

_CORE_TAIL = r'''

# Instruction index -> callable.  Looking a function up by index keeps every
# virtualized callable's identity stable while sharing one body.
_vm_registry = {}

# Used when a frame declares no parameters, so only forwarding is needed.
_VM_BARE_TRAMPOLINE_CODE = compile(
    'def _vm_owner(*vm_args, **vm_kwargs):\n'
    '    return {}({}, vm_args, vm_kwargs)\n'.format(_vm_rt_kw[1], _vm_rt_kw[2]),
    '<vm-trampoline>', 'exec').co_consts[0]

def _vm_trampoline_shape(code):
    """``(signature, positional, forward, runtime_keywords)`` for one frame record.

    A virtualized function has to look like an ordinary Python function, and
    "ordinary" is decided by ``co_argcount``: CPython validates arguments against
    it before the body ever runs (``type.__call__`` filling a class's ``__init__``
    slot), and ``function.__get__`` hands ``self`` in positionally.

    The source's declared parameter names are deliberately *not* reused.  They can
    be names Python rejects in a parameter list -- the implicit ``.0`` of a
    comprehension is the obvious one -- or collide with the runtime's own
    parameters.  Each becomes a positional placeholder instead, and ``forward``
    rebuilds the call's argument tuple from those placeholders in order, so the
    frame still receives exactly the arguments its own code object names.

    The three runtime slots (``vm_kwargs``, ``_vm_enter``, ``_vm_fn``) are *not* given
    literal defaults here.  Writing ``vm_kwargs=()`` into a keyword-only parameter list
    is a syntax error, and giving ``_vm_enter``/``_vm_fn`` defaults would place them in
    front of a ``**kwargs`` parameter.  They are declared bare and supplied through
    ``__kwdefaults__`` by ``_vm_make_callable``, which is also what carries the
    callable itself; the returned tuple is those names in declaration order.
    """

    positional = int(code['posonly']) + int(code['argcount'])
    keyword = int(code['kwonly'])
    flags = int(code.get('flags', 0))
    if not positional and not keyword and not (flags & 0x04):
        return None, positional, None, None, ()
    runtime_keywords = _vm_rt_kw
    reserved = set(runtime_keywords) | {'vm_varargs', 'vm_varkwargs'}
    names = list(code.get('varnames') or ())

    def placeholder(index, fallback):
        """The trampoline's name for one source parameter.

        The source's *real* spelling is reused whenever Python accepts it and it does
        not collide with the runtime's own slots, because the trampoline is what CPython
        calls when a virtualized function is reached from the other side --
        ``type.__call__`` on ``__init__``, a descriptor, ``sorted(key=...)`` -- and
        those callers pass arguments *by name*.  A placeholder name made every such
        keyword call fail with "got an unexpected keyword argument", so a class whose
        ``__init__`` had a default could not be constructed with it::

            class Ctx:
                def __init__(self, name, swallow=False): ...

            Ctx('c', swallow=True)      # TypeError before this change

        Names Python rejects in a parameter list (a comprehension's implicit ``.0``) and
        the runtime's own slots keep the old placeholder spelling.
        """

        if 0 <= index < len(names):
            name = names[index]
            if name.isidentifier() and name not in reserved and not name.startswith('vm_'):
                return name
        return fallback

    positional_names = [placeholder(index, 'vm_p{}'.format(index))
                        for index in range(positional)]
    parameters = list(positional_names)
    if flags & 0x04:
        # ``*args`` provides the keyword-only separator on this pass.
        parameters.append('*vm_varargs')
    else:
        parameters.append('*')
    keyword_names = [placeholder(positional + index, 'vm_k{}'.format(index))
                     for index in range(keyword)]
    parameters.extend(keyword_names)
    parameters.extend(runtime_keywords)
    if flags & 0x08:
        # ``**kwargs`` must be last, and it swallows any keyword the trampoline does not
        # name -- including the runtime's own, which is why they are declared before it.
        parameters.append('**vm_varkwargs')
    # Two forwarding expressions, because positional and keyword arguments travel in
    # different containers: ``vm_args`` is a tuple expression and ``vm_kwargs`` a dict.
    # The variadics are *unpacked* -- forwarding ``vm_varargs``/``vm_varkwargs`` as plain
    # values would pass the keyword-only separator itself as the first positional
    # argument, which is what made ``def f(a, *, b)`` and ``def f(a, **kw)`` see ``None``.
    forward = ['{0},'.format(name) for name in positional_names]
    if flags & 0x04:
        forward.append('*vm_varargs,')
    keywords = ["'{0}': {0},".format(name) for name in keyword_names]
    if flags & 0x08:
        # A trailing comma is required: ``(**d)`` is a syntax error, ``(**d,)`` is not.
        keywords.append('**vm_varkwargs,')
    return ', '.join(parameters), positional, forward, keywords, runtime_keywords

def _vm_trampoline_defaults(code, positional):
    """``__defaults__`` for a trampoline of ``code``'s shape.

    Only the source's *real* defaults are published.  Padding the tuple with ``None``
    would make every earlier parameter look optional, and CPython enforces that before
    the trampoline body runs -- a call with the right number of positional arguments
    would then be rejected as "too many positional arguments".  The frame binds its
    arguments from the frame record anyway, so these values are never read.
    """

    return tuple(code.get('__vm_defaults__') or ())

def _vm_callable_for(body, namespace, code, closure):
    """Unused placeholder kept out of the emitted runtime."""

def _vm_make_callable(index, namespace, code=None, closure=None):
    """Build the callable for ``index``.

    The generated body calls ``_vm_enter(_vm_fn, ...)``, so it needs two bindings
    that cannot be written into the source: the runtime entry and the callable
    itself.  They are added as extra keywords to ``__kwdefaults__``.  Python stores
    that dict as-is and uses ``co_kwonlyargcount`` to decide how many entries are
    real parameters, so entries beyond that count are simply carried as hidden
    state -- and because they live in the dict rather than as globals, the callable
    keeps working no matter which namespace the artifact was executed into.
    """

    if code is None:
        fn = _Function(_VM_BARE_TRAMPOLINE_CODE, namespace, 'vm', None, None)
    else:
        parameters, positional, forward, keywords, runtime = _vm_trampoline_shape(code)
        if parameters is None:
            fn = _Function(_VM_BARE_TRAMPOLINE_CODE, namespace, 'vm', None, None)
        else:
            source = 'def _vm_owner({}):\n'.format(parameters)
            source += '    vm_args = ({})\n'.format(' '.join(forward))
            # ``keywords`` already spells the caller's keyword arguments: the named
            # keyword-only parameters, plus ``**vm_varkwargs`` when the source declares
            # ``**kwargs``.  The hidden ``vm_kwargs`` slot must not gate that, because a
            # plain Python call -- ``type.__call__`` reaching ``__init__``, a descriptor,
            # ``sorted(key=...)`` -- leaves the slot at its default and would then throw
            # away every keyword the caller passed.
            source += '    vm_kwargs = {{{}}}\n'.format(' '.join(keywords))
            source += '    return {}({}, vm_args, vm_kwargs)\n'.format(_vm_rt_kw[1], _vm_rt_kw[2])
            module_code = compile(source, '<vm-trampoline>', 'exec')
            body = next(
                const for const in module_code.co_consts if hasattr(const, 'co_code'))
            fn = _Function(
                body, namespace, 'vm',
                _vm_trampoline_defaults(code, positional), None)
    if closure:
        # Carried as hidden state: the trampoline code object declares no free
        # variables, so a real closure tuple would be rejected outright.  The cells
        # a nested frame actually reads are handed to it by ``_vm_invoke``.
        _vm_state(fn)[_STATE_CELLS] = tuple(closure)
    # Every trampoline declares the three runtime slots as keyword-only
    # parameters, so all three defaults must be present and in declaration order.
    # Assigning ``__kwdefaults__`` wholesale replaces the code object's own
    # keyword defaults, so the dict is rebuilt rather than extended.
    fn.__kwdefaults__ = {
        'vm_kwargs': (),
        _vm_rt_kw[1]: _vm_dispatch_entry,
        _vm_rt_kw[2]: fn,
    }
    return fn
'''

_CORE_BODY = r'''
_VM_CALLS = 0

def _vm_integrity():
    """Fail closed when the **selector** table is not the one that was emitted.

    Patching the selector is the cheapest way to hijack a VM: it changes which handler an
    instruction id reaches, without touching a single handler body.  The table is a
    permutation of the id space, which survives the seal and costs nothing to check.

    ABI 17：分片表（`_VM_SHARDS`）的检查搬到 `_vm_integrity_engine()`——分片函数现在和引擎
    源码一起待在载荷里，装载早期它们还不存在，这里查不了。
    """

    size = len(_VM_SELECTOR)
    if sorted(_VM_SELECTOR) != list(range(size)):
        raise RuntimeError('dispatch table integrity check failed')

def _vm_reroll(text):
    """S3：按**运行期事实**把引擎里的分片函数名重掷一遍（纯改名，语义不变）。

    为什么能做：S1b 之后分片函数名只出现在引擎源码里（外壳 0 处引用），所以"改名"是
    自包含的、可证明不改语义的等价变换。密钥取自运行期事实——`hash()` 对 str 每进程随机、
    `id()` 与对象分配有关——于是：

    * 静态读到的名字**不是**运行期用的名字；
    * 一次运行里 dump 出来的符号，对下一次运行没有用处（跨运行/跨样本不可复用）；
    * 代价只有 32 次 `str.replace`（实测 1–3 ms）。

    **诚实边界**：它不改变结构，也不改变"哪个分片服务哪个槽位"。真正"选错密钥 ⇒ 结果错"
    对自包含产物不可能（产物必须每次给出同样的结果）；这一档拿到的是"每次运行的代码身份不同"。
    要更大的收益得上"每分片两份等价实现 + 运行期选一份"（体积翻倍）或 P3 的 C 解释器。
    """

    seed = (hash('zako-engine') ^ id(text) ^ len(text)) & 0xFFFFFFFF
    token = ''.join(_REROLL_ALPHABET[(seed >> (5 * shift)) & 31] for shift in range(6))
    out = text
    for index in range(len(_VM_SHARDS)):
        out = out.replace('_vm_shard_{}'.format(index), '_{}_{}'.format(token, index))
    return out

def _vm_integrity_engine():
    """Fail closed when the assembled engine did not produce a usable dispatch surface.

    与 `_vm_integrity()` 分开：这两个检查的**时机**不同——选择子在解封时就能验，
    分片表要等引擎源码从载荷里装配出来（ABI 17）之后才存在。

    P2：融合体现在由分片分支**直接调用**（省掉 `_vm_superop` 那一层调用），所以"表项可用"
    这条检查从每步挪到这里——每步 17k 次的检查变成每次装载一次，语义不变：篡改融合体表
    仍然在装载期失败关闭，而不是等到某条指令踩上去才炸。
    """

    limit = len(_VM_SHARDS)
    if not limit or any(_vm_shard is None for _vm_shard in _VM_SHARDS):
        raise RuntimeError('dispatch table integrity check failed')
    for value in _VM_SHARD_OF:
        if not 0 <= int(value) < limit:
            raise RuntimeError('dispatch table integrity check failed')
    for _vm_body in _VM_SUPEROP_BODIES:
        if not callable(_vm_body):
            raise RuntimeError('dispatch table integrity check failed')
    # 算子表同理：P2 之后 `BINARY_OP` 的分支直接索引 `_VM_BINARY_IMPL` 并调用表项，
    # "越界/空表项"这条检查从每步（21k 次/轮）挪到这里一次。
    if not _VM_BINARY_IMPL:
        raise RuntimeError('dispatch table integrity check failed')
    for _vm_operator in _VM_BINARY_IMPL:
        if not callable(_vm_operator):
            raise RuntimeError('dispatch table integrity check failed')

def _vm_guard():
    """Detect analysis tooling and switch profile instead of announcing itself.

    ``_VM_ANTI_TRACE`` 是档位而不是布尔：

    * ``'refuse'``：旧行为 —— 检测到 tracer/profiler/monitoring 直接拒绝运行；
    * ``'decoy'``（默认）：静默换档 —— 记下 ``_VM_PROFILE`` 后继续跑，**结果不变**；
    * ``'off'``：完全不检测（给确实需要在 tracer 下运行的场景）。

    为什么默认不再是 ``refuse``：`raise RuntimeError('refusing to run under an active tracer')`
    等于一次性把"有线、线在哪、什么条件触发"交给分析者，而且正常用户只要挂着调试器/覆盖率工具
    就完全跑不起来。decoy 档不抛异常、不留自白式信息，并让带 tracer 的运行走另一条等价路径
    （见 ``_VM_PROFILE`` 的使用点），于是"上一次轨迹"不能直接复用。

    代价要讲清楚：decoy 档**不阻止** tracer 观察指令流（那需要 S3 的运行期键控分派或 C 解释器）。
    要旧语义就显式选 ``'refuse'``。
    """

    global _VM_PROFILE
    mode = _VM_ANTI_TRACE
    if mode == 'off' or not mode:
        _VM_PROFILE = 0
        return 0
    traced = False
    if _sys.gettrace() is not None or _sys.getprofile() is not None:
        traced = True
    else:
        monitoring = getattr(_sys, 'monitoring', None)
        if monitoring is not None:
            for tool in range(6):
                try:
                    if monitoring.get_tool(tool) is not None:
                        traced = True
                        break
                except ValueError:
                    continue
    if not traced:
        _VM_PROFILE = 0
        return 0
    if mode == 'refuse':
        raise RuntimeError(_VM_REFUSAL or 'analysis guard')
    _VM_PROFILE = 1
    return 1

def _vm_unseal():
    """Materialise the dispatch tables that were stored sealed.

    The selector and shard tables are written into the artifact XORed with a per-build
    mask, so a static reader sees neither the id space nor the shard assignment until
    the loader has run -- and an analyst who patches one table has to patch the mask
    too.  Idempotent: the mask is cleared once applied, and the tables are checked
    against their invariants immediately afterwards.
    """

    global _VM_SELECTOR, _VM_SHARD_OF, _VM_SEAL
    if not _VM_SEAL:
        return
    _VM_SELECTOR = [value ^ _VM_SEAL for value in _VM_SELECTOR]
    _VM_SHARD_OF = [value ^ _VM_SEAL for value in _VM_SHARD_OF]
    _VM_SEAL = 0
    _vm_integrity()

def _vm_selector(code):
    """The selector table for one frame, built from its own id permutation.

    Each frame numbers its instructions with its own keyed permutation of the shared id
    space, so the same operation carries a different stored id in every frame and a signature
    lifted from one does not name an instruction in the next.  The stored id *is* the index
    into this table, which is why the lookup in the dispatch loop stays a plain list index and
    the per-build map costs nothing at run time.  Built once per frame and cached on the
    record, since a frame's program is decoded once too.
    """

    table = code.get('_selector')
    if table is not None:
        return table
    size = len(_VM_SELECTOR)
    permutation = code.get('perm')
    if not isinstance(permutation, list) or len(permutation) != size:
        # No permutation (an older payload, or a frame the builder could not map): fall back
        # to the plain ordering rather than failing the load.
        table = list(_VM_SELECTOR)
    else:
        table = [None] * size
        for plain, stored in enumerate(permutation):
            if 0 <= int(stored) < size:
                table[int(stored)] = _VM_SELECTOR[plain]
        for index, entry in enumerate(table):
            if entry is None:
                table[index] = _VM_SELECTOR[index]
    if _VM_PROFILE:
        # 检测到 tracer/profiler：**不缓存**，每次重建。结果完全一样（同一张表），
        # 但轨迹与未跟踪时不同、而且"跟踪一遍看结构"要付重复构建的代价。
        return table
    code['_selector'] = table
    return table

def _vm_program(code):
    """The frame's program with its operands decoded.

    Operands are stored XORed with a mask that depends on their *position* in the frame, so the
    payload holds no literal constant slots, name indices, jump targets or call geometries --
    and one recovered operand says nothing about the next.  Decoding happens once per frame and
    is cached on the record.

    Since ABI 16 an entry is ``[id, operands, next]``: the slot that runs after this one.  It
    carries a mask of its own, taken from the same running position, which is why it is decoded
    here in the same pass -- the loader walks a frame exactly once, and the order it walks in is
    part of the format.

    P2：解码这一趟顺带把**分派解析**也做掉，条目补成 ``[id, 操作数, next, 槽位, 处理器]``。
    这一步等价且安全，因为两张分派表（`_VM_SELECTOR` 是本帧自己的置换表，`_VM_SHARDS` /
    `_VM_SHARD_OF` 是全局表）在这一趟之后都不再变化：选择子只在装载期被 `_vm_unseal` 换过一批
    引用，分片表则由引擎自己最后一行绑定——都在任何一帧执行之前。代价是每条指令少三次索引和
    一次比较（一轮夹具 72,449 次分派，实测值见 docs/VM_STRENGTH_PERF_PLAN.md §5）。

    **诚实边界**：解析结果里有真实的函数对象，所以"把进程内存 dump 出来"的人可以直接看到
    "哪个槽位对应哪个分片函数"。但那类读者本来就能 dump 出解封后的选择子与分片表，静态读者
    （只读产物文本）则看不到这里——缓存只存在于运行期。
    """

    program = code.get('_decoded')
    if program is not None:
        return program
    mask = int(code.get('opmask') or 0)
    counter = [0]
    selector = _vm_selector(code)
    shards = _VM_SHARDS
    shard_of = _VM_SHARD_OF
    program = []
    for entry in code['program']:
        # 槽位先算：它只用到已经解码的指令 id，不碰操作数掩码的位置计数。
        target = selector[entry[0]]
        program.append([entry[0], _vm_ops(entry[1], mask, counter),
                        _vm_ops(entry[2], mask, counter), target,
                        shards[shard_of[target]]])
    _vm_tables(code)
    if _VM_PROFILE:
        # 同 `_vm_selector`：被跟踪时不缓存解码结果（结果不变，跟踪变贵、轨迹不同）。
        # 两张表照样落进记录——处理器是**直接索引**它们的（`code['_slots']`），不落就 KeyError；
        # decoy 档的"重复劳动"仍由每帧重建 program 与 selector 提供。
        return program
    code['_decoded'] = program
    return program

def _vm_tables(code):
    """P2：把两张"每记录一次"的表建好：局部槽位表与**已解析**的常量表。

    两张表只依赖 code 记录，而且 `_vm_exec` 总是先走 `_vm_program`，所以任何处理器跑起来时它们
    必然就绪——于是每条 `LOAD_FAST` 省掉一次 `len(varnames)`/闭包名计算，每条 `LOAD_CONST`
    省掉一次 helper 调用加一次 `isinstance`。**这里是唯一的建表点**：引擎里的处理器只负责索引，
    所以不存在"两份实现悄悄漂移"的可能。

    常量**提前解析**（`__const__` 形式 → 真值）还顺带把语义对齐 CPython：同一份代码对象里的
    常量本来就该是同一个对象（原来每次访问都重建一个 tuple/slice，身份每次都变）。
    可解析的都是不可变值（tuple/bytes/frozenset/complex/float/slice），所以共享对象没有别名风险。
    """

    names = list(code['freevars']) + list(code['cellvars'])
    slots = [(name, None) for name in code['varnames']]
    slots.extend((name, index) for index, name in enumerate(names))
    code['_slots'] = slots
    code['_consts'] = [
        _vm_restore_const(item) if isinstance(item, dict) and '__const__' in item else item
        for item in code['consts']]

def _vm_ops(value, mask, counter):
    """Decode one operand tree: each integer carries the mask for its own position."""

    if value.__class__ is list:
        return [_vm_ops(item, mask, counter) for item in value]
    if value.__class__ is int:
        word = _vm_operand_word(mask, counter[0])
        counter[0] += 1
        return value ^ word
    return value

def _vm_operand_word(key, index):
    """The position-dependent operand mask, inlined from ``strength.operand_word``.

    The runtime cannot import the build-time package, so the derivation is repeated here.  The
    two must agree exactly; the differential gate is what proves they do.
    """

    state = (int(key) ^ ((int(index) + 1) * 0x9E3779B97F4A7C15)) & 0xFFFFFFFFFFFFFFFF
    state = (state ^ (state >> 30)) * 0xBF58476D1CE4E5B9 & 0xFFFFFFFFFFFFFFFF
    state = (state ^ (state >> 27)) * 0x94D049BB133111EB & 0xFFFFFFFFFFFFFFFF
    state = state ^ (state >> 31)
    return state & 0xFFFFFFFF

def _vm_payload_bytes():
    """Reassemble the stored payload.

    The compressed stream is kept in several parts, shuffled into a storage order that
    only ``_VM_PAYLOAD_ORDER`` explains, plus at least one decoy part that is never
    read.  A reader therefore has to find the order table before the blob can even be
    decompressed -- and a scan for "the payload" finds several plausible candidates.
    """

    return _b.bytes().join(
        bytes.fromhex(_VM_PAYLOAD_PARTS[index]) for index in _VM_PAYLOAD_ORDER)

def _vm_meta_text(value):
    """Decode one metadata string: XORed hex, keyed by its own length.

    The payload's descriptive fields -- frame names, qualified names, file names, the entry
    name -- travel encoded, so a reader who gets past the mask does not also get the module
    back in readable form.  The loader decodes them here, once, and everything after this
    sees plain text.
    """

    raw = _b.bytes.fromhex(value)
    out = _b.bytearray()
    state = _VM_KEY & 0xFFFFFFFFFFFFFFFF
    for byte in raw:
        state = (state * __MUL__ + __ADD__) & 0xFFFFFFFFFFFFFFFF
        out.append(byte ^ ((state >> 24) & 0xFF))
    return out.decode('utf-8')

def _vm_meta_lines(values, mask):
    """Decode a frame's line table (each entry XORed with the payload's metadata mask)."""

    return [int(value) ^ int(mask) for value in values]

# The exceptions handler bodies are running under, per thread -- a *stack*, because handlers
# nest: an inner handler finishing must leave the outer handler's exception in place, which
# is what ``sys.exc_info()`` reports in nested ``except`` blocks.  ``sys.exc_info()`` reads
# the *interpreter's* state, and a virtualized handler runs outside the ``except`` clause the
# engine caught its exception in -- so without this it reported ``(None, None, None)`` inside
# a handler and ``traceback.print_exc()`` printed nothing.
_VM_HANDLING = _threading.local()

def _vm_handling_push(frame, exc):
    """Record ``exc`` as the exception this frame's handler body is running under."""

    stack = getattr(_VM_HANDLING, 'stack', None)
    if stack is None:
        stack = _VM_HANDLING.stack = []
    stack.append(exc)
    frame.handler_count = frame.handler_count + 1

def _vm_handling_pop(frame):
    """One handler in ``frame`` ended (``POP_EXCEPT``): its own exception goes.

    The count is decremented with the stack entry, not just the stack: the frame's exit pops
    whatever it still owns, and leaving the count high made a nested function's return take
    the *caller's* handler entry with it -- after which ``sys.exc_info()`` in the outer
    handler reported nothing.
    """

    if not frame.handler_count:
        return
    frame.handler_count = frame.handler_count - 1
    stack = getattr(_VM_HANDLING, 'stack', None)
    if stack:
        stack.pop()

def _vm_handling_drop(frame):
    """The frame is finished: every handler it had entered stops being active.

    A ``return`` out of a handler never reaches ``POP_EXCEPT``, so the entries a frame pushed
    are dropped together when the frame returns or when an exception leaves it -- otherwise a
    later ``sys.exc_info()`` would report an exception nobody is handling any more.
    """

    count = int(frame.handler_count)
    stack = getattr(_VM_HANDLING, 'stack', None)
    if count and stack:
        del stack[len(stack) - count:]
    frame.handler_count = 0

def _vm_exc_info():
    """``sys.exc_info``, answering with the handler's exception while one is running.

    The shim only ever *adds* an answer the interpreter would not have: with no virtualized
    handler active it delegates, so code outside the VM -- and the host program itself --
    sees exactly what it saw before.  It is installed once, and the wrapper is marked so a
    second artifact in the same process does not wrap it again.
    """

    stack = getattr(_VM_HANDLING, 'stack', None)
    if not stack:
        return _vm_exc_info_original()
    exc = stack[-1]
    return (type(exc), exc, exc.__traceback__)

def _vm_exception():
    """``sys.exception`` (3.11+), the same way."""

    stack = getattr(_VM_HANDLING, 'stack', None)
    if not stack:
        return _vm_exception_original()
    return stack[-1]

def _vm_install_exc_shims():
    global _vm_exc_info_original, _vm_exception_original
    if getattr(_sys.exc_info, '__vm_handler_shim__', False):
        return
    _vm_exc_info_original = _sys.exc_info
    _vm_exc_info.__vm_handler_shim__ = True
    _sys.exc_info = _vm_exc_info
    current = getattr(_sys, 'exception', None)
    if current is not None:
        _vm_exception_original = current
        _vm_exception.__vm_handler_shim__ = True
        _sys.exception = _vm_exception

# Keys inside an encoded constant whose values are the *encoding itself* (a tag name, a float
# repr, a bytes hex), not program text.  The loader must skip exactly the same ones the builder
# skipped, or it would decode a tag into gibberish and lose the constant.
_VM_CONST_OPAQUE_KEYS = ('__const__', 'text', 'real', 'imag', 'hex')

def _vm_meta_const(value):
    """Decode one constant: bare strings and the entries of ``items`` lists, tags untouched."""

    if isinstance(value, str):
        return _vm_meta_text(value)
    if isinstance(value, list):
        return [_vm_meta_const(item) for item in value]
    if isinstance(value, dict):
        decoded = {}
        for name, item in value.items():
            if name in _VM_CONST_OPAQUE_KEYS:
                decoded[name] = item
            else:
                decoded[name] = _vm_meta_const(item)
        return decoded
    return value

def _vm_meta_key(value):
    """Decode one payload key.  A key that is not one of ours is kept verbatim.

    The loader has to tolerate a key it cannot decode rather than fail: the payload is decoded
    before anything is validated, and raising here would turn a corrupt artifact into a
    traceback from inside the decoder instead of the ABI check that exists to report it.
    """

    try:
        return _vm_meta_text(value)
    except (ValueError, UnicodeDecodeError):
        return value

def _vm_decode_keys(value):
    """Undo :func:`strength.encode_keys`: every mapping key, once, before anything is read."""

    if isinstance(value, dict):
        decoded = {}
        for name, item in value.items():
            decoded[_vm_meta_key(name) if isinstance(name, str) else name] = \
                _vm_decode_keys(item)
        return decoded
    if isinstance(value, list):
        return [_vm_decode_keys(item) for item in value]
    return value

def _vm_chain_step(state, value):
    """承重链的一步（装载期那份；与 `builder._chain_step` 必须逐字对应）。"""

    if value.__class__ is int:
        word = value & 0xFFFFFFFFFFFFFFFF
    elif value.__class__ is str:
        word = int.from_bytes(value.encode('utf-8')[:8].ljust(8, b'\x00'), 'little')
    elif value.__class__ is dict:
        kind = value.get('__const__')
        word = ((len(value) << 8) ^ len(kind)) if kind.__class__ is str else (len(value) << 8)
    else:
        word = 0x5EED
    return (state * __CHAIN_MUL__ + word + __CHAIN_ADD__) & 0xFFFFFFFFFFFFFFFF

def _vm_const_chain(entries, index):
    """解开一帧常量池的承重链（N 切片）：整数项 XOR 上一步状态，链随后推进到本项明文。

    **这一步是承重的**：跳过它、或者把非整数项的推进省掉，后面的整数常量就会解成错值——
    产物照跑不误，只是算出来的东西不对。所以"把看不懂的几行当噪声删掉"不再免费。
    """

    state = (_VM_KEY ^ ((index + 1) * __CHAIN_SEED__)) & 0xFFFFFFFFFFFFFFFF
    out = []
    for entry in entries:
        if entry.__class__ is int:
            plain = entry ^ state
            out.append(plain)
            state = _vm_chain_step(state, plain)
        else:
            out.append(entry)
            state = _vm_chain_step(state, entry)
    return out

def _vm_decode_metadata(data):
    """Restore the descriptive fields of every frame, in place, once per load.

    Everything an ABI 10 payload encodes is undone here, once: the frame's labels and line
    table, its string pools (``names``/``varnames``/``freevars``/``cellvars``) and the string
    constants.  Doing it at load rather than per access is what keeps the engine's hot paths
    reading a plain list, exactly as they did before the encoding existed.
    """

    mask = int(data.get('meta_mask') or 0)
    for index, frame in enumerate(data.get('frames') or ()):
        for field in ('name', 'qualname', 'filename'):
            value = frame.get(field)
            if isinstance(value, str):
                frame[field] = _vm_meta_text(value)
        lines = frame.get('lines')
        if isinstance(lines, list) and mask:
            frame['lines'] = _vm_meta_lines(lines, mask)
        # ABI 14: the stepped-over slot list is masked per position, with the same schedule the
        # operands use.  Undone here, once, so the engine's ``skip`` walk reads a plain list.
        skip = frame.get('skip')
        if isinstance(skip, list) and skip:
            frame['skip'] = [int(value) ^ _vm_operand_word(_VM_KEY, index)
                             for index, value in enumerate(skip)]
        # ABI 15: the frame's structure tables -- its exception table and its id permutation --
        # are masked the same way, keyed with the frame's own operand mask.  Decoded here as
        # well, so ``_vm_raise`` and the dispatch-table build both read plain lists.
        opmask = int(frame.get('opmask') or 0)
        for field in ('handlers', 'handler_at', 'perm'):
            table = frame.get(field)
            if isinstance(table, list) and table:
                frame[field] = _vm_ops(table, opmask, [0])
        for pool in ('names', 'varnames', 'freevars', 'cellvars'):
            entries = frame.get(pool)
            if isinstance(entries, list):
                frame[pool] = [_vm_meta_text(item) if isinstance(item, str) else item
                               for item in entries]
        consts = frame.get('consts')
        if isinstance(consts, list):
            # N 切片：先解承重链（整数项依赖前面所有项的明文），再解每个常量的字符串编码。
            consts = _vm_const_chain(consts, index)
            frame['consts'] = [_vm_meta_const(item) for item in consts]
    entry_name = data.get('entry_name')
    if isinstance(entry_name, str):
        data['entry_name'] = _vm_meta_text(entry_name)
    return data

def _vm_load():
    global _VM_DATA, _VM_KEY
    _vm_unseal()
    _vm_install_exc_shims()
    if _VM_DATA is not None:
        return _VM_DATA
    masked = _vm_payload_bytes()
    out = _b.bytearray()
    key = _VM_KEY & 0xFFFFFFFFFFFFFFFF
    if _VM_TICKET_ENV:
        # 脚本绑定：票据参与密钥。拿不到票据、或票据不对，解出来的第一块就已经不是明文，
        # 后面的完整性标签必然对不上——所以这里不需要单独发布"票据校验值"（那反而给穷举者
        # 一个廉价的对照物）。失败是裸 RuntimeError，不带任何细节。
        _ticket = _b.__import__('os').environ.get(_VM_TICKET_ENV)
        if not _ticket:
            raise RuntimeError()
        key = key ^ int.from_bytes(
            _hashlib.blake2s(_ticket.encode('utf-8'), digest_size=8).digest(), 'little')
        # 把**有效密钥**写回模块全局：描述性字段（帧名、字符串池、行号表…）的解码也读
        # ``_VM_KEY``，只改局部变量会让它们用未混票的密钥去解——那正是第一版的表现：
        # 票据对了也起不来。
        _VM_KEY = key & 0xFFFFFFFFFFFFFFFF
        key = _VM_KEY
    for start in range(0, len(masked), __CHUNK__):
        piece = masked[start:start + __CHUNK__]
        # ABI 17（P1）：块密钥流 = 一次 shake_128（可扩展输出）出整块，异或用大整数一次算完
        # ——都在 C 层。旧版是"每 4 字节一次折叠 + 4 步 Python 级 LCG"，9 万字节载荷要 17.7 ms。
        _stream = _hashlib.shake_128(key.to_bytes(8, 'little')
                                     + start.to_bytes(8, 'little')).digest(len(piece))
        plain = (int.from_bytes(piece, 'little')
                 ^ int.from_bytes(_stream, 'little')).to_bytes(len(piece), 'little')
        out += plain
        # The next chunk's key is folded from this chunk's *plaintext*, so the schedule
        # cannot be replayed from the ciphertext and no chunk decrypts independently.
        key = ((key ^ int.from_bytes(
            _hashlib.blake2s(bytes(plain), digest_size=8).digest(), 'little'))
            * __MUL__ + __ADD__) & 0xFFFFFFFFFFFFFFFF
    # ABI 17：解掩码之后才解压（构建期是"先压后掩"）。
    raw = _zlib.decompress(bytes(out))
    if _hashlib.blake2s(raw, digest_size=16).hexdigest() != _VM_PAYLOAD_TAG:
        raise RuntimeError('protected payload integrity check failed')
    # ABI 17 载荷布局：[json 长度(8 字节)][json][引擎源码]。
    # 引擎源码（分片函数、超算子、helper）以前是**外壳里的明文**——实测一个 712 字节的
    # 脚本，产物里 ~95% 的字符就是可读的 ISA 语义。现在它躺在载荷里，只有解完掩码才出现。
    #
    # `_VM_ENGINE_IN_PAYLOAD=False` 是回退布局（引擎内联在外壳里，调试/兼容用）：那时载荷里
    # **只有 JSON**，没有 8 字节前缀。这一支以前漏了同步（布局改了、回退支没改），于是回退
    # 产物在 `json.loads` 上炸 "Extra data" 而门禁里没有一条碰它——现在按标志分流，
    # 并且 `test_layering_evidence.py` 会把两种布局都构建、运行、与原生对拍。
    if _VM_ENGINE_IN_PAYLOAD:
        _split_at = int.from_bytes(raw[:8], 'big')
        data = _json.loads(raw[8:8 + _split_at].decode('utf-8'))
    else:
        _split_at = 0
        data = _json.loads(raw.decode('utf-8'))
    # Keys first: the payload's own schema was rewritten per build, and everything below --
    # including the ABI check that reads ``abi`` -- needs the literal names back.
    data = _vm_decode_keys(data)
    if data.get('abi') != _VM_ABI:
        raise RuntimeError('protected payload ABI mismatch')
    if data.get('version') != _VM_VERSION:
        raise RuntimeError(
            'protected payload targets Python {} but this interpreter is {}'.format(
                '.'.join(str(part) for part in data.get('version', ())),
                '.'.join(str(part) for part in _VM_VERSION),
            )
        )
    _vm_decode_metadata(data)
    # 引擎装配：把载荷里的源码编译进本模块的全局命名空间。它定义分片函数并绑定
    # `_VM_SHARDS`（`dispatch_source` 生成的最后一行就是那个绑定），所以必须在任何
    # 用到分派表的地方之前跑完——`_vm_integrity_engine()` 紧跟着验它。
    _engine = raw[8 + _split_at:] if _VM_ENGINE_IN_PAYLOAD else b''
    if _engine:
        exec(compile(_vm_reroll(_engine.decode('utf-8')), '<vm-engine>', 'exec'), globals())
    _vm_integrity_engine()
    _VM_DATA = data
    del _VM_CODE_LIST[:]
    _VM_CODE_LIST.extend(data['frames'])
    return data
'''

# The emitted runtime is the three literal fragments, in call order.
_CORE = _CORE + _CORE_TAIL + _CORE_BODY

_FRAME_AND_ENGINE = r'''

def _Cell(value=_MISSING):
    """Create a closure cell.

    Cells must be genuine ``types.CellType`` objects: CPython validates the
    closure argument of ``FunctionType`` and rejects a stand-in class, and a
    real cell is what a remapped frame reads its free variables through.
    """

    return _CellType() if value is _MISSING else _CellType(value)

class _Frame(object):
    __slots__ = (
        'code', 'pc', 'stack', 'locals', 'globals', 'builtins', 'cells',
        'blocks', 'lasti', 'generator', 'returned', 'class_ns', 'resume',
        'yielded', 'suspended', 'program', 'selector', 'delegating', 'handler_level',
        'tb_frame', 'tb_holder', 'handler_count', 'handler_level', 'handler_kind', 'entered',
        'awaited', 'await_pc', 'await_target',
    )

    def __init__(self, code, globals_, locals_=None, cells=None, generator=None):
        self.code = code
        self.pc = 0
        self.stack = []
        self.locals = locals_ if locals_ is not None else {}
        self.globals = globals_
        builtins_ = globals_.get('__builtins__', _b)
        if isinstance(builtins_, dict):
            namespace = builtins_
        else:
            namespace = getattr(builtins_, '__dict__', {})
        self.builtins = namespace
        self.cells = cells if cells is not None else []
        self.blocks = []
        self.lasti = 0
        self.generator = generator
        self.returned = _MISSING
        # Set only for a class body: the namespace dict ``__build_class__`` owns
        # and that the body's name opcodes must write into.
        self.class_ns = None
        # Generator plumbing: ``resume`` is the value a caller sent in, and
        # ``yielded`` is the value of the most recent ``YIELD_VALUE``.
        self.resume = _MISSING
        self.yielded = _MISSING
        self.suspended = False
        # Which kind of suspension the frame's most recent one was: ``False`` for a
        # ``YIELD_VALUE`` (a value for whoever drives the generator) and ``True`` for an
        # ``await``/``yield from`` delegation, where the produced value belongs to the
        # object being awaited.  An async generator has to tell the two apart to know
        # whether the value it produced is the result of ``__anext__`` or a suspension to
        # pass outward, and only 3.11+ marks that in the bytecode (``ASYNC_GEN_WRAP``);
        # on 3.9 and 3.10 the two compile to the same pair of instructions, so the
        # distinction is recorded here, where the suspending handler already runs.
        self.delegating = False
        # The object a ``SEND`` is currently awaiting, while the frame is suspended inside it.
        # An exception thrown into a frame suspended at a ``SEND`` belongs to that object first
        # -- that is the ``yield from`` rule CPython implements -- so the driver forwards it
        # there instead of routing it through this frame's own handlers.  Without that, a
        # cancellation aimed at a task awaited one coroutine down was delivered to the *outer*
        # frame: the inner ``except asyncio.CancelledError`` never ran and the error escaped.
        self.awaited = _MISSING
        # The slot of the ``SEND`` that suspended the frame and the slot it jumps to once the
        # receiver is done, so a delegation that ends while the frame is suspended can be
        # finished from the instruction that started it (see ``_vm_exec_gen``).
        self.await_pc = -1
        self.await_target = -1
        # Block mode only: the stack depth an exception handler was entered at, so
        # ``POP_EXCEPT`` can discard the copies that handler's own shape did not consume --
        # and which kind of block that was (``with``/``async_with``/``finally``), because a
        # ``with`` handler has to call the ``__exit__`` of *its* manager even when an outer
        # ``async with`` left its own ``__aexit__`` on the stack underneath.
        self.handler_level = None
        self.handler_kind = None
        # ABI 16: whether this frame has been entered at all.  The first entry is placed at the
        # frame's ``entry_slot``; a generator's second entry resumes where ``RETURN_GENERATOR``
        # left the pointer, and an unwinder entry resumes at its handler.
        self.entered = False
        # The stand-in Python frame this virtualized frame reports in a traceback, and the
        # generator that keeps it alive.  Built on demand: a frame that never raises never
        # pays for one.
        self.tb_frame = None
        self.tb_holder = None
        # How many handlers this frame has entered: the exception shim's stack is trimmed by
        # that count when the frame ends.
        self.handler_count = 0
        # Bound once per run by ``_vm_exec``: the frame's decoded program and its
        # salted view of the selector table.
        self.program = None
        self.selector = None

# The template a virtualized frame's stand-in Python frame is built from.  A frame object
# cannot be constructed directly, but a generator's can, and ``code.replace`` gives it the
# file name and function name of the frame it stands for.
_VM_TB_TEMPLATE = compile('def _vm_tb_holder():\n    yield\n', '<vm>', 'exec')
_VM_TB_CODE = next(const for const in _VM_TB_TEMPLATE.co_consts
                   if hasattr(const, 'co_code'))
# Code objects of the stand-ins built so far, one per frame record.  A frame object cannot be
# weak-referenced, so this set -- which is what tells a user-level entry apart from the
# engine's own frames -- is keyed on the code instead.  It is bounded by the number of frames
# the payload has, and each shape is cached on its frame record.
_VM_TB_CODES = set()
# Per-function VM state, keyed on the function object rather than kept in its
# ``__dict__``.  ``functools.wraps`` copies ``__dict__`` from the wrapped function to the
# wrapper, so state stored there travels into every decorator's result and makes the
# wrapper execute the original body.  Functions are weak-referenceable, so the registry
# does not keep them alive.
_VM_STATE = _wref.WeakKeyDictionary()
_STATE_CODE = 'code'
_STATE_INDEX = 'index'
_STATE_CELLS = 'cells'
_STATE_NAMESPACE = 'class_ns'
# The virtualized body a class-body wrapper stands in for, so the class builder can repoint
# the namespace the body will fill once ``__prepare__`` has chosen one.
_STATE_BODY = 'body'

def _vm_state(fn):
    """The VM's record for ``fn``, created on first use."""

    state = _VM_STATE.get(fn)
    if state is None:
        state = {_STATE_CODE: None, _STATE_INDEX: 0, _STATE_CELLS: (), _STATE_NAMESPACE: None}
        try:
            _VM_STATE[fn] = state
        except TypeError:  # a callable that cannot be weakly referenced
            return state
    return state

def _vm_code_of(fn):
    """The frame record a virtualized callable runs, or ``None`` for a plain callable."""

    state = _VM_STATE.get(fn)
    return state[_STATE_CODE] if state is not None else None

def _vm_set_code(fn, code, index):
    state = _vm_state(fn)
    state[_STATE_CODE] = code
    state[_STATE_INDEX] = index
    return state
# The originals the exception shims delegate to.  Bound when the shims are installed, so an
# artifact that never loads one never touches ``sys`` at all.
_vm_exc_info_original = None
_vm_exception_original = None

def _vm_tb_shape(code):
    """A stand-in code object for one frame, plus its ``line -> tb_lasti`` map.

    On 3.11+ ``traceback`` does not read the line number stored in the traceback entry: it
    looks the position up in ``tb_frame.f_code`` at ``tb_lasti``.  A stand-in built from a
    one-line template therefore reported *the template's* line -- every virtualized frame came
    out as line 1 or 2, no matter where it raised -- so the stand-in is compiled with one
    statement per source line the frame actually uses, and each entry is handed the
    ``tb_lasti`` of the statement for its line.  On 3.9/3.10 ``traceback`` reads ``tb_lineno``
    directly, which the same entry carries, so both generations agree.
    """

    lines = sorted({int(value) for value in (code.get('lines') or ()) if value})
    if not lines:
        lines = [int(code.get('first_line') or 1)]
    name = str(code.get('name') or '<vm>')
    filename = str(code.get('filename') or '<vm>')
    text = ['\n' * (lines[0] - 1), 'def _vm_tb_holder():\n', '    yield\n']
    current = lines[0] + 1
    for line in lines:
        if line < current:
            continue
        text.append('\n' * (line - current))
        text.append('    pass\n')
        current = line + 1
    template = compile(''.join(text), filename, 'exec')
    holder = next(const for const in template.co_consts if hasattr(const, 'co_code'))
    options = {'co_name': name}
    if hasattr(holder, 'co_qualname'):
        options['co_qualname'] = str(code.get('qualname') or name)
    shape = holder.replace(**options)
    # ``tb_lasti`` is a byte offset and ``traceback`` halves it to index the position table,
    # so the entry for a line is the first *word* index the compiler gave that line.  Only
    # 3.11+ has that table (``co_positions``); 3.9/3.10 read the line straight out of the
    # traceback entry, so there the map is empty and the offset is unused.
    offsets = {}
    positions = getattr(shape, 'co_positions', None)
    if positions is not None:
        for index, entry in enumerate(positions()):
            if entry[0] is not None:
                offsets.setdefault(int(entry[0]), index * 2)
    return shape, offsets

def _vm_user_frame(frame):
    """The stand-in Python frame that reports this virtualized frame in a traceback.

    ``traceback`` walks frame objects: it reads the file name and function name off
    ``tb_frame.f_code`` and the position out of the same code object.  A virtualized frame
    has no such object -- before this, ``exc.__traceback__`` was the *engine's* stack, a
    dozen frames of the artifact's own source -- so one is manufactured here.  The generator
    that owns the frame is kept alive on the frame: a traceback normally outlives the frame
    that produced it.
    """

    cached = frame.tb_frame
    if cached is not None:
        return cached
    code = frame.code
    cached_shape = code.get('__vm_tb_shape__')
    if cached_shape is None:
        cached_shape = _vm_tb_shape(code)
        code['__vm_tb_shape__'] = cached_shape
        _VM_TB_CODES.add(cached_shape[0])
    shape, _offsets = cached_shape
    # The stand-in never runs -- it is a suspended generator -- so its globals are only read
    # by tools resolving source text.  It gets a namespace with nothing but a name: handing
    # it the module's own namespace let ``linecache`` reach the module's loader, fetch the
    # *artifact's* source and print those lines under the program's line numbers, which read
    # as if the program's code were the engine's.
    namespace = {'__name__': str(code.get('name') or '<vm>')}
    holder = _Function(shape, namespace, shape.co_name, None, None)()
    frame.tb_holder = holder
    frame.tb_frame = holder.gi_frame
    return frame.tb_frame

def _vm_line_at(code, index):
    """The source line of one program slot.

    The table carries one entry per slot and the build has already resolved the "same line as
    before" zeros (see ``_permute_slots``), so this is a plain index: walking backwards for a
    non-zero entry would step through *storage* order, which stopped being execution order in
    ABI 16 -- a multi-line statement then reported whatever line the neighbouring storage slot
    happened to belong to.
    """

    lines = code.get('lines') or ()
    if not lines:
        return int(code.get('first_line') or 0)
    position = int(index)
    if position < 0 or position >= len(lines):
        position = len(lines) - 1
    return int(lines[position]) or int(code.get('first_line') or 0)

def _vm_push_traceback(frame, exc):
    """Give ``exc`` a user-level traceback entry for this frame, once per frame.

    The chain is rebuilt as the exception propagates, keeping only the entries that describe
    the *program*: the interpreter prepends its own entries every time the exception crosses
    one of the engine's frames, so by the time it reaches the next virtualized frame the
    user-level entries are interleaved with engine ones.  Collecting them and re-linking them
    outermost-first -- the order CPython uses -- leaves a chain that reads like the program's
    own.  A frame already in the chain is left alone, because an exception re-raised inside
    one handler would otherwise be recorded twice.
    """

    if not isinstance(exc, BaseException):
        return
    ours = _vm_user_frame(frame)
    line = _vm_line_at(frame.code, frame.lasti)
    offsets = (frame.code.get('__vm_tb_shape__') or (None, {}))[1]
    synthetic = []
    entry = exc.__traceback__
    while entry is not None:
        code = entry.tb_frame.f_code
        if code in _VM_TB_CODES:
            if entry.tb_frame is ours:
                return
            synthetic.append(entry)
        entry = entry.tb_next
    tail = None
    for kept in reversed(synthetic):
        tail = _types.TracebackType(
            tail, kept.tb_frame, kept.tb_lasti, kept.tb_lineno)
    exc.__traceback__ = _types.TracebackType(
        tail, ours, int(offsets.get(line, 0)), line)

def _vm_new_function(index, frame, closure=None):
    """Build an ordinary function object that executes ``index``'s frame.

    ``closure`` carries the defining frame's cells for the new code object's free
    variables.  A real function needs them as genuine ``types.CellType`` objects:
    ``FunctionType`` validates the tuple, and the frame the VM later builds for this
    callable reads its free variables through exactly these cells, which is what
    keeps an inner function sharing state with its enclosing scope.
    """

    code = _VM_CODE_LIST[index]
    # A virtualized function must reach the runtime internals, so it keeps
    # whatever namespace the module was executed with (the runtime injects its
    # own names there); a nested one inherits its defining frame.
    namespace = frame.globals
    fn = _vm_make_callable(index, namespace, code, closure)
    _vm_registry[index] = fn
    fn.__name__ = code['name']
    fn.__qualname__ = code['qualname']
    fn.__module__ = namespace.get('__name__', '__main__')
    # CPython takes a function's docstring from its code object's first constant when that
    # constant is a string.  Without this a virtualized function reported ``__doc__`` as
    # ``None``, so ``functools.wraps`` copied ``None`` onto every wrapper and the docstring
    # disappeared one decorator deep.
    consts = code.get('consts') or ()
    if consts and isinstance(consts[0], str):
        fn.__doc__ = consts[0]
    _vm_set_code(fn, code, index)
    if code.get('is_class_body'):
        # ``__build_class__`` owns the namespace a class body must fill and never
        # passes it in; the body's stand-in allocates it instead (see
        # ``_vm_prepare_class_body``).
        _vm_state(fn)[_STATE_NAMESPACE] = {}
    return fn

def _vm_runner(*args, **kwargs):
    """Placeholder body; virtualized functions are dispatched by _vm_invoke."""
    raise RuntimeError('VM function executed without a dispatcher')

def _vm_value(frame, slot):
    """Read one constant from the frame's pool.

    The operand is the index into ``co_consts``, exactly as CPython stores it, so
    this is a direct lookup.  A pool entry is either the constant itself or a
    ``{'__const__': ...}`` form for a value JSON cannot carry, and a code-object
    entry appears only through ``MAKE_FUNCTION``, which reads the pool directly.
    """

    entry = frame.code['consts'][int(slot)]
    if isinstance(entry, dict) and '__const__' in entry:
        return _vm_restore_const(entry)
    return entry

def _vm_restore_const(spec):
    """Rebuild a constant the payload stored in an encoded form.

    Items recurse only when they are themselves encoded: a plain JSON scalar in an
    encoded container is already the constant it stands for.  A tuple keeps the
    order CPython stores it in -- reversed, because ``BUILD_TUPLE`` pops its items
    -- so rebuilding is a plain ``tuple()``.
    """

    kind = spec['__const__']
    if kind == 'tuple':
        return tuple(_vm_restore_item(item) for item in spec['items'])
    if kind == 'bytes':
        return _b.bytes.fromhex(spec['hex'])
    if kind == 'frozenset':
        return _b.frozenset(_vm_restore_item(item) for item in spec['items'])
    if kind == 'complex':
        return _b.complex(_b.float(spec['real']), _b.float(spec['imag']))
    if kind == 'float':
        return _b.float(spec['text'])
    if kind == 'slice':
        return _b.slice(*spec['items'])
    raise RuntimeError('unsupported constant form {!r}'.format(kind))

def _vm_restore_item(item):
    """One element of an encoded container: recurse only if it is encoded."""

    if isinstance(item, dict) and '__const__' in item:
        return _vm_restore_const(item)
    return item

def _vm_bind(code, name, args, kwargs, defaults=None, kwdefaults=None):
    """Bind call arguments against the code object's own parameter list.

    ``co_flags`` decides whether the frame also collects ``*args``/``**kwargs``,
    and a class body function is called by ``__build_class__`` with a hidden
    namespace argument that its code object does not declare.  ``defaults`` and
    ``kwdefaults`` are the callable's own, applied to the parameters a caller left out.
    """

    count = code['argcount']
    kwonly = code['kwonly']
    posonly = code['posonly']
    flags = int(code.get('flags', 0))
    names = code['varnames'][:count + kwonly]
    # ``inspect`` will not accept a leading-dot name, so a comprehension's implicit
    # ``.0`` parameter is spelled differently in the *signature* only.  The bound
    # result is translated back to the real names before it becomes frame locals,
    # which is what the frame's ``LOAD_FAST`` consults.
    placeholder = {}
    # ``*args``/``**kwargs`` are named in ``co_varnames`` too.  The frame's
    # ``LOAD_FAST`` reads them under *those* names, so binding them to the signature's
    # own ``args``/``kwargs`` spelling would leave the real name unbound.
    varargs_name = None
    varkwargs_name = None
    variadic = bool(flags & 0x0C)
    if flags & 0x04:  # CO_VARARGS
        varargs_name = code['varnames'][count + kwonly]
    if flags & 0x08:  # CO_VARKEYWORDS
        varkwargs_name = code['varnames'][count + kwonly + (1 if flags & 0x04 else 0)]
    # ``co_varnames`` lists the declared names in source order -- positional first,
    # then the keyword-only ones -- but a signature has to be *kind* ordered:
    # positional parameters, ``*args``, keyword-only parameters, ``**kwargs``.
    # Building it in varnames order made ``def f(a, *rest, c=3)`` a syntax error to
    # ``inspect`` ("wrong parameter order: keyword-only parameter before variadic
    # positional parameter"), so every call to such a function failed at bind time.
    positional_params: List[Tuple[str, Any]] = []
    keyword_params: List[Tuple[str, Any]] = []
    for index, param in enumerate(names):
        if index >= count:
            kind = _inspect.Parameter.KEYWORD_ONLY
        elif index < posonly:
            kind = _inspect.Parameter.POSITIONAL_ONLY
        else:
            kind = _inspect.Parameter.POSITIONAL_OR_KEYWORD
        safe = param
        if not param.isidentifier():
            safe = '__vm_implicit{}'.format(index)
            placeholder[safe] = param
        if kind is _inspect.Parameter.KEYWORD_ONLY:
            keyword_params.append((safe, kind))
        else:
            positional_params.append((safe, kind))
    # ``Signature.bind`` enforces arity, so a parameter that has a default must carry it
    # in the signature or the call is rejected before anything can fill it in.  A
    # default must never land on a parameter that precedes one without a default:
    # ``inspect`` rejects that outright ("non-default argument follows default
    # argument"), and CPython's own compiler never produces such a shape, so
    # ``__defaults__`` always covers a *trailing* run of the positional parameters.
    defaults = tuple(defaults or ())
    kwdefaults = dict(kwdefaults or {})
    first_default = len(positional_params) - len(defaults)
    parameters = []
    for order, (safe, kind) in enumerate(positional_params):
        default = _inspect.Parameter.empty
        if first_default <= order < len(positional_params):
            default = defaults[order - first_default]
        parameters.append(_inspect.Parameter(safe, kind, default=default))
    if varargs_name is not None:
        parameters.append(
            _inspect.Parameter(varargs_name, _inspect.Parameter.VAR_POSITIONAL))
    for safe, kind in keyword_params:
        original = placeholder.get(safe, safe)
        default = kwdefaults.get(original, _inspect.Parameter.empty)
        parameters.append(_inspect.Parameter(safe, kind, default=default))
    if varkwargs_name is not None:
        parameters.append(
            _inspect.Parameter(varkwargs_name, _inspect.Parameter.VAR_KEYWORD))
    signature = _inspect.Signature(parameters)
    try:
        bound = signature.bind(*args, **kwargs)
    except TypeError as _first_error:
        # A class body receives a namespace argument it does not declare; drop
        # leading surplus positionals rather than failing the call.
        surplus = len(args) - count
        if variadic or surplus <= 0:
            raise TypeError(
                '{}() takes an incompatible argument set: {} (signature={}, '
                'args={!r}, kwargs={!r}, flags=0x{:x})'.format(
                    name, _first_error, signature, args, kwargs, flags)
            ) from None
        try:
            bound = signature.bind(*args[surplus:], **kwargs)
        except TypeError as _second_error:
            raise TypeError(
                '{}() takes an incompatible argument set: {} (signature={}, '
                'args={!r}, kwargs={!r}, flags=0x{:x})'.format(
                    name, _second_error, signature, args, kwargs, flags)
            ) from None
    # ``bind`` validates but returns only what the caller supplied, and it does not
    # materialise an *empty* variadic on its own.  A frame reads those names with
    # ``LOAD_FAST``, so ``def f(**kw)`` called with no keywords -- or ``def f(*a)``
    # called with none -- would leave the name unbound in the callee's locals and
    # raise ``UnboundLocalError`` on first use.  ``apply_defaults`` fills the
    # declared defaults and the empty variadics, which is exactly the set of names
    # a frame may read.
    bound.apply_defaults()
    bound = dict(bound.arguments)
    if placeholder:
        for safe, param in placeholder.items():
            if safe in bound:
                bound[param] = bound.pop(safe)
    return bound

def _vm_invoke(fn, args, kwargs):
    global _VM_CALLS
    # Re-check for a tracer every so often rather than on every call: attaching a
    # debugger *after* start-up is the interesting case, and an integer increment plus
    # a mask is not the sort of cost a per-call probe would be.
    _VM_CALLS += 1
    if not _VM_CALLS & 0x3F:
        _vm_guard()
    state = _vm_state(fn)
    code = state[_STATE_CODE]
    cells = list(state[_STATE_CELLS] or ())
    required = len(code['freevars']) + len(code['cellvars'])
    while len(cells) < required:
        cells.append(_Cell())
    if code.get('is_class_body'):
        # A class body has no declared parameters and never receives its
        # namespace as one; ``_vm_prepare_class_body`` allocates it up front and
        # ``_vm_run_body`` hands the filled dict to ``_vm_class_new``.
        namespace = state[_STATE_NAMESPACE]
        if not isinstance(namespace, dict):
            namespace = {}
            state[_STATE_NAMESPACE] = namespace
        locals_ = namespace
    else:
        locals_ = _vm_bind(code, code['name'], args, kwargs,
                           getattr(fn, '__defaults__', None),
                           getattr(fn, '__kwdefaults__', None))
    frame = _Frame(code, fn.__globals__, locals_, cells)
    frame.class_ns = locals_ if code.get('is_class_body') else None
    if code['flags'] & (0x20 | 0x80 | 0x200):
        return _vm_make_generator(frame)
    return _vm_exec_frame(frame)

def _vm_make_generator(frame):
    """Drive ``frame`` as a generator, coroutine or async generator.

    A remapped generator must suspend *inside* the frame: the operand stack and
    the instruction pointer belong to the frame, so yielding from a nested helper
    would discard them on every yield.  The generator object is therefore the
    engine loop's own suspension point.

    A coroutine is *not* a generator as far as the rest of the world is concerned:
    ``asyncio`` refuses a bare generator ("a coroutine was expected"), so a coroutine
    frame's generator is wrapped in an object that implements the coroutine protocol,
    and an async generator's in one that implements ``__anext__``.  Both delegate to
    the same driver, so the frame's own semantics do not change.
    """

    generator = _vm_exec_gen(frame)
    flags = int(frame.code.get('flags', 0))
    if flags & 0x200:
        return _vm_AsyncGenerator(generator, frame)
    if flags & 0x80:
        return _vm_Coroutine(generator)
    return generator

class _vm_AsyncWrap:
    """What ``ASYNC_GEN_WRAP`` leaves on an async generator's stack.

    An async generator's yielded value does not travel out as itself: the instruction
    marks it so the driver can tell "the frame yielded" from "the frame yielded the
    awaitable the caller is waiting on", and the driver hands the payload to whoever
    awaited ``__anext__``.
    """

    __slots__ = ('_vm_value',)

    def __init__(self, value):
        self._vm_value = value

class _vm_AsyncGenerator:
    """The async-generator protocol over a virtualized frame's generator.

    Each step is a coroutine built with ``types.coroutine`` over a *generator*, not an
    ``async def``: an async generator's frame suspends in two different places, and both
    have to travel out to the event loop.  ``await x`` inside the body yields whatever the
    awaited object yielded, so the step passes that outward to the loop and sends the
    loop's answer back into the frame; a real ``yield x`` is the value the caller of
    ``__anext__`` gets.  An ``async def`` step cannot express the first case at all --
    ``yield`` is a syntax error there -- which is why the step is a generator in the first
    place.

    The two suspensions are marked differently per version: 3.11+ wraps the yielded value
    with ``ASYNC_GEN_WRAP``, while 3.9 and 3.10 compile ``yield x`` and ``await x`` to the
    same instructions and the frame records which one suspended it (``delegating``).  That
    is why the frame is kept here: without it, a ``yield`` inside an async generator was
    handed to the event loop as if it were an await suspension, and the loop answered
    ``RuntimeError: Task got bad yield: 1``.
    """

    __slots__ = ('_vm_generator', '_vm_frame')

    def __init__(self, generator, frame=None):
        self._vm_generator = generator
        self._vm_frame = frame

    def __aiter__(self):
        return self

    def __anext__(self):
        return self._vm_step(None, None)

    def asend(self, value):
        return self._vm_step(value, None)

    def athrow(self, *args):
        return self._vm_step(None, args)

    def aclose(self):
        return self._vm_close()

    @_types.coroutine
    def _vm_step(self, value, throw):
        while True:
            try:
                if throw:
                    produced = self._vm_generator.throw(*throw)
                    throw = None
                else:
                    produced = self._vm_generator.send(value)
            except StopIteration:
                raise StopAsyncIteration from None
            if isinstance(produced, _vm_AsyncWrap):
                return produced._vm_value
            if (_VM_VERSION[1] < 11 and self._vm_frame is not None
                    and not self._vm_frame.delegating):
                # 3.9/3.10 only: there is no ``ASYNC_GEN_WRAP`` to mark a real ``yield``,
                # and both suspensions surface as ``YIELD_VALUE``, so the frame's own
                # record is what says this value is what ``__anext__`` returns rather than
                # something to suspend on.  On 3.11+ an ``await`` also suspends through
                # ``YIELD_VALUE`` (the ``SEND`` protocol), so applying this there would
                # hand every awaited value to the caller -- which is exactly the
                # ``unsupported operand type(s) for +: 'int' and 'NoneType'`` it caused.
                return produced
            value = yield produced

    @_types.coroutine
    def _vm_close(self):
        self._vm_generator.close()
        if False:
            yield None

class _vm_Coroutine:
    """The coroutine protocol over a virtualized frame's generator.

    ``collections.abc.Coroutine`` recognises an object by ``send``/``throw``/
    ``close``/``__await__``, and that is what ``asyncio`` checks before it will drive
    it: handing it the bare generator failed with "a coroutine was expected, got
    <generator object _vm_exec_gen ...>".  Everything is delegated, so the frame's
    own semantics -- including ``close()`` running its ``finally`` blocks -- are the
    generator's.
    """

    __slots__ = ('_vm_generator',)

    def __init__(self, generator):
        self._vm_generator = generator

    def send(self, value):
        return self._vm_generator.send(value)

    def throw(self, *args):
        return self._vm_generator.throw(*args)

    def close(self):
        return self._vm_generator.close()

    def __await__(self):
        return self._vm_generator

    def __iter__(self):
        return self._vm_generator

def _vm_exec_gen(frame):
    """Run ``frame`` as a generator, yielding each ``YIELD_VALUE``.

    Yielding happens directly rather than through a helper, so the frame keeps its
    stack and program counter while suspended.  A value sent back in is what
    ``YIELD_VALUE`` leaves on the stack, mirroring CPython; a generator that ends
    without yielding a value returns ``None``.

    ``close()`` and ``throw()`` arrive as an exception *at the suspension point*, and
    that exception has to be delivered into the frame rather than allowed to unwind
    the driver: the generator's own ``finally`` blocks live in the frame's exception
    table, so unwinding here skipped them entirely and ``g.close()`` ran no cleanup.
    """

    frame.resume = _MISSING
    frame.suspended = False
    pending = None
    while True:
        frame.yielded = _MISSING
        if pending is not None:
            error, pending = pending, None
            frame.suspended = False
            frame.resume = _MISSING
            receiver = frame.awaited
            frame.awaited = _MISSING
            producer = getattr(receiver, 'throw', None) if receiver is not _MISSING else None
            if producer is not None:
                # Forward it, the way ``yield from`` does: the exception belongs to the object
                # the frame is suspended on, so it is raised *inside* that object first and only
                # reaches this frame if the object does not handle it.  Routing it here directly
                # is what made a cancelled task's ``CancelledError`` surface one coroutine too
                # high, skipping the inner ``except`` and escaping the program.
                try:
                    forwarded = producer(error)
                except StopIteration as finished:
                    # The receiver finished while handling it: the delegation is over, so the
                    # frame resumes as if the instruction that started it had completed with
                    # that value.  The shape differs between the two delegation protocols:
                    #
                    # * ``SEND`` (3.11+): the receiver stays and the result goes above it, then
                    #   the instruction's target -- the ``END_SEND`` that consumes both -- runs.
                    # * ``YIELD_FROM`` (3.9/3.10): the result simply replaces the sub-iterator
                    #   in place and execution falls through to the next instruction, which is
                    #   exactly what ``_vm_yield_from`` does on a normal completion.
                    if _VM_EXC_MODE == 'table':
                        frame.stack.append(finished.value)
                    else:
                        frame.stack[-1] = finished.value
                    frame.pc = frame.await_target
                except BaseException as rethrown:
                    # It refused to handle it: the exception now reaches this frame where the
                    # ``SEND`` would have raised it.  The instruction pointer has to say so --
                    # the frame is parked on the ``YIELD_VALUE`` that followed the ``SEND``, and
                    # that slot unwinds to the delegation's ``CLEANUP_THROW`` with the receiver
                    # still on the stack, while the ``SEND``'s own slot is what the frame's
                    # ``try`` covers.
                    frame.lasti = frame.await_pc
                    _vm_raise(frame, rethrown)
                else:
                    # It suspended again: hand its value outward and stay suspended on it.
                    # ``delegating`` says so on 3.9/3.10, where a real ``yield`` inside an
                    # async generator suspends through the very same ``YIELD_VALUE``.
                    frame.suspended = True
                    frame.delegating = True
                    frame.awaited = receiver
                    try:
                        frame.resume = yield forwarded
                    except GeneratorExit as closing:
                        pending = closing
                    except BaseException as thrown:
                        pending = thrown
                    continue
            else:
                # Route it exactly like an operation that raised inside the frame, so
                # the frame's own handlers see it.
                _vm_raise(frame, error)
        value = _vm_exec(frame)
        if frame.yielded is _MISSING:
            return value
        frame.suspended = True
        try:
            frame.resume = yield frame.yielded
        except GeneratorExit as closing:
            pending = closing
        except BaseException as thrown:
            pending = thrown

def _vm_call(frame, target, args, kwargs, method=False):
    """Perform a call.

    Since 3.12 an attributed call is encoded as ``LOAD_ATTR`` with a "call this"
    flag, and CPython binds the attribute's owner to the result before the call.
    That reaches here as ``method``; binding below is what makes a remapped
    ``obj.method(x)`` pass ``obj`` as ``self``.

    An already-bound virtualized method is unwrapped first, whatever the flag says
    and even with no positional arguments at all: ``MethodType.__call__`` runs
    ordinary bytecode and would execute the trampoline instead of the frame, which
    loses the keywords of a call that passed only keywords --
    ``Outer().inner.go(a=1)`` reached ``go`` with ``**kw`` unbound.
    """

    if (isinstance(target, _types.MethodType)
            and isinstance(target.__func__, _Function)
            and _vm_code_of(target.__func__) is not None):
        # ``MethodType`` delegates attribute access to ``__func__``, so reading
        # ``__vm_code__`` off the bound method would answer for the underlying
        # trampoline and treat the bound method as the virtualized function itself.
        return _vm_invoke(target.__func__,
                          (target.__self__,) + tuple(args), kwargs)
    if method and args:
        # The encoder's ``method`` flag says only that the compiler used an attributed
        # call; what arrived here can be either shape.
        #
        # A still-unbound virtualized function reached through an attribute call needs
        # the descriptor step, which is what makes ``obj.method(x)`` pass ``obj`` as
        # ``self`` -- and what makes a class-level access such as ``C.f(x)`` pass ``x``
        # as ``self``, exactly as CPython does.  Only a virtualized callable: CPython has
        # already bound a compiled method, and a module-level function carries the same
        # flag.
        if (isinstance(target, _Function)
                and _vm_code_of(target) is not None):
            bound = _b.getattr(target, '__get__')(args[0], type(args[0]))
            if isinstance(bound, _types.MethodType):
                bound_args = (bound.__self__,) + tuple(args[1:])
                if isinstance(bound.__func__, _Function) and \
                        _vm_code_of(bound.__func__) is not None:
                    return _vm_invoke(bound.__func__, bound_args, kwargs)
                return bound.__func__(*bound_args, **kwargs)
            target = bound
    if isinstance(target, _Function) and _vm_code_of(target) is not None:
        return _vm_invoke(target, args, kwargs)
    if isinstance(target, dict) and 'frame' in target:
        return _vm_invoke(_vm_new_function(target['frame'], frame), args, kwargs)
    if target is _b.__build_class__ and args:
        copied = list(args)
        copied[0] = _vm_class_body(copied[0])
        args = copied
        return _vm_build_class(target, args, kwargs)
    if target is _b.super and not args:
        # Zero-argument ``super()``.  CPython derives its two arguments from the *calling
        # frame*: the owner from the caller's ``__class__`` free variable and the receiver
        # from the caller's first local.  A virtualized method runs inside the engine's own
        # frame, which has neither, so the builtin raised
        # ``RuntimeError: super(): __class__ cell not found`` for **every** method using it
        # on 3.9/3.10/3.11.  3.12 compiles the common ``super().attr`` into
        # ``LOAD_SUPER_ATTR``, which this runtime handles directly -- which is why the gap
        # was invisible there -- and this branch is what covers the rest, including a bare
        # ``super()`` on 3.12+.
        return _vm_super_here(frame, kwargs)
    if args or kwargs:
        return target(*args, **kwargs)
    return target()

def _vm_super_here(frame, kwargs):
    """``super(owner, receiver)`` as the zero-argument form would have resolved it.

    The two inputs are taken from the frame record, because that is where the
    virtualized method's own ``__class__`` cell and first argument live: the payload's
    flat closure list is ``freevars + cellvars``, which is exactly the order
    ``_vm_cell`` addresses, and ``frame.locals`` is the method's own local array.  Any
    error ``super`` itself would raise -- an empty cell, no arguments to infer a receiver
    from, a receiver that is not an instance of the owner -- is left to ``super``, so the
    messages match CPython's.
    """

    if kwargs:
        raise _b.TypeError('super() takes no keyword arguments')
    code = frame.code
    names = list(code.get('freevars') or ()) + list(code.get('cellvars') or ())
    owner = None
    for index, name in enumerate(names):
        if name == '__class__':
            value = _vm_cell_value(_vm_cell(frame, index, code))
            if value is not _MISSING:
                owner = value
            break
    if owner is None:
        raise _b.RuntimeError('super(): __class__ cell not found')
    receiver = None
    if code.get('varnames'):
        # Slot 0 through the same table every other local read uses (built once per frame by
        # `_vm_tables`): it is a plain local for a method (``self``/``cls``) and a cell for
        # the slots 3.11+ addresses that way, and an unbound slot reads as no receiver at all.
        #
        # P2 之后不再有通用的 `_vm_local` helper（热路径由 `handlers._inline_local_*` 生成进
        # 分片分支体），所以这里就地展开同样的三步。**这条路径是 3.9/3.10/3.11 的活路径**：
        # 删 helper 时漏了它，3.9 门禁当场报 `NameError: name '_vm_local' is not defined`
        # （3.13 走 `LOAD_SUPER_ATTR`，看不到这个缺口）。
        try:
            _vm_slot_name, _vm_cell_index = code['_slots'][0]
            if _vm_cell_index is not None:
                candidate = _vm_cell(frame, _vm_cell_index, code)
            elif _vm_slot_name in frame.locals:
                candidate = frame.locals[_vm_slot_name]
            else:
                _vm_unbound(_vm_slot_name)
        except _b.UnboundLocalError:
            candidate = None
        if isinstance(candidate, _CellType):
            candidate = _vm_cell_value(candidate)
        if candidate is not _MISSING:
            receiver = candidate
    if receiver is None:
        raise _b.RuntimeError('super(): no arguments')
    return _b.super(owner, receiver)

def _vm_class_body(body):
    """The stand-in that will run in place of a virtualized class body."""

    code = _vm_code_of(body)
    if code is None or not code.get('is_class_body'):
        return body
    if not isinstance(_vm_state(body)[_STATE_NAMESPACE], dict):
        _vm_state(body)[_STATE_NAMESPACE] = {}
    wrapper = _vm_make_class_body_wrapper(code, body)
    return body if wrapper is None else wrapper

def _vm_build_class(build, args, kwargs):
    """Run one class statement the way ``__build_class__`` does.

    The native ``__build_class__`` cannot be used here.  It evaluates the body's code object
    directly and builds the class from *that* frame's locals, so a remapped body -- whose
    members land in a namespace the runtime owns -- produced a class with no members at all,
    and every member had to be installed afterwards.  Installing them afterwards is what
    broke every metaclass that reads the namespace while creating the class: ``enum.EnumMeta``
    never saw its members, so ``Colour.RED`` stayed a plain string.  It also needed a great
    deal of scaffolding to imitate ``type.__new__`` by hand -- ``__set_name__``, the implicit
    classmethods, a deferred ``__init_subclass__`` with its bases stubbed out for the call.

    Doing the three steps here instead removes all of it: run the body, take the namespace it
    filled, and call the metaclass **once** with the members already in place.  ``type.__new__``
    then does everything it does natively, and a custom metaclass sees exactly what CPython
    shows it.  Measured against CPython: the class keywords go to the metaclass and to
    ``__init_subclass__`` but never into the namespace, and ``metaclass`` itself is consumed by
    the caller of the metaclass -- not forwarded.
    """

    body = args[0]
    state = _vm_state(body)
    namespace = state[_STATE_NAMESPACE]
    if not isinstance(namespace, dict):
        # Not one of ours: a body whose wrapper could not be built, or a class statement
        # running through native code.  Let CPython handle it.
        return build(*args, **kwargs)
    name = args[1]
    bases = tuple(args[2:])
    # ``__build_class__`` resolves subscripted bases before anything else: a base whose type
    # defines ``__mro_entries__`` (``typing.Generic[T]`` is the common one) is replaced by what
    # that hook returns, and the original tuple is recorded as ``__orig_bases__`` for the
    # generic machinery to read back.  Skipping it passed a ``_GenericAlias`` straight to the
    # metaclass, which failed inside ``typing`` with an arity error about ``_GenericAlias``.
    resolved = tuple(_types.resolve_bases(bases))
    if resolved != bases:
        prepared_orig = bases
    else:
        prepared_orig = None
    # ``prepare_class`` is what ``__build_class__`` calls: it resolves the metaclass (the one
    # the statement names, else the most derived one among the bases) and asks it for the
    # namespace through ``__prepare__``.  That call is not optional -- ``enum``'s namespace is
    # an ``EnumDict`` whose ``__setitem__`` is what records the members, so a plain dict left
    # ``EnumMeta`` with nothing to build and ``Colour.RED`` a plain string.
    metaclass, prepared, keywords = _types.prepare_class(name, resolved, dict(kwargs))
    # The body has to fill the *prepared* namespace, and it is looked up when the body runs,
    # so repointing the state is enough: the wrapper the statement calls forwards to the body
    # and both share this slot.
    state[_STATE_NAMESPACE] = prepared
    owner = state.get(_STATE_BODY)
    if owner is not None and owner is not body:
        _vm_state(owner)[_STATE_NAMESPACE] = prepared
    if prepared_orig is not None:
        prepared['__orig_bases__'] = prepared_orig
    body()
    return metaclass(name, resolved, prepared, **keywords)

# Names CPython's ``type.__new__`` implicitly turns into a ``classmethod``.
_IMPLICIT_CLASSMETHODS = ('__init_subclass__', '__class_getitem__')

def _vm_member_value(name, value):
    """One class member as ``type.__new__`` would have stored it."""

    if name in _IMPLICIT_CLASSMETHODS and isinstance(value, _Function):
        return classmethod(value)
    return value

def _vm_stub_subclass_hooks(bases):
    """Replace each base's ``__init_subclass__`` with a no-op, remembering the real one.

    The hook has to run once, after the members are installed; CPython would run it
    before that, with an empty class.
    """

    stubbed = []
    for base in bases:
        if not isinstance(base, type):
            continue
        hook = base.__dict__.get('__init_subclass__')
        if hook is None:
            continue
        try:
            setattr(base, '__init_subclass__', classmethod(lambda cls, **kw: None))
        except (AttributeError, TypeError):
            continue
        stubbed.append((base, hook))
    return stubbed

def _vm_restore_subclass_hooks(stubbed):
    for base, hook in stubbed:
        try:
            setattr(base, '__init_subclass__', hook)
        except (AttributeError, TypeError):
            pass

def _vm_run_subclass_hooks(klass, stubbed, kwargs):
    """Call the parent hook the way ``type.__new__`` would have."""

    for base, hook in stubbed:
        if not issubclass(klass, base):
            continue
        if isinstance(hook, classmethod):
            hook.__func__(klass, **kwargs)
        else:
            hook.__get__(klass, base)(**kwargs)
        return

def _vm_apply_class_cell(cell, klass):
    """Capture ``__class__`` for methods that use it.

    ``__build_class__`` performs this itself by reading ``__classcell__`` out of
    the namespace; a remapped body reaches this path instead.
    """

    if isinstance(cell, _CellType):
        try:
            cell.cell_contents = klass
        except ValueError:
            pass

def _vm_next_body_index():
    """A fresh identity for one class-body stand-in.

    The stand-in is a parameterless function, so its handle has to come from
    somewhere else: the number is embedded in the code object it is built from and
    used to look the body up in a registry.

    The counter is initialised at module level rather than pulled out of ``globals()``
    by name: the name is chosen per build (see ``mangle.py``), so a *spelling* kept
    here as a string would keep looking for the pre-mangling name and the counter
    would silently restart at every call.
    """

    global _VM_BODY_COUNTER
    _VM_BODY_COUNTER = _VM_BODY_COUNTER + 1
    return _VM_BODY_COUNTER

def _vm_run_body(body, *args, **kwargs):
    """Execute a virtualized class body and return the namespace it filled.

    The class body's implicit ``__class__`` cell is created *here*, before the
    frame starts, and published into the namespace the body writes to.  CPython
    does the same at frame setup; a body containing a method that uses ``super()``
    has no other way to reach its own class.
    """

    namespace = _vm_state(body)[_STATE_NAMESPACE]
    if not isinstance(namespace, dict):
        namespace = {}
        _vm_state(body)[_STATE_NAMESPACE] = namespace
    if '__class__' in (_vm_code_of(body) or {}).get('cellvars', ()):
        namespace.setdefault('__classcell__', _Cell())
    outcome = _vm_invoke(body, args, kwargs)
    filled = _vm_state(body)[_STATE_NAMESPACE]
    return outcome if not isinstance(filled, dict) else filled

def _vm_class_body_globals(body):
    """The globals a class body's stand-in runs with.

    The stand-in is executed by ``__build_class__``, which ignores function
    defaults entirely: CPython evaluates the code object's *own* globals with the
    class namespace as locals, so anything the body needs has to be reachable as a
    global.  This is that namespace, and it doubles as the registry the stand-in
    uses to find the callable it is standing in for.
    """

    namespace = getattr(body, '__vm_class_body_globals__', None)
    if isinstance(namespace, dict):
        return namespace
    namespace = {}
    namespace['__name__'] = getattr(body, '__module__', '__main__')
    # Keyed by the helper's own name, because the stand-in this namespace is built for
    # looks the helper up by the spelling the artifact was generated with, not by the
    # template's (see ``mangle.py``).
    namespace[_vm_run_body.__name__] = _vm_run_body
    namespace['__vm_bodies__'] = {}
    body.__vm_class_body_globals__ = namespace
    return namespace

def _vm_make_class_body_wrapper(code, body):
    """Build a parameterless stand-in for one class body.

    ``__build_class__`` allocates the namespace, then evaluates the body's code
    object directly -- on CPython 3.9 through ``PyEval_EvalCodeEx``, which never
    consults the function object at all.  Defaults, including keyword-only ones, are
    therefore *not* applied on that path, and a stand-in that needs them would fail
    the moment a class is defined.

    So the stand-in takes no parameters and gets everything it needs from its own
    module globals instead, keyed by an identity this function chooses and embeds
    in the code object it builds.
    """

    index = _vm_next_body_index()
    namespace = _vm_class_body_globals(body)
    namespace['__vm_bodies__'][index] = body
    if not isinstance(_vm_state(body)[_STATE_NAMESPACE], dict):
        _vm_state(body)[_STATE_NAMESPACE] = {}
    # The helper is named through its own ``__name__`` rather than spelled here, because
    # the artifact's identifiers are chosen per build (see ``mangle.py``): a literal
    # spelling would keep working only until the first build that renames it, and then
    # fail as a ``NameError`` the moment a class statement ran.
    source = ('def _vm_body():\n'
              '    return {}(__vm_bodies__[{}])\n'.format(_vm_run_body.__name__, index))
    try:
        module_code = compile(source, '<vm-class-body>', 'exec')
        replacement = next(
            const for const in module_code.co_consts if hasattr(const, 'co_code'))
        wrapper = _Function(replacement, namespace, code['name'])
    except (SyntaxError, ValueError, StopIteration):
        # A shape this runtime cannot spell: run the body unwrapped rather than
        # failing the whole class statement.
        return None
    wrapper.__qualname__ = code['qualname']
    wrapper.__module__ = getattr(body, '__module__', '__main__')
    # ``_vm_run_body`` fills the namespace when the stand-in runs; ``_vm_build_class`` reads
    # it back from the same callable, so both have to name the same dict -- and it records
    # which body this wrapper stands for, so the builder can repoint that dict once
    # ``__prepare__`` has chosen the real namespace.
    _vm_state(wrapper)[_STATE_NAMESPACE] = _vm_state(body)[_STATE_NAMESPACE]
    _vm_state(wrapper)[_STATE_BODY] = body
    return wrapper

def _vm_name(frame, index, push_null=False):
    """Resolve a name for ``LOAD_NAME``, ``LOAD_GLOBAL`` and friends.

    ``class_ns`` is consulted first only because a class body is the one frame
    whose names live nowhere else.  Globals and builtins come next, and the frame's
    fast locals are the last resort: a module frame executes with its globals *as*
    its locals, so treating them as two mappings of equal standing would resolve a
    global to whichever dict happened to hold it.

    ``push_null`` is ``LOAD_GLOBAL``'s call flag.  It pushes the value **first** and
    the ``NULL`` marker **above** it: ``LOAD_GLOBAL 1 (sum + NULL)`` leaves
    ``[sum, NULL]``, which is the layout the call geometry expects for a marked
    call.  Pushing the marker below the value instead leaves the call reading the
    marker as its callable.
    """

    code = frame.code
    name = code['names'][int(index)]
    if frame.class_ns is not None and name in frame.class_ns:
        value = frame.class_ns[name]
    elif name in frame.globals:
        value = frame.globals[name]
    elif name in frame.builtins:
        value = frame.builtins[name]
    elif name in frame.locals:
        value = frame.locals[name]
    else:
        raise NameError("name {!r} is not defined".format(name))
    frame.stack.append(value)
    if push_null:
        frame.stack.append(None)

def _vm_class_name(frame, index, push_null=False):
    """``LOAD_NAME`` inside a class body.

    The class body reads ``__name__`` (to seed ``__module__``) and any global the
    body references.  CPython resolves it through the namespace first, then the
    enclosing module; nothing else is reachable.
    """

    return _vm_name(frame, index, push_null=push_null)

def _vm_class_store(frame, name, value):
    """``STORE_NAME``: write to the class namespace, or the module namespace."""

    if frame.class_ns is not None:
        frame.class_ns[name] = value
    else:
        frame.locals[name] = value

def _vm_class_delete(frame, name):
    """``DELETE_NAME``: remove the binding from whichever namespace owns it."""

    if frame.class_ns is not None:
        frame.class_ns.pop(name, None)
    else:
        frame.locals.pop(name, None)

def _vm_raise(frame, exc):
    """Route ``exc`` to the frame's own handler, or let it escape.

    Both CPython shapes hand the unwinder's work to the interpreter.  Table mode leaves
    the exception on the stack **once**, exactly as CPython's unwinder does, with the
    ``lasti`` offset *below* it when the table entry asks for one.  That ordering is what
    the handler instructions expect: ``PUSH_EXC_INFO`` takes the exception from the top
    of the stack, and ``WITH_EXCEPT_START`` -- "call the function in position 4" -- then
    finds ``[.., __exit__, lasti, previous, exception]``, the exception on top and the
    callable three slots down.

    Pushing the exception twice, or above the ``lasti``, broke both: the leftover copy
    survived the cleanup (``TypeError: 'ValueError' object is not an iterator``), and a
    ``with`` whose ``__exit__`` refused to swallow re-raised ``previous`` -- usually
    ``None`` -- instead of the exception.  Block mode keeps its own five-copy
    convention, because the handler the 3.9 compiler emits consumes all five.
    """

    while True:
        # Record what this frame is handling: a bare ``raise`` re-raises it, and the
        # interpreter's own exception state says nothing here because the VM routes
        # exceptions instead of letting them propagate.
        frame.locals['__vm_exc_active__'] = exc
        # An exception that reaches this frame ends whatever delegation the frame was
        # suspended on: the sub-iterator is being unwound past (the handler entry below drops
        # it from the stack).  Leaving the receiver recorded would make a *later* throw into
        # this frame -- after it suspended on something else entirely -- be forwarded to a
        # receiver that is no longer there, and a finished one answers StopIteration, which
        # would look like a completed delegation.
        frame.awaited = _MISSING
        # And record it in the exception's own traceback, so a program that inspects one
        # sees the frames it wrote rather than the engine's.
        _vm_push_traceback(frame, exc)
        if _VM_EXC_MODE == 'table':
            # ABI 16: the exception table is a per-slot array, not a set of ranges -- a
            # permuted program has no ranges to test.  ``handler_at`` says which handler row
            # applies to the slot the frame is on (``-1`` for none) and ``handlers`` holds the
            # rows themselves, already in this program's slot space.
            rows = frame.code['handlers']
            index = frame.code['handler_at'][frame.lasti]
            if index < 0:
                # It leaves this frame: the interpreter is about to set its own exception
                # state for real, so the handler shim must stop answering for us.
                _vm_handling_drop(frame)
                raise exc
            handler, depth, lasti = rows[index]
            del frame.stack[depth:]
            if lasti:
                frame.stack.append(frame.lasti)
            frame.stack.append(exc)
            frame.pc = handler
            # A handler is now running in this thread: ``sys.exc_info()`` and the
            # ``traceback`` module have to see this exception, exactly as they would inside
            # an ``except`` block.
            _vm_handling_push(frame, exc)
            return
        if not frame.blocks:
            _vm_handling_drop(frame)
            raise exc
        kind, handler, level = frame.blocks.pop()
        del frame.stack[level:]
        if handler is None or kind == 'loop':
            continue
        # Block mode hands the handler the exception *five* times.  How many of those
        # copies the compiled handler actually consumes depends on its shape -- an
        # ``except`` that falls through uses one fewer than one that ``return``s through
        # ``ROT_FOUR``, and a handler with no ``as`` binding uses another fewer -- so the
        # count is *not* something the unwinder can balance on its own.  Whatever is left
        # over is discarded where the compiler says the handler ends: ``POP_EXCEPT``
        # truncates the stack back to the depth recorded here, which is the depth the
        # handler was entered at.  Leaving the residue in place is what made a later
        # ``for`` loop in the same frame call ``next()`` on a leaked exception
        # (``'ValueError' object is not an iterator``).
        frame.handler_level = level
        frame.handler_kind = kind
        for _copy in range(5):
            frame.stack.append(exc)
        frame.pc = handler
        _vm_handling_push(frame, exc)
        return
'''

_BINARY_TABLE = r'''

_VM_BINARY_IMPL = [
__BINARY_ENTRIES__
]
'''

_ENTRY = r'''

def _vm_exec_frame(frame):
    """Run a frame to completion and surface its RETURN_VALUE.

    ``_vm_exec`` returns the frame's value directly, so this helper never has to
    inspect ``frame.returned`` -- doing so raced with nested virtual calls that
    reuse the same slot.
    """
    return _vm_exec(frame)

def _vm_compare(op, left, right):
    if op == 0: return left < right
    if op == 1: return left <= right
    if op == 2: return left == right
    if op == 3: return left != right
    if op == 4: return left > right
    if op == 5: return left >= right
    if op == 6: return left in right
    if op == 7: return left not in right
    if op == 8: return left is right
    if op == 9: return left is not right
    if op == 10: return isinstance(left, right)
    raise RuntimeError('unknown comparison operand')

def _vm_make_function(frame, flags):
    """``MAKE_FUNCTION``: build a virtualized function from a code descriptor.

    The two supported CPython shapes differ, and both are handled here:

    ``3.11+``
        the stack holds the code descriptor alone; the function's name comes from
        the code object, and the optional closure/defaults/annotations follow.
    ``3.9``/``3.10``
        the stack holds the code descriptor *and* the qualified name above it, with
        the optional closure/defaults/annotations below that.

    The popped items are pushed outermost-first, so they are collected before the
    callable is built: the callable's signature is derived from the frame record and
    its parameter defaults are bound at construction time.
    """

    stack = frame.stack
    # The optional extras are pushed defaults-first and so are *popped* closure-first:
    # ``MAKE_FUNCTION`` reads the closure, then annotations, then keyword-only defaults,
    # then the defaults tuple.  3.9/3.10 additionally carry the qualified name on top of
    # the code descriptor; nothing else about the order differs, and reading them the other
    # way round put a closure tuple into ``__kwdefaults__`` -- "must be set to a dict
    # object" -- and shifted every default by one attribute.
    order = ((0x08, '__vm_cells__'), (0x04, '__annotations__'),
             (0x02, '__kwdefaults__'), (0x01, '__defaults__'))
    if _VM_VERSION[1] >= 11:
        spec = stack.pop()
        name = None
    else:
        name = stack.pop()
        spec = stack.pop()
    index = spec['frame'] if isinstance(spec, dict) else int(spec)
    popped = {}
    for bit, attribute in order:
        if flags & bit:
            popped[attribute] = stack.pop()
    record = _VM_CODE_LIST[index]
    if '__defaults__' in popped:
        # Carried on the frame record so the callable can be built with a
        # signature that already includes them.
        record['__vm_defaults__'] = tuple(popped['__defaults__'] or ())
    # A nested function reaches its free variables through the cells of the frame
    # that defines it, and the flat closure list is ``freevars + cellvars`` exactly
    # as the frame's own cell operands address it.  Without this the new callable
    # would start with no cells at all, and a body reading a captured variable would
    # see an empty cell and read ``None``.  The first ``len(freevars)`` cells are the
    # defining frame's; the callable's own ``cellvars`` have no counterpart yet.
    cells = tuple(
        _vm_cell(frame, slot, record)
        for slot in range(len(record.get('freevars') or ()))
    )
    fn = _vm_new_function(index, frame, cells or None)
    if cells:
        _vm_state(fn)[_STATE_CELLS] = cells
    for attribute, value in popped.items():
        if attribute == '__defaults__':
            continue
        if attribute == '__vm_cells__':
            # The closure cells belong in the state registry, not in ``__dict__``: a
            # decorator that copies ``__dict__`` would otherwise move them onto its wrapper.
            if value:
                _vm_state(fn)[_STATE_CELLS] = value
            continue
        if attribute == '__kwdefaults__':
            # Merged, never replaced.  The trampoline's three runtime slots are keyword-only
            # parameters whose defaults live in ``__kwdefaults__``; assigning the source's
            # own keyword-only defaults wholesale threw those away, which made the slots
            # *required* -- and any caller that is not the VM (``type.__call__`` filling
            # ``__init__``, a descriptor, ``sorted(key=...)``) then failed with
            # "missing N required keyword-only arguments: 'vm_kwargs', ...".
            merged = dict(getattr(fn, '__kwdefaults__', None) or {})
            merged.update(value or {})
            fn.__kwdefaults__ = merged
            continue
        setattr(fn, attribute, value)
    if name is not None:
        # 3.9/3.10 push the *qualified* name, and CPython uses it for ``__qualname__`` only:
        # ``__name__`` comes from the code object, which ``_vm_new_function`` already
        # applied.  Assigning the pushed value to both made a nested function report
        # ``('outer.<locals>.inner', 'outer.<locals>.inner')`` where CPython reports
        # ``('inner', 'outer.<locals>.inner')`` -- and 3.9 has no ``co_qualname`` for the
        # frame record to fall back on, so the pushed value really is the better one here.
        fn.__qualname__ = name
    return fn

def _vm_run_module(globals_):
    _vm_load()
    # Module code writes its names through STORE_NAME into the frame locals, so
    # for a module frame locals and globals must be the same namespace.  This
    # mirrors ``exec(code, globals, globals)``.
    #
    # The runtime's own names are re-exported into that namespace under a
    # reserved prefix so callables bound to the module can re-enter the VM.
    globals_['__pyobf_vm_registry__'] = _vm_registry
    globals_['__pyobf_vm_entry__'] = _vm_dispatch_entry
    globals_['__pyobf_vm_codes__'] = _VM_CODE_LIST
    frame = _Frame(_VM_CODE_LIST[_VM_ENTRY], globals_, globals_)
    return _vm_exec_frame(frame)

def _vm_entry(globals_=None):
    _vm_guard()
    _vm_load()
    if globals_ is None:
        globals_ = {'__name__': '__main__'}
    # Builtin lookup goes through the namespace, so make sure it is populated
    # even when the caller handed us a bare dict.
    globals_.setdefault('__builtins__', _b)
    globals_.setdefault('__name__', '__main__')
    return _vm_run_module(globals_)

def _vm_public_name():
    return _VM_CODE_LIST[_VM_ENTRY]['name']

# The declared way to run an artifact from somewhere else.  The guard below only fires when
# the artifact *is* ``__main__``, and every other name in this module is chosen per build,
# so a caller -- a harness, a host process, the native island loader -- needs one stable
# name to drive it with.  ABI-declared, therefore never renamed.
_VM_RUN = _vm_entry

if __name__ == '__main__':
    # The module's own globals are the execution namespace, mirroring a normally
    # executed script; ``__file__`` is only present when Python defined it.
    _vm_entry(globals())
'''

_BINARY_SYMBOLS = {
    'ADD': '+', 'SUBTRACT': '-', 'MULTIPLY': '*', 'MATRIX_MULTIPLY': '@',
    'TRUE_DIVIDE': '/', 'FLOOR_DIVIDE': '//', 'MODULO': '%', 'POWER': '**',
    'LSHIFT': '<<', 'RSHIFT': '>>', 'AND': '&', 'OR': '|', 'XOR': '^',
}

_INPLACE_METHODS = {
    'ADD': '__iadd__', 'SUBTRACT': '__isub__', 'MULTIPLY': '__imul__',
    'MATRIX_MULTIPLY': '__imatmul__', 'TRUE_DIVIDE': '__itruediv__',
    'FLOOR_DIVIDE': '__ifloordiv__', 'MODULO': '__imod__', 'POWER': '__ipow__',
    'LSHIFT': '__ilshift__', 'RSHIFT': '__irshift__', 'AND': '__iand__',
    'OR': '__ior__', 'XOR': '__ixor__',
}

def _binary_entries(verbs) -> str:
    """Emit the operator table as a list, in ``_binary_verb_keys()`` order.

    A dotted branch passes the operator's *index*, so the table is a list and the two
    are built from one ordering -- ``handler_module._binary_verb_keys()``.
    """

    lines: List[str] = []
    for verb in verbs:
        name = verb.replace('BINARY_', '').replace('INPLACE_', '')
        operator = _BINARY_SYMBOLS[name]
        if verb.startswith('INPLACE_'):
            method = _INPLACE_METHODS[name]
            lines.append(
                "    lambda left, right: (getattr(left, {!r})(right)"
                " if hasattr(left, {!r}) else left {} right),".format(
                    method, method, operator)
            )
        else:
            lines.append("    lambda left, right: left {} right,".format(operator))
    return '\n'.join(lines)

def _seal_operands(value, mask, counter):
    """Encode one operand tree: each integer carries the mask for its own position.

    XOR is its own inverse, so the runtime's ``_vm_ops`` is this function again.  Only integers
    and lists appear in operands -- a constant or name is addressed by slot, never carried by
    value -- which is what makes the transform total.  ``counter`` is a one-element list shared
    across the whole frame: the position that picks the mask keeps counting through the program
    rather than restarting per instruction, so the same number never stores the same bytes
    twice in one frame.
    """

    if value.__class__ is list:
        return [_seal_operands(item, mask, counter) for item in value]
    if value.__class__ is int:
        word = strength.operand_word(mask, counter[0])
        counter[0] += 1
        return value ^ word
    return value

def _seal(values, mask):
    """Seal a table of small integers for storage in the artifact."""

    return [int(value) ^ mask for value in values]

def _split_payload(data: bytes, rng) -> Tuple[List[str], List[int]]:
    """Split the payload for storage, shuffled, with a decoy part.

    Returns ``(parts, order)``: ``order`` names the parts to concatenate, in sequence.
    Anything not named in ``order`` is a decoy -- it keeps the artifact from having an
    obvious "this is the payload" region, at the cost of one extra blob.

    A shuffle that comes out as the identity order is redrawn.  With only three or four
    parts that happens often enough to matter -- one build in twenty-four for four parts
    -- and such an artifact stores the compressed payload contiguously and in order, which
    is the one arrangement this layer exists to avoid.  The differential gate caught it as
    a flaky "payload parts were not shuffled" rather than as anything semantic.
    """

    count = 3 if len(data) < 4096 else 4
    size = max(1, (len(data) + count - 1) // count)
    chunks = [data[start:start + size] for start in range(0, len(data), size)]
    while len(chunks) < count:
        chunks.append(b'')
    indices = list(range(len(chunks)))
    if len(indices) > 1:
        shuffled = list(indices)
        for _attempt in range(8):
            rng.shuffle(shuffled)
            if shuffled != indices:
                break
        else:
            # A tiny chance of repeated identity draws: rotate instead of looping.
            shuffled = indices[1:] + indices[:1]
        indices = shuffled
    decoy = _random_bytes(rng, max(16, size // 4))
    parts = [''] * (len(chunks) + 1)
    order = [0] * len(chunks)
    for position, source in enumerate(indices):
        order[source] = position
        parts[position] = chunks[source].hex()
    parts[-1] = decoy.hex()
    return parts, order

def _random_bytes(rng, size: int) -> bytes:
    return bytes(rng.randrange(256) for _ in range(size))

# Frame-record fields that are *descriptive*: they say what the code used to look like, and
# nothing about how it runs.  They are encoded in the payload and decoded once, at load, so
# a reader who gets past the mask does not immediately get the module's structure back --
# and so the payload is no longer a listing of the file it came from.
_META_TEXT_FIELDS = ('name', 'qualname', 'filename')
# The per-frame string pools.  ``names`` is the module's whole name pool, and the other three
# are its identifiers as well; together with ``consts`` they were the last readable text in a
# decoded payload -- an analyst who got past the mask could read the program's vocabulary
# straight out of the JSON, which is exactly what the identifier mangling exists to prevent on
# the source side.
_META_POOL_FIELDS = ('names', 'varnames', 'freevars', 'cellvars')
# Structure rather than data: both are plain integer lists that describe the frame's control
# flow -- which slots are inside a try region and where its handler is, and how the frame
# numbers its instructions.  ABI 15 masks them per position (``strength.encode_table``).
_META_TABLE_FIELDS = ('handlers', 'handler_at', 'perm')
# Keys inside an encoded constant that hold *encodings of themselves* rather than program text:
# the tag name, a float/complex repr, and a bytes hex.  Their values must survive as-is, and a
# recursive walk that encoded them would leave the loader unable to read its own tags.
_CONST_OPAQUE_KEYS = frozenset({'__const__', 'text', 'real', 'imag', 'hex'})

def _encode_pool_item(value: Any, key: int) -> Any:
    """One entry of a name pool: strings are encoded, anything else is left alone."""

    return strength.encode_meta(value, key) if isinstance(value, str) else value

_CHAIN_MUL = 0x9E3779B97F4A7C15
_CHAIN_ADD = 0x9DC5
_CHAIN_SEED = 0x2545F4914F6CDD1D

def _chain_step(state: int, value: Any) -> int:
    """承重链的一步：把"上一步的状态 + 本项的**明文**"揉成下一步的状态。

    与装载期那份（`builder._CORE_BODY` 里的 `_vm_chain_step`）必须**逐字对应**——两份实现是
    这份代码里唯一允许的手抄复制，理由与 `_vm_operand_word` / `strength.operand_word` 相同：
    运行时不能 import 构建期的包。任何一份抄错都会被"产物跑起来输出不对"当场抓住。
    """

    if value.__class__ is int:
        word = value & 0xFFFFFFFFFFFFFFFF
    elif value.__class__ is str:
        word = int.from_bytes(value.encode('utf-8')[:8].ljust(8, b'\x00'), 'little')
    elif value.__class__ is dict:
        kind = value.get('__const__')
        word = ((len(value) << 8) ^ len(kind)) if kind.__class__ is str else (len(value) << 8)
    else:
        word = 0x5EED
    return (state * _CHAIN_MUL + word + _CHAIN_ADD) & 0xFFFFFFFFFFFFFFFF

def _chain_consts(entries: List[Any], key: int, index: int) -> List[Any]:
    """把一帧的常量池串成**承重链**（N 切片）：整数项用"上一步状态"掩码，链随后推进。

    为什么这么做：链上每一项的掩码都依赖它**前面所有项的明文**，所以**删掉或跳过任一步**，
    后面的整数常量就全部解错——不是崩，而是静默给出错值。这样"把不清不楚的代码当噪声删掉"
    这条最省事的清理路线就不成立了（要删必须先读懂这一步）。链的推进只看**明文**，所以
    构建期与装载期是可逆的两遍。
    """

    state = (int(key) ^ ((index + 1) * _CHAIN_SEED)) & 0xFFFFFFFFFFFFFFFF
    out: List[Any] = []
    for entry in entries:
        if entry.__class__ is int:
            out.append(entry ^ state)
            state = _chain_step(state, entry)
        else:
            out.append(entry)
            state = _chain_step(state, entry)
    return out

def _encode_const_strings(value: Any, key: int) -> Any:
    """Encode every *program string* inside one encoded constant.

    Constants are already in the JSON form ``_encode_const`` produced, so the walk only has to
    know which parts are program text: a bare string is, the entries of an ``items`` list are,
    and the values under the tag/float/bytes keys are not.  The runtime decodes with the same
    walk before anything runs, so a virtualized ``LOAD_CONST`` still yields the original value.
    """

    if isinstance(value, str):
        return strength.encode_meta(value, key)
    if isinstance(value, list):
        return [_encode_const_strings(item, key) for item in value]
    if isinstance(value, dict):
        encoded = {}
        for name, item in value.items():
            if name in _CONST_OPAQUE_KEYS:
                # A tag, a float repr or a bytes hex: an encoding of itself, not program text.
                # Encoding one of these would leave the loader unable to read its own tags.
                encoded[name] = item
            else:
                encoded[name] = _encode_const_strings(item, key)
        return encoded
    return value

def _permute_slots(program, masks, lines, exctable, rng):
    """Store a frame's program in a per-build order and give every entry an explicit successor.

    Reading the table top to bottom used to *be* the execution order: an analyst who decoded the
    payload had the instruction stream, in order, one line per instruction.  Here the table is
    permuted, each entry carries the slot that runs next, and execution follows that chain --
    so the stored order says nothing about the order the code runs in, and the chain has to be
    followed (through jumps and into handlers) to recover anything.

    Everything absolute moves with the slots: the ``masks`` tree says which operands are slot
    indices and they are rewritten in place, the line table is permuted alongside, and the
    exception table's regions and handler entries are mapped.  Dropped slots are gone rather
    than kept as holes, so an index that named one snaps forward to the next instruction the
    frame actually has -- which is what the engine used to do by stepping over them at run time.
    """

    count = len(program)
    kept = [index for index in range(count) if masks[index] is not None]
    if not kept:
        return program, lines, exctable, 0
    # Resolve the line table's zeros before the slots move.  A zero entry means "the same line as
    # the previous instruction", which the runtime used to resolve by walking *backwards through
    # the program* -- and once the program is stored out of execution order, "the previous slot"
    # is a random instruction, so every multi-line statement reported a line from somewhere else
    # in the frame.  The values are filled in here, in the order that still means something, and
    # the runtime's lookup becomes a plain index.
    resolved = list(lines)
    last = 0
    for index in range(len(resolved)):
        if resolved[index]:
            last = resolved[index]
        elif last:
            resolved[index] = last
    lines = resolved
    order = list(range(len(kept)))
    rng.shuffle(order)
    if len(order) > 1 and order == list(range(len(order))):
        order = order[1:] + order[:1]
    forward = {}
    for position, old in enumerate(kept):
        forward[old] = order[position]
    # A dropped slot, or an index past the end, means "the next instruction the frame has".
    snapped = []
    cursor = 0
    for index in range(count + 1):
        while cursor < len(kept) and kept[cursor] < index:
            cursor += 1
        snapped.append(cursor)
    def slot_of(old):
        if old in forward:
            return forward[old]
        position = snapped[min(max(old, 0), count)]
        return order[position] if position < len(order) else len(kept) - 1

    def move(value, mask):
        if isinstance(mask, list):
            if not isinstance(value, list):
                return value
            return [move(item, mask[position] if position < len(mask) else None)
                    for position, item in enumerate(value)]
        if mask and isinstance(value, int):
            return slot_of(int(value))
        return value

    stored: List[Any] = [None] * len(kept)
    stored_lines: List[Any] = [0] * len(kept)
    for position, old in enumerate(kept):
        operands = move(program[old][1], masks[old])
        following = None
        for candidate in range(old + 1, count):
            if masks[candidate] is not None:
                following = forward[candidate]
                break
        stored[order[position]] = [program[old][0], operands,
                                   following if following is not None else -1]
        if position < len(lines):
            stored_lines[order[position]] = lines[old]
    # An exception table is a *range* query -- "is this slot inside a region, and where does that
    # region's handler start" -- and a permuted table has no ranges left to ask about: the slots
    # belonging to one region are scattered, so `start <= slot < end` means nothing.  It is
    # resolved into a per-slot array instead: one row per distinct handler, and one index per
    # slot saying which row applies (``-1`` for none).  That is O(1) at run time, and it takes
    # the region structure out of the payload with it -- there are no intervals left to read.
    #
    # The lookup itself is done in the *original* slot space, where the regions are still
    # ranges: mapping the boundaries first and testing the old index against them compares two
    # different spaces, which put handlers one row off (a frame entered a cleanup path with the
    # wrong depth and the opcode there reported "COPY 3 with stack 2").
    rows: List[Any] = []
    row_of: Dict[Tuple[int, int, int], int] = {}
    at: List[int] = [-1] * len(kept)
    for position, old in enumerate(kept):
        chosen = None
        for start, end, handler, depth, lasti in exctable:
            if int(start) <= old < int(end):
                chosen = (slot_of(int(handler)), int(depth), int(lasti))
                break
        if chosen is None:
            continue
        index = row_of.get(chosen)
        if index is None:
            index = len(rows)
            row_of[chosen] = index
            rows.append(list(chosen))
        at[order[position]] = index
    # A frame starts at its first instruction, which is no longer slot 0 once the table is
    # permuted.  The loader is told where that is, because nothing about the storage order can
    # say it any more.
    return stored, stored_lines, rows, at, slot_of(0)

def _encode_metadata(payload: Dict[str, Any], key: int, rng) -> Dict[str, Any]:
    """A serialization copy of ``payload`` with its descriptive fields encoded.

    The caller's payload is left alone: the build reads it (the program rewrite, the fused
    groups) and callers such as ``transform`` report from it, so mutating it in place would
    make the artifact and the report disagree about what was built.

    Six things change:

    * ``name``/``qualname``/``filename`` become XORed hex, decoded once by the loader;
    * ``lines`` becomes a masked line table, for the same reason -- a line table plus the
      first line reconstructs the shape of the original file;
    * the top-level ``entry_name`` is encoded the same way;
    * the string pools ``names``/``varnames``/``freevars``/``cellvars`` are encoded entry by
      entry, and so is every string constant, so a decoded payload no longer lists the
      program's vocabulary;
    * the handler vocabulary stops being spelled out: ``handler_keys`` (every instruction
      name the build uses) is replaced by its *count*, and ``superops`` (the fused groups)
      by their lengths.  The runtime consumes neither -- dispatch is by numeric id and the
      fused bodies travel in ``_VM_SUPEROP_BODIES`` -- so the only readers were humans.
    """

    meta_mask = rng.randrange(1, 1 << 30)
    frames = []
    for index, frame in enumerate(payload['frames']):
        copy = dict(frame)
        for field in _META_TEXT_FIELDS:
            value = copy.get(field)
            if isinstance(value, str):
                copy[field] = strength.encode_meta(value, key)
        lines = copy.get('lines')
        if isinstance(lines, list):
            copy['lines'] = strength.encode_meta_ints(lines, key, meta_mask)
        # ABI 16 dropped ``skip``: the placeholders it described no longer exist, so there is
        # nothing left to hide and nothing to decode.
        # ABI 15: the frame's *structure* tables -- the exception table and the id permutation --
        # are masked the same way, keyed with the frame's own operand mask.  They are the last
        # plain lists that describe control flow rather than data.
        for field in _META_TABLE_FIELDS:
            table = copy.get(field)
            if isinstance(table, list) and table:
                copy[field] = strength.encode_table(table, int(copy.get('opmask') or 0))
        for pool in _META_POOL_FIELDS:
            entries = copy.get(pool)
            if isinstance(entries, list):
                copy[pool] = [_encode_pool_item(item, key) for item in entries]
        consts = copy.get('consts')
        if isinstance(consts, list):
            # N 切片（承重链）：先按键编码字符串常量，再把整条常量池串成链——链上每一项的
            # 掩码依赖前面所有项的明文，删/跳任一步都会让后面的整数解错（见 `_chain_consts`）。
            copy['consts'] = _chain_consts(
                [_encode_const_strings(item, key) for item in consts], key, index)
        frames.append(copy)
    encoded = dict(payload)
    encoded['frames'] = frames
    encoded['meta_mask'] = int(meta_mask)
    entry_name = encoded.get('entry_name')
    if isinstance(entry_name, str):
        encoded['entry_name'] = strength.encode_meta(entry_name, key)
    encoded['handler_count'] = len(payload.get('handler_keys') or ())
    encoded.pop('handler_keys', None)
    encoded['superops'] = [len(group) for group in payload.get('superops') or ()]
    # Keys last: every decision above was made by looking at key names, so the schema is
    # rewritten only once nothing else needs to read it.  The loader undoes this first.
    return strength.encode_keys(encoded, key)

def _rt_slots(rng, count: int = 2) -> List[str]:
    """Distinct spellings for the hidden keyword slots a generated trampoline carries.

    The ``vm_`` prefix is load-bearing rather than cosmetic: ``_vm_trampoline_shape``
    refuses to reuse a source parameter name that starts with it, which is what keeps a
    virtualized function's own parameter from colliding with a slot the runtime has to
    fill in.  Drawing the rest per build means the artifact does not spell out which two
    hidden keywords a trampoline carries.
    """

    slots: List[str] = []
    while len(slots) < count:
        candidate = 'vm_{}{}'.format(
            rng.choice('abcdefghijklmnopqrstuvwxyz'), rng.randrange(100, 1000))
        if candidate not in slots:
            slots.append(candidate)
    return slots

def _apply_rename_map(text: str, mapping: Dict[str, str]) -> str:
    """按改名表改一段**源码文本**里的标识符（只动 NAME token）。

    载荷里的引擎源码是数据，`harden` 看不到它；但外壳里的引用会被改名，所以两边必须用
    同一张表。只替换 tokenizer 认定的 NAME，字符串/注释里的同名文本不动。
    """

    import io as _io
    import tokenize as _tokenize

    if not mapping:
        return text
    out = []
    last = (1, 0)
    try:
        tokens = list(_tokenize.generate_tokens(_io.StringIO(text).readline))
    except (_tokenize.TokenError, IndentationError, SyntaxError):
        return text
    lines = text.split('\n')

    def _cut(start, end):
        (sr, sc), (er, ec) = start, end
        if sr == er:
            return lines[sr - 1][sc:ec]
        parts = [lines[sr - 1][sc:]]
        parts.extend(lines[sr:er - 1])
        parts.append(lines[er - 1][:ec])
        return '\n'.join(parts)

    # 属性名不能改：`harden` 的改名器只碰 Name/arg/函数名/类名/异常名/global/nonlocal/
    # import 别名/关键字实参名，**不碰 `ast.Attribute.attr`**。而 token 流里 `frame.code`
    # 的 `code` 也是一个 NAME——第一版就是在这里把属性名改成 `_qRa`，于是
    # `'_Lf' object has no attribute '_qRa'`。判据：前一个有效 token 是 `.` 就跳过。
    previous_significant = None
    for token in tokens:
        if token.type in (_tokenize.NL, _tokenize.NEWLINE, _tokenize.COMMENT,
                          _tokenize.INDENT, _tokenize.DEDENT):
            continue
        is_attribute = (previous_significant is not None
                        and previous_significant.type == _tokenize.OP
                        and previous_significant.string == '.')
        if is_attribute or token.type != _tokenize.NAME or token.string not in mapping:
            previous_significant = token
            continue
        out.append(_cut(last, token.start))
        out.append(mapping[token.string])
        last = token.end
        previous_significant = token
    out.append(_cut(last, (len(lines), len(lines[-1]))))
    return ''.join(out)

def _engine_identifiers(text: str) -> set:
    """引擎源码里出现的所有标识符（给 `harden` 的保留集用）。

    载荷里的代码不会被 harden 改名（它是数据），所以外壳必须原样引用这些名字。
    """

    import io as _io
    import tokenize as _tokenize

    names = set()
    try:
        for token in _tokenize.generate_tokens(_io.StringIO(text).readline):
            if token.type == _tokenize.NAME:
                names.add(token.string)
    except (_tokenize.TokenError, IndentationError, SyntaxError):
        return names
    return names

def _anti_trace_mode(value: Any) -> str:
    """把 ``anti_trace`` 归一化成档位字符串（兼容旧的布尔调用方）。

    ``True`` / ``'decoy'`` -> ``'decoy'``：静默换档、结果不变（**新默认**）；
    ``False`` / ``'off'`` -> ``'off'``：不检测；
    ``'refuse'`` -> 旧行为：检测到 tracer/profiler/monitoring 直接拒绝运行。
    """

    if isinstance(value, str):
        if value not in ('off', 'decoy', 'refuse'):
            raise ValueError(
                "anti_trace must be 'off', 'decoy' or 'refuse' (got %r)" % (value,)
            )
        return value
    return 'decoy' if value else 'off'

def _shell_load_closure(shell_text: str) -> set:
    """装载路径能碰到的**外壳顶层名字**（传递闭包）。

    根是"定义之外的模块级语句"：那正是 import 期间会执行的东西（常量赋值、`_VM_RUN = ...`
    绑定、`if __name__ == '__main__'` 里的 `_vm_entry(...)`）。从这些根出发沿"函数体里出现的
    `Name`"做传递闭包，落进闭包的名字必须在装载期存在；没落进去的顶层定义只在运行期被调用
    （引擎里的分派循环、trampoline、异常路径……），可以搬进载荷。
    """

    import ast as _ast

    tree = _ast.parse(shell_text)
    defs = {}
    for node in tree.body:
        name = getattr(node, 'name', None)
        if name:
            defs[name] = node
    graph = {
        name: {child.id for child in _ast.walk(node) if isinstance(child, _ast.Name)}
        for name, node in defs.items()}
    roots = set()
    for node in tree.body:
        if getattr(node, 'name', None) is None:
            roots |= {child.id for child in _ast.walk(node) if isinstance(child, _ast.Name)}
    seen, stack = set(), list(roots)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        stack.extend(graph.get(name, ()))
    return {name for name in defs if name in seen}

def _split_shell_runtime(shell_text: str, enabled: bool = True):
    """``(剩下的外壳, 搬走的那段源码)``：把运行期机器挪出可读面。

    **为什么值得做**：外壳是读者唯一能直接读到的部分，载荷要过掩码+压缩。把运行期机器
    （trampoline、调用/绑定、类构造、局部槽位与常量表那一族）搬进载荷，可读面直接砍掉一截，
    顺带产物也小一点（同一段文本变成压缩数据而不是明文躺着）。

    **判据不是猜的**：搬哪些名字由 `_shell_load_closure` 在构建期算出来——装载闭包之外的顶层
    定义才允许搬。搬完还自证一次：**剩下的外壳文本里不得再出现这些名字**（整体词、且不是属性
    访问），违反了就在这里炸，而不是等到 import 期 NameError。

    ABI 声明的名字（`_VM_*`）与任何在闭包里的定义一律留在外壳。
    """

    import ast as _ast
    import re as _re

    if not enabled or not shell_text.strip():
        return shell_text, ''
    from .runtime_abi import ABI_CONSTANT_NAMES as _abi_names

    tree = _ast.parse(shell_text)
    keep = _shell_load_closure(shell_text) | set(_abi_names)
    lines = shell_text.split('\n')
    spans = []
    for node in tree.body:
        name = getattr(node, 'name', None)
        if not name or name in keep:
            continue
        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef)):
            spans.append((node.lineno - 1, getattr(node, 'end_lineno', node.lineno), name))
    if not spans:
        return shell_text, ''
    moved_names = [name for _start, _end, name in spans]
    drop = set()
    for start, end, _name in spans:
        drop.update(range(start, end))
    # 定义上方的注释块跟着一起搬：注释属于这段代码，留在原处会变成悬空说明。
    for start, _end, _name in spans:
        cursor = start - 1
        while cursor >= 0 and (lines[cursor].lstrip().startswith('#') or not lines[cursor]):
            drop.add(cursor)
            cursor -= 1
    rest = '\n'.join(line for index, line in enumerate(lines) if index not in drop)
    moved = '\n\n'.join('\n'.join(lines[start:end]) for start, end, _name in spans)
    # 自证：剩下的外壳里不能再有对它们的**引用**。判据走 AST 而不是正则——注释与 docstring
    # 里提到某个名字（例如"``_vm_value`` 现在住在载荷里"这种说明）不是引用，正则会把说明文
    # 当泄漏报红（第一版就是这么误报的）。
    still_referenced = {
        child.id for child in _ast.walk(_ast.parse(rest)) if isinstance(child, _ast.Name)}
    leaked = sorted(set(moved_names) & still_referenced)
    if leaked:
        raise RuntimeError(
            'shell runtime split would remove {} but the remaining shell still '
            'references it'.format(', '.join(leaked)))
    return rest, '\n\n' + moved + '\n'

def build_runtime_source(
    payload: Dict[str, Any],
    *,
    seed: int,
    obfuscate: bool = True,
    entry_index: Optional[int] = None,
    exception_mode: Optional[str] = None,
    version: Optional[Sequence[int]] = None,
    anti_trace: Any = 'decoy',
    engine_in_payload: bool = True,
    shell_runtime_in_payload: bool = True,
    mangle: bool = True,
    ticket: Optional[str] = None,
    ticket_env: str = 'PYO_VM_TICKET',
    name_map_out: Optional[Dict[str, str]] = None,
) -> str:
    """Return the complete generated runtime for ``payload``.

    ``ticket`` (脚本绑定) binds the artifact to one environment: the string is mixed into the
    payload key, so an artifact built with a ticket only decodes where that ticket is available
    -- read at load time from the environment variable named by ``ticket_env``.  Nothing about
    the ticket is published: a wrong one fails the payload's integrity tag and stops with a bare
    ``RuntimeError``.  An empty ``ticket`` (the default) builds an unbound artifact.
    """

    keys = handler_module.handler_keys()
    slot_of: Dict[str, int] = {key: index for index, key in enumerate(keys)}
    # Binary verbs share one branch but keep their own remappable ids.
    for verb in sorted(set(op.BINARY_VERBS.values())):
        if verb in slot_of and 'BINARY_OP' in slot_of:
            slot_of[verb] = slot_of['BINARY_OP']

    used = sorted({key for frame in payload['frames'] for key, _ops in frame['program']})
    missing = [key for key in used if key not in slot_of]
    if missing:
        raise RuntimeError('payload uses handlers with no implementation: {}'.format(missing))

    rng = random.Random(int(seed) ^ 0x564D5F52554E5449)
    # The id space is shared with the encoder so payload ids and the selector
    # table are two views of one permutation (see ``vm.isa``).
    id_of: Dict[str, int] = isa.instruction_ids(seed)
    selector_entry = isa.selector_table(seed)

    # Rewrite the program so every instruction carries its stored id.  This is
    # the only place handler-key names appear in the payload, so replacing them
    # here keeps the artifact free of readable instruction names.
    #
    # Three layers are applied in the same pass, each of which changes what a static
    # reader sees without changing what the program computes:
    #
    # * every frame gets its own rotation of the id space, so one instruction is not
    #   the same number in two frames and a signature lifted from one frame names
    #   nothing in the next;
    # * every frame's operands are XORed with a per-frame mask, so the payload holds no
    #   literal constant slots, name indices, jump targets or call geometries;
    # * the dispatch tables themselves are stored sealed and materialised by the
    #   loader, so the id space and the shard assignment are not readable at rest.
    id_space = len(keys)
    seal = rng.randrange(1, 1 << 30)
    # Every frame numbers instructions with its own keyed *permutation* of the shared id space.
    #
    # This used to be a rotation, ``(id + salt) % n``, which is weaker than it looks: a rotation
    # preserves differences, so two instructions that are adjacent in the plain id space stay
    # adjacent in every frame, and one known plaintext/ciphertext pair recovers the salt and
    # with it every other id in that frame.  A drawn permutation has neither property -- the
    # relation between two stored ids says nothing about the relation between the instructions,
    # and one recovered pair names exactly one entry.
    #
    # Distinctness still matters: two frames that drew the same permutation would let an
    # instruction lifted from one name the same instruction in the other, which is what the
    # layer exists to prevent.  Each permutation is therefore compared against its predecessors
    # (and against the identity) before it is accepted.
    frames = payload['frames']
    drawn: List[Tuple[int, ...]] = []
    identity = tuple(range(id_space))
    for frame in frames:
        permutation = identity
        for _attempt in range(16):
            candidate = list(identity)
            rng.shuffle(candidate)
            key = tuple(candidate)
            if key != identity and key not in drawn:
                permutation = key
                break
        else:
            # A permutation space this small (or a pathological run of draws): rotate the last
            # one instead of looping, which still differs from every predecessor.
            shift = (len(drawn) % max(1, id_space - 1)) + 1
            permutation = tuple(identity[shift:] + identity[:shift])
        drawn.append(permutation)
        opmask = rng.randrange(1, 1 << 30)
        frame['perm'] = list(permutation)
        frame['opmask'] = opmask
        # ABI 16: the program table's *storage order* stops being its execution order.  The
        # placeholders the encoder kept for dropped instructions go away with it -- their only
        # job was to keep every index meaningful, and an explicit successor per entry does that
        # without leaving a table of holes for a reader to line up with the original bytecode.
        mask = frame.pop('_index_mask', None)
        if mask is not None:
            (frame['program'], frame['lines'], frame['handlers'],
             frame['handler_at'], entry_slot) = _permute_slots(
                frame['program'], mask, frame['lines'], frame.get('exctable') or [], rng)
            frame.pop('skip', None)
            frame.pop('exctable', None)
            # One value, masked with the first word of the frame's own schedule: a reader who
            # decodes the program still should not be handed "execution starts here" for free.
            frame['entry_slot'] = int(entry_slot) ^ strength.operand_word(opmask, 0)
        program = []
        # One counter for the whole frame: the operand mask is a function of position, and
        # the position keeps counting from instruction to instruction -- through each entry's
        # operands and then its successor, which is the order the loader decodes them in.
        counter = [0]
        for entry in frame['program']:
            stored = permutation[id_of[entry[0]]]
            program.append([stored, _seal_operands(entry[1], opmask, counter),
                            _seal_operands(entry[2], opmask, counter)])
        frame['program'] = program

    # The mask schedule's start is the only secret the loader needs, and the metadata
    # encoding derives from the same value, so it is drawn before the payload is serialized.
    # ``obfuscate=False`` only makes both transforms identity-like for debugging; the loader
    # path exercised is the same one.
    key = strength.start_key(seed) if obfuscate else 0
    # 脚本绑定：票据只混进**载荷密钥**，``_VM_KEY``（发布出去的那个）保持原值——装载期先读环境
    # 变量里的票据、算出同一份偏移、再自己异或回去。于是绑定不改变产物里任何"可读的东西"，
    # 只是让没有票据的环境连第一块明文都还原不出来（完整性标签随即使其失败关闭）。
    payload_key = key
    if ticket:
        payload_key = (key ^ strength.ticket_key(ticket)) & 0xFFFFFFFFFFFFFFFF

    # 引擎源码（分片函数 + 超算子 + helper）在 ABI 17 里进载荷。它是本仓库最大的一块可读
    # 语义：实测 dispatch 130,977 + helper 57,593 字符，对一个小脚本就是产物字符数的 ~95%。
    # `engine_in_payload=False` 是回退开关（调试/兼容用）。**注意**：引擎源码要被同一张改名表
    # 改过（见下面 provisional 那段），否则外壳（会被 harden 改名）与载荷（harden 看不到）
    # 对不上号——第一版就是这么炸的：`NameError: _MISSING`。
    dispatch = handler_module.dispatch_source(
        seed, variants=int(getattr(handler_module, 'SHARD_VARIANTS', 1) or 1))
    engine_blocks = (
        dispatch,
        handler_module.superop_body_source(payload.get('superops') or (), seed),
        handler_module.helper_source(),
    )
    engine_text = '\n'.join(engine_blocks) if engine_in_payload else ''

    # The operator table is indexed by position in this list, which is the same list
    # ``handlers.slot_table`` numbers its fused/opcode branches from, so one ordering
    # decides both.
    binary_verbs = handler_module._binary_verb_keys()
    # Two indirection tables instead of one long chain: the first names the shard a
    # slot lives in, the second turns a shard index into the function that dispatches
    # that shard -- and that function tests only its own slots, in an order that is not
    # the slot order.  The first table is indexed by slot, the second by shard, which
    # is why ``_vm_dispatch`` looks up twice.
    slot_count = len(handler_module.slot_table())
    shard_of_slot, buckets = strength.shard_map(slot_count, seed, handler_module.SHARDS)
    shard_table = [
        handler_module.shard_function_name(index) for index in range(len(buckets))
    ]
    # `dispatch` 已经在打包前算好了（引擎源码要进载荷），这里只做**构建期一致性校验**：
    # 两张表和生成出来的分片函数必须来自同一次 `shard_map`。
    for index, bucket in enumerate(buckets):
        header = 'def {}(frame, target, stack, code, ops):'.format(shard_table[index])
        if header not in dispatch:
            raise RuntimeError(
                'dispatch shard {} is missing from the generated engine'.format(index))
        for slot in bucket:
            if shard_of_slot[slot] != index:
                raise RuntimeError(
                    'slot {} is listed in shard {} but maps to shard {}'.format(
                        slot, index, shard_of_slot[slot]))
    if len(shard_of_slot) != slot_count:
        raise RuntimeError(
            'shard table covers {} slots, handler table has {}'.format(
                len(shard_of_slot), slot_count))
    rt_enter, rt_fn = _rt_slots(rng)

    def _build_core(parts_repr, order_repr, key_repr, chunks_repr, tag_repr):
        """把载荷相关的五个字面量换成本次构建的值（其余替换与载荷无关）。"""

        return (
            _CORE
            .replace('__ABI__', repr(RUNTIME_ABI_VERSION))
            .replace('__VERSION__', repr(list(version or payload['version'])))
            .replace('__EXC_MODE__', repr(exception_mode or payload['exception_mode']))
            .replace('__SELECTOR__', repr(_seal(selector_entry, seal)))
            .replace('__SHARD_OF__', repr(_seal(shard_of_slot, seal)))
            # Placeholders, one per shard, spelled as a literal so a checker can read the
            # table's *shape* without running the artifact; the generated engine binds the
            # functions themselves once they exist.
            .replace('__SHARDS__', repr([None] * len(shard_table)))
            .replace('__SEAL__', repr(seal))
            .replace('__ANTI_TRACE__', repr(_anti_trace_mode(anti_trace)))
            .replace('__ENGINE_IN_PAYLOAD__', repr(bool(engine_in_payload)))
            .replace('__REFUSAL__', repr(
                'refusing to run under an active tracer'
                if _anti_trace_mode(anti_trace) == 'refuse' else None))
            # 脚本绑定：只在真的绑定时才内置环境变量名（空串 => 运行时整段跳过）。
            .replace('__TICKET_ENV__', repr(ticket_env if ticket else ''))
            .replace('__RT_ENTER__', repr(rt_enter))
            .replace('__RT_FN__', repr(rt_fn))
            .replace('__ENTRY__',
                     repr(payload['entry'] if entry_index is None else entry_index))
            .replace('__PARTS__', parts_repr)
            .replace('__ORDER__', order_repr)
            .replace('__KEY__', key_repr)
            .replace('__CHUNKS__', chunks_repr)
            .replace('__CHUNK__', repr(int(strength.CHUNK_BYTES)))
            .replace('__MUL__', repr(int(strength.LCG_MUL)))
            .replace('__ADD__', repr(int(strength.LCG_ADD)))
            # N 切片（承重链，见 `_chain_consts` / `_vm_const_chain`）：装载期那份要与构建期
            # 逐字一致，所以常量也走占位符替换，避免两处各写一遍数字。
            .replace('__CHAIN_MUL__', repr(int(_CHAIN_MUL)))
            .replace('__CHAIN_ADD__', repr(int(_CHAIN_ADD)))
            .replace('__CHAIN_SEED__', repr(int(_CHAIN_SEED)))
            .replace('__TAG__', tag_repr)
        )

    binary_entries_src = _binary_entries(binary_verbs)
    binary_table = _BINARY_TABLE.replace('__BINARY_ENTRIES__', binary_entries_src)

    def _assemble_presplit(core_text):
        """拆分**之前**的外壳：改名表要在这份上求，才能盖住要搬走的那族定义。"""

        return '\n'.join((
            HEADER,
            _IMPORTS,
            core_text,
            _FRAME_AND_ENGINE,
            # ABI 17：引擎源码（分片函数 + 超算子 + helper）已经在载荷里，外壳不再内联它们。
            # `engine_in_payload=False` 时回退到旧布局（调试/兼容用）。
            '' if engine_in_payload else engine_blocks[0],
            '' if engine_in_payload else engine_blocks[1],
            '' if engine_in_payload else engine_blocks[2],
            binary_table,
            _ENTRY,
        ))

    def _assemble(core_text):
        shell = _assemble_presplit(core_text)
        # 外壳里"运行期才用得到"的定义改由载荷承载（实测可读面 −30%、产物也小一截）。
        # 回退开关见 `shell_runtime_in_payload`；`engine_in_payload=False` 时不做（那种布局
        # 本来就把引擎内联在外壳里，搬来搬去没有意义）。
        if not (engine_in_payload and shell_runtime_in_payload):
            return shell, ''
        return _split_shell_runtime(shell)[:2]

    reserved = set(mangle_module.payload_strings(payload))
    engine_mapping: Dict[str, str] = {}
    moved_provisional: Optional[str] = None
    if engine_in_payload:
        # ABI 17 的关键一步：**引擎源码必须被同一张改名表改过**。
        #
        # `mangle.harden` 只改外壳——载荷是数据，它看不见。而 `reserved` 的语义是
        # "不要**生成**这些拼写"，不是"不要改这些名字"（见 mangle.py:318-324 的取舍说明），
        # 所以把引擎标识符塞进 reserved 挡不住改名：外壳里的 `_MISSING` 照样被改掉，
        # 载荷里的引用当场断（第一版实测 `NameError: _MISSING`）。
        #
        # 办法：先用**同样模板 + 占位载荷字面量**求一次映射（载荷字面量只是字面量，
        # 不影响绑定名集合，所以映射与最终那次完全一致），把引擎源码按它改一遍，再打包。
        #
        # 注意求映射用的是**拆分前**的外壳：搬进载荷的那族定义也要在表里，否则它们的名字会
        # 以字面拼写进载荷（可读、且比改过名的原文长）——实测那样产物反而 +5KB。
        provisional_full = _assemble_presplit(_build_core('[]', '[]', '0', '0', "''"))
        _shell, moved_provisional = (
            _split_shell_runtime(provisional_full) if shell_runtime_in_payload
            else (provisional_full, ''))
        # 搬进载荷的那段运行期机器**接在引擎后面**：它的函数体引用外壳的绑定名，所以改名那次
        # 必须吃同一张表；`mangle=False`（调试路径）则原样接上——**这条路径以前漏了**，
        # 于是 `--no-mangle` 的产物会把搬走的那族定义整段丢掉（`test_chain_evidence.py` 一跑就炸
        # `NameError: name '_vm_program' is not defined`）。
        if moved_provisional:
            if mangle:
                engine_text = engine_text + mangle_module.apply(
                    moved_provisional, engine_mapping, drop_docs=True)
            else:
                engine_text = engine_text + moved_provisional
        if mangle:
            engine_text = _apply_rename_map(engine_text, engine_mapping)
            # 注释和 docstring **不跟着载荷走**。S1b 把引擎搬进载荷时漏了这一步，而引擎模板里的
            # 注释正是"写给读源码的人"的：`# ``BINARY_SUBSCR``: ...`、``YIELD_VALUE`` 挂起……
            # 于是"算子词表去名化"（`_VM_BINARY_IMPL` 按索引寻址、产物里不出现 `BINARY_ADD`）
            # 被同一份载荷里的注释原样泄漏回去——`test_metadata_evidence.py` 实测抓到 5 个指令名，
            # 它只要求"解出载荷后也看不到指令名"。这里复用外壳那条通路（`mangle.apply` 的 AST
            # 一轮：丢 docstring + `ast.unparse` 天然不带注释），于是载荷里的引擎与外壳同标准：
            # 顺带把 190KB 文本压小（注释/空行/格式），编译与解压都更快。
            engine_text = mangle_module.apply(engine_text, {}, drop_docs=True)
    elif mangle:
        # 引擎内联在外壳里（回退布局）：没有载荷里的引擎文本要改名，harden 会在最后统一处理。
        pass

    json_bytes = json.dumps(_encode_metadata(payload, payload_key, rng), separators=(',', ':'),
                            sort_keys=True).encode('utf-8')
    engine_bytes = engine_text.encode('utf-8')
    # ABI 17 布局：[json 长度(8)][json][引擎源码]。长度前缀而不是分隔符：JSON 里的字节
    # 什么都可能出现，而 8 字节头让装载期一刀切开。
    raw = (len(json_bytes).to_bytes(8, 'big') + json_bytes + engine_bytes
           if engine_in_payload else json_bytes)
    digest = hashlib.blake2s(raw, digest_size=16).hexdigest()
    # ABI 17：**先压缩、再掩码**。旧顺序（先掩码再 zlib）等于让 zlib 去压随机字节——
    # 一点都压不动，然后还要 hex 翻倍。JSON 载荷小的时候没人注意，S1b 把 188KB 引擎源码
    # 放进来之后这个浪费直接让产物从 204KB 涨到 382KB。换了顺序才是"压缩真正生效"。
    packed = zlib.compress(raw, 9)
    chunks = (len(packed) + strength.CHUNK_BYTES - 1) // strength.CHUNK_BYTES or 1
    # Each chunk's key is chained from the previous chunk's *plaintext*, so a whole-payload
    # key recovery reveals nothing past the first chunk and the mask cannot be reproduced
    # without consuming the bytes in order.
    masked = strength.mask_payload(packed, payload_key, strength.CHUNK_BYTES)
    payload_parts, payload_order = _split_payload(masked, rng)

    core = _build_core(repr(payload_parts), repr(payload_order), repr(key), repr(int(chunks)),
                       repr(digest))
    source, moved_final = _assemble(core)
    if moved_provisional is not None and moved_provisional != moved_final:
        # 两次装配（占位载荷 / 真实载荷）必须搬走同一段：不一致说明"哪些定义属于装载期"
        # 这个判断被某次改动影响了，而引擎里那份是按**占位那次**改的名——宁可构建期炸。
        raise RuntimeError('shell runtime split drifted between the provisional and final shells')
    if not mangle:
        if name_map_out is not None:
            name_map_out.clear()
        return source

    # Last step, and the only one that edits the assembled text as a whole: the runtime's
    # own identifiers are renamed per build and its comments and docstrings are dropped,
    # so the design notes the templates carry stay in the templates.  Everything the
    # payload could name is reserved, which is what keeps a virtualized module from
    # writing over a renamed helper in the globals the two share.
    #
    # 拆分之后这里不再用 `harden`（它自己再求一次映射）：映射已经在**拆分前**的外壳上求过，
    # 搬走的那族定义也在表里，载荷里那份就是按它改的名。所以这里直接 apply 同一张表，并把
    # "两份外壳求出的映射必须一致"这条断言换成在**拆分前**的文本上复核——判据不变、时机更早。
    mapping = mangle_module.plan(_assemble_presplit(core), seed, reserved=reserved)
    hardened = mangle_module.apply(source, mapping, drop_docs=True)
    if engine_mapping and mapping != engine_mapping:
        # 两次求映射必须一致：不一致就说明"占位外壳"和"真实外壳"的绑定名集合不同，
        # 那么载荷里已经被改过的名字会和外壳对不上——宁可构建期炸，也不要运行期错。
        raise RuntimeError('engine rename map drifted between the planning and final shells')
    if name_map_out is not None:
        name_map_out.clear()
        name_map_out.update(mapping)
    return hardened
