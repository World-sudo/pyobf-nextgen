"""把 VM 与项目里已有的变换**显式组合**起来（先 VM 后平坦化，或反过来）。

背景：整条 `obfuscate()` 管线（CFF + 字符串仓库 + 垃圾块 + 完整性 + 反分析 + 函数级 VM…）
既慢又重，而且它注入的运行期守卫**不能**再被虚拟化——实测：20 行源码跑 maximum 要 167 秒、
9.9 MB；把它再喂给 VM 得到 60 MB 且运行期 `RuntimeError`。所以这里不做"管线套 VM"，
而是把**单个变换**做成可组合的积木：

* :func:`flatten_source`：只跑项目自己的控制流平坦化（``ControlFlowFlattener``），别的都不加；
* 于是可以"先平坦化后 VM"（载荷里的字节码本身就是状态机），也可以"先 VM 后平坦化"
  （被平坦化的是生成出来的引擎）。

两个方向都要过同一条判据：输出与原生逐字节一致。哪个方向可用由门禁说了算，不由直觉说了算。
"""

from __future__ import annotations

import ast
import contextlib
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, Optional, Tuple

# 平坦化档位沿用项目自己的 CFG 档案名（`pyobfuscator/core/config.py` 的 CFG_PROFILES）。
DEFAULT_FLATTEN_PROFILE = 'adaptive'

# B/C/D/E 四层的开关都集中在 `core/config.py`；这里只列出允许被调用方临时覆盖的名字，
# 键名与 config 完全一致（单点定义，不另立一套参数名）。
LAYER_OPTIONS: Tuple[str, ...] = (
    'CFG_STATE_DIMENSIONS',
    'CFG_DETOUR_BLOCKS_PER_REAL',
    'CFG_USE_OPAQUE_EQUALITY',
    'CFG_DISPATCH_SHAPE',
    'CFG_RETABLE_EVERY',
)

@dataclass(frozen=True)
class FlattenResult:
    """一次"只跑平坦化"的产物与这次构建的口径。

    ``source`` 是唯一必需的产物，其余字段是给调用方（CLI/报告）用的账：这次用了哪些层、
    摊平/跳过了多少个函数、放大了多少字节。字段是数据，不做判断——语义是否不变由差分门禁说。
    """

    source: str
    profile: str
    seed: int
    python: Tuple[int, int]
    stats: Dict[str, int] = field(default_factory=dict)
    layers: Dict[str, Any] = field(default_factory=dict)
    input_bytes: int = 0
    output_bytes: int = 0

@contextlib.contextmanager
def layer_overrides(overrides: Optional[Dict[str, Any]]) -> Iterator[Dict[str, Any]]:
    """临时改 `CFG_*` 层开关，退出时原样恢复（CLI 用；构建是单线程的）。"""

    overrides = dict(overrides or {})
    unknown = sorted(set(overrides) - set(LAYER_OPTIONS))
    if unknown:
        raise ValueError('unknown flatten layer option(s): {}'.format(', '.join(unknown)))
    try:
        from ..core import config as _config
    except ImportError:  # pragma: no cover - 没有 config 时平坦化器自己用内置默认值
        _config = None

    def effective() -> Dict[str, Any]:
        return {
            name: getattr(_config, name, None) if _config is not None else None
            for name in LAYER_OPTIONS
        }

    if not overrides:
        # 没有覆盖也要把**实际口径**交回去：报告里不能写"没指定"，那是参数不是事实。
        yield effective()
        return

    saved = {name: getattr(_config, name) for name in overrides if hasattr(_config, name)}
    try:
        for name, value in overrides.items():
            setattr(_config, name, value)
        yield effective()
    finally:
        for name, value in saved.items():
            setattr(_config, name, value)

def flatten_module(
    source: str,
    *,
    seed: int,
    profile: str = DEFAULT_FLATTEN_PROFILE,
    filename: str = '<flatten>',
    layers: Optional[Dict[str, Any]] = None,
) -> FlattenResult:
    """:func:`flatten_source` 的完整版：同样只跑平坦化，但把这次构建的账一起交回来。

    ``layers`` 是 ``CFG_*`` 的临时覆盖（见 :data:`LAYER_OPTIONS`），只影响这一次构建，
    返回的 ``FlattenResult.layers`` 是**实际生效**的取值（没覆盖的就是 config 里的当前值）。
    """

    from ..transforms.control_flow.flatten import ControlFlowFlattener
    from ..transforms.opaque import OpaquePredicateEngine

    with layer_overrides(layers) as effective:
        tree = ast.parse(source, filename=filename)
        engine = OpaquePredicateEngine(int(seed))
        flattener = ControlFlowFlattener(engine, int(seed), profile=profile)
        transformed = flattener.visit(tree)
        ast.fix_missing_locations(transformed)
        text = ast.unparse(transformed) + '\n'
        # 立刻编译一次：语法或作用域被改坏时在这里就报出来，而不是等到运行期。
        compile(text, filename, 'exec')
        stats = {name: int(value) for name, value in flattener.stats.items()}
    return FlattenResult(
        source=text,
        profile=profile,
        seed=int(seed),
        python=tuple(sys.version_info[:2]),
        stats=stats,
        layers=effective,
        input_bytes=len(source.encode('utf-8')),
        output_bytes=len(text.encode('utf-8')),
    )

def flatten_source(
    source: str,
    *,
    seed: int,
    profile: str = DEFAULT_FLATTEN_PROFILE,
    filename: str = '<flatten>',
) -> str:
    """Run only the control-flow flattener over ``source`` and return the new source.

    这是"一个变换"而不是"一条管线"：不加密字符串、不插垃圾块、不加完整性守卫、不做函数级 VM，
    所以它既快又能再被虚拟化。平坦化把函数体变成状态机（状态变量 + 分派循环），
    这也是它与全量 VM 组合时最有价值的地方：平坦化后的代码被整体虚拟化，载荷里就是状态机字节码。

    执行语义不变（差分门禁是判据）；失败时抛 ``ValueError``，由调用方决定是拒绝还是回退。
    """

    return flatten_module(
        source, seed=seed, profile=profile, filename=filename,
    ).source

def compose(
    source: str,
    *,
    seed: int,
    order: str,
    profile: str = DEFAULT_FLATTEN_PROFILE,
    flatten_kwargs: Optional[dict] = None,
    vm_kwargs: Optional[dict] = None,
) -> str:
    """Chain the flattener and the full-bytecode VM in the requested order.

    ``order='vm-then-flatten'``（先 VM 后平坦化）
        先生成 VM 产物，再对**引擎**做平坦化。适合"我已经有 VM 产物"的场合。
    ``order='flatten-then-vm'``（先平坦化后 VM）
        先把源码变成状态机，再整体虚拟化——载荷里就是平坦化后的字节码。
    其他值抛 ``ValueError``。
    """

    from .transform import obfuscate_source

    flatten_kwargs = dict(flatten_kwargs or {})
    vm_kwargs = dict(vm_kwargs or {})

    if order == 'flatten-then-vm':
        flattened = flatten_source(source, seed=seed, profile=profile, **flatten_kwargs)
        result = obfuscate_source(flattened, seed=seed, **vm_kwargs)
        return result.source
    if order == 'vm-then-flatten':
        built = obfuscate_source(source, seed=seed, **vm_kwargs)
        return flatten_source(built.source, seed=seed, profile=profile, **flatten_kwargs)
    raise ValueError('unknown composition order {!r}'.format(order))

__all__ = [
    'DEFAULT_FLATTEN_PROFILE',
    'FlattenResult',
    'LAYER_OPTIONS',
    'compose',
    'flatten_module',
    'flatten_source',
    'layer_overrides',
]
