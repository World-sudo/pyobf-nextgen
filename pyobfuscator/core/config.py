import random
from dataclasses import dataclass

DEFAULT_SEED = 1

STRING_MIN_LENGTH = 100
STRING_MAX_LAYERS = 20
STRING_MIN_LAYERS = 10
STRING_USE_ZLIB = True
STRING_DECRYPT_WRAPPER = 'lambda'

INT_MIN_LAYERS = 10
INT_MAX_LAYERS = 20

DEFAULT_PROFILE = 'adaptive'

@dataclass(frozen=True)
class CFGProfile:
    name: str
    max_real_blocks: int
    min_states: int
    max_extra_states: int
    loop_extra_states: int
    codebook_words: int
    descriptor_copies: int
    dispatch_buckets: int
    clones_per_real: int = 1
    relays_per_real: int = 2

CFG_PROFILES = {
    'adaptive': CFGProfile(
        name='adaptive',
        max_real_blocks=64,
        min_states=16,
        max_extra_states=24,
        loop_extra_states=8,
        codebook_words=64,
        descriptor_copies=1,
        dispatch_buckets=8,
    ),
    'maximum': CFGProfile(
        name='maximum',
        # 2026-09 调小：原值 112/48/96/32/256/2/16 在真实工程上会把构建时间和产物体积拖到
        # 不可用（一次 obfuscate() 跑不完），而强度收益主要来自"状态数远多于真实块数"这件事，
        # 不是来自把每个数拉到极限。现在仍是 adaptive 的 1.1~3 倍：真实块 72 > 64、
        # 最少状态 32 > 16、额外状态 56 > 24、循环附加 20 > 8、码本 160 > 64、分派桶 12 > 8。
        max_real_blocks=72,
        min_states=32,
        max_extra_states=56,
        loop_extra_states=20,
        codebook_words=160,
        descriptor_copies=2,
        dispatch_buckets=12,
    ),
}

def get_cfg_profile(name: str = DEFAULT_PROFILE) -> CFGProfile:
    try:
        return CFG_PROFILES[name]
    except KeyError as exc:
        raise ValueError(
            'unknown CFG profile {!r}; choose one of {}'.format(
                name, ', '.join(sorted(CFG_PROFILES)),
            )
        ) from exc

@dataclass(frozen=True)
class StringVaultProfile:
    name: str
    lanes: int
    shares: int
    codebook_words: int
    descriptor_copies: int
    min_descriptor_slots: int

STRING_VAULT_PROFILES = {
    'adaptive': StringVaultProfile(
        name='adaptive',
        lanes=4,
        shares=2,
        codebook_words=64,

        descriptor_copies=2,
        min_descriptor_slots=16,
    ),
    'maximum': StringVaultProfile(
        name='maximum',
        # 2026-09 调小：原值 32/5/1024/5/96 的字符串仓库把产物撑得很大（每个字面量拆成 5 份、
        # 1024 词的码本、96 个描述符槽），而"分片 + 码本 + 多份描述符"这个形状在 16/3/512 时
        # 已经完整保留。仍是 adaptive 的数倍：通道 16 > 4、份数 3 > 2、码本 512 > 64、
        # 描述符 3 > 2、最少描述符槽 64 > 16。
        lanes=16,
        shares=3,
        codebook_words=512,
        descriptor_copies=3,
        min_descriptor_slots=64,
    ),
}

def get_string_vault_profile(
    name: str = DEFAULT_PROFILE,
) -> StringVaultProfile:
    try:
        return STRING_VAULT_PROFILES[name]
    except KeyError as exc:
        raise ValueError(
            'unknown string-vault profile {!r}; choose one of {}'.format(
                name, ', '.join(sorted(STRING_VAULT_PROFILES)),
            )
        ) from exc

@dataclass(frozen=True)
class PortableVMProfile:
    name: str
    max_function_nodes: int
    allow_loops: bool

PORTABLE_VM_PROFILES = {
    'adaptive': PortableVMProfile(
        name='adaptive',
        max_function_nodes=256,
        allow_loops=False,
    ),
    'maximum': PortableVMProfile(
        name='maximum',
        # 2026-09 调小：原值 25565 个函数节点意味着"几乎任何函数都进函数级 VM"，代价是构建时间
        # 与体积随函数规模爆掉。4096 仍然覆盖绝大多数真实函数体（adaptive 是 256），
        # 而 allow_loops=True 才是 maximum 与其它档的本质区别，保持不动。
        max_function_nodes=4096,
        allow_loops=True,
    ),
    'portable': PortableVMProfile(
        name='portable',
        max_function_nodes=512,
        allow_loops=False,
    ),
}

def get_portable_vm_profile(name: str = DEFAULT_PROFILE) -> PortableVMProfile:
    try:
        return PORTABLE_VM_PROFILES[name]
    except KeyError as exc:
        raise ValueError(
            'unknown portable VM profile {!r}; choose one of {}'.format(
                name, ', '.join(sorted(PORTABLE_VM_PROFILES)),
            )
        ) from exc

CFG_MIN_STATES = CFG_PROFILES[DEFAULT_PROFILE].min_states
CFG_MAX_STATES = (
    CFG_PROFILES[DEFAULT_PROFILE].max_real_blocks
    + CFG_PROFILES[DEFAULT_PROFILE].max_extra_states
)
CFG_DEAD_BLOCKS_PER_REAL = 1
CFG_CLONES_PER_REAL = CFG_PROFILES[DEFAULT_PROFILE].clones_per_real
CFG_RELAY_BLOCKS_PER_REAL = CFG_PROFILES[DEFAULT_PROFILE].relays_per_real
CFG_DISPATCH_BUCKETS = CFG_PROFILES[DEFAULT_PROFILE].dispatch_buckets
CFG_RUNTIME_MATERIAL_WORDS = CFG_PROFILES[DEFAULT_PROFILE].codebook_words
CFG_USE_OPAQUE_EQUALITY = False

# LEGACY（无实现者）：异常劫持式派发没有实现，平坦化器不读它。
CFG_USE_EXCEPTION_HIJACK = False
CFG_SHUFFLE_BLOCKS = True

CFG_OCCLUDE_WHILE = True
# LEGACY（无实现者）：平坦化器不读它；派发形状请看下面的 CFG_DISPATCH_SHAPE。
CFG_DISPATCH_STYLE = 'rolling-switch'

# --------------------------------------------------------------------------------------
# 平坦化加强（B/C/D/E，2026-09）
# --------------------------------------------------------------------------------------
#   CFG_STATE_DIMENSIONS        B：下一个块由几路独立数据共同决定（1 = 旧行为）。N 时目标值被
#                               拆到 N 张表（描述符表 + N-1 张车道表），每张表各出一个词异或回来；
#                               只盯"那个被比较的变量"的检测方式不再能直接读出流向。
#                               代价：每块多 N-1 次查表 + 异或（体积与运行时间随 N 线性增长）。
#   CFG_DETOUR_BLOCKS_PER_REAL  C：每条真实边可以插几个"绕路块"。绕路块的边**回到原目标**，
#                               所以即使条件为真、绕路被走，语义也不变；条件用运行期数据
#                               （id() 之类）构造，静态工具无法判定，只能一起模拟。
#   CFG_USE_OPAQUE_EQUALITY     C 的条件风格：True = 运行期不可判定（推荐）；False = 编译期
#                               不透明式（可被常量折叠，只增加阅读量）。
#   CFG_DISPATCH_SHAPE          D：派发形状。'if' 旧的比较链；'table' 先查 tag->行号表再按行号
#                               分派（状态常量离开比较式）；'match' 用 match/case（3.10+，
#                               3.9 自动退回 'table'，行号分派仍然生效）；'mixed' 每个函数随机挑一种。
#   CFG_RETABLE_EVERY           E：每多少次分派把分派表**就地重排**一次（0 = 关）。重排会真正
#                               改变表里数据的存放位置（右旋，读侧用"逻辑位 + 旋转量"抵消），
#                               同时把旋转量记在帧内——静态快照对不上运行期，分析者必须把重排
#                               一起模拟。注意：间隔**不整除**车道表长（16）时旋转量才可能
#                               非 0 mod 16；这一档的差分覆盖见 test_flatten_evidence.py 的第二遍。
CFG_STATE_DIMENSIONS = 2
CFG_DETOUR_BLOCKS_PER_REAL = 1
CFG_USE_OPAQUE_EQUALITY = True
CFG_DISPATCH_SHAPE = 'mixed'
CFG_RETABLE_EVERY = 16

PIPELINE_HEARTBEAT_SECONDS = 0.5

# LEGACY（无实现者，保留仅为兼容旧配置）：
ENABLE_LEGACY_TIERED = False
ENABLE_LEGACY_APOCALYPSE = False

DEAD_MIN_NESTING = 8
DEAD_MAX_NESTING = 15
DEAD_FALSE_GUARD_TYPE = 'compound'

RENAME_USE_ARABIC = True
RENAME_USE_ZERO_WIDTH = False
RENAME_USE_CYRILLIC = True
RENAME_MIN_LENGTH = 150
RENAME_MAX_LENGTH = 200

CP_CHUNK_SIZE = 500
CP_OBFUSCATE_ASSEMBLY = True
CP_HIDE_ASSEMBLY = True
CP_SHUFFLE_CHUNKS = True
CP_SHUFFLE_CHUNK_NAMES = True

MAIN_GUARD_OBFUSCATE = True
MAIN_GUARD_MULTI_LAYER = True

RUNTIME_INDIRECTION_ENABLED = True
RUNTIME_INDIRECT_BUILTINS = ('print', 'input', 'open')
FUNCTION_PRIVATE_VM_ENABLED = True

INTEGRITY_ENABLED = True

CODE_OBJECT_INTEGRITY_ENABLED = INTEGRITY_ENABLED

EXCEPTION_TRACE_ENABLED = False

EMIT_COSMETIC_EXCEPTION_WRAPPERS = False

ANTI_DEBUG_ENABLED = True

IMPORT_OBFUSCATE = True

BUILTIN_REDIRECT_PCT = 1.0
BUILTIN_USE_GETATTR = True

HEAVY_MULTIPLIER = 5

def get_effective(key: str, default: int) -> int:

    v = globals().get(key, default)
    if isinstance(v, int) and v > 0:
        return v * HEAVY_MULTIPLIER if v > 10 else v + HEAVY_MULTIPLIER
    return v
