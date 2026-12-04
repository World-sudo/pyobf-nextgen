from __future__ import annotations

import ast
import copy
import random
import sys
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .opaque import OpaquePredicateEngine
from ..generated import mark_generated_tree
from ...utils.names import private_name

try:
    from ...core import config as _config
except ImportError:
    _config = None

def _name(identifier: str, ctx=ast.Load) -> ast.Name:
    return ast.Name(id=identifier, ctx=ctx())

def _token(value: int) -> ast.Constant:

    node = ast.Constant(value=value)
    node._pyobf_cf_token = True
    return node

def _assign(identifier: str, value: ast.expr) -> ast.Assign:
    return ast.Assign(targets=[_name(identifier, ast.Store)], value=value)

def _subscript(identifier: str, index: ast.expr, ctx=ast.Load) -> ast.Subscript:
    return ast.Subscript(value=_name(identifier), slice=index, ctx=ctx())

@dataclass(frozen=True)
class _LoopTargets:
    break_state: int
    continue_state: int

class _OwnScopeFeatureScan(ast.NodeVisitor):

    _INTROSPECTION_NAMES = {
        'locals', 'vars', 'dir', 'eval', 'exec', 'compile',
        'currentframe', '_getframe',
    }

    def __init__(self) -> None:
        self.has_yield = False
        self.has_dynamic_introspection = False

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Yield(self, node: ast.Yield) -> None:
        self.has_yield = True

    def visit_YieldFrom(self, node: ast.YieldFrom) -> None:
        self.has_yield = True

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load) and node.id in self._INTROSPECTION_NAMES:
            self.has_dynamic_introspection = True

class _OwnScopeNameScan(ast.NodeVisitor):

    def __init__(self) -> None:
        self.names: Set[str] = set()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Name(self, node: ast.Name) -> None:
        self.names.add(node.id)

class _UnsafeLoopControlScan(ast.NodeVisitor):

    def __init__(self) -> None:
        self.atomic_depth = 0
        self.unsafe = False

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_For(self, node: ast.For) -> None:
        return

    visit_AsyncFor = visit_For
    visit_While = visit_For

    def visit_Break(self, node: ast.Break) -> None:
        if self.atomic_depth:
            self.unsafe = True

    def visit_Continue(self, node: ast.Continue) -> None:
        if self.atomic_depth:
            self.unsafe = True

    def visit_Try(self, node: ast.Try) -> None:
        self.atomic_depth += 1
        self.generic_visit(node)
        self.atomic_depth -= 1

    def visit_With(self, node: ast.With) -> None:
        self.atomic_depth += 1
        self.generic_visit(node)
        self.atomic_depth -= 1

    visit_AsyncWith = visit_With

class _ScopeDeclarationHoister(ast.NodeTransformer):

    def __init__(self) -> None:
        self.global_names: List[str] = []
        self.nonlocal_names: List[str] = []

    def visit_FunctionDef(self, node: ast.FunctionDef):
        return node

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Global(self, node: ast.Global):
        for name in node.names:
            if name not in self.global_names:
                self.global_names.append(name)
        return None

    def visit_Nonlocal(self, node: ast.Nonlocal):
        for name in node.names:
            if name not in self.nonlocal_names:
                self.nonlocal_names.append(name)
        return None

    def declarations(self) -> List[ast.stmt]:
        result: List[ast.stmt] = []
        if self.global_names:
            result.append(ast.Global(names=self.global_names))
        if self.nonlocal_names:
            result.append(ast.Nonlocal(names=self.nonlocal_names))
        return result

class ControlFlowFlattener(ast.NodeTransformer):

    def __init__(
        self,
        opaque: Optional[OpaquePredicateEngine] = None,
        seed: Optional[int] = None,
        min_states: Optional[int] = None,
        max_states: Optional[int] = None,
        dead_blocks_per_real: Optional[int] = None,
        progress: Optional[Callable[[str], None]] = None,
        profile: str = 'adaptive',
        module_seal_name: Optional[str] = None,
        module_seal_secret: Optional[int] = None,
        module_drift_names: Sequence[str] = (),
    ) -> None:
        if (module_seal_name is None) != (module_seal_secret is None):
            raise ValueError(
                'module seal name and secret must be supplied together'
            )
        if module_seal_name is not None:
            if not module_seal_name.isidentifier():
                raise ValueError('module seal name must be a valid identifier')
            if not 0 < int(module_seal_secret) < (1 << 61):
                raise ValueError('module seal secret must be a non-zero word')
        if module_seal_name is None and module_drift_names:
            raise ValueError('module drift names require a module seal')
        if len(set(module_drift_names)) != len(tuple(module_drift_names)):
            raise ValueError('module drift names must be distinct')
        if any(not name.isidentifier() for name in module_drift_names):
            raise ValueError('module drift names must be valid identifiers')
        self.opaque = opaque or OpaquePredicateEngine(seed)
        self._rng = random.Random(seed)
        self._module_seal_name = module_seal_name
        self._module_seal_secret = (
            int(module_seal_secret)
            if module_seal_secret is not None else None
        )
        self._module_drift_names = tuple(module_drift_names)
        self._active_drift_names: Tuple[str, ...] = ()

        self._covered_drift_names: Set[str] = set()
        if _config is not None:
            self.profile = _config.get_cfg_profile(profile)
        else:
            self.profile = type('_Profile', (), {
                'name': profile,
                'max_real_blocks': 64,
                'min_states': 16,
                'max_extra_states': 24,
                'loop_extra_states': 8,
                'codebook_words': 64,
                'descriptor_copies': 1,
                'dispatch_buckets': 8,
                'clones_per_real': 1,
                'relays_per_real': 2,
            })()
        self._used_names: Set[str] = set()
        # B/C/D/E（见 core/config.py 的中文说明）：
        self.state_dimensions = max(1, int(self._cfg('CFG_STATE_DIMENSIONS', 1, None)))
        self.detour_budget_per_real = max(
            0, int(self._cfg('CFG_DETOUR_BLOCKS_PER_REAL', 0, None)))
        self.runtime_opaque_equality = bool(
            self._cfg('CFG_USE_OPAQUE_EQUALITY', True, None))
        shape = self._cfg('CFG_DISPATCH_SHAPE', 'if', None)
        legacy_style = self._cfg('CFG_DISPATCH_STYLE', 'rolling-switch', None)
        if shape in (None, '', 'if') and legacy_style not in (None, '', 'rolling-switch'):
            # 兼容旧开关：CFG_DISPATCH_STYLE 以前没人读，现在当作 CFG_DISPATCH_SHAPE 的别名。
            shape = 'table' if 'switch' in str(legacy_style) and 'rolling' not in str(
                legacy_style) else shape
        if shape not in ('if', 'table', 'match', 'mixed'):
            raise ValueError('unknown CFG_DISPATCH_SHAPE {!r}'.format(shape))
        if shape == 'match' and sys.version_info < (3, 10):
            # 3.9 没有 match 语法：退回"行号 + if 链"（等同 table），强度不降级。
            shape = 'table'
        self.dispatch_shape_choice = shape
        self.retable_every = max(0, int(self._cfg('CFG_RETABLE_EVERY', 0, None)))
        self._blocks: List[Dict] = []
        self._state_name = ''
        self._key_name = ''
        self._selector_name = ''
        self._tag_name = ''
        self._guard_name = ''
        self._route_name = ''
        self._noise_name = ''
        self._entropy_name = ''
        self._phase_name = ''
        self._material_name = ''
        self._schedule_name = ''
        self._material_index_name = ''
        self._material_word_name = ''
        self._schedule_word_name = ''
        self._case_index_name = ''
        self._case_word_name = ''
        self._case_schedule_name = ''
        self._case_name = ''
        self._edge_index_name = ''
        self._edge_word_name = ''
        self._edge_schedule_name = ''
        self._edge_code_name = ''
        self._bucket_name = ''
        self._bucket_rotate_name = ''
        self._next_name = ''
        self._choice_name = ''
        self._ticket_name = ''
        self._edge_name = ''
        self._descriptor_name = ''
        self._descriptor_mask_name = ''
        self._descriptor_contexts_name = ''
        self._descriptor_slot_name = ''
        self._descriptor_cursor_name = ''
        self._descriptor_plain_name = ''
        self._descriptor_context_name = ''
        self._descriptor_post_name = ''
        self._descriptor_record_name = ''
        self._descriptor_physical_slot_name = ''
        self._descriptor_slot_map_name = ''
        self._descriptor_partner_slot_name = ''
        self._descriptor_partner_physical_name = ''
        self._descriptor_payload_share_name = ''
        self._descriptor_mask_share_name = ''
        self._descriptor_context_share_name = ''
        self._dataflow_witness_name = ''
        self._dataflow_initial_witness = 0
        self._descriptor_witnesses_name = ''
        self._descriptor_material_index_name = ''
        self._descriptor_schedule_index_name = ''
        self._descriptor_material_word_name = ''
        self._descriptor_schedule_word_name = ''
        self._descriptor_turns_name = ''
        self._descriptor_turn_index_name = ''
        self._descriptor_turn_value_name = ''
        self._trace_names: List[str] = []
        self._trace_initializers: List[ast.stmt] = []
        self._state_ids: Set[int] = set()
        self._loop_state_ids: Set[int] = set()
        self._aliases: Dict[int, List[int]] = {}
        self._relays_by_target: Dict[int, List[int]] = {}
        self._descriptor_payloads: List[int] = []
        self._descriptor_masks: List[int] = []
        self._descriptor_contexts: List[int] = []
        self._descriptor_turns: List[int] = []
        self._descriptor_slot_map: List[int] = []
        self._descriptor_field_positions: Dict[str, int] = {}
        self._entry_descriptor: Optional[Dict] = None
        self._descriptor_count = 0
        self._entry_state = 0
        self._exit_state = 0
        self._word_bits = 61
        self._word_mask = (1 << self._word_bits) - 1
        self._key_mul = 0
        self._key_add = 0
        self._guard_mul = 0
        self._guard_add = 0
        self._guard_salt = 0
        self._noise_mul = 0
        self._noise_add = 0
        self._route_mul = 0
        self._route_salt = 0
        self._tag_mul = 0
        self._tag_salt = 0
        self._entropy_mul = 0
        self._entropy_add = 0
        self._phase_mul = 0
        self._phase_add = 0
        self._material_mul = 0
        self._material_write_mul = 0
        self._schedule_write_mul = 0
        self._bucket_mul = 0
        self._bucket_add = 0
        self._bucket_count = 1
        self._bucket_rotation = 0
        self._material_index_mask = 0
        self._descriptor_index_mul = 0
        self._descriptor_schedule_mul = 0
        self._descriptor_mix_mul = 0
        self._descriptor_mix_add = 0
        self._descriptor_post_mul = 0
        self._layout_style = 'bucket-chain'
        self._descriptor_store_style = 'parallel'
        self._progress = progress
        self.stats = {
            'functions_seen': 0,
            'flattened_functions': 0,
            'lowered_blocks': 0,
            'reachable_blocks': 0,
            'state_blocks': 0,
            'extra_states': 0,
            'clones': 0,
            'relays': 0,
            'detours': 0,
            'descriptors': 0,
            'descriptor_turns': 0,
            'integrity_anchors': 0,
            'dataflow_witnesses': 0,
            'skipped_structural_facade': 0,
            'skipped_empty': 0,
            'skipped_generator': 0,
            'skipped_introspection': 0,
            'skipped_budget': 0,
            'skipped_no_relay': 0,
        }
        self.min_states = int(
            self.profile.min_states if min_states is None else min_states
        )
        self.max_states = int(
            self.profile.max_real_blocks + self.profile.max_extra_states
            if max_states is None else max_states
        )
        self.dead_blocks_per_real = self._cfg(
            'CFG_DEAD_BLOCKS_PER_REAL', 2, dead_blocks_per_real
        )
        self.clones_per_real = int(self.profile.clones_per_real)
        self.relays_per_real = int(self.profile.relays_per_real)
        self.dispatch_buckets = int(self.profile.dispatch_buckets)
        self.material_words = 1
        while self.material_words < int(self.profile.codebook_words):
            self.material_words <<= 1
        self._material_index_mask = self.material_words - 1
        self.descriptor_copies = int(self.profile.descriptor_copies)
        self.shuffle_blocks = bool(self._cfg('CFG_SHUFFLE_BLOCKS', True, None))

    @staticmethod
    def _cfg(name: str, default, override):
        if override is not None:
            return override
        return getattr(_config, name, default) if _config is not None else default

    def visit_FunctionDef(self, node: ast.FunctionDef):

        if (
            getattr(node, '_pyobf_atomic_capability', False)
            or getattr(node, '_pyobf_atomic_vault_transaction', False)
            or getattr(node, '_pyobf_structural_native_facade', False)
        ):
            if getattr(node, '_pyobf_structural_native_facade', False):
                self.stats['functions_seen'] += 1
                self.stats['skipped_structural_facade'] += 1
            return node
        node = self.generic_visit(node)
        return self._flatten_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        if (
            getattr(node, '_pyobf_atomic_capability', False)
            or getattr(node, '_pyobf_atomic_vault_transaction', False)
            or getattr(node, '_pyobf_structural_native_facade', False)
        ):
            if getattr(node, '_pyobf_structural_native_facade', False):
                self.stats['functions_seen'] += 1
                self.stats['skipped_structural_facade'] += 1
            return node
        node = self.generic_visit(node)
        return self._flatten_function(node)

    def _flatten_function(self, func):
        self.stats['functions_seen'] += 1
        docstring: List[ast.stmt] = []
        work = list(func.body)
        if work and self._is_docstring(work[0]):
            docstring.append(work.pop(0))
        if not work or self._already_flattened(work):
            self.stats['skipped_empty'] += 1
            return func
        scan = _OwnScopeFeatureScan()
        for statement in work:
            scan.visit(statement)
        if scan.has_yield or scan.has_dynamic_introspection:
            reasons = []
            if scan.has_yield:
                reasons.append('generator')
            if scan.has_dynamic_introspection:
                reasons.append('dynamic introspection')
            self._report(func, 'skipped ({})'.format(', '.join(reasons)))
            if scan.has_yield:
                self.stats['skipped_generator'] += 1
            if scan.has_dynamic_introspection:
                self.stats['skipped_introspection'] += 1
            return func

        hoister = _ScopeDeclarationHoister()
        copied_work = copy.deepcopy(work)
        copied_work = [hoister.visit(statement) for statement in copied_work]
        work = [statement for statement in copied_work if statement is not None]
        declarations = hoister.declarations()

        trace_initializers: List[ast.stmt] = []
        trace_names: List[str] = []
        retained_work: List[ast.stmt] = []
        for statement in work:
            if (
                getattr(statement, '_pyobf_trace_init', False)
                or getattr(statement, '_pyobf_dataflow_init', False)
            ):
                trace_initializers.append(statement)
                if (
                    isinstance(statement, ast.Assign)
                    and statement.targets
                    and isinstance(statement.targets[0], ast.Name)
                ):
                    trace_names.append(statement.targets[0].id)
            else:
                retained_work.append(statement)
        work = retained_work

        self._reset_for_function(func)
        self._trace_initializers = trace_initializers
        self._trace_names = trace_names
        self._exit_state = self._new_state()
        entry = self._compile_sequence(work, self._exit_state, None)
        if entry == self._exit_state:
            return func
        self._entry_state = entry
        self._blocks.append({'sid': self._exit_state, 'kind': 'exit'})
        lowered_count = len(self._blocks)
        self._prune_unreachable_blocks()
        reachable_count = len(self._blocks)
        if reachable_count > int(self.profile.max_real_blocks):
            self._report(
                func,
                'profile={} skipped (real CFG blocks {} > budget {})'.format(
                    self.profile.name,
                    reachable_count,
                    self.profile.max_real_blocks,
                ),
            )
            self.stats['skipped_budget'] += 1
            return func
        self.max_states = reachable_count + int(self.profile.max_extra_states)
        self._expand_state_graph()
        self._install_detours()
        self._install_state_programs()
        self._install_edge_descriptors()

        if not self._relays_by_target:
            self._report(
                func,
                'skipped (lowered={}, reachable={}, state budget {} leaves no relay)'.format(
                    lowered_count, reachable_count, self.max_states,
                ),
            )
            self.stats['skipped_no_relay'] += 1
            return func
        clone_count = sum(1 for block in self._blocks if 'alias_of' in block)
        relay_count = sum(
            1 for block in self._blocks
            if block['kind'] == 'relay' and 'alias_of' not in block
        )
        detour_count = sum(1 for block in self._blocks if 'detour_of' in block)
        self._report(
            func,
            'profile={}, lowered={}, reachable={}, states={}, extras={}, '
            'clones={}, relays={}, detours={}, descriptors={}, descriptor-turns={}, '
            'codebook={}, layout={}, descriptor-store={}, integrity-anchors={}, '
            'dataflow-witness={}'.format(
                self.profile.name,
                lowered_count,
                reachable_count,
                len(self._blocks),
                len(self._blocks) - reachable_count,
                clone_count,
                relay_count,
                detour_count,
                self._descriptor_count,
                len(self._descriptor_turns),
                self.material_words,
                self._layout_style,
                self._descriptor_store_style,
                len(self._active_drift_names),
                bool(self._dataflow_witness_name),
            ),
        )
        self._covered_drift_names.update(self._active_drift_names)
        self.stats['flattened_functions'] += 1
        self.stats['lowered_blocks'] += lowered_count
        self.stats['reachable_blocks'] += reachable_count
        self.stats['state_blocks'] += len(self._blocks)
        self.stats['extra_states'] += len(self._blocks) - reachable_count
        self.stats['clones'] += clone_count
        self.stats['relays'] += relay_count
        self.stats['descriptors'] += self._descriptor_count
        self.stats['descriptor_turns'] += len(self._descriptor_turns)
        self.stats['integrity_anchors'] += len(self._active_drift_names)
        self.stats['dataflow_witnesses'] += int(bool(self._dataflow_witness_name))
        func.body = docstring + declarations + self._build_dispatcher()
        func._pyobf_flattened = True
        ast.fix_missing_locations(func)
        return func

    def _report(self, func, message: str) -> None:
        if self._progress is not None:
            self._progress('{} [line {}]: {}'.format(
                getattr(func, 'name', '<lambda>'),
                getattr(func, 'lineno', '?'),
                message,
            ))

    @staticmethod
    def _is_docstring(statement: ast.stmt) -> bool:
        return (
            isinstance(statement, ast.Expr)
            and isinstance(statement.value, ast.Constant)
            and isinstance(statement.value.value, str)
        )

    @staticmethod
    def _already_flattened(body: Iterable[ast.stmt]) -> bool:
        return any(getattr(statement, '_pyobf_dispatcher', False) for statement in body)

    def _reset_for_function(self, func) -> None:
        self._used_names = self._collect_names(func)
        if self._module_seal_name is not None:
            self._used_names.add(self._module_seal_name)
        self._used_names.update(self._module_drift_names)
        if self._module_drift_names:

            if not self._covered_drift_names:
                self._active_drift_names = self._module_drift_names
            else:
                count = self._rng.randint(1, len(self._module_drift_names))
                self._active_drift_names = tuple(self._rng.sample(
                    self._module_drift_names, count,
                ))
        else:
            self._active_drift_names = ()
        self._blocks = []
        self._state_ids = set()
        self._loop_state_ids = set()
        self._aliases = {}
        self._relays_by_target = {}
        self._descriptor_payloads = []
        self._descriptor_masks = []
        self._descriptor_contexts = []
        self._descriptor_turns = []
        self._descriptor_slot_map = []
        self._descriptor_field_positions = {}
        self._entry_descriptor = None
        self._descriptor_count = 0
        self._dataflow_witness_name = str(
            getattr(func, '_pyobf_dataflow_witness_name', '') or ''
        )
        self._dataflow_initial_witness = int(
            getattr(func, '_pyobf_dataflow_initial_witness', 0) or 0
        )
        generated = [self._fresh_name('') for _ in range(37)]
        (
            self._state_name, self._key_name, self._selector_name,
            self._tag_name, self._guard_name, self._route_name,
            self._noise_name, self._entropy_name, self._phase_name,
            self._material_name, self._schedule_name,
            self._material_index_name, self._material_word_name,
            self._schedule_word_name, self._case_index_name,
            self._case_word_name, self._case_schedule_name,
            self._case_name, self._edge_index_name, self._edge_word_name,
            self._edge_schedule_name, self._edge_code_name,
            self._bucket_name, self._next_name, self._choice_name,
            self._ticket_name, self._edge_name, self._descriptor_name,
            self._descriptor_mask_name, self._descriptor_contexts_name,
            self._descriptor_slot_name,
            self._descriptor_cursor_name, self._descriptor_plain_name,
            self._descriptor_context_name, self._descriptor_post_name,
            self._descriptor_material_index_name,
            self._descriptor_schedule_index_name,
        ) = generated
        self._descriptor_material_word_name = self._fresh_name('')
        self._descriptor_schedule_word_name = self._fresh_name('')
        self._descriptor_turns_name = self._fresh_name('')
        self._descriptor_turn_index_name = self._fresh_name('')
        self._descriptor_turn_value_name = self._fresh_name('')
        # B/E：车道表（把目标值拆到 `CFG_STATE_DIMENSIONS - 1` 张表里，每张表一路独立数据）、
        # 车道表自己的旋转量、material 的旋转量、重排计数、派发行号（D）。
        self._lane_table_names = [
            self._fresh_name('') for _ in range(max(0, self.state_dimensions - 1))
        ]
        self._lane_count = 16
        self._lane_tables = [
            [self._rng.randrange(1 << 30, 1 << 55) | 1 for _ in range(self._lane_count)]
            for _ in self._lane_table_names
        ]
        self._lane_rotation_name = self._fresh_name('')
        self._rotation_name = self._fresh_name('')
        self._retable_count_name = self._fresh_name('')
        self._row_name = self._fresh_name('')
        self._row_table_name = self._fresh_name('')
        self._retable_step = self._rng.randrange(1, 7)
        self._detour_shift = self._rng.randrange(3, 24)
        # D：'table'/'match' 时，块先折算成"行号"再分派（状态常量离开比较式）。
        self._row_mode = False
        self._row_index_of: Dict[int, int] = {}
        self._dispatch_shape = self.dispatch_shape_choice
        if self._dispatch_shape == 'mixed':
            choices = ['if', 'table'] + (['match'] if sys.version_info >= (3, 10) else [])
            self._dispatch_shape = self._rng.choice(choices)
        self._trace_names = []
        self._trace_initializers = []
        self._key_mul = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._key_add = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._guard_mul = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._guard_add = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._guard_salt = self._rng.randrange(1 << 35, 1 << 55) | 1
        self._noise_mul = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._noise_add = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._route_mul = self._rng.randrange(1 << 20, 1 << 35) | 1
        self._route_salt = self._rng.randrange(1 << 35, 1 << 55) | 1
        self._tag_mul = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._tag_salt = self._rng.randrange(1 << 35, 1 << 55) | 1
        self._entropy_mul = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._entropy_add = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._phase_mul = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._phase_add = self._rng.randrange(1 << 30, 1 << 45) | 1
        self._material_mul = self._rng.randrange(1 << 20, 1 << 35) | 1
        self._material_write_mul = self._rng.randrange(3, 1 << 35) | 1
        self._schedule_write_mul = self._rng.randrange(3, 1 << 35) | 1
        self._descriptor_index_mul = self._rng.randrange(3, 1 << 25) | 1
        self._descriptor_schedule_mul = self._rng.randrange(3, 1 << 25) | 1
        self._descriptor_mix_mul = self._rng.randrange(3, 1 << 35) | 1
        self._descriptor_mix_add = self._rng.randrange(3, 1 << 45) | 1
        self._descriptor_post_mul = self._rng.randrange(3, 1 << 35) | 1
        self._bucket_mul = self._rng.randrange(3, 1 << 20) | 1
        self._bucket_add = self._rng.randrange(3, 1 << 35) | 1
        self._bucket_count = 1
        self._bucket_rotation = 0
        dispatch_styles = ('bucket-chain', 'bucket-tree', 'bucket-fanout')
        if self.profile.name == 'maximum':
            dispatch_styles = (*dispatch_styles, 'bucket-rotated')
        self._layout_style = self._rng.choice(dispatch_styles)
        if self._layout_style == 'bucket-rotated':
            self._bucket_rotation = self._rng.randrange(1, max(2, self.dispatch_buckets))
        descriptor_styles = ('parallel', 'record-permuted', 'ring-record')
        if self.profile.name == 'maximum':
            descriptor_styles = (*descriptor_styles, 'xor-record')
        self._descriptor_store_style = self._rng.choice(descriptor_styles)
        if self._descriptor_store_style == 'xor-record':
            fields = [
                'payload_left', 'payload_right', 'mask_left',
                'mask_right', 'context_left', 'context_right',
            ]
        elif self._descriptor_store_style == 'parallel':
            fields = []
        else:
            fields = ['payload', 'mask', 'context']
        self._rng.shuffle(fields)
        self._descriptor_field_positions = {
            field: index for index, field in enumerate(fields)
        }
        self._bucket_rotate_name = self._fresh_name('')
        self._descriptor_record_name = self._fresh_name('')
        self._descriptor_physical_slot_name = self._fresh_name('')
        self._descriptor_slot_map_name = self._fresh_name('')
        self._descriptor_partner_slot_name = self._fresh_name('')
        self._descriptor_partner_physical_name = self._fresh_name('')
        self._descriptor_payload_share_name = self._fresh_name('')
        self._descriptor_mask_share_name = self._fresh_name('')
        self._descriptor_context_share_name = self._fresh_name('')
        if self._dataflow_witness_name:
            self._descriptor_witnesses_name = self._fresh_name('')
        else:
            self._descriptor_witnesses_name = ''

    def _integrity_key(self) -> ast.expr:

        if self._module_seal_name is None:
            return _token(0)
        value: ast.expr = _name(self._module_seal_name)
        if self._active_drift_names:
            drift: ast.expr = _name(self._active_drift_names[0])
            for name in self._active_drift_names[1:]:
                drift = ast.BinOp(
                    left=drift, op=ast.BitOr(), right=_name(name),
                )
            value = ast.BinOp(left=value, op=ast.BitXor(), right=drift)
        return value

    @staticmethod
    def _collect_names(node: ast.AST) -> Set[str]:
        names: Set[str] = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Name):
                names.add(child.id)
            elif isinstance(child, ast.arg):
                names.add(child.arg)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(child.name)
        return names

    def _fresh_name(self, prefix: str) -> str:
        while True:

            candidate = private_name(11, 19, self._rng)
            if candidate not in self._used_names:
                self._used_names.add(candidate)
                return candidate

    def _new_state(self) -> int:
        while True:
            state = self._rng.randrange(1 << 40, 1 << 52)
            if state not in self._state_ids:
                self._state_ids.add(state)
                return state

    def _new_block(self, kind: str, **fields) -> int:
        state = self._new_state()
        block = {'sid': state, 'kind': kind}
        block.update(fields)
        self._blocks.append(block)
        return state

    def _compile_sequence(
        self, statements: List[ast.stmt], next_state: int,
        loop: Optional[_LoopTargets],
    ) -> int:
        current = next_state
        for statement in reversed(statements):
            current = self._compile_statement(statement, current, loop)
        return current

    def _compile_statement(
        self, statement: ast.stmt, next_state: int,
        loop: Optional[_LoopTargets],
    ) -> int:
        if isinstance(statement, (ast.Return, ast.Raise)):
            return self._new_block('terminal', statement=statement)
        if isinstance(statement, ast.Break):
            if loop is None:
                return self._new_block('linear', statement=statement, next=next_state)
            return self._new_block('jump', target=loop.break_state)
        if isinstance(statement, ast.Continue):
            if loop is None:
                return self._new_block('linear', statement=statement, next=next_state)
            return self._new_block('jump', target=loop.continue_state)
        if isinstance(statement, ast.If):
            true_state = self._compile_sequence(statement.body, next_state, loop)
            false_state = self._compile_sequence(statement.orelse, next_state, loop)
            return self._new_block(
                'branch', test=statement.test, true=true_state, false=false_state
            )
        if isinstance(statement, ast.While):
            if not self._can_lower_loop(statement):
                return self._new_block('linear', statement=statement, next=next_state)
            before = set(self._state_ids)
            head = self._new_block('branch', test=statement.test, true=0, false=0)
            else_state = self._compile_sequence(statement.orelse, next_state, loop)
            body_state = self._compile_sequence(
                statement.body, head,
                _LoopTargets(break_state=next_state, continue_state=head),
            )
            block = self._block_for(head)
            block['true'] = body_state
            block['false'] = else_state
            self._loop_state_ids.update(self._state_ids - before)
            return head
        if isinstance(statement, ast.For):
            if not self._can_lower_loop(statement):
                return self._new_block('linear', statement=statement, next=next_state)
            before = set(self._state_ids)
            iterator_name = self._fresh_name('')
            comprehension_name = self._fresh_name('')
            head = self._new_block(
                'for_head', target=statement.target, iterator=iterator_name,
                body=0, exhausted=0,
            )
            else_state = self._compile_sequence(statement.orelse, next_state, loop)
            body_state = self._compile_sequence(
                statement.body, head,
                _LoopTargets(break_state=next_state, continue_state=head),
            )
            block = self._block_for(head)
            block['body'] = body_state
            block['exhausted'] = else_state
            iterator_expression = ast.GeneratorExp(
                elt=_name(comprehension_name),
                generators=[ast.comprehension(
                    target=_name(comprehension_name, ast.Store),
                    iter=statement.iter, ifs=[], is_async=0,
                )],
            )
            entry = self._new_block(
                'for_init', iterator=iterator_name, expression=iterator_expression,
                next=head,
            )
            self._loop_state_ids.update(self._state_ids - before)
            return entry
        return self._new_block('linear', statement=statement, next=next_state)

    def _block_for(self, state: int) -> Dict:
        for block in self._blocks:
            if block['sid'] == state:
                return block
        raise RuntimeError('internal CFG block lookup failed')

    @staticmethod
    def _can_lower_loop(statement: ast.stmt) -> bool:
        scan = _UnsafeLoopControlScan()
        for child in getattr(statement, 'body', []):
            scan.visit(child)
        for child in getattr(statement, 'orelse', []):
            scan.visit(child)
        return not scan.unsafe

    @staticmethod
    def _successors(block: Dict) -> List[int]:
        kind = block['kind']
        if kind == 'jump':
            return [block['target']]
        if kind in ('linear', 'for_init'):
            return [block['next']]
        if kind == 'branch':
            return [block['true'], block['false']]
        if kind == 'for_head':
            return [block['body'], block['exhausted']]
        return []

    def _prune_unreachable_blocks(self) -> None:

        by_state = {block['sid']: block for block in self._blocks}
        reachable: Set[int] = set()
        pending = [self._entry_state]
        while pending:
            state = pending.pop()
            if state in reachable:
                continue
            reachable.add(state)
            block = by_state.get(state)
            if block is not None:
                pending.extend(self._successors(block))
        self._blocks = [block for block in self._blocks if block['sid'] in reachable]

    def _expand_state_graph(self) -> None:

        original = [block for block in self._blocks if block['kind'] != 'exit']
        if not original or len(self._blocks) >= self.max_states:
            return

        base_count = len(self._blocks)
        clone_request = len(original) * max(0, self.clones_per_real)
        relay_density = max(0, self.relays_per_real)
        relay_request = len(original) * relay_density
        requested_total = clone_request + relay_request
        desired = max(self.min_states, base_count + requested_total)
        target_total = min(self.max_states, desired)
        available = max(0, target_total - base_count)
        if not available:
            return

        terminal_relay = self._new_state()
        self._blocks.append({
            'sid': terminal_relay,
            'kind': 'relay',
            'target': self._exit_state,
            'terminal_relay': True,
            'scratch': self._fresh_name(''),
            'salt': self._rng.randrange(1 << 24, 1 << 42) | 1,
        })
        self._relays_by_target.setdefault(self._exit_state, []).append(terminal_relay)
        available -= 1

        if requested_total:
            clone_budget = min(clone_request, available * clone_request // requested_total)
        else:
            clone_budget = 0
        relay_budget = min(relay_request, available - clone_budget)
        remaining = available - clone_budget - relay_budget
        if remaining:
            relay_budget += remaining

        clone_sources: List[Dict] = []
        for _ in range(max(0, self.clones_per_real)):
            clone_sources.extend(original)
        loop_extras = 0
        for source in clone_sources:
            if clone_budget <= 0:
                break
            if source['sid'] in self._loop_state_ids:
                if loop_extras >= int(self.profile.loop_extra_states):
                    continue
                loop_extras += 1
            alias_state = self._new_state()
            self._blocks.append({
                'sid': alias_state,
                'kind': 'relay',
                'target': source['sid'],
                'alias_of': source['sid'],
                'scratch': self._fresh_name(''),
                'salt': self._rng.randrange(1 << 24, 1 << 42) | 1,
            })
            self._aliases.setdefault(source['sid'], []).append(alias_state)
            clone_budget -= 1

        relay_sources = list(original)
        self._rng.shuffle(relay_sources)
        source_index = 0
        while relay_budget > 0 and relay_sources:
            target = relay_sources[source_index % len(relay_sources)]['sid']
            source_index += 1
            if target in self._loop_state_ids:
                if loop_extras >= int(self.profile.loop_extra_states):
                    if source_index > len(relay_sources) * 2:
                        break
                    continue
                loop_extras += 1
            relay_state = self._new_state()
            self._blocks.append({
                'sid': relay_state,
                'kind': 'relay',
                'target': target,
                'scratch': self._fresh_name(''),
                'salt': self._rng.randrange(1 << 24, 1 << 42) | 1,
            })
            self._relays_by_target.setdefault(target, []).append(relay_state)
            relay_budget -= 1

    def _detour_condition(self) -> ast.expr:
        """C：绕路条件。

        两条路都回到原目标，所以条件真假都不改语义；要的是"静态不可判定"：
        `CFG_USE_OPAQUE_EQUALITY = True` 时用运行期数据（`id()` 在每个进程里都不同，
        且与帧内其它变量异或），任何静态求值都算不出来，只能把两条路一起模拟。
        False 时退回编译期不透明式（可被常量折叠，只增加阅读量）。
        """

        if self.runtime_opaque_equality:
            mixed: ast.expr = ast.BinOp(
                left=ast.BinOp(
                    left=ast.Call(
                        func=_name('id'),
                        args=[_name(self._material_name)],
                        keywords=[],
                    ),
                    op=ast.BitXor(), right=_name(self._guard_name),
                ),
                op=ast.BitXor(), right=_name(self._route_name),
            )
        else:
            # 恒等式：(n*n + n) 一定是偶数，所以 ((n*n + n) & 1) == 0 永远成立。
            mixed = ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._noise_name), op=ast.Mult(),
                        right=_name(self._noise_name),
                    ),
                    op=ast.Add(), right=_name(self._noise_name),
                ),
                op=ast.BitAnd(), right=_token(1),
            )
            return ast.Compare(
                left=mixed, ops=[ast.Eq()], comparators=[_token(0)],
            )
        return ast.Compare(
            left=ast.BinOp(
                left=mixed,
                op=ast.RShift(),
                right=_token(int(self._detour_shift)),
            ),
            ops=[ast.Eq()],
            comparators=[_token(0)],
        )

    def _install_detours(self) -> None:
        """C：在真实边上插"绕路块"。

        形状（X 是新增的合成分支块，D 是新增的绕路块）::

            S --无条件--> X --[运行期条件]--> D --无条件--> T（原目标）
                            `--[否则]-------------------> T

        两条路都到 T，因此条件怎么算都不改语义；代价是每走一次多一圈分派。
        每个真实块最多一条，数量受 `CFG_DETOUR_BLOCKS_PER_REAL` 与状态预算共同限制。
        只处理单后继的边（jump / linear / for_init）：`for_head` 的 break/orelse 结构
        由 ast.For 承载，不在这里插。
        """

        if self.detour_budget_per_real <= 0:
            return
        eligible = [
            block for block in self._blocks
            if block['kind'] in ('jump', 'linear', 'for_init')
        ]
        if not eligible:
            return
        request = len(eligible) * self.detour_budget_per_real
        remaining = min(request, len(eligible))
        self._rng.shuffle(eligible)
        installed = 0
        while remaining > 0 and eligible:
            remaining -= 1
            block = eligible.pop()
            # 每条绕路要用两个状态：合成分支 + 绕路块。
            if len(self._blocks) + 2 > self.max_states:
                break
            target = block['target'] if block['kind'] == 'jump' else block['next']
            detour = self._new_state()
            branch = self._new_state()
            self._blocks.append({
                'sid': detour,
                'kind': 'relay',
                'target': target,
                'detour_of': block['sid'],
                'scratch': self._fresh_name(''),
                'salt': self._rng.randrange(1 << 24, 1 << 42) | 1,
            })
            self._blocks.append({
                'sid': branch,
                'kind': 'branch',
                'true': detour,
                'false': target,
                'test': self._detour_condition(),
            })
            if block['kind'] == 'jump':
                block['target'] = branch
            else:
                block['next'] = branch
            installed += 1
        self.stats['detours'] += installed

    def _install_state_programs(self) -> None:

        for block in self._blocks:

            if block['kind'] in ('exit', 'terminal'):
                continue
            block['case_salt'] = self._rng.randrange(1 << 25, 1 << 45) | 1
            block['case_mul'] = self._rng.randrange(3, 1 << 35) | 1
            block['case_add'] = self._rng.randrange(3, 1 << 45) | 1

    def _descriptor_group(
        self, source: int, target: int, route_aliases: bool = True,
    ) -> Dict:

        candidates = [target]
        if route_aliases:
            candidates.extend(self._aliases.get(target, ()))
            candidates.extend(self._relays_by_target.get(target, ()))
        candidates = list(dict.fromkeys(candidates))
        copies = max(1, self.descriptor_copies)
        expanded: List[int] = []
        for _ in range(copies):
            lane = list(candidates)
            self._rng.shuffle(lane)
            expanded.extend(lane)
        base = len(self._descriptor_payloads)
        # B：把目标值拆到 `CFG_STATE_DIMENSIONS - 1` 张车道表里（每张表一路独立数据）。
        # 车道下标是**构建期常量**，载荷里先把这些车道词全部异或掉、运行期再异或回来——
        # 目标值因此不同时存在于任何一处，只盯描述符表读不出流向。
        lanes: List[int] = [
            self._rng.randrange(self._lane_count) for _ in self._lane_tables
        ]
        lane_mask = 0
        for table, index in zip(self._lane_tables, lanes):
            lane_mask ^= int(table[index])
        for candidate in expanded:
            descriptor_mask = self._rng.randrange(1 << 35, 1 << 60) | 1
            descriptor_context = self._rng.randrange(1 << 35, 1 << 60) | 1
            encoded_target = candidate ^ source
            if lane_mask:
                encoded_target ^= lane_mask
            if self._module_seal_secret is not None:
                encoded_target ^= self._module_seal_secret
            if self._dataflow_witness_name:

                encoded_target ^= self._dataflow_initial_witness
            self._descriptor_payloads.append(
                ((encoded_target + descriptor_mask) & self._word_mask)
                ^ descriptor_context
            )
            self._descriptor_masks.append(descriptor_mask)
            self._descriptor_contexts.append(descriptor_context)
        group = {
            'base': base,
            'count': len(expanded),
            'lane_width': len(candidates),
        }
        if lane_mask:
            # 判据是"异或后的车道掩码非零"（＝载荷真的被改过），不是"下标非零"：
            # 下标全为 0 但词不为 0 时，编码侧异或了、解码侧却会跳过。
            group['lanes'] = lanes
        if copies > 1:
            group['turn_index'] = len(self._descriptor_turns)
            self._descriptor_turns.append(self._rng.randrange(copies))
        return group

    def _install_edge_descriptors(self) -> None:

        for block in self._blocks:
            kind = block['kind']
            if kind in ('exit', 'terminal'):
                continue
            if kind == 'jump':
                block['edge'] = self._descriptor_group(block['sid'], block['target'])
            elif kind in ('linear', 'for_init'):
                block['edge'] = self._descriptor_group(block['sid'], block['next'])
            elif kind == 'branch':
                block['true_edge'] = self._descriptor_group(block['sid'], block['true'])
                block['false_edge'] = self._descriptor_group(block['sid'], block['false'])
            elif kind == 'for_head':
                block['body_edge'] = self._descriptor_group(block['sid'], block['body'])
                block['exhausted_edge'] = self._descriptor_group(
                    block['sid'], block['exhausted'],
                )
            elif kind == 'relay':
                block['edge'] = self._descriptor_group(
                    block['sid'], block['target'], route_aliases=False,
                )
            else:
                raise RuntimeError('unknown block kind')
        self._descriptor_count = len(self._descriptor_payloads)

    def _table_index(self, value: ast.expr) -> ast.expr:
        """逻辑表位：先按掩码落到表内，再折算成当前物理表位（E 的旋转）。

        读与写都经过这里，所以重排之后两边看到的是同一格。
        """

        return self._rotate_index(ast.BinOp(
            left=value,
            op=ast.BitAnd(),
            right=_token(self._material_index_mask),
        ))

    def _state_program(self, block: Dict) -> List[ast.stmt]:

        case_index = self._table_index(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._selector_name),
                    op=ast.BitXor(),
                    right=_name(self._guard_name),
                ),
                op=ast.BitXor(),
                right=ast.BinOp(
                    left=_name(self._phase_name),
                    op=ast.BitXor(),
                    right=_token(block['case_salt']),
                ),
            ),
            op=ast.Mult(),
            right=_token(block['case_mul']),
        ))
        case_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._case_word_name),
                        op=ast.BitXor(),
                        right=_name(self._case_schedule_name),
                    ),
                    op=ast.BitXor(),
                    right=ast.BinOp(
                        left=_name(self._selector_name),
                        op=ast.BitXor(),
                        right=_name(self._phase_name),
                    ),
                ),
                op=ast.BitXor(),
                right=_name(self._guard_name),
            ),
            op=ast.Mult(),
            right=_token(block['case_mul']),
        ))
        case_value = self._masked(ast.BinOp(
            left=case_value,
            op=ast.Add(),
            right=_token(block['case_add']),
        ))
        material_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._case_word_name),
                    op=ast.BitXor(),
                    right=_name(self._case_name),
                ),
                op=ast.Mult(),
                right=_token(self._material_write_mul),
            ),
            op=ast.Add(),
            right=ast.BinOp(
                left=_name(self._entropy_name),
                op=ast.BitXor(),
                right=_name(self._phase_name),
            ),
        ))
        schedule_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._case_schedule_name),
                    op=ast.BitXor(),
                    right=_name(self._case_name),
                ),
                op=ast.Mult(),
                right=_token(self._schedule_write_mul),
            ),
            op=ast.Add(),
            right=ast.BinOp(
                left=_name(self._noise_name),
                op=ast.BitXor(),
                right=_name(self._phase_name),
            ),
        ))
        entropy_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._entropy_name),
                    op=ast.BitXor(),
                    right=_name(self._case_name),
                ),
                op=ast.BitXor(),
                right=ast.BinOp(
                    left=_name(self._case_word_name),
                    op=ast.BitXor(),
                    right=_name(self._phase_name),
                ),
            ),
            op=ast.Mult(),
            right=_token(self._entropy_mul),
        ))
        noise_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._noise_name),
                    op=ast.BitXor(),
                    right=_name(self._case_schedule_name),
                ),
                op=ast.Mult(),
                right=_token(self._noise_mul),
            ),
            op=ast.Add(),
            right=ast.BinOp(
                left=_name(self._case_name),
                op=ast.BitXor(),
                right=_name(self._phase_name),
            ),
        ))
        return [
            _assign(self._case_index_name, case_index),
            _assign(
                self._case_word_name,
                _subscript(self._material_name, _name(self._case_index_name)),
            ),
            _assign(
                self._case_schedule_name,
                _subscript(self._schedule_name, _name(self._case_index_name)),
            ),
            _assign(self._case_name, case_value),
            ast.Assign(
                targets=[_subscript(
                    self._material_name, _name(self._case_index_name), ast.Store,
                )],
                value=material_value,
            ),
            ast.Assign(
                targets=[_subscript(
                    self._schedule_name, _name(self._case_index_name), ast.Store,
                )],
                value=schedule_value,
            ),
            _assign(self._entropy_name, entropy_value),
            _assign(self._noise_name, noise_value),
        ]

    def _word_mask_expr(self) -> ast.expr:
        return _token(self._word_mask)

    def _rotate_index(
        self, index: ast.expr, size: Optional[int] = None,
        rotation: Optional[ast.expr] = None,
    ) -> ast.expr:
        """E：把"逻辑表位"折算成"当前物理表位"。

        分派表每隔 `CFG_RETABLE_EVERY` 次分派会被**就地重排**（见 ``_retable_step``）：数据真的
        换位置，同时帧内记录当前旋转量。读和写都走这里，所以语义不变；但静态快照里的表顺序
        与运行期不一致，分析者必须把重排一起模拟，否则读到的词是错的。

        ``size`` 是**这张表**的长度（material/schedule 用 material_words，车道表用车道数）；
        ``rotation`` 是这张表的旋转量来源（默认 ``_rotation_name``，车道表用它自己的计数）。
        搬数据用的是**右旋**：物理上右旋 Δ 位后，逻辑位 k 仍然落在 ``(k + 旋转量) % size``，
        读侧这一个公式就能原样抵消（左旋要写成减，写错方向就会读到别的格——实测 retable=4/2
        这种不整除表长的情况下会直接解错"下一个块"）。
        """

        if not self.retable_every:
            return index
        words = max(1, int(self.material_words))
        table_size = words if size is None else max(1, int(size))
        source: ast.expr = _name(self._rotation_name) if rotation is None else rotation
        if rotation is None and table_size != words:
            # 旋转量是按 material_words 累加的，换算到别的长度必须再取一次模。
            source = ast.BinOp(
                left=source, op=ast.Mod(), right=_token(table_size),
            )
        return ast.BinOp(
            left=ast.BinOp(
                left=index, op=ast.Add(), right=source,
            ),
            op=ast.Mod(), right=_token(table_size),
        )

    @staticmethod
    def _right_rotate(table_name: str, step: ast.expr) -> ast.Assign:
        """``table[:] = table[-step:] + table[:-step]``：把整张表**右**旋 step 位。"""

        negated = ast.UnaryOp(op=ast.USub(), operand=step)

        def part(lower: Optional[ast.expr], upper: Optional[ast.expr]) -> ast.Subscript:
            return ast.Subscript(
                value=_name(table_name),
                slice=ast.Slice(lower=lower, upper=upper),
                ctx=ast.Load(),
            )

        return ast.Assign(
            targets=[ast.Subscript(
                value=_name(table_name),
                slice=ast.Slice(lower=None, upper=None),
                ctx=ast.Store(),
            )],
            value=ast.BinOp(
                left=part(negated, None), op=ast.Add(), right=part(None, negated),
            ),
        )

    def _retable_statements(self) -> List[ast.stmt]:
        """E：到点就把 material / schedule / 每张车道表就地**右**旋一次（真的搬数据）。

        右旋 Δ 位之后"逻辑位 k 的物理位置 = ``(k + 旋转量) % 表长``"依然成立（读侧
        ``_rotate_index`` 就是这么算的），所以读和写永远看到同一格；但静态快照里的数据位置在
        运行期一直在动，分析者必须把重排一起模拟。

        车道表用**自己的**计数器：它的长度（16 词）与 material（material_words）不同，而
        material 的旋转量是按 ``count * retable_step`` 累加的——`CFG_RETABLE_EVERY` 为 16 时
        count 在触发点总是 16 的倍数，那个量 ≡ 0（mod 16），车道表就永远转不起来。
        """

        if not self.retable_every:
            return []
        size = max(1, int(self.material_words))
        step = ast.BinOp(
            left=_name(self._retable_count_name), op=ast.Mult(),
            right=_token(int(self._retable_step)),
        )
        step_name = self._fresh_name('')
        lane_step = int(self._retable_step) % self._lane_count
        lane_statements: List[ast.stmt] = []
        if self._lane_tables and lane_step:
            lane_statements = [
                *[
                    self._right_rotate(name, _token(lane_step))
                    for name in self._lane_table_names
                ],
                _assign(self._lane_rotation_name, ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._lane_rotation_name), op=ast.Add(),
                        right=_token(lane_step)),
                    op=ast.Mod(), right=_token(self._lane_count))),
            ]
        statements: List[ast.stmt] = [
            _assign(self._retable_count_name, ast.BinOp(
                left=_name(self._retable_count_name), op=ast.Add(), right=_token(1))),
            ast.If(
                test=ast.Compare(
                    left=ast.BinOp(left=_name(self._retable_count_name), op=ast.Mod(),
                                   right=_token(int(self.retable_every))),
                    ops=[ast.Eq()], comparators=[_token(0)],
                ),
                body=[
                    _assign(step_name, ast.BinOp(
                        left=step, op=ast.Mod(), right=_token(size))),
                    self._right_rotate(self._material_name, _name(step_name)),
                    self._right_rotate(self._schedule_name, _name(step_name)),
                    *lane_statements,
                    _assign(self._rotation_name, ast.BinOp(
                        left=ast.BinOp(
                            left=_name(self._rotation_name), op=ast.Add(),
                            right=_name(step_name)),
                        op=ast.Mod(), right=_token(size))),
                ],
                orelse=[],
            ),
        ]
        return statements

    def _masked(self, value: ast.expr) -> ast.expr:
        return ast.BinOp(left=value, op=ast.BitAnd(), right=self._word_mask_expr())

    def _route_choice(self, count) -> ast.expr:
        mixed = ast.BinOp(
            left=ast.BinOp(
                left=_name(self._route_name), op=ast.BitXor(), right=_name(self._guard_name),
            ),
            op=ast.BitXor(), right=ast.BinOp(
                left=_name(self._noise_name),
                op=ast.BitXor(), right=_name(self._phase_name),
            ),
        )
        count_expr = _token(count) if isinstance(count, int) else count
        return ast.BinOp(left=mixed, op=ast.Mod(), right=count_expr)

    def _state_tag(self, state: int) -> int:

        return ((state ^ self._tag_salt) * self._tag_mul) & self._word_mask

    def _bucket_for_tag(self, tag: int) -> int:
        return (
            (tag * self._bucket_mul) + self._bucket_add + self._bucket_rotation
        ) & (self._bucket_count - 1)

    def _tag_expr(self) -> ast.expr:
        base_tag = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=_name(self._selector_name),
                op=ast.BitXor(),
                right=_token(self._tag_salt),
            ),
            op=ast.Mult(),
            right=_token(self._tag_mul),
        ))

        return ast.BinOp(
            left=base_tag,
            op=ast.BitXor(),
            right=_name(self._phase_name),
        )

    def _case_tag_expr(self, state: int) -> ast.expr:

        return ast.BinOp(
            left=_token(self._state_tag(state)),
            op=ast.BitXor(),
            right=_name(self._phase_name),
        )

    def _trace_mix(self) -> ast.expr:
        if not self._trace_names:
            return _token(0)
        mixed: ast.expr = _name(self._trace_names[0])
        for trace_name in self._trace_names[1:]:
            mixed = ast.BinOp(
                left=mixed, op=ast.BitXor(), right=_name(trace_name)
            )
        return mixed

    def _refresh_route(self) -> List[ast.stmt]:
        guard_value = ast.BinOp(
            left=self._masked(ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._selector_name), op=ast.Mult(), right=_token(self._guard_mul),
                    ),
                    op=ast.Add(), right=_name(self._key_name),
                ),
                op=ast.BitXor(), right=_name(self._phase_name),
            )),
            op=ast.BitXor(), right=_token(self._guard_add ^ self._guard_salt),
        )
        route_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._guard_name), op=ast.Mult(), right=_token(self._route_mul),
                ),
                op=ast.Add(), right=_name(self._noise_name),
            ),
            op=ast.BitXor(), right=ast.BinOp(
                left=_name(self._phase_name),
                op=ast.BitXor(),
                right=_token(self._route_salt),
            ),
        ))
        updates = [
            _assign(self._tag_name, self._tag_expr()),
            _assign(self._guard_name, guard_value),
            _assign(self._route_name, route_value),
            *self._retable_statements(),
        ]
        if self._bucket_count > 1:
            bucket_value: ast.expr = ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=ast.BinOp(
                            left=_name(self._tag_name),
                            op=ast.BitXor(),
                            right=_name(self._phase_name),
                        ),
                        op=ast.Mult(),
                        right=_token(self._bucket_mul),
                    ),
                    op=ast.Add(),
                    right=_token(self._bucket_add),
                ),
                op=ast.Add(),
                right=_name(self._bucket_rotate_name),
            ) if self._layout_style == 'bucket-rotated' else ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._tag_name),
                        op=ast.BitXor(),
                        right=_name(self._phase_name),
                    ),
                    op=ast.Mult(),
                    right=_token(self._bucket_mul),
                ),
                op=ast.Add(),
                right=_token(self._bucket_add),
            )
            updates.insert(1, _assign(
                self._bucket_name,
                ast.BinOp(
                    left=bucket_value,
                    op=ast.BitAnd(),
                    right=_token(self._bucket_count - 1),
                ),
            ))
        return updates

    def _descriptor_code(self) -> ast.expr:

        phase_guard = ast.BinOp(
            left=_name(self._phase_name),
            op=ast.BitXor(),
            right=_name(self._guard_name),
        )
        code = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._descriptor_material_word_name),
                    op=ast.BitXor(),
                    right=_name(self._descriptor_schedule_word_name),
                ),
                op=ast.BitXor(),
                right=_name(self._case_name),
            ),
            op=ast.BitXor(),
            right=phase_guard,
        ))
        return self._masked(ast.BinOp(
            left=ast.BinOp(
                left=code,
                op=ast.Mult(),
                right=_token(self._descriptor_mix_mul),
            ),
            op=ast.Add(),
            right=_token(self._descriptor_mix_add),
        ))

    def _descriptor_active_slot(self) -> ast.expr:

        if self._descriptor_store_style == 'ring-record':
            return _name(self._descriptor_physical_slot_name)
        return _name(self._descriptor_slot_name)

    def _descriptor_record_cell(self, position: int, ctx=ast.Load) -> ast.Subscript:
        record = _subscript(
            self._descriptor_record_name, self._descriptor_active_slot(), ast.Load,
        )
        return ast.Subscript(value=record, slice=_token(position), ctx=ctx())

    def _descriptor_field_load(self, field: str) -> ast.expr:

        if self._descriptor_store_style == 'parallel':
            table = {
                'payload': self._descriptor_name,
                'mask': self._descriptor_mask_name,
                'context': self._descriptor_contexts_name,
            }[field]
            return _subscript(table, _name(self._descriptor_slot_name))
        if self._descriptor_store_style == 'xor-record':
            left = self._descriptor_field_positions[field + '_left']
            right = self._descriptor_field_positions[field + '_right']
            return ast.BinOp(
                left=self._descriptor_record_cell(left), op=ast.BitXor(),
                right=self._descriptor_record_cell(right),
            )
        return self._descriptor_record_cell(self._descriptor_field_positions[field])

    def _descriptor_field_stores(
        self, field: str, value: ast.expr, share_name: str,
    ) -> List[ast.stmt]:

        if self._descriptor_store_style == 'parallel':
            table = {
                'payload': self._descriptor_name,
                'mask': self._descriptor_mask_name,
                'context': self._descriptor_contexts_name,
            }[field]
            return [ast.Assign(
                targets=[_subscript(table, _name(self._descriptor_slot_name), ast.Store)],
                value=value,
            )]
        if self._descriptor_store_style == 'xor-record':
            left = self._descriptor_field_positions[field + '_left']
            right = self._descriptor_field_positions[field + '_right']

            share_salts = {
                'payload': _name(self._descriptor_context_name),
                'mask': _name(self._descriptor_material_word_name),
                'context': _name(self._descriptor_schedule_word_name),
            }
            share = self._masked(ast.BinOp(
                left=ast.BinOp(
                    left=value, op=ast.BitXor(), right=share_salts[field],
                ),
                op=ast.BitXor(), right=_name(self._edge_code_name),
            ))
            return [
                _assign(share_name, share),
                ast.Assign(
                    targets=[self._descriptor_record_cell(left, ast.Store)],
                    value=_name(share_name),
                ),
                ast.Assign(
                    targets=[self._descriptor_record_cell(right, ast.Store)],
                    value=ast.BinOp(
                        left=value, op=ast.BitXor(), right=_name(share_name),
                    ),
                ),
            ]
        return [ast.Assign(
            targets=[self._descriptor_record_cell(
                self._descriptor_field_positions[field], ast.Store,
            )],
            value=value,
        )]

    def _descriptor_transition(
        self, group: Dict, source: int, condition: Optional[ast.expr] = None,
    ) -> List[ast.stmt]:

        def bind_integrity(value: ast.expr) -> ast.expr:
            if self._module_seal_name is None:
                return value
            return ast.BinOp(
                left=value, op=ast.BitXor(), right=self._integrity_key(),
            )

        def bind_descriptor_witness(value: ast.expr) -> ast.expr:

            if not self._dataflow_witness_name:
                return value
            return ast.BinOp(
                left=value,
                op=ast.BitXor(),
                right=_subscript(
                    self._descriptor_witnesses_name,
                    _name(self._descriptor_slot_name),
                ),
            )

        selection: List[ast.stmt] = []
        if condition is None:
            turn_index_expr: Optional[ast.expr] = (
                _token(int(group['turn_index']))
                if 'turn_index' in group else None
            )
        else:

            true_group = group['true']
            false_group = group['false']
            selection.append(_assign(
                self._choice_name,
                ast.IfExp(test=condition, body=_token(1), orelse=_token(0)),
            ))
            if 'turn_index' in true_group:
                assert 'turn_index' in false_group
                turn_index_expr = ast.IfExp(
                    test=_name(self._choice_name),
                    body=_token(int(true_group['turn_index'])),
                    orelse=_token(int(false_group['turn_index'])),
                )
            else:
                turn_index_expr = None

        route_index = self._table_index(ast.BinOp(
            left=ast.BinOp(
                left=_name(self._route_name),
                op=ast.BitXor(),
                right=_name(self._phase_name),
            ),
            op=ast.Mult(),
            right=_token(self._descriptor_index_mul),
        ))
        schedule_index = self._table_index(ast.BinOp(
            left=ast.BinOp(
                left=_name(self._case_name),
                op=ast.BitXor(),
                right=_name(self._guard_name),
            ),
            op=ast.Mult(),
            right=_token(self._descriptor_schedule_mul),
        ))

        def descriptor_cursor(width: int) -> ast.expr:

            if width == 1:
                return _token(0)
            route_cursor = self._route_choice(_token(width))
            return ast.BinOp(
                left=ast.BinOp(
                    left=route_cursor, op=ast.BitXor(),
                    right=_name(self._edge_code_name),
                ),
                op=ast.Mod(), right=_token(width),
            )

        if condition is None:
            cursor = descriptor_cursor(int(group['lane_width']))
        else:
            cursor = ast.IfExp(
                test=_name(self._choice_name),
                body=descriptor_cursor(int(true_group['lane_width'])),
                orelse=descriptor_cursor(int(false_group['lane_width'])),
            )
        if turn_index_expr is not None:

            def descriptor_lane_offset(width: int) -> ast.expr:

                if width == 1:
                    return _name(self._descriptor_turn_value_name)
                return ast.BinOp(
                    left=_name(self._descriptor_turn_value_name),
                    op=ast.Mult(), right=_token(width),
                )

        def descriptor_slot(group_item: Dict) -> ast.expr:
            relative: ast.expr = _name(self._descriptor_cursor_name)
            if turn_index_expr is not None:
                relative = ast.BinOp(
                    left=descriptor_lane_offset(int(group_item['lane_width'])),
                    op=ast.Add(), right=relative,
                )
            base = int(group_item['base'])
            if base == 0:
                return relative
            return ast.BinOp(left=_token(base), op=ast.Add(), right=relative)

        if condition is None:
            slot = descriptor_slot(group)
        else:

            slot = ast.IfExp(
                test=_name(self._choice_name),
                body=descriptor_slot(true_group),
                orelse=descriptor_slot(false_group),
            )
        code = self._descriptor_code()

        masked_plain = ast.BinOp(
            left=_name(self._descriptor_plain_name),
            op=ast.BitXor(),
            right=_name(self._descriptor_context_name),
        )
        decoded = ast.BinOp(
            left=ast.BinOp(
                left=masked_plain,
                op=ast.Sub(),
                right=_name(self._ticket_name),
            ),
            op=ast.BitXor(),
            right=_token(source),
        )
        decoded = bind_integrity(decoded)
        decoded = bind_descriptor_witness(decoded)
        # B：把车道词异或回来。线性边用常量车道；分支边两条边各有各的车道，用同一个条件选
        # （和 turn_index 一样的写法）。`CFG_STATE_DIMENSIONS = N` 就是 N 张表各出一路数据，
        # 于是"下一个块"由描述符表与 N-1 张车道表共同决定。
        lane_word_expr: Optional[ast.expr] = None
        if self._lane_tables:
            if condition is None:
                lane_indices: Optional[List[ast.expr]] = [
                    _token(int(index)) for index in group.get('lanes', ())
                ] if 'lanes' in group else None
            else:
                true_lanes = group.get('true', {}).get('lanes')
                false_lanes = group.get('false', {}).get('lanes')
                lane_indices = [
                    ast.IfExp(
                        test=_name(self._choice_name),
                        body=_token(int(true_index)),
                        orelse=_token(int(false_index)),
                    )
                    for true_index, false_index in zip(true_lanes, false_lanes)
                ] if true_lanes and false_lanes else None
            if lane_indices:
                # 先把 N 张表的车道词异或成一个局部量：解码与"滚动重写"都要用它，
                # 存一次比把 N 次查表写两遍便宜，也不会让两处读到不同的时刻。
                lane_sum: ast.expr = None
                for table_name, index_expr in zip(self._lane_table_names, lane_indices):
                    lane_read = _subscript(
                        table_name,
                        self._rotate_index(
                            index_expr, size=self._lane_count,
                            rotation=_name(self._lane_rotation_name),
                        ),
                    )
                    lane_sum = lane_read if lane_sum is None else ast.BinOp(
                        left=lane_sum, op=ast.BitXor(), right=lane_read,
                    )
                lane_sum_name = self._fresh_name('')
                selection.append(_assign(lane_sum_name, lane_sum))
                decoded = ast.BinOp(
                    left=decoded, op=ast.BitXor(), right=_name(lane_sum_name),
                )
                lane_word_expr = _name(lane_sum_name)
        post_context_input = ast.BinOp(
            left=ast.BinOp(
                left=_name(self._descriptor_context_name),
                op=ast.BitXor(),
                right=code,
            ),
            op=ast.BitXor(),
            right=ast.BinOp(
                left=_name(self._route_name),
                op=ast.BitXor(),
                right=_name(self._phase_name),
            ),
        )
        post_context_input = bind_integrity(post_context_input)
        post_context = self._masked(ast.BinOp(
            left=post_context_input,
            op=ast.Mult(),
            right=_token(self._descriptor_post_mul),
        ))
        post_slot = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._descriptor_slot_name),
                    op=ast.BitXor(),
                    right=code,
                ),
                op=ast.Add(),
                right=ast.BinOp(
                    left=_name(self._noise_name),
                    op=ast.BitXor(),
                    right=_name(self._case_name),
                ),
            ),
            op=ast.Mult(),
            right=_token(self._material_write_mul),
        ))
        # B：描述符表是**滚动**的——这一格用完就按当前解码值重写。重写必须和编码同口径
        # （先异或车道词，再参与 +mask/^context），否则这一格下次被读到时会被再异或一次
        # 车道词，解出的"下一个块"就错了（表现为走几圈之后 RuntimeError）。
        rewrite_next: ast.expr = _name(self._next_name)
        if lane_word_expr is not None:
            rewrite_next = ast.BinOp(
                left=rewrite_next, op=ast.BitXor(), right=lane_word_expr,
            )
        post_payload_base: ast.expr = ast.BinOp(
            left=rewrite_next,
            op=ast.BitXor(),
            right=_token(source),
        )
        post_payload_base = bind_integrity(post_payload_base)
        if self._dataflow_witness_name:
            post_payload_base = ast.BinOp(
                left=post_payload_base,
                op=ast.BitXor(),
                right=_name(self._dataflow_witness_name),
            )
        post_payload_input = self._masked(ast.BinOp(
            left=post_payload_base,
            op=ast.Add(),
            right=_name(self._edge_name),
        ))
        post_payload = ast.BinOp(
            left=post_payload_input,
            op=ast.BitXor(),
            right=_name(self._descriptor_post_name),
        )
        material_rewrite_input = bind_integrity(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._descriptor_material_word_name),
                    op=ast.BitXor(), right=code,
                ),
                op=ast.Add(), right=_name(self._descriptor_post_name),
            ),
            op=ast.BitXor(), right=_name(self._descriptor_slot_name),
        ))
        material_rewrite = self._masked(ast.BinOp(
            left=material_rewrite_input,
            op=ast.Mult(), right=_token(self._material_write_mul),
        ))
        schedule_rewrite_input = bind_integrity(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._descriptor_schedule_word_name),
                    op=ast.BitXor(), right=code,
                ),
                op=ast.Add(), right=_name(self._descriptor_slot_name),
            ),
            op=ast.BitXor(), right=_name(self._descriptor_post_name),
        ))
        schedule_rewrite = self._masked(ast.BinOp(
            left=schedule_rewrite_input,
            op=ast.Mult(), right=_token(self._schedule_write_mul),
        ))
        entropy_mix: ast.expr = ast.BinOp(
            left=_name(self._entropy_name),
            op=ast.BitXor(),
            right=_name(self._next_name),
        )
        for lane in (
            self._descriptor_post_name,
            self._descriptor_context_name,
            self._descriptor_material_word_name,
            self._descriptor_schedule_word_name,
            self._case_name,
        ):
            entropy_mix = ast.BinOp(
                left=entropy_mix, op=ast.BitXor(), right=_name(lane),
            )
        entropy_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=entropy_mix, op=ast.Mult(), right=_token(self._entropy_mul),
            ),
            op=ast.Add(),
            right=ast.BinOp(
                left=_name(self._route_name), op=ast.BitXor(),
                right=_token(self._entropy_add),
            ),
        ))
        noise_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._noise_name), op=ast.Mult(),
                    right=_token(self._noise_mul),
                ),
                op=ast.Add(),
                right=ast.BinOp(
                    left=_name(self._descriptor_post_name), op=ast.BitXor(),
                    right=_name(self._case_name),
                ),
            ),
            op=ast.Add(),
            right=ast.BinOp(
                left=_name(self._selector_name), op=ast.BitXor(),
                right=_token(self._noise_add),
            ),
        ))
        key_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=_name(self._key_name), op=ast.Mult(), right=_token(self._key_mul),
                ),
                op=ast.Add(),
                right=ast.BinOp(
                    left=_name(self._noise_name), op=ast.BitXor(),
                    right=_name(self._descriptor_post_name),
                ),
            ),
            op=ast.Add(), right=_token(self._key_add),
        ))
        phase_value = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._phase_name), op=ast.BitXor(), right=code,
                    ),
                    op=ast.BitXor(), right=_name(self._case_name),
                ),
                op=ast.Mult(), right=_token(self._phase_mul),
            ),
            op=ast.Add(),
            right=ast.BinOp(
                left=_name(self._next_name), op=ast.BitXor(),
                right=_token(self._phase_add),
            ),
        ))
        return [
            *selection,
            *([
                _assign(self._descriptor_turn_index_name, turn_index_expr),
                _assign(
                    self._descriptor_turn_value_name,
                    _subscript(
                        self._descriptor_turns_name,
                        _name(self._descriptor_turn_index_name),
                    ),
                ),
            ] if turn_index_expr is not None else []),
            _assign(
                self._descriptor_material_index_name, route_index,
            ),
            _assign(
                self._descriptor_schedule_index_name, schedule_index,
            ),
            _assign(
                self._descriptor_material_word_name,
                _subscript(
                    self._material_name, _name(self._descriptor_material_index_name),
                ),
            ),
            _assign(
                self._descriptor_schedule_word_name,
                _subscript(
                    self._schedule_name, _name(self._descriptor_schedule_index_name),
                ),
            ),
            _assign(self._edge_code_name, code),
            _assign(self._descriptor_cursor_name, cursor),
            _assign(self._descriptor_slot_name, slot),
            *([
                _assign(
                    self._descriptor_physical_slot_name,
                    _subscript(
                        self._descriptor_slot_map_name,
                        _name(self._descriptor_slot_name),
                    ),
                ),
            ] if self._descriptor_store_style == 'ring-record' else []),
            _assign(
                self._descriptor_plain_name,
                self._descriptor_field_load('payload'),
            ),
            _assign(
                self._descriptor_context_name,
                self._descriptor_field_load('context'),
            ),
            _assign(
                self._ticket_name,
                self._descriptor_field_load('mask'),
            ),
            _assign(self._next_name, decoded),
            _assign(self._descriptor_post_name, post_context),
            _assign(self._edge_name, post_slot),
            *([
                ast.Assign(
                    targets=[_subscript(
                        self._descriptor_turns_name,
                        _name(self._descriptor_turn_index_name), ast.Store,
                    )],
                    value=ast.BinOp(
                        left=_name(self._descriptor_turn_value_name),
                        op=ast.BitXor(), right=_token(1),
                    ),
                ),
            ] if turn_index_expr is not None else []),
            *self._descriptor_field_stores(
                'context', _name(self._descriptor_post_name),
                self._descriptor_context_share_name,
            ),
            *self._descriptor_field_stores(
                'payload', post_payload, self._descriptor_payload_share_name,
            ),
            *self._descriptor_field_stores(
                'mask', _name(self._edge_name), self._descriptor_mask_share_name,
            ),
            *([ast.Assign(
                targets=[_subscript(
                    self._descriptor_witnesses_name,
                    _name(self._descriptor_slot_name), ast.Store,
                )],
                value=_name(self._dataflow_witness_name),
            )] if self._dataflow_witness_name else []),
            ast.Assign(
                targets=[_subscript(
                    self._material_name,
                    _name(self._descriptor_material_index_name), ast.Store,
                )],
                value=material_rewrite,
            ),
            ast.Assign(
                targets=[_subscript(
                    self._schedule_name,
                    _name(self._descriptor_schedule_index_name), ast.Store,
                )],
                value=schedule_rewrite,
            ),
            _assign(self._entropy_name, entropy_value),
            _assign(self._noise_name, noise_value),
            _assign(self._key_name, key_value),
            _assign(self._phase_name, phase_value),
            _assign(
                self._state_name,
                ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._next_name), op=ast.BitXor(),
                        right=_name(self._key_name),
                    ),
                    op=ast.BitXor(), right=_name(self._phase_name),
                ),
            ),
            _assign(
                self._selector_name,
                ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._state_name), op=ast.BitXor(),
                        right=_name(self._key_name),
                    ),
                    op=ast.BitXor(), right=_name(self._phase_name),
                ),
            ),
            *self._refresh_route(),
        ]

    def _emit_block(self, block: Dict) -> List[ast.stmt]:
        kind = block['kind']
        if kind == 'terminal':
            return [self._bind_vault_calls(block['statement'])]
        if kind == 'jump':
            return self._descriptor_transition(block['edge'], block['sid'])
        if kind == 'linear':
            return [
                self._bind_vault_calls(block['statement']),
                *self._descriptor_transition(block['edge'], block['sid']),
            ]
        if kind == 'branch':
            return [*self._descriptor_transition(
                {
                    'true': block['true_edge'],
                    'false': block['false_edge'],
                },
                block['sid'],
                condition=self._bind_vault_calls(block['test']),
            )]
        if kind == 'for_init':
            return [
                _assign(
                    block['iterator'], self._bind_vault_calls(block['expression'])
                ),
                *self._descriptor_transition(block['edge'], block['sid']),
            ]
        if kind == 'for_head':
            return [ast.For(
                target=block['target'], iter=_name(block['iterator']),
                body=[
                    *self._descriptor_transition(block['body_edge'], block['sid']),
                    ast.Break(),
                ],
                orelse=self._descriptor_transition(block['exhausted_edge'], block['sid']),
            )]
        if kind == 'relay':
            scratch = block['scratch']
            return [
                _assign(
                    scratch,
                    self._masked(ast.BinOp(
                        left=ast.BinOp(
                            left=ast.BinOp(
                                left=_name(self._selector_name), op=ast.BitXor(), right=_name(self._guard_name),
                            ),
                            op=ast.Add(), right=_name(self._noise_name),
                        ),
                        op=ast.Mult(), right=_token(block['salt']),
                    )),
                ),

                _assign(
                    self._noise_name,
                    self._masked(ast.BinOp(
                        left=_name(self._noise_name),
                        op=ast.BitXor(),
                        right=_name(scratch),
                    )),
                ),
                _assign(
                    self._entropy_name,
                    self._masked(ast.BinOp(
                        left=ast.BinOp(
                            left=_name(self._entropy_name),
                            op=ast.BitXor(),
                            right=_name(scratch),
                        ),
                        op=ast.Mult(),
                        right=_token(self._entropy_mul),
                    )),
                ),
                *self._descriptor_transition(block['edge'], block['sid']),
            ]
        raise RuntimeError('unknown CFG block kind: {}'.format(kind))

    def _bind_vault_calls(self, node):

        flattener = self

        class Binder(ast.NodeTransformer):
            def visit_FunctionDef(self, child):
                return child

            visit_AsyncFunctionDef = visit_FunctionDef
            visit_Lambda = visit_FunctionDef
            visit_ClassDef = visit_FunctionDef

            def visit_Call(self, call):
                call = self.generic_visit(call)
                if (
                    not getattr(call, '_pyobf_string_vault_call', False)
                    or getattr(call, '_pyobf_string_vault_bound', False)

                    or len(call.args) < 3
                ):
                    return call
                binding = getattr(call, '_pyobf_vault_binding', None)
                context = getattr(call, '_pyobf_vault_context', None)
                if not binding or context is None:
                    return call
                ticket_arg = binding.get('ticket_arg', 0)
                context_arg = binding.get('context_arg', 1)
                witness_arg = binding.get('witness_arg', 2)
                if max(ticket_arg, context_arg, witness_arg) >= len(call.args):
                    return call
                witness = ast.BinOp(
                    left=ast.BinOp(
                        left=ast.BinOp(
                            left=_name(flattener._phase_name),
                            op=ast.Mult(),
                            right=_token(binding['dispatch_mul']),
                        ),
                        op=ast.BitXor(),
                        right=_name(flattener._selector_name),
                    ),
                    op=ast.Add(),
                    right=_name(flattener._tag_name),
                )
                if flattener._dataflow_witness_name:
                    witness = ast.BinOp(
                        left=witness,
                        op=ast.BitXor(),
                        right=_name(flattener._dataflow_witness_name),
                    )
                witness = ast.BinOp(
                    left=witness,
                    op=ast.BitAnd(),
                    # 注意：绑定里的 `word_mask` 是**名字**（模块级掩码变量），不是字面量——
                    # 字符串库把掩码提升成了一个模块级名，这里必须发 _name，发 _token 会生成
                    # `expr & '_xvyz'`，运行期直接 `TypeError: unsupported operand type(s)
                    # for &: 'int' and 'str'`。
                    right=_name(binding['word_mask']),
                )
                codebook_a = binding['codebook_a']
                codebook_b = binding['codebook_b']
                mask = binding['codebook_mask']
                gate = ast.BinOp(
                    left=ast.BinOp(
                        left=ast.BinOp(
                            left=_subscript(
                                codebook_a,
                                ast.BinOp(
                                    left=ast.BinOp(
                                        left=copy.deepcopy(call.args[ticket_arg]),
                                        op=ast.BitXor(),
                                        right=copy.deepcopy(witness),
                                    ),
                                    op=ast.BitAnd(),
                                    right=_token(mask),
                                ),
                            ),
                            op=ast.Mult(),
                            right=_token(binding['bind_mul']),
                        ),
                        op=ast.Add(),
                        right=_subscript(
                            codebook_b,
                            ast.BinOp(
                                left=ast.BinOp(
                                    left=ast.BinOp(
                                        left=copy.deepcopy(call.args[ticket_arg]),
                                        op=ast.RShift(),
                                        right=_token(7),
                                    ),
                                    op=ast.Add(),
                                    right=ast.BinOp(
                                        left=copy.deepcopy(witness),
                                        op=ast.RShift(),
                                        right=_token(11),
                                    ),
                                ),
                                op=ast.BitAnd(),
                                right=_token(mask),
                            ),
                        ),
                    ),
                    op=ast.Add(),
                    right=ast.BinOp(
                        left=ast.BinOp(
                            left=copy.deepcopy(witness),
                            op=ast.Add(),
                            right=_token(1),
                        ),
                        op=ast.Mult(),
                        right=_token(binding['dispatch_mul']),
                    ),
                )
                gate = ast.BinOp(
                    left=ast.BinOp(
                        left=gate,
                        op=ast.Add(),
                        right=_token(binding['bind_add']),
                    ),
                    op=ast.BitAnd(),
                    right=_name(binding['word_mask']),
                )
                call.args[context_arg] = ast.BinOp(
                    left=copy.deepcopy(context), op=ast.BitXor(), right=gate,
                )
                call.args[witness_arg] = witness
                call._pyobf_string_vault_bound = True
                return call

        return Binder().visit(node)

    def _case_chain(self, cases: List[Dict]) -> ast.If:
        if self._row_mode:
            return self._row_chain(cases)
        root: Optional[ast.If] = None
        cursor: Optional[ast.If] = None
        for block in cases:
            body = self._emit_block(block)
            if 'case_salt' in block:
                body = [*self._state_program(block), *body]
            case = ast.If(
                test=ast.Compare(
                    left=_name(self._tag_name),
                    ops=[ast.Eq()],
                    comparators=[self._case_tag_expr(block['sid'])],
                ),
                body=body, orelse=[],
            )
            if root is None:
                root = case
            else:
                cursor.orelse = [case]
            cursor = case
        assert root is not None and cursor is not None
        cursor.orelse = [self._desync_raise()]
        return root

    def _row_chain(self, cases: List[Dict]) -> ast.stmt:
        """D：按"行号"分派（真正的状态常量不进比较式）。

        两种形状共用同一个"tag -> 行号"折算（``_row_name``，在循环体开头算，构建期的
        dict 只活在产物里的那一次初始化）：

        - ``table``：行号和行号常量比。反编译器看到的是"0/1/2…"这种无意义常量。
        - ``match``：同样的行号交给 ``match``/``case``（3.10+；低版本在
          ``_reset_for_function`` 里退回 ``'table'``）。
        """

        rows: List[int] = []
        bodies: List[List[ast.stmt]] = []
        for block in cases:
            body = self._emit_block(block)
            if 'case_salt' in block:
                body = [*self._state_program(block), *body]
            rows.append(self._row_index_of[block['sid']])
            bodies.append(body)
        if self._dispatch_shape == 'match':
            arms = [
                ast.match_case(
                    pattern=ast.MatchValue(value=_token(row)),
                    guard=None,
                    body=body,
                )
                for row, body in zip(rows, bodies)
            ]
            arms.append(ast.match_case(
                pattern=ast.MatchAs(name=None, pattern=None),
                guard=None,
                body=[self._desync_raise()],
            ))
            return ast.Match(subject=self._row_value_expr(), cases=arms)
        root: Optional[ast.If] = None
        cursor: Optional[ast.If] = None
        for row, body in zip(rows, bodies):
            case = ast.If(
                test=ast.Compare(
                    left=_name(self._row_name),
                    ops=[ast.Eq()], comparators=[_token(row)],
                ),
                body=body, orelse=[],
            )
            if root is None:
                root = case
            else:
                cursor.orelse = [case]
            cursor = case
        assert root is not None and cursor is not None
        cursor.orelse = [self._desync_raise()]
        return root

    def _row_key(self) -> ast.expr:
        """D/match 的匹配对象：``tag ^ phase`` 就是构建期的纯状态标签。"""

        return ast.BinOp(
            left=_name(self._tag_name), op=ast.BitXor(), right=_name(self._phase_name),
        )

    def _row_bucket_for_index(self, index: int) -> int:
        """D+分桶布局：按"行号"分桶（构建期口径，必须与运行期完全一致）。"""

        return (
            (index * self._bucket_mul) + self._bucket_add + self._bucket_rotation
        ) & (self._bucket_count - 1)

    def _row_value_expr(self) -> ast.expr:
        """D：运行期"行号"。table / match 都先把 tag 折成行号（见 ``_row_dispatch_prefix``），
        所以状态常量只出现在构建期的 dict 里，产物里只剩小整数。"""

        return _name(self._row_name)

    def _row_bucket_expr(self) -> ast.expr:
        """D+分桶布局：运行期由行号算桶号。"""

        rotate: ast.expr = (
            _name(self._bucket_rotate_name)
            if self._layout_style == 'bucket-rotated'
            else _token(self._bucket_rotation)
        )
        summed = ast.BinOp(
            left=ast.BinOp(
                left=self._row_value_expr(), op=ast.Mult(),
                right=_token(self._bucket_mul),
            ),
            op=ast.Add(), right=_token(self._bucket_add),
        )
        return ast.BinOp(
            left=ast.BinOp(left=summed, op=ast.Add(), right=rotate),
            op=ast.BitAnd(), right=_token(self._bucket_count - 1),
        )

    @staticmethod
    def _desync_raise() -> ast.Raise:

        return ast.Raise(
            exc=ast.Call(func=_name('RuntimeError'), args=[], keywords=[]),
            cause=None,
        )

    def _bucket_chain(self, groups: List[List[Dict]]) -> ast.If:

        root: Optional[ast.If] = None
        cursor: Optional[ast.If] = None
        for bucket, group in enumerate(groups):
            body: List[ast.stmt] = [self._case_chain(group)] if group else [
                self._desync_raise(),
            ]
            case = ast.If(
                test=ast.Compare(
                    left=_name(self._bucket_name),
                    ops=[ast.Eq()], comparators=[_token(bucket)],
                ),
                body=body, orelse=[],
            )
            if root is None:
                root = case
            else:
                cursor.orelse = [case]
            cursor = case
        assert root is not None and cursor is not None
        cursor.orelse = [self._desync_raise()]
        return root

    def _bucket_tree(self, groups: List[List[Dict]]) -> ast.If:

        leaves: List[List[ast.stmt]] = []
        for group in groups:
            leaves.append([self._case_chain(group)] if group else [
                self._desync_raise(),
            ])

        def build(first: int, last: int) -> List[ast.stmt]:
            if last - first == 1:
                return leaves[first]
            middle = first + (last - first) // 2
            return [ast.If(
                test=ast.Compare(
                    left=_name(self._bucket_name),
                    ops=[ast.Lt()], comparators=[_token(middle)],
                ),
                body=build(first, middle),
                orelse=build(middle, last),
            )]

        root = build(0, len(groups))
        assert len(root) == 1 and isinstance(root[0], ast.If)
        return root[0]

    def _bucket_fanout(self, groups: List[List[Dict]]) -> ast.If:

        leaves: List[List[ast.stmt]] = []
        for group in groups:
            leaves.append([self._case_chain(group)] if group else [
                self._desync_raise(),
            ])

        def build(indices: List[int]) -> List[ast.stmt]:
            if len(indices) == 1:
                return leaves[indices[0]]
            left = indices[::2]
            right = indices[1::2]
            assert left and right
            values = ast.Tuple(
                elts=[_token(value) for value in left], ctx=ast.Load(),
            )
            return [ast.If(
                test=ast.Compare(
                    left=_name(self._bucket_name), ops=[ast.In()],
                    comparators=[values],
                ),
                body=build(left), orelse=build(right),
            )]

        root = build(list(range(len(groups))))
        assert len(root) == 1 and isinstance(root[0], ast.If)
        return root[0]

    def _switch_tree(self, cases: List[Dict]) -> ast.If:

        requested = max(1, min(8, self.dispatch_buckets))
        bucket_count = 1
        while bucket_count < requested:
            bucket_count <<= 1
        self._bucket_count = bucket_count
        if bucket_count == 1:
            return self._case_chain(cases)

        groups: List[List[Dict]] = [[] for _ in range(bucket_count)]
        for block in cases:
            if self._row_mode:
                # D：行号已知，桶号直接由行号算（运行期同式，见 _row_bucket_expr）。
                bucket = self._row_bucket_for_index(self._row_index_of[block['sid']])
            else:
                bucket = self._bucket_for_tag(self._state_tag(block['sid']))
            groups[bucket].append(block)

        for group in groups:
            if self.shuffle_blocks:
                self._rng.shuffle(group)
        if self._layout_style in ('bucket-tree', 'bucket-rotated'):
            return self._bucket_tree(groups)
        if self._layout_style == 'bucket-fanout':
            return self._bucket_fanout(groups)
        return self._bucket_chain(groups)

    def _row_dispatch_prefix(self, chain: ast.stmt) -> List[ast.stmt]:
        """D：循环体开头的"折行号 + 算桶号"，后面才是派发链。"""

        statements: List[ast.stmt] = []
        if self._row_mode:
            # table / match 共用：先 tag -> 行号（状态常量只活在构建期的 dict 里）。
            statements.append(_assign(
                self._row_name,
                ast.Call(
                    func=ast.Attribute(
                        value=_name(self._row_table_name),
                        attr='get', ctx=ast.Load(),
                    ),
                    args=[self._row_key(), _token(-1)],
                    keywords=[],
                ),
            ))
            if self._bucket_count > 1:
                statements.append(_assign(
                    self._bucket_name, self._row_bucket_expr(),
                ))
        statements.append(chain)
        return statements

    def _build_dispatcher(self) -> List[ast.stmt]:

        cases = [block for block in self._blocks if block['kind'] != 'exit']
        if self.shuffle_blocks:
            self._rng.shuffle(cases)
        # D：'table'/'match' 两档先把当前 tag 折算成"行号"，再按行号分派。
        row_dispatch = bool(
            self._dispatch_shape in ('table', 'match') and len(cases) > 1
        )
        self._row_mode = row_dispatch
        self._row_index_of = {
            block['sid']: index for index, block in enumerate(cases)
        } if row_dispatch else {}
        row_cases = cases
        chain = self._switch_tree(cases)
        initial_key = self._rng.randrange(1 << 35, 1 << 55) | 1
        initial_noise = self._rng.randrange(1 << 35, 1 << 55) | 1
        initial_entropy = self._rng.randrange(1 << 35, 1 << 55) | 1
        initial_phase = self._rng.randrange(1 << 35, 1 << 55) | 1
        material = [
            ast.Constant(value=self._rng.randrange(17, 1 << 24))
            for _ in range(self.material_words)
        ]
        schedule = [
            ast.Constant(value=self._rng.randrange(17, 1 << 24))
            for _ in range(self.material_words)
        ]
        descriptors = [_token(value) for value in self._descriptor_payloads]
        descriptor_masks = [_token(value) for value in self._descriptor_masks]
        descriptor_contexts = [_token(value) for value in self._descriptor_contexts]
        descriptor_turns = [_token(value) for value in self._descriptor_turns]
        descriptor_witnesses = [
            _token(self._dataflow_initial_witness)
            for _ in self._descriptor_payloads
        ]

        descriptor_initializers: List[ast.stmt]
        if self._descriptor_store_style == 'parallel':
            descriptor_initializers = [
                _assign(
                    self._descriptor_name,
                    ast.List(elts=descriptors, ctx=ast.Load()),
                ),
                _assign(
                    self._descriptor_mask_name,
                    ast.List(elts=descriptor_masks, ctx=ast.Load()),
                ),
                _assign(
                    self._descriptor_contexts_name,
                    ast.List(elts=descriptor_contexts, ctx=ast.Load()),
                ),
            ]
        else:
            records: List[List[int]] = []
            for payload, mask, context in zip(
                self._descriptor_payloads,
                self._descriptor_masks,
                self._descriptor_contexts,
            ):
                if self._descriptor_store_style == 'xor-record':
                    payload_share = self._rng.randrange(1 << 35, 1 << 60) | 1
                    mask_share = self._rng.randrange(1 << 35, 1 << 60) | 1
                    context_share = self._rng.randrange(1 << 35, 1 << 60) | 1
                    fields = {
                        'payload_left': payload_share,
                        'payload_right': payload ^ payload_share,
                        'mask_left': mask_share,
                        'mask_right': mask ^ mask_share,
                        'context_left': context_share,
                        'context_right': context ^ context_share,
                    }
                else:
                    fields = {
                        'payload': payload,
                        'mask': mask,
                        'context': context,
                    }
                records.append([
                    fields[field]
                    for field, _ in sorted(
                        self._descriptor_field_positions.items(),
                        key=lambda item: item[1],
                    )
                ])

            if self._descriptor_store_style == 'ring-record':
                physical_order = list(range(len(records)))
                self._rng.shuffle(physical_order)
                logical_to_physical = [0] * len(records)
                physical_records: List[List[int]] = []
                for physical_slot, logical_slot in enumerate(physical_order):
                    logical_to_physical[logical_slot] = physical_slot
                    physical_records.append(records[logical_slot])
                records = physical_records
                self._descriptor_slot_map = logical_to_physical

            descriptor_initializers = [
                _assign(
                    self._descriptor_record_name,
                    ast.List(
                        elts=[ast.List(
                            elts=[_token(value) for value in record],
                            ctx=ast.Load(),
                        ) for record in records],
                        ctx=ast.Load(),
                    ),
                ),
                *([
                    _assign(
                        self._descriptor_slot_map_name,
                        ast.List(
                            elts=[_token(value) for value in self._descriptor_slot_map],
                            ctx=ast.Load(),
                        ),
                    ),
                ] if self._descriptor_store_style == 'ring-record' else []),
            ]
        material_mix = self._masked(ast.BinOp(
            left=ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._entropy_name),
                        op=ast.BitXor(),
                        right=ast.BinOp(
                            left=ast.BinOp(
                                left=_name(self._material_word_name),
                                op=ast.Add(),
                                right=_name(self._material_index_name),
                            ),
                            op=ast.Mult(),
                            right=_token(self._material_mul),
                        ),
                    ),
                    op=ast.Mult(),
                    right=_token(self._entropy_mul),
                ),
                op=ast.Add(),
                right=ast.BinOp(
                    left=_name(self._schedule_word_name),
                    op=ast.BitXor(),
                    right=_token(self._entropy_add),
                ),
            ),
            op=ast.Add(),
            right=_name(self._material_index_name),
        ))
        initial_state = ast.BinOp(
            left=ast.BinOp(
                left=_token(self._entry_state),
                op=ast.BitXor(),
                right=_name(self._key_name),
            ),
            op=ast.BitXor(),
            right=_name(self._phase_name),
        )
        prologue: List[ast.stmt] = [
            *self._trace_initializers,
            _assign(self._material_name, ast.List(elts=material, ctx=ast.Load())),
            _assign(self._schedule_name, ast.List(elts=schedule, ctx=ast.Load())),
            # B：车道表（目标值的其余几路）。E：当前旋转量与重排计数。
            *[
                _assign(
                    name,
                    ast.List(elts=[_token(value) for value in words], ctx=ast.Load()),
                )
                for name, words in zip(self._lane_table_names, self._lane_tables)
            ],
            *([_assign(self._rotation_name, _token(0)),
               _assign(self._retable_count_name, _token(0)),
               *([
                   _assign(self._lane_rotation_name, _token(0)),
               ] if self._lane_table_names and int(self._retable_step) % self._lane_count
                   else [])] if self.retable_every else []),
            *([_assign(
                self._row_table_name,
                ast.Dict(
                    keys=[_token(self._state_tag(block['sid'])) for block in row_cases],
                    values=[_token(index) for index in range(len(row_cases))],
                ),
            )] if row_dispatch else []),
            *descriptor_initializers,
            *([_assign(
                self._descriptor_witnesses_name,
                ast.List(elts=descriptor_witnesses, ctx=ast.Load()),
            )] if self._dataflow_witness_name else []),
            *([
                _assign(
                    self._descriptor_turns_name,
                    ast.List(elts=descriptor_turns, ctx=ast.Load()),
                ),
            ] if descriptor_turns else []),
            _assign(self._entropy_name, _token(initial_entropy)),
            ast.For(
                target=ast.Tuple(
                    elts=[
                        _name(self._material_index_name, ast.Store),
                        ast.Tuple(
                            elts=[
                                _name(self._material_word_name, ast.Store),
                                _name(self._schedule_word_name, ast.Store),
                            ],
                            ctx=ast.Store(),
                        ),
                    ],
                    ctx=ast.Store(),
                ),
                iter=ast.Call(
                    func=_name('enumerate'),
                    args=[ast.Call(
                        func=_name('zip'),
                        args=[_name(self._material_name), _name(self._schedule_name)],
                        keywords=[],
                    )],
                    keywords=[],
                ),
                body=[_assign(self._entropy_name, material_mix)],
                orelse=[],
            ),
            _assign(
                self._key_name,
                self._masked(ast.BinOp(
                    left=_name(self._entropy_name),
                    op=ast.BitXor(),
                    right=_token(initial_key),
                )),
            ),
            _assign(
                self._noise_name,
                self._masked(ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._entropy_name),
                        op=ast.Mult(),
                        right=_token(self._noise_mul),
                    ),
                    op=ast.Add(),
                    right=_token(initial_noise),
                )),
            ),
            _assign(
                self._phase_name,
                self._masked(ast.BinOp(
                    left=_name(self._entropy_name),
                    op=ast.BitXor(),
                    right=_token(initial_phase),
                )),
            ),
            *([
                _assign(self._bucket_rotate_name, _token(self._bucket_rotation)),
            ] if self._layout_style == 'bucket-rotated' else []),
            _assign(self._state_name, initial_state),
            _assign(
                self._selector_name,
                ast.BinOp(
                    left=ast.BinOp(
                        left=_name(self._state_name), op=ast.BitXor(), right=_name(self._key_name),
                    ),
                    op=ast.BitXor(), right=_name(self._phase_name),
                ),
            ),
            *self._refresh_route(),

            _assign(self._case_name, self._masked(ast.BinOp(
                left=_name(self._entropy_name),
                op=ast.BitXor(),
                right=_name(self._noise_name),
            ))),
        ]
        dispatcher = ast.While(
            test=ast.Compare(
                left=_name(self._tag_name), ops=[ast.NotEq()],
                comparators=[self._case_tag_expr(self._exit_state)],
            ),
            body=[*self._row_dispatch_prefix(chain)], orelse=[],
        )
        dispatcher._pyobf_dispatcher = True
        result = [
            *prologue,
            dispatcher,
        ]
        for statement in result:
            mark_generated_tree(
                statement,
                'flatten',
                blocked_passes=(
                    'flatten',
                    'rename',
                    'dataflow_shield',
                    'string_vault',
                    'constant_pool',
                ),
            )
        return result
