# import ast
# import copy
# import math
# import random
# from dataclasses import dataclass
# from typing import Callable, Dict, List, Optional, Sequence, Set

# from ...core import config
# from ...utils.names import private_name
# from ..generated import mark_generated, mark_generated_tree, should_skip

# _WORD_BITS = 61
# _WORD_MASK = (1 << _WORD_BITS) - 1
# _BYTE_MASK = 0xff

# def _name(identifier: str, ctx=ast.Load) -> ast.Name:
#     return ast.Name(id=identifier, ctx=ctx())

# def _constant(value) -> ast.Constant:
#     return ast.Constant(value=value)

# @dataclass
# class _StringEntry:
#     payload: bytes
#     call: ast.Call

#     binding_spec: Optional[dict] = None

#     module_binding_spec: Optional[dict] = None

#     module_binding_specs: Sequence[dict] = ()
#     module_mesh_spec: Optional[dict] = None

#     module_mesh_receipt: Optional[int] = None
#     module_mesh_route: Optional[int] = None
#     module_mesh_argument_roles: Sequence[str] = ()

# class StringObfuscator(ast.NodeTransformer):

#     def __init__(
#         self,
#         seed: Optional[int] = None,
#         profile: str = config.DEFAULT_PROFILE,
#         progress: Optional[Callable[[str], None]] = None,
#         module_seal_name: Optional[str] = None,
#         module_seal_secret: Optional[int] = None,
#         module_drift_names: Sequence[str] = (),
#     ) -> None:
#         if (module_seal_name is None) != (module_seal_secret is None):
#             raise ValueError(
#                 'module seal name and secret must be supplied together'
#             )
#         if module_seal_name is not None:
#             if not module_seal_name.isidentifier():
#                 raise ValueError('module seal name must be a valid identifier')
#             if not 0 < int(module_seal_secret) <= _WORD_MASK:
#                 raise ValueError('module seal secret must be a non-zero word')
#         if module_seal_name is None and module_drift_names:
#             raise ValueError('module drifts require an active module seal')
#         if len(set(module_drift_names)) != len(tuple(module_drift_names)):
#             raise ValueError('module drift names must be unique')
#         if any(not name.isidentifier() for name in module_drift_names):
#             raise ValueError('module drift names must be valid identifiers')
#         self._rng = random.Random(seed)
#         self.profile = config.get_string_vault_profile(profile)
#         self._progress = progress
#         self._module_seal_name = module_seal_name
#         self._module_seal_secret = (
#             int(module_seal_secret)
#             if module_seal_secret is not None else None
#         )
#         self._module_drift_names = tuple(module_drift_names)
#         self._used_names: Set[str] = set()
#         self._entries: List[_StringEntry] = []
#         self._names = {}
#         self.stats = {
#             'strings': 0,
#             'bytes': 0,
#             'lanes': self.profile.lanes,
#             'shares': self.profile.shares,
#             'descriptor_slots': 0,
#             'descriptor_lanes': self.profile.descriptor_copies,
#             'descriptor_banks': 2,
#             'integrity_drift_consumers': 0,
#             'shards': 0,
#             'shard_entries': (),
#             'dialects': (),
#             'module_transactions': 0,
#             'module_transaction_slots': 0,
#             'module_transaction_rewrites': 0,
#             'module_meshes': 0,
#             'module_mesh_slots': 0,
#             'module_mesh_routes': 0,
#             'module_mesh_rewrites': 0,
#             'module_mesh_entry_facades': 0,
#             'generated_skipped': 0,
#             'duplicate_processing': 0,
#         }

#     def _fresh(self) -> str:
#         while True:
#             candidate = private_name(11, 19, self._rng)
#             if candidate not in self._used_names:
#                 self._used_names.add(candidate)
#                 return candidate

#     def _runtime_integrity_expression(self) -> Optional[str]:

#         if self._module_seal_name is None:
#             return None
#         if not self._module_drift_names:
#             return self._module_seal_name
#         return '({} ^ ({}))'.format(
#             self._module_seal_name,
#             ' | '.join(self._module_drift_names),
#         )

#     def _runtime_drift_expression(self) -> str:

#         return ' | '.join(self._module_drift_names) if self._module_drift_names else '0'

#     def _allocate_names(self, tree: ast.AST) -> None:
#         self._used_names = {
#             node.id for node in ast.walk(tree) if isinstance(node, ast.Name)
#         }
#         self._used_names.update(
#             node.arg for node in ast.walk(tree) if isinstance(node, ast.arg)
#         )
#         self._used_names.update(
#             node.name for node in ast.walk(tree)
#             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
#         )
#         if self._module_seal_name is not None:
#             self._used_names.add(self._module_seal_name)
#         self._used_names.update(self._module_drift_names)
#         self._names = {}

#     def _allocate_shard_names(self) -> None:

#         global_roles = (
#             'decoder', 'capabilities', 'codebook_a', 'codebook_b',
#             'payloads', 'payload_epochs', 'turns', 'descriptor_epochs',
#             'descriptor_banks', 'descriptor_bundle', 'locks', 'threading_module',
#             'variant_offsets', 'variant_widths',
#         )
#         local_roles = (
#             'arg_a', 'arg_b', 'arg_c', 'arg_d', 'arg_e',
#             'context', 'capability', 'witness',
#             'live_witness', 'gate', 'ticket', 'entry', 'turn', 'slot',
#             'base_entry',
#             'base', 'key', 'fields', 'cursor', 'word', 'copy_counter',
#             'active_bank', 'epoch', 'source_index', 'next_turn',
#             'next_slot', 'next_bank', 'next_epoch', 'destination_index',
#             'encoded', 'split_state', 'split',
#             'length', 'state', 'previous', 'cursors', 'route', 'seal',
#             'header', 'lane_counter', 'lane', 'header_lane', 'output', 'index', 'payload_epoch',
#             'payload_next_epoch', 'payload_plain',
#             'recovered', 'selected', 'share_counter', 'code_index_a',
#             'code_index_b', 'stored', 'pad', 'share',
#             'binding', 'next_binding',
#             'variant', 'variant_entry',
#         )
#         self._names = {role: self._fresh() for role in global_roles + local_roles}
#         self._names['lanes'] = [self._fresh() for _ in range(self.profile.lanes)]
#         self._names['payload_epoch_lanes'] = [
#             self._fresh() for _ in range(self.profile.lanes)
#         ]
#         self._names['descriptors'] = [
#             self._fresh() for _ in range(self.profile.descriptor_copies)
#         ]

#     def _register(self, value: str, source_node: ast.AST) -> ast.Call:
#         call = ast.Call(

#             func=_name('__pyobfuscator_pending_vault_call'),
#             args=[_constant(0), _constant(0), _constant(0)],
#             keywords=[],
#         )
#         mark_generated(
#             call,
#             'string_vault:pending_call',
#             blocked_passes=(
#                 'rename',
#                 'dataflow_shield',
#                 'string_vault',
#                 'constant_pool',
#             ),
#         )
#         call._pyobf_string_vault_call = True
#         ast.copy_location(call, source_node)
#         payload = value.encode('utf-8')
#         binding_spec = getattr(source_node, '_pyobf_capability_binding', None)
#         if binding_spec is not None:

#             binding_spec = dict(binding_spec)
#         self._entries.append(_StringEntry(
#             payload=payload, call=call, binding_spec=binding_spec,
#         ))
#         return call

#     def visit_Constant(self, node: ast.Constant):
#         if should_skip(node, 'string_vault', self.stats):
#             return node
#         if not isinstance(node.value, str):
#             return node
#         return self._register(node.value, node)

#     def visit_FunctionDef(self, node: ast.FunctionDef):
#         if should_skip(node, 'string_vault', self.stats):
#             return node
#         if getattr(node, '_pyobf_structural_native_facade', False):
#             return node
#         return self.generic_visit(node)

#     visit_AsyncFunctionDef = visit_FunctionDef

#     def visit_JoinedStr(self, node: ast.JoinedStr):
#         if should_skip(node, 'string_vault', self.stats):
#             return node
#         values = []
#         for value in node.values:
#             if isinstance(value, ast.Constant) and isinstance(value.value, str):
#                 if value.value:
#                     values.append(ast.FormattedValue(
#                         value=self._register(value.value, value),
#                         conversion=-1,
#                         format_spec=None,
#                     ))
#                 continue
#             if isinstance(value, ast.FormattedValue):
#                 value.value = self.visit(value.value)
#                 if value.format_spec is not None:
#                     value.format_spec = self.visit_JoinedStr(value.format_spec)
#                 values.append(value)
#                 continue
#             values.append(self.visit(value))
#         node.values = values
#         return node

#     def visit_MatchValue(self, node):
#         return node

#     def visit_Module(self, node: ast.Module):
#         self._entries = []
#         self._allocate_names(node)
#         node.body = [self.visit(statement) for statement in node.body]
#         if not self._entries:
#             return node

#         prelude = self._build_vault()
#         insert_at = 0
#         while (
#             insert_at < len(node.body)
#             and isinstance(node.body[insert_at], ast.ImportFrom)
#             and node.body[insert_at].module == '__future__'
#         ):
#             insert_at += 1
#         node.body[insert_at:insert_at] = prelude
#         self.stats['strings'] = len(self._entries)
#         self.stats['bytes'] = sum(len(entry.payload) for entry in self._entries)
#         if self._progress is not None:
#             self._progress(
#                 'profile={}, strings={}, bytes={}, lanes={}, shares={}, '
#                 'descriptor-slots={}, descriptor-lanes={}, shards={}, '
#                 'shard-entries={}, dialects={}, drift-consumers={}, '
#                 'module-transactions={}, module-transaction-slots={}, '
#                 'module-transaction-rewrites={}, module-meshes={}, '
#                 'module-mesh-slots={}, module-mesh-routes={}, '
#                 'module-mesh-rewrites={}, module-mesh-entry-facades={}'.format(
#                     self.profile.name,
#                     self.stats['strings'],
#                     self.stats['bytes'],
#                     self.stats['lanes'],
#                     self.stats['shares'],
#                     self.stats['descriptor_slots'],
#                     self.stats['descriptor_lanes'],
#                     self.stats['shards'],
#                     '/'.join(str(value) for value in self.stats['shard_entries']),
#                     '/'.join(self.stats['dialects']),
#                     self.stats['integrity_drift_consumers'],
#                     self.stats['module_transactions'],
#                     self.stats['module_transaction_slots'],
#                     self.stats['module_transaction_rewrites'],
#                     self.stats['module_meshes'],
#                     self.stats['module_mesh_slots'],
#                     self.stats['module_mesh_routes'],
#                     self.stats['module_mesh_rewrites'],
#                     self.stats['module_mesh_entry_facades'],
#                 )
#             )
#         return node

#     def _odd(self, lower: int = 1 << 18, upper: int = 1 << 40) -> int:
#         return self._rng.randrange(lower, upper) | 1

#     def _header_state(
#         self,
#         witness: int,
#         headers: List[int],
#         codebook_a: List[int],
#         codebook_b: List[int],
#         codebook_mask: int,
#         header_mul: int,
#     ) -> int:
#         state = witness & _WORD_MASK
#         for lane, value in enumerate(headers):
#             state = (
#                 state * header_mul
#                 ^ value
#                 ^ codebook_a[(state + lane) & codebook_mask]
#                 ^ codebook_b[((state >> 5) + lane) & codebook_mask]
#             ) & _WORD_MASK
#         return state

#     @staticmethod
#     def _state_step(
#         state: int,
#         recovered: int,
#         index: int,
#         codebook_a: List[int],
#         codebook_b: List[int],
#         codebook_mask: int,
#         byte_mul: int,
#         state_mul: int,
#         state_add: int,
#     ) -> int:
#         code_index_a = (state ^ recovered ^ index) & codebook_mask
#         code_index_b = ((state >> 13) + recovered + index) & codebook_mask
#         return (
#             (state ^ ((recovered + 1) * byte_mul) ^ codebook_a[code_index_a])
#             * state_mul
#             + codebook_b[code_index_b]
#             + state_add
#             + index
#         ) & _WORD_MASK

#     def _payload_lanes(
#         self,
#         payload: bytes,
#         witness: int,
#         raw_state: int,
#         previous: int,
#         route: int,
#         seal: int,
#         lanes: List[List[int]],
#         codebook_a: List[int],
#         codebook_b: List[int],
#         codebook_mask: int,
#         constants: dict,
#         lane_order: Sequence[int],
#     ) -> List[int]:
#         starts = [len(lane) for lane in lanes]
#         headers = [self._rng.randrange(0, 256) for _ in lanes]
#         for order_index, lane_index in enumerate(lane_order):
#             lanes[lane_index].append(headers[order_index])
#         header_state = self._header_state(
#             witness, headers, codebook_a, codebook_b, codebook_mask,
#             constants['header_mul'],
#         )
#         state = raw_state ^ route ^ seal ^ witness ^ header_state
#         if self._module_seal_secret is not None:
#             state ^= self._module_seal_secret
#         lane_mask = len(lanes) - 1
#         previous_byte = previous
#         for index, recovered in enumerate(payload):
#             shares = [
#                 self._rng.randrange(0, 256)
#                 for _ in range(self.profile.shares - 1)
#             ]
#             tail = recovered
#             for share in shares:
#                 tail ^= share
#             shares.append(tail)
#             selected = []
#             for share_counter, share in enumerate(shares):
#                 code_index_a = (
#                     state + index + share_counter
#                 ) & codebook_mask
#                 code_index_b = (
#                     (state >> 7) + index * 3 + share_counter
#                 ) & codebook_mask
#                 lane = (
#                     state
#                     ^ (index * constants['route_mul'])
#                     ^ codebook_a[code_index_a]
#                     ^ codebook_b[
#                         ((state >> 9) + index + share_counter * 3)
#                         & codebook_mask
#                     ]
#                     ^ (share_counter * constants['lane_step'])
#                 ) & lane_mask
#                 while lane in selected:
#                     lane = (lane + 1) & lane_mask
#                 selected.append(lane)
#                 pad = (
#                     (state >> ((share_counter * 11 + index) % 53))
#                     ^ codebook_a[code_index_a]
#                     ^ codebook_b[code_index_b]
#                     ^ previous_byte
#                 ) & _BYTE_MASK
#                 lanes[lane].append(share ^ pad)
#             state = self._state_step(
#                 state, recovered, index, codebook_a, codebook_b,
#                 codebook_mask, constants['byte_mul'],
#                 constants['state_mul'], constants['state_add'],
#             )
#             previous_byte = recovered
#         return [len(payload), raw_state, previous] + starts + [route, seal]

#     @staticmethod
#     def _descriptor_key(
#         ticket: int,
#         witness: int,
#         context: int,
#         binding: int,
#         slot: int,
#         epoch: int,
#         bank: int,
#         module_seal: Optional[int],
#         codebook_a: List[int],
#         codebook_b: List[int],
#         codebook_mask: int,
#         copy_mul: int,
#         epoch_mul: int,
#         bank_mul: int,
#     ) -> int:
#         key = (
#             ticket
#             ^ witness
#             ^ context
#             ^ binding
#             ^ slot
#             ^ codebook_a[(ticket ^ witness ^ slot) & codebook_mask]
#             ^ codebook_b[
#                 ((ticket >> 9) + witness + slot) & codebook_mask
#             ]
#             ^ copy_mul
#             ^ ((epoch + 1) * epoch_mul)
#             ^ ((bank + 1) * bank_mul)
#         )
#         if module_seal is not None:
#             key ^= module_seal
#         return key & _WORD_MASK

#     def _encode_descriptor(
#         self,
#         fields: List[int],
#         ticket: int,
#         witness: int,
#         context: int,
#         binding: int,
#         slot: int,
#         epoch: int,
#         bank: int,
#         codebook_a: List[int],
#         codebook_b: List[int],
#         codebook_mask: int,
#         constants: dict,
#     ) -> List[List[int]]:
#         encoded = []
#         key = self._descriptor_key(
#             ticket, witness, context, binding, slot, epoch, bank,
#             self._module_seal_secret,
#             codebook_a, codebook_b, codebook_mask,
#             constants['copy_mul'], constants['epoch_mul'],
#             constants['bank_mul'],
#         )
#         for cursor, field in enumerate(fields):
#             encoded.append(field ^ key)
#             key = (
#                 key * constants['descriptor_mul']
#                 + codebook_a[(key + cursor) & codebook_mask]
#                 + codebook_b[((key >> 11) + cursor) & codebook_mask]
#                 + constants['descriptor_add']
#             ) & _WORD_MASK

#         if self.profile.descriptor_copies == 1:
#             return [encoded]
#         copies = [
#             [self._rng.randrange(0, _WORD_MASK + 1) for _ in encoded]
#             for _ in range(self.profile.descriptor_copies - 1)
#         ]
#         final = []
#         for cursor, value in enumerate(encoded):
#             recovered = value
#             for copy_words in copies:
#                 recovered ^= copy_words[cursor]
#             final.append(recovered)
#         copies.append(final)
#         return copies

#     def _partition_entries(self) -> List[List[_StringEntry]]:

#         entry_count = len(self._entries)
#         if entry_count <= 1:
#             return [list(self._entries)]
#         if self.profile.name == 'adaptive':

#             shard_count = 2
#             if entry_count > 48:
#                 shard_count = 3
#             if entry_count > 96:
#                 shard_count = 4
#         else:

#             lower = min(4, entry_count)
#             upper = min(8, entry_count)
#             shard_count = self._rng.randrange(lower, upper + 1)
#         shard_count = min(entry_count, shard_count)
#         shuffled = list(self._entries)
#         self._rng.shuffle(shuffled)
#         groups: List[List[_StringEntry]] = [[] for _ in range(shard_count)]
#         for index, entry in enumerate(shuffled):
#             groups[index % shard_count].append(entry)
#         return groups

#     def _shard_dialect(self, index: int) -> dict:

#         lane_order = list(range(self.profile.lanes))
#         self._rng.shuffle(lane_order)
#         field_order = list(range(5 + self.profile.lanes))

#         if index:
#             self._rng.shuffle(field_order)

#         argument_roles = ['arg_a', 'arg_b']
#         if index:
#             self._rng.shuffle(argument_roles)
#         argument_roles.extend(('arg_c', 'arg_d', 'arg_e'))
#         return {
#             'name': 'record-{}-{}-{}'.format(
#                 'lane-rotated' if lane_order != list(range(self.profile.lanes)) else 'lane-linear',
#                 'field-permuted' if field_order != list(range(len(field_order))) else 'field-linear',
#                 'args-' + ''.join(role[-1] for role in argument_roles),
#             ),
#             'lane_order': tuple(lane_order),
#             'field_order': tuple(field_order),
#             'argument_roles': tuple(argument_roles),
#         }

#     def _build_vault(self) -> List[ast.stmt]:

#         original_entries = self._entries
#         prelude: List[ast.stmt] = []
#         descriptor_slots = 0
#         shard_entries: List[int] = []
#         dialects: List[str] = []
#         drift_consumers = 0
#         try:
#             for shard_index, entries in enumerate(self._partition_entries()):
#                 self._entries = entries
#                 self._allocate_shard_names()
#                 dialect = self._shard_dialect(shard_index)
#                 prelude.extend(self._build_single_vault(dialect))
#                 descriptor_slots += self.stats['descriptor_slots']
#                 drift_consumers += self.stats['integrity_drift_consumers']
#                 shard_entries.append(len(entries))
#                 dialects.append(dialect['name'])
#         finally:
#             self._entries = original_entries
#         self.stats['descriptor_slots'] = descriptor_slots
#         self.stats['integrity_drift_consumers'] = drift_consumers
#         self.stats['shards'] = len(shard_entries)
#         self.stats['shard_entries'] = tuple(shard_entries)
#         self.stats['dialects'] = tuple(dialects)
#         return prelude

#     def _module_transaction_spec(
#         self,
#         variant_index: int = 0,
#         variant_width: int = 1,
#     ) -> dict:

#         if variant_width <= 0 or variant_width & (variant_width - 1):
#             raise ValueError('module transaction variant width must be a power of two')
#         if not 0 <= variant_index < variant_width:
#             raise ValueError('module transaction variant index is outside its width')
#         ring_width = 2 if self.profile.name == 'adaptive' else 4
#         ring_mask = ring_width - 1
#         variant_mask = variant_width - 1
#         codebook_a = [
#             self._rng.randrange(1 << 20, _WORD_MASK) | 1
#             for _ in range(ring_width)
#         ]
#         codebook_b = [
#             self._rng.randrange(1 << 20, _WORD_MASK) | 1
#             for _ in range(ring_width)
#         ]
#         epochs = [
#             self._rng.randrange(1 << 20, 1 << 50) | 1
#             for _ in range(ring_width)
#         ]
#         ticket = self._rng.randrange(1 << 30, _WORD_MASK)
#         twist = self._rng.randrange(1 << 27, 1 << 51)
#         slot_multiplier = self._odd(1 << 20, 1 << 42)
#         binding_seed = (
#             self._rng.randrange(1 << 30, _WORD_MASK) & ~variant_mask
#         ) | variant_index

#         def guard(epoch: int, turn: int) -> int:
#             return (
#                 epoch
#                 ^ ticket
#                 ^ codebook_a[turn]
#                 ^ codebook_b[(turn + 1) & ring_mask]
#                 ^ twist
#                 ^ ((turn + 1) * slot_multiplier)
#             ) & _WORD_MASK

#         records = [
#             binding_seed ^ guard(epoch, turn)
#             for turn, epoch in enumerate(epochs)
#         ]
#         return {
#             'name': self._fresh(),
#             'records': self._fresh(),
#             'epochs': self._fresh(),
#             'turns': self._fresh(),
#             'codebook_a': self._fresh(),
#             'codebook_b': self._fresh(),
#             'lock': self._fresh(),
#             'ring_width': ring_width,
#             'ring_mask': ring_mask,
#             'variant_index': variant_index,
#             'variant_width': variant_width,
#             'variant_mask': variant_mask,
#             'ticket': ticket,
#             'twist': twist,
#             'slot_multiplier': slot_multiplier,
#             'binding_seed': binding_seed,
#             'multiplier': self._odd(1 << 20, 1 << 42),
#             'epoch_multiplier': self._odd(1 << 20, 1 << 42),
#             'codebook_multiplier_a': self._odd(1 << 20, 1 << 42),
#             'codebook_multiplier_b': self._odd(1 << 20, 1 << 42),

#             'packet_multiplier': self._odd(1 << 20, 1 << 42),
#             'packet_add': self._rng.randrange(1 << 25, 1 << 48),
#             'codebook_a_values': codebook_a,
#             'codebook_b_values': codebook_b,
#             'epoch_values': epochs,
#             'record_values': records,
#             'initial': binding_seed,
#         }

#     def _module_transaction_state(self, spec: dict) -> List[ast.stmt]:
#         result = [
#             ast.Assign(
#                 targets=[_name(spec['records'], ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in spec['record_values']],
#                     ctx=ast.Load(),
#                 ),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['epochs'], ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in spec['epoch_values']],
#                     ctx=ast.Load(),
#                 ),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['turns'], ast.Store)],
#                 value=ast.List(elts=[_constant(0)], ctx=ast.Load()),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['codebook_a'], ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in spec['codebook_a_values']],
#                     ctx=ast.Load(),
#                 ),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['codebook_b'], ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in spec['codebook_b_values']],
#                     ctx=ast.Load(),
#                 ),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['lock'], ast.Store)],
#                 value=ast.Call(
#                     func=ast.Attribute(
#                         value=_name(self._names['threading_module']),
#                         attr='RLock',
#                         ctx=ast.Load(),
#                     ),
#                     args=[],
#                     keywords=[],
#                 ),
#             ),
#         ]
#         for statement in result:
#             mark_generated_tree(
#                 statement,
#                 'string_vault:transaction_state',
#                 blocked_passes=(
#                     'rename',
#                     'dataflow_shield',
#                     'string_vault',
#                     'constant_pool',
#                     'flatten',
#                 ),
#             )
#         return result

#     def _module_mesh_spec(self) -> dict:

#         width = 2 if self.profile.name == 'adaptive' else 4
#         mask = width - 1
#         codebook_a = [
#             self._rng.randrange(1 << 20, _WORD_MASK) | 1
#             for _ in range(width)
#         ]
#         codebook_b = [
#             self._rng.randrange(1 << 20, _WORD_MASK) | 1
#             for _ in range(width)
#         ]
#         epochs = [
#             self._rng.randrange(1 << 20, 1 << 50) | 1
#             for _ in range(width)
#         ]
#         ticket = self._rng.randrange(1 << 30, _WORD_MASK)
#         twist = self._rng.randrange(1 << 27, 1 << 51)
#         slot_multiplier = self._odd(1 << 20, 1 << 42)
#         phase_seed = self._rng.randrange(1 << 30, _WORD_MASK)

#         def guard(epoch: int, turn: int) -> int:
#             return (
#                 epoch
#                 ^ ticket
#                 ^ codebook_a[turn]
#                 ^ codebook_b[(turn + 1) & mask]
#                 ^ twist
#                 ^ ((turn + 1) * slot_multiplier)
#             ) & _WORD_MASK

#         return {
#             'records': self._fresh(),
#             'epochs': self._fresh(),
#             'turns': self._fresh(),
#             'codebook_a': self._fresh(),
#             'codebook_b': self._fresh(),
#             'lock': self._fresh(),
#             'width': width,
#             'mask': mask,
#             'ticket': ticket,
#             'twist': twist,
#             'slot_multiplier': slot_multiplier,
#             'multiplier': self._odd(1 << 20, 1 << 42),
#             'epoch_multiplier': self._odd(1 << 20, 1 << 42),
#             'codebook_multiplier_a': self._odd(1 << 20, 1 << 42),
#             'codebook_multiplier_b': self._odd(1 << 20, 1 << 42),

#             'packet_multiplier': self._odd(1 << 20, 1 << 42),
#             'packet_add': self._rng.randrange(1 << 25, 1 << 48),

#             'packet_mismatch_multiplier': self._rng.randrange(
#                 1 << 19, 1 << 41,
#             ) << 1,
#             'codebook_a_values': codebook_a,
#             'codebook_b_values': codebook_b,
#             'epoch_values': epochs,
#             'record_values': [
#                 phase_seed ^ guard(epoch, turn)
#                 for turn, epoch in enumerate(epochs)
#             ],
#             'initial': phase_seed,
#         }

#     def _module_mesh_state(self, spec: dict) -> List[ast.stmt]:
#         result = [
#             ast.Assign(
#                 targets=[_name(spec['records'], ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in spec['record_values']],
#                     ctx=ast.Load(),
#                 ),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['epochs'], ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in spec['epoch_values']],
#                     ctx=ast.Load(),
#                 ),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['turns'], ast.Store)],
#                 value=ast.List(elts=[_constant(0)], ctx=ast.Load()),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['codebook_a'], ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in spec['codebook_a_values']],
#                     ctx=ast.Load(),
#                 ),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['codebook_b'], ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in spec['codebook_b_values']],
#                     ctx=ast.Load(),
#                 ),
#             ),
#             ast.Assign(
#                 targets=[_name(spec['lock'], ast.Store)],
#                 value=ast.Call(
#                     func=ast.Attribute(
#                         value=_name(self._names['threading_module']),
#                         attr='RLock',
#                         ctx=ast.Load(),
#                     ),
#                     args=[],
#                     keywords=[],
#                 ),
#             ),
#         ]
#         for statement in result:
#             mark_generated_tree(
#                 statement,
#                 'string_vault:mesh_state',
#                 blocked_passes=(
#                     'rename',
#                     'dataflow_shield',
#                     'string_vault',
#                     'constant_pool',
#                     'flatten',
#                 ),
#             )
#         return result

#     def _module_transaction_wrapper(
#         self,
#         spec: dict,
#         dialect: dict,
#         vault_binding: dict,
#     ) -> ast.FunctionDef:

#         wrapper_roles = tuple(
#             role for role in dialect['argument_roles']
#             if role in {'arg_a', 'arg_b', 'arg_c'}
#         )
#         if set(wrapper_roles) != {'arg_a', 'arg_b', 'arg_c'}:
#             raise RuntimeError('vault dialect has no complete public triplet')
#         parameters = {role: self._fresh() for role in wrapper_roles}
#         parameter_source = ', '.join(parameters[role] for role in wrapper_roles)
#         local_roles = (
#             'turn', 'epoch', 'drift', 'guard', 'binding', 'next_turn',
#             'next_binding', 'next_epoch', 'a_index', 'b_index', 'next_guard',
#             'base_context', 'derived_witness', 'old_gate', 'new_gate',
#             'runtime_context', 'value',
#         )
#         generated_locals = {
#             role: self._fresh() for role in local_roles
#         }
#         decoder_arguments = {
#             'arg_a': parameters['arg_a'],
#             'arg_b': generated_locals['runtime_context'],
#             'arg_c': generated_locals['derived_witness'],
#             'arg_d': generated_locals['binding'],
#             'arg_e': generated_locals['next_binding'],
#         }
#         ordered_decoder_arguments = ', '.join(
#             decoder_arguments[role] for role in dialect['argument_roles']
#         )
#         names: Dict[str, object] = {
#             **spec,
#             **generated_locals,
#             **parameters,
#             'word_mask': _WORD_MASK,
#             'decoder': self._names['decoder'],
#             'vault_codebook_a': vault_binding['codebook_a'],
#             'vault_codebook_b': vault_binding['codebook_b'],
#             'vault_codebook_mask': vault_binding['codebook_mask'],
#             'bind_mul': vault_binding['bind_mul'],
#             'bind_add': vault_binding['bind_add'],
#             'dispatch_mul': vault_binding['dispatch_mul'],
#             'drift_source': self._runtime_drift_expression(),
#             'variant_suffix': (
#                 '' if spec['variant_index'] == 0
#                 else ' | {}'.format(spec['variant_index'])
#             ),
#             'parameter_source': parameter_source,
#             'ordered_decoder_arguments': ordered_decoder_arguments,
#         }
#         source = '''
# def {name}({parameter_source}):
#     with {lock}:
#         {turn} = {turns}[0]
#         {epoch} = {epochs}[{turn}]
#         {drift} = ({drift_source}) & {word_mask}
#         {guard} = ({epoch} ^ {ticket} ^ {codebook_a}[{turn}] ^ {codebook_b}[({turn} + 1) & {ring_mask}] ^ {twist} ^ (({turn} + 1) * {slot_multiplier}) ^ {drift}) & {word_mask}
#         {binding} = {records}[{turn}] ^ {guard}
#         {next_turn} = ({turn} + 1) & {ring_mask}
#         {next_binding} = ((({binding} * {multiplier}) + {epoch} + {ticket} + {codebook_a}[({binding} ^ {epoch} ^ {drift}) & {ring_mask}] + {codebook_b}[(({binding} >> 7) + {turn} + {drift}) & {ring_mask}] + {twist}) & ({word_mask} ^ {variant_mask}){variant_suffix}) & {word_mask}
#         {next_epoch} = ({epochs}[{next_turn}] + (({binding} ^ {next_binding} ^ {ticket} ^ {drift}) * {epoch_multiplier}) + {codebook_a}[({next_turn} + {turn}) & {ring_mask}] + {codebook_b}[({next_turn} + ({binding} >> 11)) & {ring_mask}]) & {word_mask}
#         {old_gate} = ({vault_codebook_a}[({arg_a} ^ {arg_c}) & {vault_codebook_mask}] * {bind_mul} + {vault_codebook_b}[(({arg_a} >> 7) + ({arg_c} >> 11)) & {vault_codebook_mask}] + ({arg_c} + 1) * {dispatch_mul} + {bind_add}) & {word_mask}
#         {base_context} = {arg_b} ^ {old_gate}
#         {derived_witness} = ({arg_c} ^ {binding} ^ {codebook_a}[({binding} ^ {epoch} ^ {turn}) & {ring_mask}] ^ {codebook_b}[(({binding} >> 11) + {next_turn}) & {ring_mask}] ^ {drift} ^ {twist}) & {word_mask}
#         {new_gate} = ({vault_codebook_a}[({arg_a} ^ {derived_witness}) & {vault_codebook_mask}] * {bind_mul} + {vault_codebook_b}[(({arg_a} >> 7) + ({derived_witness} >> 11)) & {vault_codebook_mask}] + ({derived_witness} + 1) * {dispatch_mul} + {bind_add}) & {word_mask}
#         {runtime_context} = {base_context} ^ {new_gate}
#         {value} = {decoder}({ordered_decoder_arguments})
#         {a_index} = ({turn} ^ {binding} ^ {drift}) & {ring_mask}
#         {b_index} = ({next_turn} ^ ({binding} >> 7) ^ {drift}) & {ring_mask}
#         {codebook_a}[{a_index}] = ({codebook_a}[{a_index}] * {codebook_multiplier_a} + {next_binding} + {epoch} + {ticket} + {codebook_b}[{b_index}]) & {word_mask}
#         {codebook_b}[{b_index}] = ({codebook_b}[{b_index}] * {codebook_multiplier_b} + {next_binding} + {next_epoch} + {ticket} + {codebook_a}[{a_index}]) & {word_mask}
#         {next_guard} = ({next_epoch} ^ {ticket} ^ {codebook_a}[{next_turn}] ^ {codebook_b}[({next_turn} + 1) & {ring_mask}] ^ {twist} ^ (({next_turn} + 1) * {slot_multiplier}) ^ {drift}) & {word_mask}
#         {records}[{next_turn}] = {next_binding} ^ {next_guard}
#         {epochs}[{next_turn}] = {next_epoch}
#         {turns}[0] = {next_turn}
#         # Do not hand the decoded ``str`` directly to the shard-level mesh.
#         # Reusing the retained decoder value keeps the transaction def-use
#         # chain intact, then moves the mesh boundary to UTF-8 packet data.
#         {value} = {value}.encode()
#         return {value}
# '''.format(**names)
#         function = ast.parse(source).body[0]
#         assert isinstance(function, ast.FunctionDef)
#         mark_generated_tree(
#             function,
#             'string_vault:transaction_wrapper',
#             blocked_passes=(
#                 'rename',
#                 'dataflow_shield',
#                 'string_vault',
#                 'constant_pool',
#                 'flatten',
#             ),
#         )
#         function._pyobf_atomic_vault_transaction = True
#         return function

#     def _module_mesh_router(
#         self,
#         mesh: dict,
#         wrappers: Sequence[ast.FunctionDef],
#         dialect: dict,
#         constants: dict,
#         codebook_mask: int,
#         entry_count: int,
#         entry_offsets: Sequence[int],
#         entry_receipts: Sequence[int],
#         entry_routes: Sequence[int],
#     ) -> tuple:

#         if not wrappers:
#             raise ValueError('a mesh router requires at least one wrapper')
#         if len(wrappers) % mesh['width']:
#             raise ValueError('mesh router facade count does not match its width')
#         if (
#             entry_count <= 0
#             or len(entry_offsets) != entry_count
#             or len(entry_receipts) != entry_count
#             or len(entry_routes) != entry_count
#         ):
#             raise ValueError('mesh router entry material does not match the vault')
#         wrapper_roles = tuple(
#             role for role in dialect['argument_roles']
#             if role in {'arg_a', 'arg_b', 'arg_c'}
#         )
#         if set(wrapper_roles) != {'arg_a', 'arg_b', 'arg_c'}:
#             raise RuntimeError('vault dialect has no complete mesh public triplet')
#         parameters = {role: self._fresh() for role in ('arg_a', 'arg_b', 'arg_c')}
#         proof = self._fresh()
#         parameter_source = ', '.join(
#             [parameters['arg_a'], parameters['arg_b'], parameters['arg_c'], proof]
#         )
#         route_table = self._fresh()
#         offset_table = self._fresh()
#         receipt_table = self._fresh()
#         entry_route_table = self._fresh()
#         generated = {
#             role: self._fresh()
#             for role in (
#                 'mesh_turn', 'mesh_epoch', 'mesh_drift', 'mesh_guard',
#                 'mesh_phase', 'mesh_gate', 'mesh_context', 'mesh_capability',
#                 'mesh_witness', 'mesh_ticket', 'mesh_entry',
#                 'mesh_receipt', 'mesh_entry_route', 'mesh_expected_proof',
#                 'mesh_phase_route', 'mesh_route', 'mesh_value', 'mesh_next_turn',
#                 'mesh_next_phase', 'mesh_next_epoch', 'mesh_a_index',
#                 'mesh_b_index', 'mesh_next_guard', 'mesh_packet',
#                 'mesh_packet_proof', 'mesh_packet_seed', 'mesh_packet_cursor',
#             )
#         }
#         names: Dict[str, object] = {
#             **mesh,
#             **generated,
#             **parameters,
#             'proof': proof,
#             'name': self._fresh(),
#             'routes': route_table,
#             'offsets': offset_table,
#             'entry_receipts': receipt_table,
#             'entry_routes': entry_route_table,
#             'word_mask': _WORD_MASK,
#             'drift_source': self._runtime_drift_expression(),
#             'parameter_source': parameter_source,
#             'call_source': ', '.join(parameters[role] for role in wrapper_roles),
#         }
#         entry_expression = (
#             '0' if entry_count == 1 else
#             '({mesh_ticket} * {slot_mul} + {mesh_witness} + '
#             '{vault_codebook_a}[({mesh_witness} >> 16) & {vault_codebook_mask}] + '
#             '(({mesh_context} >> 17) ^ {vault_codebook_b}[({mesh_context} >> 17) & {vault_codebook_mask}])) % {entry_count}'
#         ).format(
#             mesh_ticket=generated['mesh_ticket'],
#             mesh_witness=generated['mesh_witness'],
#             vault_codebook_a=self._names['codebook_a'],
#             vault_codebook_b=self._names['codebook_b'],
#             mesh_context=generated['mesh_context'],
#             vault_codebook_mask=codebook_mask,
#             slot_mul=constants['slot_mul'],
#             entry_count=entry_count,
#         )
#         names.update({
#             'vault_codebook_a': self._names['codebook_a'],
#             'vault_codebook_b': self._names['codebook_b'],
#             'vault_codebook_mask': codebook_mask,
#             'context_add': constants['context_add'],
#             'context_inverse': constants['context_inverse'],
#             'nonce': constants['nonce'],
#             'slot_mul': constants['slot_mul'],
#             'bind_mul': constants['bind_mul'],
#             'bind_add': constants['bind_add'],
#             'dispatch_mul': constants['dispatch_mul'],
#             'entry_expression': entry_expression,
#         })
#         source = '''
# def {name}({parameter_source}):
#     with {lock}:
#         {mesh_turn} = {turns}[0]
#         {mesh_epoch} = {epochs}[{mesh_turn}]
#         {mesh_drift} = ({drift_source}) & {word_mask}
#         {mesh_guard} = ({mesh_epoch} ^ {ticket} ^ {codebook_a}[{mesh_turn}] ^ {codebook_b}[({mesh_turn} + 1) & {mask}] ^ {twist} ^ (({mesh_turn} + 1) * {slot_multiplier}) ^ {mesh_drift}) & {word_mask}
#         {mesh_phase} = {records}[{mesh_turn}] ^ {mesh_guard}
#         {mesh_gate} = ({vault_codebook_a}[({arg_a} ^ {arg_c}) & {vault_codebook_mask}] * {bind_mul} + {vault_codebook_b}[(({arg_a} >> 7) + ({arg_c} >> 11)) & {vault_codebook_mask}] + ({arg_c} + 1) * {dispatch_mul} + {bind_add}) & {word_mask}
#         {mesh_context} = {arg_b} ^ {mesh_gate}
#         {mesh_capability} = ((({mesh_context} - {context_add}) * {context_inverse}) & {word_mask}) ^ {arg_a}
#         {mesh_witness} = {mesh_capability} ^ {nonce}
#         {mesh_ticket} = {arg_a} ^ {vault_codebook_a}[{mesh_witness} & {vault_codebook_mask}] ^ {vault_codebook_b}[({mesh_witness} >> 8) & {vault_codebook_mask}]
#         {mesh_entry} = {entry_expression}
#         {mesh_receipt} = {entry_receipts}[{mesh_entry}]
#         {mesh_entry_route} = {entry_routes}[{mesh_entry}]
#         {mesh_expected_proof} = ((({mesh_receipt} * {slot_multiplier}) ^ {mesh_entry_route} ^ {arg_a} ^ ({arg_b} << 1) ^ ({arg_c} >> 1) ^ {mesh_phase} ^ {mesh_epoch} ^ {codebook_a}[({mesh_phase} ^ {arg_a} ^ {mesh_drift}) & {mask}] ^ {codebook_b}[(({mesh_phase} >> 9) + {arg_c} + {mesh_drift}) & {mask}] ^ {mesh_drift} ^ {twist}) * {packet_multiplier} + {packet_add}) & {word_mask}
#         {mesh_phase_route} = ({mesh_phase} ^ {arg_a} ^ ({arg_c} << 1) ^ {proof} ^ ({mesh_expected_proof} >> 3) ^ {codebook_a}[({mesh_phase} ^ {arg_b}) & {mask}] ^ {codebook_b}[(({mesh_phase} >> 9) + {mesh_turn}) & {mask}] ^ {mesh_drift}) & {mask}
#         {mesh_route} = {offsets}[{mesh_entry}] + {mesh_phase_route}
#         {mesh_value} = {routes}[{mesh_route}]({call_source})
#         {mesh_next_turn} = ({mesh_turn} + 1) & {mask}
#         {mesh_next_phase} = (({mesh_phase} * {multiplier}) + {mesh_epoch} + {ticket} + {proof} + {mesh_expected_proof} + ({mesh_route} + 1) * {twist} + len({mesh_value}) + {codebook_a}[({mesh_phase} ^ {mesh_route} ^ {mesh_drift}) & {mask}] + {codebook_b}[(({mesh_phase} >> 7) + {mesh_turn} + {mesh_drift}) & {mask}]) & {word_mask}
#         {mesh_next_epoch} = ({epochs}[{mesh_next_turn}] + (({mesh_phase} ^ {mesh_next_phase} ^ {ticket} ^ {proof} ^ {mesh_expected_proof} ^ {mesh_drift}) * {epoch_multiplier}) + {codebook_a}[({mesh_next_turn} + {mesh_turn}) & {mask}] + {codebook_b}[({mesh_next_turn} + ({mesh_phase} >> 11)) & {mask}] + {mesh_route}) & {word_mask}
#         {mesh_a_index} = ({mesh_turn} ^ {mesh_phase} ^ {mesh_drift}) & {mask}
#         {mesh_b_index} = ({mesh_next_turn} ^ ({mesh_phase} >> 7) ^ {mesh_drift} ^ {mesh_route}) & {mask}
#         {codebook_a}[{mesh_a_index}] = ({codebook_a}[{mesh_a_index}] * {codebook_multiplier_a} + {mesh_next_phase} + {mesh_epoch} + {ticket} + {proof} + {mesh_expected_proof} + {codebook_b}[{mesh_b_index}] + {mesh_route}) & {word_mask}
#         {codebook_b}[{mesh_b_index}] = ({codebook_b}[{mesh_b_index}] * {codebook_multiplier_b} + {mesh_next_phase} + {mesh_next_epoch} + {ticket} + {proof} + {mesh_expected_proof} + {codebook_a}[{mesh_a_index}] + len({mesh_value})) & {word_mask}
#         {mesh_next_guard} = ({mesh_next_epoch} ^ {ticket} ^ {codebook_a}[{mesh_next_turn}] ^ {codebook_b}[({mesh_next_turn} + 1) & {mask}] ^ {twist} ^ (({mesh_next_turn} + 1) * {slot_multiplier}) ^ {mesh_drift}) & {word_mask}
#         {records}[{mesh_next_turn}] = {mesh_next_phase} ^ {mesh_next_guard}
#         {epochs}[{mesh_next_turn}] = {mesh_next_epoch}
#         {turns}[0] = {mesh_next_turn}
#         {mesh_packet} = [word for word in {mesh_value}]
#         {mesh_packet_proof} = ({mesh_expected_proof} ^ (({proof} ^ {mesh_expected_proof}) * {packet_mismatch_multiplier})) & {word_mask}
#         {mesh_packet_seed} = ({mesh_packet_proof} ^ {mesh_phase} ^ {mesh_epoch} ^ {arg_a} ^ ({arg_b} >> 1) ^ ({arg_c} << 1) ^ {mesh_drift}) & {word_mask}
#         {mesh_packet_cursor} = 0
#         while {mesh_packet_cursor} < len({mesh_packet}):
#             {mesh_packet_seed} = ({mesh_packet_seed} * {packet_multiplier} + {packet_add} + {mesh_packet_cursor}) & {word_mask}
#             {mesh_packet}[{mesh_packet_cursor}] ^= {mesh_packet_seed} & 255
#             {mesh_packet_cursor} += 1
#         return {mesh_packet}
# '''.format(**names)
#         function = ast.parse(source).body[0]
#         assert isinstance(function, ast.FunctionDef)
#         mark_generated_tree(
#             function,
#             'string_vault:mesh_router',
#             blocked_passes=(
#                 'rename',
#                 'dataflow_shield',
#                 'string_vault',
#                 'constant_pool',
#                 'flatten',
#             ),
#         )
#         function._pyobf_atomic_vault_transaction = True
#         route_assignment = ast.Assign(
#             targets=[_name(route_table, ast.Store)],
#             value=ast.Tuple(
#                 elts=[_name(wrapper.name) for wrapper in wrappers],
#                 ctx=ast.Load(),
#             ),
#         )
#         offset_assignment = ast.Assign(
#             targets=[_name(offset_table, ast.Store)],
#             value=ast.List(
#                 elts=[_constant(offset) for offset in entry_offsets],
#                 ctx=ast.Load(),
#             ),
#         )
#         receipt_assignment = ast.Assign(
#             targets=[_name(receipt_table, ast.Store)],
#             value=ast.List(
#                 elts=[_constant(value) for value in entry_receipts],
#                 ctx=ast.Load(),
#             ),
#         )
#         entry_route_assignment = ast.Assign(
#             targets=[_name(entry_route_table, ast.Store)],
#             value=ast.List(
#                 elts=[_constant(value) for value in entry_routes],
#                 ctx=ast.Load(),
#             ),
#         )
#         route_assignments = (
#             route_assignment, offset_assignment, receipt_assignment,
#             entry_route_assignment,
#         )
#         for statement in route_assignments:
#             mark_generated_tree(
#                 statement,
#                 'string_vault:mesh_router',
#                 blocked_passes=(
#                     'rename',
#                     'dataflow_shield',
#                     'string_vault',
#                     'constant_pool',
#                     'flatten',
#                 ),
#             )
#         return function, route_assignments

#     def _module_mesh_entry_facade(
#         self,
#         mesh: dict,
#         core_name: str,
#         entry: _StringEntry,
#     ) -> ast.FunctionDef:

#         roles = tuple(entry.module_mesh_argument_roles)
#         if not roles or not {'ticket', 'context', 'witness'}.issubset(roles):
#             raise RuntimeError('mesh entry facade lacks a public triplet')
#         if len(roles) not in {3, 4, 5} or len(set(roles)) != len(roles):
#             raise RuntimeError('mesh entry facade has an invalid ABI dialect')
#         if entry.module_mesh_receipt is None:
#             raise RuntimeError('mesh entry facade lacks a receipt')

#         parameters = {role: self._fresh() for role in roles}
#         generated = {
#             role: self._fresh()
#             for role in (
#                 'turn', 'epoch', 'drift', 'guard', 'phase', 'proof',
#                 'receipt', 'route', 'packet', 'packet_seed', 'packet_cursor',
#             )
#         }
#         receipt_source = (
#             parameters['receipt'] if 'receipt' in parameters
#             else str(entry.module_mesh_receipt)
#         )
#         route_source = (
#             parameters['route'] if 'route' in parameters
#             else '((({} * {}) + {} + {}) & {})'.format(
#                 generated['receipt'],
#                 mesh['slot_multiplier'],
#                 parameters['ticket'],
#                 mesh['twist'],
#                 _WORD_MASK,
#             )
#         )
#         names: Dict[str, object] = {
#             **mesh,
#             **parameters,
#             **generated,
#             'name': self._fresh(),
#             'core': core_name,

#             'mesh_ticket': mesh['ticket'],
#             'word_mask': _WORD_MASK,
#             'drift_source': self._runtime_drift_expression(),
#             'parameter_source': ', '.join(parameters[role] for role in roles),
#             'receipt_source': receipt_source,
#             'route_source': route_source,
#         }
#         source = '''
# def {name}({parameter_source}):
#     with {lock}:
#         {turn} = {turns}[0]
#         {epoch} = {epochs}[{turn}]
#         {drift} = ({drift_source}) & {word_mask}
#         {guard} = ({epoch} ^ {mesh_ticket} ^ {codebook_a}[{turn}] ^ {codebook_b}[({turn} + 1) & {mask}] ^ {twist} ^ (({turn} + 1) * {slot_multiplier}) ^ {drift}) & {word_mask}
#         {phase} = {records}[{turn}] ^ {guard}
#         {receipt} = {receipt_source}
#         {route} = {route_source}
#         {proof} = ((({receipt} * {slot_multiplier}) ^ {route} ^ {ticket} ^ ({context} << 1) ^ ({witness} >> 1) ^ {phase} ^ {epoch} ^ {codebook_a}[({phase} ^ {ticket} ^ {drift}) & {mask}] ^ {codebook_b}[(({phase} >> 9) + {witness} + {drift}) & {mask}] ^ {drift} ^ {twist}) * {packet_multiplier} + {packet_add}) & {word_mask}
#         {packet} = {core}({ticket}, {context}, {witness}, {proof})
#         {packet_seed} = ({proof} ^ {phase} ^ {epoch} ^ {ticket} ^ ({context} >> 1) ^ ({witness} << 1) ^ {drift}) & {word_mask}
#         {packet_cursor} = 0
#         while {packet_cursor} < len({packet}):
#             {packet_seed} = ({packet_seed} * {packet_multiplier} + {packet_add} + {packet_cursor}) & {word_mask}
#             {packet}[{packet_cursor}] ^= {packet_seed} & 255
#             {packet_cursor} += 1
#         return bytes({packet}).decode()
# '''.format(**names)
#         function = ast.parse(source).body[0]
#         assert isinstance(function, ast.FunctionDef)
#         mark_generated_tree(
#             function,
#             'string_vault:mesh_facade',
#             blocked_passes=(
#                 'rename',
#                 'dataflow_shield',
#                 'string_vault',
#                 'constant_pool',
#                 'flatten',
#             ),
#         )
#         function._pyobf_atomic_vault_transaction = True
#         function._pyobf_module_vault_mesh_entry_roles = roles
#         return function

#     def _build_single_vault(self, dialect: dict) -> List[ast.stmt]:
#         lane_count = self.profile.lanes
#         if lane_count & (lane_count - 1):
#             raise ValueError('string-vault lane count must be a power of two')
#         codebook_words = self.profile.codebook_words
#         if codebook_words & (codebook_words - 1):
#             raise ValueError('string-vault codebook size must be a power of two')

#         constants = {
#             'nonce': self._rng.randrange(1 << 30, _WORD_MASK),
#             'context_mul': self._odd(),
#             'context_add': self._rng.randrange(1 << 25, 1 << 48),
#             'slot_mul': self._odd(),
#             'header_mul': self._odd(),
#             'route_mul': self._odd(17, 1 << 20),
#             'lane_step': self._rng.randrange(3, 1 << 18) | 1,
#             'byte_mul': self._odd(1 << 10, 1 << 30),
#             'state_mul': self._odd(),
#             'state_add': self._rng.randrange(1 << 25, 1 << 48),
#             'copy_mul': self._odd(),
#             'epoch_mul': self._odd(),
#             'bank_mul': self._odd(),
#             'descriptor_mul': self._odd(),
#             'descriptor_add': self._rng.randrange(1 << 25, 1 << 48),
#             'split_mul': self._odd(),
#             'epoch_step': self._odd(),
#             'bind_mul': self._odd(),
#             'bind_add': self._rng.randrange(1 << 25, 1 << 48),
#             'dispatch_mul': self._odd(),
#             'call_witness_mul': self._odd(),
#             'call_witness_add': self._rng.randrange(1 << 25, 1 << 48),

#             'payload_epoch_mul': self._odd(),
#             'payload_epoch_add': self._rng.randrange(1 << 25, 1 << 48),
#         }
#         constants['context_inverse'] = pow(
#             constants['context_mul'], -1, 1 << _WORD_BITS
#         )

#         codebook_a = [
#             self._rng.randrange(1 << 20, _WORD_MASK) | 1
#             for _ in range(codebook_words)
#         ]
#         codebook_b = [
#             self._rng.randrange(1 << 20, _WORD_MASK) | 1
#             for _ in range(codebook_words)
#         ]
#         codebook_mask = codebook_words - 1
#         base_entry_count = len(self._entries)
#         mesh_width = 2 if self.profile.name == 'adaptive' else 4
#         ordinary_entries = [
#             entry for entry in self._entries if entry.binding_spec is None
#         ]
#         module_mesh = self._module_mesh_spec() if ordinary_entries else None
#         entry_variant_specs: List[Sequence[dict]] = []
#         for entry in self._entries:
#             if entry.binding_spec is not None:
#                 entry_variant_specs.append(())
#                 continue
#             specs = tuple(
#                 self._module_transaction_spec(index, mesh_width)
#                 for index in range(mesh_width)
#             )
#             entry.module_binding_spec = specs[0]
#             entry.module_binding_specs = specs
#             entry.module_mesh_spec = module_mesh
#             entry_variant_specs.append(specs)
#         variant_widths = [
#             len(specs) if specs else 1 for specs in entry_variant_specs
#         ]
#         variant_offsets: List[int] = []
#         expanded_entry_count = 0
#         for width in variant_widths:
#             variant_offsets.append(expanded_entry_count)
#             expanded_entry_count += width

#         alias_count = max(
#             2,
#             self.profile.descriptor_copies,
#             int(math.ceil(
#                 self.profile.min_descriptor_slots / expanded_entry_count,
#             )),
#         )
#         descriptor_slots = expanded_entry_count * alias_count
#         descriptor_width = 5 + lane_count
#         self.stats['descriptor_slots'] = descriptor_slots
#         self.stats['integrity_drift_consumers'] = 0

#         capabilities = [
#             self._rng.randrange(1 << 30, _WORD_MASK)
#             for _ in range(base_entry_count)
#         ]
#         capability_slots = list(range(base_entry_count))
#         self._rng.shuffle(capability_slots)
#         turns = [
#             self._rng.randrange(alias_count)
#             for _ in range(expanded_entry_count)
#         ]
#         payload_lanes: List[List[int]] = [[] for _ in range(lane_count)]
#         descriptor_banks = [
#             self._rng.randrange(2) for _ in range(descriptor_slots)
#         ]
#         descriptor_epochs = [
#             self._rng.randrange(1 << 20, 1 << 40)
#             for _ in range(descriptor_slots)
#         ]
#         descriptor_tables = [
#             [
#                 self._rng.randrange(0, _WORD_MASK + 1)
#                 for _ in range(descriptor_slots * 2 * descriptor_width)
#             ]
#             for _ in range(self.profile.descriptor_copies)
#         ]
#         module_transactions: List[dict] = []
#         module_wrappers: List[ast.FunctionDef] = []
#         module_routes: List[ast.stmt] = []
#         module_routers: List[ast.FunctionDef] = []
#         module_entry_facades: List[ast.FunctionDef] = []

#         module_mesh_entry_offsets = [0 for _ in range(base_entry_count)]

#         module_mesh_receipts = [
#             self._rng.randrange(1 << 24, _WORD_MASK)
#             for _ in range(base_entry_count)
#         ]
#         module_mesh_routes = [
#             self._rng.randrange(1 << 24, _WORD_MASK)
#             for _ in range(base_entry_count)
#         ]
#         module_mesh_calls: List[_StringEntry] = []

#         for entry_index, entry in enumerate(self._entries):
#             binding_spec = entry.binding_spec
#             module_binding_specs = entry_variant_specs[entry_index]
#             capability_slot = capability_slots[entry_index]
#             capability = capabilities[capability_slot]
#             witness = capability ^ constants['nonce']
#             code_value = codebook_a[(witness >> 16) & codebook_mask]

#             ticket = 0
#             encoded_ticket = 0
#             context = 0
#             for _ in range(max(4096, base_entry_count * 32)):
#                 candidate = self._rng.randrange(1 << 30, _WORD_MASK)
#                 candidate_encoded = (
#                     candidate
#                     ^ codebook_a[witness & codebook_mask]
#                     ^ codebook_b[(witness >> 8) & codebook_mask]
#                 )
#                 candidate_context = (
#                     (capability ^ candidate_encoded) * constants['context_mul']
#                     + constants['context_add']
#                 ) & _WORD_MASK
#                 candidate_entry = (
#                     candidate * constants['slot_mul']
#                     + witness
#                     + code_value
#                     + (
#                         (candidate_context >> 17)
#                         ^ codebook_b[(candidate_context >> 17) & codebook_mask]
#                     )
#                 ) % base_entry_count
#                 if candidate_entry == entry_index:
#                     ticket = candidate
#                     encoded_ticket = candidate_encoded
#                     context = candidate_context
#                     break
#             else:
#                 raise RuntimeError(
#                     'failed to allocate a context-bound vault ticket for entry {}'.format(
#                         entry_index,
#                     )
#                 )
#             raw_state = self._rng.randrange(1 << 30, _WORD_MASK)
#             previous = self._rng.randrange(0, 256)
#             route = self._rng.randrange(1 << 30, _WORD_MASK)
#             seal = self._rng.randrange(1 << 30, _WORD_MASK)
#             fields = self._payload_lanes(
#                 entry.payload, witness, raw_state, previous, route, seal,
#                 payload_lanes, codebook_a, codebook_b, codebook_mask,
#                 constants, dialect['lane_order'],
#             )
#             stored_fields = [fields[field] for field in dialect['field_order']]
#             descriptor_bindings = (
#                 (binding_spec,)
#                 if binding_spec is not None else module_binding_specs
#             )
#             for variant_index, descriptor_binding in enumerate(descriptor_bindings):
#                 variant_entry = variant_offsets[entry_index] + variant_index
#                 initial_binding = (
#                     int(descriptor_binding['initial']) & _WORD_MASK
#                 )
#                 for alias in range(alias_count):
#                     slot = variant_entry * alias_count + alias
#                     bank = descriptor_banks[slot]
#                     epoch = descriptor_epochs[slot]
#                     shares = self._encode_descriptor(
#                         stored_fields, ticket, witness, context, initial_binding,
#                         slot, epoch, bank,
#                         codebook_a, codebook_b, codebook_mask, constants,
#                     )
#                     base = (slot * 2 + bank) * descriptor_width
#                     for table, words in zip(descriptor_tables, shares):
#                         table[base:base + descriptor_width] = words

#             def capability_read() -> ast.Subscript:
#                 return ast.Subscript(
#                     value=_name(self._names['capabilities']),
#                     slice=_constant(capability_slot),
#                     ctx=ast.Load(),
#                 )

#             context_expression = ast.BinOp(
#                 left=ast.BinOp(
#                     left=ast.BinOp(
#                         left=capability_read(),
#                         op=ast.BitXor(),
#                         right=_constant(encoded_ticket),
#                     ),
#                     op=ast.Mult(),
#                     right=_constant(constants['context_mul']),
#                 ),
#                 op=ast.Add(),
#                 right=_constant(constants['context_add']),
#             )
#             context_expression = ast.BinOp(
#                 left=context_expression,
#                 op=ast.BitAnd(),
#                 right=_constant(_WORD_MASK),
#             )
#             static_witness = ast.BinOp(
#                 left=ast.BinOp(
#                     left=ast.BinOp(
#                         left=ast.BinOp(
#                             left=capability_read(),
#                             op=ast.BitXor(),
#                             right=ast.Subscript(
#                                 value=_name(self._names['codebook_a']),
#                                 slice=_constant(
#                                     (encoded_ticket + capability_slot)
#                                     & codebook_mask
#                                 ),
#                                 ctx=ast.Load(),
#                             ),
#                         ),
#                         op=ast.Mult(),
#                         right=_constant(constants['call_witness_mul']),
#                     ),
#                     op=ast.Add(),
#                     right=ast.Subscript(
#                         value=_name(self._names['codebook_b']),
#                         slice=_constant(
#                             ((capability >> 7) ^ encoded_ticket) & codebook_mask
#                         ),
#                         ctx=ast.Load(),
#                     ),
#                 ),
#                 op=ast.Add(),
#                 right=_constant(constants['call_witness_add']),
#             )
#             static_witness = ast.BinOp(
#                 left=static_witness,
#                 op=ast.BitAnd(),
#                 right=_constant(_WORD_MASK),
#             )
#             static_witness_value = (
#                 (
#                     capability
#                     ^ codebook_a[
#                         (encoded_ticket + capability_slot) & codebook_mask
#                     ]
#                 ) * constants['call_witness_mul']
#                 + codebook_b[
#                     ((capability >> 7) ^ encoded_ticket) & codebook_mask
#                 ]
#                 + constants['call_witness_add']
#             ) & _WORD_MASK
#             call_gate = ast.BinOp(
#                 left=ast.BinOp(
#                     left=ast.BinOp(
#                         left=ast.Subscript(
#                             value=_name(self._names['codebook_a']),
#                             slice=ast.BinOp(
#                                 left=ast.BinOp(
#                                     left=_constant(encoded_ticket),
#                                     op=ast.BitXor(),
#                                     right=copy.deepcopy(static_witness),
#                                 ),
#                                 op=ast.BitAnd(),
#                                 right=_constant(codebook_mask),
#                             ),
#                             ctx=ast.Load(),
#                         ),
#                         op=ast.Mult(),
#                         right=_constant(constants['bind_mul']),
#                     ),
#                     op=ast.Add(),
#                     right=ast.Subscript(
#                         value=_name(self._names['codebook_b']),
#                         slice=ast.BinOp(
#                             left=ast.BinOp(
#                                 left=_constant(encoded_ticket >> 7),
#                                 op=ast.Add(),
#                                 right=ast.BinOp(
#                                     left=copy.deepcopy(static_witness),
#                                     op=ast.RShift(),
#                                     right=_constant(11),
#                                 ),
#                             ),
#                             op=ast.BitAnd(),
#                             right=_constant(codebook_mask),
#                         ),
#                         ctx=ast.Load(),
#                     ),
#                 ),
#                 op=ast.Add(),
#                 right=ast.BinOp(
#                     left=ast.BinOp(
#                         left=copy.deepcopy(static_witness),
#                         op=ast.Add(),
#                         right=_constant(1),
#                     ),
#                     op=ast.Mult(),
#                     right=_constant(constants['dispatch_mul']),
#                 ),
#             )
#             call_gate = ast.BinOp(
#                 left=call_gate,
#                 op=ast.Add(),
#                 right=_constant(constants['bind_add']),
#             )
#             call_gate = ast.BinOp(
#                 left=call_gate, op=ast.BitAnd(), right=_constant(_WORD_MASK),
#             )
#             argument_values = {
#                 'arg_a': _constant(encoded_ticket),
#                 'arg_b': ast.BinOp(
#                     left=context_expression,
#                     op=ast.BitXor(),
#                     right=call_gate,
#                 ),
#                 'arg_c': static_witness,
#                 'arg_d': (
#                     _name(binding_spec['binding_name'])
#                     if binding_spec is not None else _constant(0)
#                 ),
#                 'arg_e': (
#                     _name(binding_spec['next_binding_name'])
#                     if binding_spec is not None else _constant(0)
#                 ),
#             }
#             entry.call.func = _name(self._names['decoder'])
#             entry.call.args = [
#                 argument_values[role] for role in dialect['argument_roles']
#             ]
#             entry.call._pyobf_vault_static_witness = static_witness_value
#             entry.call._pyobf_vault_context = context_expression
#             entry.call._pyobf_vault_binding = {
#                 'codebook_a': self._names['codebook_a'],
#                 'codebook_b': self._names['codebook_b'],
#                 'codebook_mask': codebook_mask,
#                 'bind_mul': constants['bind_mul'],
#                 'bind_add': constants['bind_add'],
#                 'dispatch_mul': constants['dispatch_mul'],
#                 'word_mask': _WORD_MASK,
#                 'ticket_arg': dialect['argument_roles'].index('arg_a'),
#                 'context_arg': dialect['argument_roles'].index('arg_b'),
#                 'witness_arg': dialect['argument_roles'].index('arg_c'),
#                 'binding_arg': dialect['argument_roles'].index('arg_d'),
#                 'next_binding_arg': dialect['argument_roles'].index('arg_e'),
#             }
#             if module_binding_specs:
#                 module_mesh_entry_offsets[entry_index] = len(module_wrappers)
#                 for module_binding_spec in module_binding_specs:
#                     wrapper = self._module_transaction_wrapper(
#                         module_binding_spec, dialect,
#                         entry.call._pyobf_vault_binding,
#                     )
#                     module_transactions.append(module_binding_spec)
#                     module_wrappers.append(wrapper)
#                 if module_mesh is None:
#                     raise RuntimeError('ordinary Vault entry has no shard mesh')

#                 facade_dialects = (
#                     ('ticket', 'context', 'witness'),
#                     ('context', 'receipt', 'ticket', 'witness'),
#                     ('witness', 'route', 'ticket', 'receipt', 'context'),
#                 )
#                 facade_roles = facade_dialects[
#                     entry_index % len(facade_dialects)
#                 ]
#                 entry.module_mesh_receipt = module_mesh_receipts[entry_index]
#                 if 'route' in facade_roles:
#                     entry.module_mesh_route = module_mesh_routes[entry_index]
#                 else:

#                     entry.module_mesh_route = (
#                         entry.module_mesh_receipt * module_mesh['slot_multiplier']
#                         + encoded_ticket + module_mesh['twist']
#                     ) & _WORD_MASK
#                     module_mesh_routes[entry_index] = entry.module_mesh_route
#                 entry.module_mesh_argument_roles = facade_roles
#                 public_values = {
#                     'ticket': argument_values['arg_a'],
#                     'context': argument_values['arg_b'],
#                     'witness': argument_values['arg_c'],
#                     'receipt': _constant(entry.module_mesh_receipt),
#                     'route': _constant(entry.module_mesh_route),
#                 }
#                 entry.call.args = [
#                     public_values[role] for role in facade_roles
#                 ]
#                 entry.call._pyobf_vault_binding.update({
#                     'ticket_arg': facade_roles.index('ticket'),
#                     'context_arg': facade_roles.index('context'),
#                     'witness_arg': facade_roles.index('witness'),
#                 })
#                 entry.call._pyobf_module_vault_transaction = {
#                     'transactions': tuple(
#                         spec['name'] for spec in module_binding_specs
#                     ),
#                     'mesh_records': module_mesh['records'],
#                     'mesh_epochs': module_mesh['epochs'],
#                     'mesh_turns': module_mesh['turns'],
#                     'mesh_codebook_a': module_mesh['codebook_a'],
#                     'mesh_codebook_b': module_mesh['codebook_b'],
#                     'mesh_lock': module_mesh['lock'],
#                     'mesh_receipt': entry.module_mesh_receipt,
#                     'mesh_route': entry.module_mesh_route,
#                     'mesh_argument_roles': facade_roles,
#                 }
#                 module_mesh_calls.append(entry)

#         if module_mesh is not None:
#             router, route_assignments = self._module_mesh_router(
#                 module_mesh, module_wrappers, dialect, constants,
#                 codebook_mask, base_entry_count, module_mesh_entry_offsets,
#                 module_mesh_receipts, module_mesh_routes,
#             )
#             module_routers.append(router)
#             module_routes.extend(route_assignments)
#             for entry in module_mesh_calls:
#                 facade = self._module_mesh_entry_facade(
#                     module_mesh, router.name, entry,
#                 )
#                 module_entry_facades.append(facade)
#                 entry.call.func = _name(facade.name)

#         payload_epoch_lanes: List[List[int]] = []
#         for lane_values in payload_lanes:
#             epochs = [self._rng.randrange(1, _WORD_MASK) for _ in lane_values]
#             for cell_index, epoch in enumerate(epochs):
#                 lane_values[cell_index] ^= epoch
#             payload_epoch_lanes.append(epochs)

#         assignments: List[ast.stmt] = []
#         for name, values in zip(self._names['lanes'], payload_lanes):
#             assignments.append(ast.Assign(
#                 targets=[_name(name, ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in values], ctx=ast.Load()
#                 ),
#             ))
#         assignments.append(ast.Assign(
#             targets=[_name(self._names['payloads'], ast.Store)],
#             value=ast.Tuple(
#                 elts=[_name(name) for name in self._names['lanes']],
#                 ctx=ast.Load(),
#             ),
#         ))
#         for name, values in zip(self._names['payload_epoch_lanes'], payload_epoch_lanes):
#             assignments.append(ast.Assign(
#                 targets=[_name(name, ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in values], ctx=ast.Load()
#                 ),
#             ))
#         assignments.append(ast.Assign(
#             targets=[_name(self._names['payload_epochs'], ast.Store)],
#             value=ast.Tuple(
#                 elts=[_name(name) for name in self._names['payload_epoch_lanes']],
#                 ctx=ast.Load(),
#             ),
#         ))
#         for name, values in (
#             (self._names['capabilities'], capabilities),
#             (self._names['codebook_a'], codebook_a),
#             (self._names['codebook_b'], codebook_b),
#             (self._names['turns'], turns),
#             (self._names['variant_offsets'], variant_offsets),
#             (self._names['variant_widths'], variant_widths),
#             (self._names['descriptor_banks'], descriptor_banks),
#             (self._names['descriptor_epochs'], descriptor_epochs),
#         ):
#             assignments.append(ast.Assign(
#                 targets=[_name(name, ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in values], ctx=ast.Load()
#                 ),
#             ))
#         for name, values in zip(self._names['descriptors'], descriptor_tables):
#             assignments.append(ast.Assign(
#                 targets=[_name(name, ast.Store)],
#                 value=ast.List(
#                     elts=[_constant(value) for value in values], ctx=ast.Load()
#                 ),
#             ))
#         assignments.append(ast.Assign(
#             targets=[_name(self._names['descriptor_bundle'], ast.Store)],
#             value=ast.Tuple(
#                 elts=[_name(name) for name in self._names['descriptors']],
#                 ctx=ast.Load(),
#             ),
#         ))
#         assignments.append(ast.Import(names=[ast.alias(
#             name='threading', asname=self._names['threading_module'],
#         )]))
#         assignments.append(ast.Assign(
#             targets=[_name(self._names['locks'], ast.Store)],
#             value=ast.List(
#                 elts=[ast.Call(
#                     func=ast.Attribute(
#                         value=_name(self._names['threading_module']),
#                         attr='RLock', ctx=ast.Load(),
#                     ),
#                     args=[], keywords=[],
#                 ) for _ in range(base_entry_count)],
#                 ctx=ast.Load(),
#             ),
#         ))
#         assignments.append(self._decoder_function(
#             constants, codebook_mask, base_entry_count, alias_count,
#             descriptor_width, dialect,
#         ))
#         if module_mesh is not None:
#             assignments.extend(self._module_mesh_state(module_mesh))
#         for transaction in module_transactions:
#             assignments.extend(self._module_transaction_state(transaction))
#         assignments.extend(module_wrappers)
#         assignments.extend(module_routes)
#         assignments.extend(module_routers)
#         assignments.extend(module_entry_facades)
#         self.stats['module_transactions'] += len(module_transactions)
#         self.stats['module_transaction_slots'] += sum(
#             transaction['ring_width'] for transaction in module_transactions
#         )
#         self.stats['module_transaction_rewrites'] += len(module_transactions)
#         if module_mesh is not None:
#             self.stats['module_meshes'] += 1
#             self.stats['module_mesh_slots'] += module_mesh['width']
#             self.stats['module_mesh_routes'] += len(module_routers)
#         self.stats['module_mesh_rewrites'] += len(module_routers)
#         self.stats['module_mesh_entry_facades'] += len(module_entry_facades)
#         for statement in assignments:
#             mark_generated(
#                 statement,
#                 'string_vault:prelude',
#                 blocked_passes=(
#                     'rename',
#                     'dataflow_shield',
#                     'string_vault',
#                     'constant_pool',
#                 ),
#             )
#         return assignments

#     def _decoder_function(
#         self,
#         constants: dict,
#         codebook_mask: int,
#         entry_count: int,
#         alias_count: int,
#         descriptor_width: int,
#         dialect: dict,
#     ) -> ast.FunctionDef:
#         n = dict(self._names)
#         for index, role in enumerate(dialect['argument_roles']):
#             n['parameter_{}'.format(index)] = n[role]
#         runtime_integrity = self._runtime_integrity_expression()
#         module_seal_suffix = (
#             ' ^ ' + runtime_integrity
#             if runtime_integrity is not None else ''
#         )
#         module_seal_addend = (
#             ' + ' + runtime_integrity
#             if runtime_integrity is not None else ''
#         )
#         if self._module_drift_names:

#             self.stats['integrity_drift_consumers'] = 7
#         descriptor_reads = ' ^ '.join(
#             '{}[{} + {}]'.format(name, n['source_index'], n['cursor'])
#             for name in n['descriptors']
#         )
#         entry_expression = (
#             '0' if entry_count == 1 else
#             '({ticket} * {slot_mul} + {witness} + '
#             '{codebook_a}[({witness} >> 16) & {codebook_mask}] + '
#             '(({context} >> 17) ^ {codebook_b}[({context} >> 17) & {codebook_mask}])) % {entry_count}'.format(
#                 ticket=n['ticket'], slot_mul=constants['slot_mul'],
#                 witness=n['witness'], codebook_a=n['codebook_a'],
#                 context=n['context'], codebook_b=n['codebook_b'],
#                 codebook_mask=codebook_mask, entry_count=entry_count,
#             )
#         )
#         field_restore = '[{}]'.format(', '.join(
#             '{}[{}]'.format(
#                 n['fields'], dialect['field_order'].index(field),
#             )
#             for field in range(descriptor_width)
#         ))
#         lane_order = repr(tuple(dialect['lane_order']))
#         source = '''
# def {decoder}({parameter_0}, {parameter_1}, {parameter_2}, {parameter_3}, {parameter_4}):
#     {live_witness} = {arg_c} & {word_mask}
#     {binding} = {arg_d} & {word_mask}
#     {next_binding} = {arg_e} & {word_mask}
#     {gate} = ({codebook_a}[({arg_a} ^ {live_witness}) & {codebook_mask}] * {bind_mul} + {codebook_b}[(({arg_a} >> 7) + ({live_witness} >> 11)) & {codebook_mask}] + ({live_witness} + 1) * {dispatch_mul} + {bind_add}) & {word_mask}
#     {context} = {arg_b} ^ {gate}
#     {capability} = ((({context} - {context_add}) * {context_inverse}) & {word_mask}) ^ {arg_a}
#     {witness} = {capability} ^ {nonce}
#     {ticket} = {arg_a} ^ {codebook_a}[{witness} & {codebook_mask}] ^ {codebook_b}[({witness} >> 8) & {codebook_mask}]
#     {base_entry} = {entry_expression}
#     {variant} = {binding} & ({variant_widths}[{base_entry}] - 1)
#     {entry} = {variant_offsets}[{base_entry}] + {variant}
#     with {locks}[{base_entry}]:
#         {turn} = {turns}[{entry}]
#         {slot} = {entry} * {alias_count} + {turn}
#         {active_bank} = {descriptor_banks}[{slot}]
#         {epoch} = {descriptor_epochs}[{slot}]
#         {source_index} = ({slot} * 2 + {active_bank}) * {descriptor_width}
#         {key} = ({ticket} ^ {witness} ^ {context} ^ {binding} ^ {slot} ^ {codebook_a}[({ticket} ^ {witness} ^ {slot}) & {codebook_mask}] ^ {codebook_b}[(({ticket} >> 9) + {witness} + {slot}) & {codebook_mask}] ^ {copy_mul} ^ (({epoch} + 1) * {epoch_mul}) ^ (({active_bank} + 1) * {bank_mul}){module_seal_suffix}) & {word_mask}
#         {fields} = []
#         {cursor} = 0
#         while {cursor} < {descriptor_width}:
#             {word} = ({descriptor_reads}) ^ {key}
#             {fields}.append({word})
#             {key} = ({key} * {descriptor_mul} + {codebook_a}[({key} + {cursor}) & {codebook_mask}] + {codebook_b}[(({key} >> 11) + {cursor}) & {codebook_mask}] + {descriptor_add}) & {word_mask}
#             {cursor} += 1
#         {next_turn} = ({turn} + 1) % {alias_count}
#         {next_slot} = {entry} * {alias_count} + {next_turn}
#         {next_bank} = {descriptor_banks}[{next_slot}] ^ 1
#         {next_epoch} = ({descriptor_epochs}[{next_slot}] + ({epoch} ^ {ticket} ^ {next_binding} ^ {next_slot}{module_seal_suffix}) * {epoch_step} + {codebook_a}[({epoch} + {next_slot}) & {codebook_mask}] + {codebook_b}[(({epoch} >> 9) + {next_slot}) & {codebook_mask}]{module_seal_addend}) & {word_mask}
#         {destination_index} = ({next_slot} * 2 + {next_bank}) * {descriptor_width}
#         {key} = ({ticket} ^ {witness} ^ {context} ^ {next_binding} ^ {next_slot} ^ {codebook_a}[({ticket} ^ {witness} ^ {next_slot}) & {codebook_mask}] ^ {codebook_b}[(({ticket} >> 9) + {witness} + {next_slot}) & {codebook_mask}] ^ {copy_mul} ^ (({next_epoch} + 1) * {epoch_mul}) ^ (({next_bank} + 1) * {bank_mul}){module_seal_suffix}) & {word_mask}
#         {cursor} = 0
#         while {cursor} < {descriptor_width}:
#             {encoded} = {fields}[{cursor}] ^ {key}
#             {split_state} = ({key} ^ {epoch} ^ {next_epoch} ^ {next_binding} ^ {codebook_a}[({key} + {next_slot}) & {codebook_mask}] ^ {codebook_b}[(({key} >> 13) + {next_slot}) & {codebook_mask}]{module_seal_suffix}) & {word_mask}
#             {copy_counter} = 0
#             while {copy_counter} < {copy_stop}:
#                 {split} = ({split_state} * {split_mul} + {codebook_a}[({split_state} + {copy_counter} + {cursor}) & {codebook_mask}] + {codebook_b}[(({split_state} >> 9) + {copy_counter} + {cursor}) & {codebook_mask}] + {destination_index}) & {word_mask}
#                 {descriptor_bundle}[{copy_counter}][{destination_index} + {cursor}] = {split}
#                 {encoded} ^= {split}
#                 {split_state} = {split}
#                 {copy_counter} += 1
#             {descriptor_bundle}[{copy_counter}][{destination_index} + {cursor}] = {encoded}
#             {key} = ({key} * {descriptor_mul} + {codebook_a}[({key} + {cursor}) & {codebook_mask}] + {codebook_b}[(({key} >> 11) + {cursor}) & {codebook_mask}] + {descriptor_add}) & {word_mask}
#             {cursor} += 1
#         {descriptor_banks}[{next_slot}] = {next_bank}
#         {descriptor_epochs}[{next_slot}] = {next_epoch}
#         {turns}[{entry}] = {next_turn}
#     {fields} = {field_restore}
#     {length} = {fields}[0]
#     {state} = {fields}[1]
#     {previous} = {fields}[2]
#     {cursors} = {fields}[3:{cursor_stop}]
#     {route} = {fields}[{route_index}]
#     {seal} = {fields}[{seal_index}]
#     {header} = {witness} & {word_mask}
#     {lane_counter} = 0
#     while {lane_counter} < {lane_count}:
#         {header_lane} = {lane_order}[{lane_counter}]
#         {lane} = {cursors}[{header_lane}]
#         with {locks}[{base_entry}]:
#             {payload_epoch} = {payload_epochs}[{header_lane}][{lane}]
#             {payload_plain} = {payloads}[{header_lane}][{lane}] ^ {payload_epoch}
#             {payload_next_epoch} = ({payload_epoch} * {payload_epoch_mul} + {ticket} + {witness} + {context} + {binding} + {header_lane} + {payload_plain} + {codebook_a}[({payload_epoch} + {lane_counter}) & {codebook_mask}] + {codebook_b}[(({payload_epoch} >> 7) + {lane_counter}) & {codebook_mask}] + {payload_epoch_add}{module_seal_addend}) & {word_mask}
#             {payloads}[{header_lane}][{lane}] = {payload_plain} ^ {payload_next_epoch}
#             {payload_epochs}[{header_lane}][{lane}] = {payload_next_epoch}
#         {word} = {payload_plain}
#         {cursors}[{header_lane}] = {lane} + 1
#         {header} = ({header} * {header_mul} ^ {word} ^ {codebook_a}[({header} + {lane_counter}) & {codebook_mask}] ^ {codebook_b}[(({header} >> 5) + {lane_counter}) & {codebook_mask}]) & {word_mask}
#         {lane_counter} += 1
#     {state} = {state} ^ {route} ^ {seal} ^ {witness} ^ {header}{module_seal_suffix}
#     {output} = bytearray()
#     {index} = 0
#     while {index} < {length}:
#         {recovered} = 0
#         {selected} = []
#         {share_counter} = 0
#         while {share_counter} < {share_count}:
#             {code_index_a} = ({state} + {index} + {share_counter}) & {codebook_mask}
#             {code_index_b} = (({state} >> 7) + {index} * 3 + {share_counter}) & {codebook_mask}
#             {lane} = ({state} ^ ({index} * {route_mul}) ^ {codebook_a}[{code_index_a}] ^ {codebook_b}[(({state} >> 9) + {index} + {share_counter} * 3) & {codebook_mask}] ^ ({share_counter} * {lane_step})) & {lane_mask}
#             while {lane} in {selected}:
#                 {lane} = ({lane} + 1) & {lane_mask}
#             {selected}.append({lane})
#             {cursor} = {cursors}[{lane}]
#             with {locks}[{base_entry}]:
#                 {payload_epoch} = {payload_epochs}[{lane}][{cursor}]
#                 {stored} = {payloads}[{lane}][{cursor}]
#                 {payload_plain} = {stored} ^ {payload_epoch}
#                 {payload_next_epoch} = ({payload_epoch} * {payload_epoch_mul} + {state} + {previous} + {binding} + {index} + {share_counter} + {payload_plain} + {codebook_a}[({payload_epoch} + {code_index_a}) & {codebook_mask}] + {codebook_b}[(({payload_epoch} >> 9) + {code_index_b}) & {codebook_mask}] + {payload_epoch_add}{module_seal_addend}) & {word_mask}
#                 {payloads}[{lane}][{cursor}] = {payload_plain} ^ {payload_next_epoch}
#                 {payload_epochs}[{lane}][{cursor}] = {payload_next_epoch}
#             {cursors}[{lane}] = {cursor} + 1
#             {pad} = (({state} >> (({share_counter} * 11 + {index}) % 53)) ^ {codebook_a}[{code_index_a}] ^ {codebook_b}[{code_index_b}] ^ {previous}) & {byte_mask}
#             {share} = {payload_plain} ^ {pad}
#             {recovered} ^= {share}
#             {share_counter} += 1
#         {output}.append({recovered})
#         {code_index_a} = ({state} ^ {recovered} ^ {index}) & {codebook_mask}
#         {code_index_b} = (({state} >> 13) + {recovered} + {index}) & {codebook_mask}
#         {state} = ((({state} ^ (({recovered} + 1) * {byte_mul}) ^ {codebook_a}[{code_index_a}]) * {state_mul} + {codebook_b}[{code_index_b}] + {state_add} + {index}) & {word_mask})
#         {previous} = {recovered}
#         {index} += 1
#     return {output}.decode()
# '''.format(
#             **n,
#             context_add=constants['context_add'],
#             context_inverse=constants['context_inverse'],
#             word_mask=_WORD_MASK,
#             nonce=constants['nonce'],
#             codebook_mask=codebook_mask,
#             bind_mul=constants['bind_mul'],
#             bind_add=constants['bind_add'],
#             dispatch_mul=constants['dispatch_mul'],
#             entry_expression=entry_expression,
#             field_restore=field_restore,
#             lane_order=lane_order,
#             alias_count=alias_count,
#             descriptor_width=descriptor_width,
#             copy_mul=constants['copy_mul'],
#             epoch_mul=constants['epoch_mul'],
#             bank_mul=constants['bank_mul'],
#             epoch_step=constants['epoch_step'],
#             descriptor_reads=descriptor_reads,
#             descriptor_mul=constants['descriptor_mul'],
#             descriptor_add=constants['descriptor_add'],
#             split_mul=constants['split_mul'],
#             copy_stop=self.profile.descriptor_copies - 1,
#             cursor_stop=3 + self.profile.lanes,
#             route_index=3 + self.profile.lanes,
#             seal_index=4 + self.profile.lanes,
#             lane_count=self.profile.lanes,
#             header_mul=constants['header_mul'],
#             share_count=self.profile.shares,
#             route_mul=constants['route_mul'],
#             lane_step=constants['lane_step'],
#             lane_mask=self.profile.lanes - 1,
#             byte_mask=_BYTE_MASK,
#             byte_mul=constants['byte_mul'],
#             state_mul=constants['state_mul'],
#             state_add=constants['state_add'],
#             payload_epoch_mul=constants['payload_epoch_mul'],
#             payload_epoch_add=constants['payload_epoch_add'],
#             module_seal_suffix=module_seal_suffix,
#             module_seal_addend=module_seal_addend,
#         )
#         function = ast.parse(source).body[0]
#         mark_generated_tree(
#             function,
#             'string_vault:decoder',
#             blocked_passes=(
#                 'rename',
#                 'dataflow_shield',
#                 'string_vault',
#                 'constant_pool',
#                 'flatten',
#             ),
#         )
#         function._pyobf_string_vault_decoder = True
#         return function

import ast
import copy
import math
import random
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Set

from ...core import config
from ...utils.names import private_name
from ..generated import mark_generated, mark_generated_tree, should_skip

_WORD_BITS = 61
_WORD_MASK = (1 << _WORD_BITS) - 1
_BYTE_MASK = 0xff

def _name(identifier: str, ctx=ast.Load) -> ast.Name:
    return ast.Name(id=identifier, ctx=ctx())

def _constant(value) -> ast.Constant:
    node = ast.Constant(value=value)
    node._pyobf_string_vault_token = True
    return node

def _tag_vault_tree(node):
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Constant):
            current._pyobf_string_vault_token = True
        stack.extend(ast.iter_child_nodes(current))
    return node

@dataclass
class _StringEntry:
    payload: bytes
    call: ast.Call

    binding_spec: Optional[dict] = None

    module_binding_spec: Optional[dict] = None

    module_binding_specs: Sequence[dict] = ()
    module_mesh_spec: Optional[dict] = None

    module_mesh_receipt: Optional[int] = None
    module_mesh_route: Optional[int] = None
    module_mesh_argument_roles: Sequence[str] = ()

class StringObfuscator(ast.NodeTransformer):

    def __init__(
        self,
        seed: Optional[int] = None,
        profile: str = config.DEFAULT_PROFILE,
        progress: Optional[Callable[[str], None]] = None,
        module_seal_name: Optional[str] = None,
        module_seal_secret: Optional[int] = None,
        module_drift_names: Sequence[str] = (),
        name_span: Sequence[int] = (11, 19),
        require_deterministic_seed: bool = False,
        derive_noise_tables: bool = True,
    ) -> None:
        if (module_seal_name is None) != (module_seal_secret is None):
            raise ValueError(
                'module seal name and secret must be supplied together'
            )
        if module_seal_name is not None:
            if not module_seal_name.isidentifier():
                raise ValueError('module seal name must be a valid identifier')
            if not 0 < int(module_seal_secret) <= _WORD_MASK:
                raise ValueError('module seal secret must be a non-zero word')
        if module_seal_name is None and module_drift_names:
            raise ValueError('module drifts require an active module seal')
        if len(set(module_drift_names)) != len(tuple(module_drift_names)):
            raise ValueError('module drift names must be unique')
        if any(not name.isidentifier() for name in module_drift_names):
            raise ValueError('module drift names must be valid identifiers')
        if require_deterministic_seed and seed is None:
            raise ValueError('string vault requires an explicit deterministic seed')
        if len(tuple(name_span)) != 2:
            raise ValueError('vault name span must supply a lower and upper bound')
        name_low, name_high = (int(value) for value in name_span)
        if name_low < 4 or name_high < name_low:
            raise ValueError('vault name span must be >= 4 and ordered')
        self._name_low = name_low
        self._name_high = name_high
        self.derive_noise_tables = bool(derive_noise_tables)
        self._rng = random.Random(seed)
        self.profile = config.get_string_vault_profile(profile)
        self._progress = progress
        self._module_seal_name = module_seal_name
        self._module_seal_secret = (
            int(module_seal_secret)
            if module_seal_secret is not None else None
        )
        self._module_drift_names = tuple(module_drift_names)
        self._used_names: Set[str] = set()
        self._entries: List[_StringEntry] = []
        self._names = {}
        self.stats = {
            'strings': 0,
            'bytes': 0,
            'lanes': self.profile.lanes,
            'shares': self.profile.shares,
            'descriptor_slots': 0,
            'descriptor_lanes': self.profile.descriptor_copies,
            'descriptor_banks': 2,
            'integrity_drift_consumers': 0,
            'shards': 0,
            'shard_entries': (),
            'dialects': (),
            'module_transactions': 0,
            'module_transaction_slots': 0,
            'module_transaction_rewrites': 0,
            'module_meshes': 0,
            'module_mesh_slots': 0,
            'module_mesh_routes': 0,
            'module_mesh_rewrites': 0,
            'module_mesh_entry_facades': 0,
            'generated_skipped': 0,
            'duplicate_processing': 0,
        }

    def _fresh(self) -> str:
        while True:
            candidate = private_name(self._name_low, self._name_high, self._rng)
            if candidate not in self._used_names:
                self._used_names.add(candidate)
                return candidate

    def _runtime_integrity_expression(self) -> Optional[str]:

        if self._module_seal_name is None:
            return None
        if not self._module_drift_names:
            return self._module_seal_name
        return '({} ^ ({}))'.format(
            self._module_seal_name,
            ' | '.join(self._module_drift_names),
        )

    def _runtime_drift_expression(self) -> str:

        return ' | '.join(self._module_drift_names) if self._module_drift_names else '0'

    def _allocate_names(self, tree: ast.AST) -> None:
        self._used_names = {
            node.id for node in ast.walk(tree) if isinstance(node, ast.Name)
        }
        self._used_names.update(
            node.arg for node in ast.walk(tree) if isinstance(node, ast.arg)
        )
        self._used_names.update(
            node.name for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        if self._module_seal_name is not None:
            self._used_names.add(self._module_seal_name)
        self._used_names.update(self._module_drift_names)
        self._names = {}

    def _allocate_shard_names(self) -> None:

        global_roles = (
            'decoder', 'word_mask', 'lcg', 'capabilities', 'codebook_a', 'codebook_b',
            'payloads', 'payload_epochs', 'turns', 'descriptor_epochs',
            'descriptor_banks', 'descriptor_bundle', 'locks', 'threading_module',
            'variant_offsets', 'variant_widths',
        )
        local_roles = (
            'arg_a', 'arg_b', 'arg_c', 'arg_d', 'arg_e',
            'context', 'capability', 'witness',
            'live_witness', 'gate', 'ticket', 'entry', 'turn', 'slot',
            'base_entry',
            'base', 'key', 'fields', 'cursor', 'word', 'copy_counter',
            'active_bank', 'epoch', 'source_index', 'next_turn',
            'next_slot', 'next_bank', 'next_epoch', 'destination_index',
            'encoded', 'split_state', 'split',
            'length', 'state', 'previous', 'cursors', 'route', 'seal',
            'header', 'lane_counter', 'lane', 'header_lane', 'output', 'index', 'payload_epoch',
            'payload_next_epoch', 'payload_plain',
            'recovered', 'selected', 'share_counter', 'code_index_a',
            'code_index_b', 'stored', 'pad', 'share',
            'binding', 'next_binding',
            'variant', 'variant_entry',
        )
        self._names = {role: self._fresh() for role in global_roles + local_roles}
        self._names['lanes'] = [self._fresh() for _ in range(self.profile.lanes)]
        self._names['payload_epoch_lanes'] = [
            self._fresh() for _ in range(self.profile.lanes)
        ]
        self._names['descriptors'] = [
            self._fresh() for _ in range(self.profile.descriptor_copies)
        ]

    def _register(self, value: str, source_node: ast.AST) -> ast.Call:
        call = ast.Call(

            func=_name('__pyobfuscator_pending_vault_call'),
            args=[_constant(0), _constant(0), _constant(0)],
            keywords=[],
        )
        mark_generated(
            call,
            'string_vault:pending_call',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
            ),
        )
        call._pyobf_string_vault_call = True
        ast.copy_location(call, source_node)
        payload = value.encode('utf-8')
        binding_spec = getattr(source_node, '_pyobf_capability_binding', None)
        if binding_spec is not None:

            binding_spec = dict(binding_spec)
        self._entries.append(_StringEntry(
            payload=payload, call=call, binding_spec=binding_spec,
        ))
        return call

    def visit_Constant(self, node: ast.Constant):
        if should_skip(node, 'string_vault', self.stats):
            return node
        if not isinstance(node.value, str):
            return node
        return self._register(node.value, node)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        if should_skip(node, 'string_vault', self.stats):
            return node
        if getattr(node, '_pyobf_structural_native_facade', False):
            return node
        return self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_JoinedStr(self, node: ast.JoinedStr):
        if should_skip(node, 'string_vault', self.stats):
            return node
        values = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                if value.value:
                    values.append(ast.FormattedValue(
                        value=self._register(value.value, value),
                        conversion=-1,
                        format_spec=None,
                    ))
                continue
            if isinstance(value, ast.FormattedValue):
                value.value = self.visit(value.value)
                if value.format_spec is not None:
                    value.format_spec = self.visit_JoinedStr(value.format_spec)
                values.append(value)
                continue
            values.append(self.visit(value))
        node.values = values
        return node

    def visit_MatchValue(self, node):
        return node

    def visit_Module(self, node: ast.Module):
        self._entries = []
        self._allocate_names(node)
        node.body = [self.visit(statement) for statement in node.body]
        if not self._entries:
            return node

        prelude = self._build_vault()
        insert_at = 0
        while (
            insert_at < len(node.body)
            and isinstance(node.body[insert_at], ast.ImportFrom)
            and node.body[insert_at].module == '__future__'
        ):
            insert_at += 1
        node.body[insert_at:insert_at] = prelude
        self.stats['strings'] = len(self._entries)
        self.stats['bytes'] = sum(len(entry.payload) for entry in self._entries)
        if self._progress is not None:
            self._progress(
                'profile={}, strings={}, bytes={}, lanes={}, shares={}, '
                'descriptor-slots={}, descriptor-lanes={}, shards={}, '
                'shard-entries={}, dialects={}, drift-consumers={}, '
                'module-transactions={}, module-transaction-slots={}, '
                'module-transaction-rewrites={}, module-meshes={}, '
                'module-mesh-slots={}, module-mesh-routes={}, '
                'module-mesh-rewrites={}, module-mesh-entry-facades={}'.format(
                    self.profile.name,
                    self.stats['strings'],
                    self.stats['bytes'],
                    self.stats['lanes'],
                    self.stats['shares'],
                    self.stats['descriptor_slots'],
                    self.stats['descriptor_lanes'],
                    self.stats['shards'],
                    '/'.join(str(value) for value in self.stats['shard_entries']),
                    '/'.join(self.stats['dialects']),
                    self.stats['integrity_drift_consumers'],
                    self.stats['module_transactions'],
                    self.stats['module_transaction_slots'],
                    self.stats['module_transaction_rewrites'],
                    self.stats['module_meshes'],
                    self.stats['module_mesh_slots'],
                    self.stats['module_mesh_routes'],
                    self.stats['module_mesh_rewrites'],
                    self.stats['module_mesh_entry_facades'],
                )
            )
        return node

    def _odd(self, lower: int = 1 << 18, upper: int = 1 << 40) -> int:
        return self._rng.randrange(lower, upper) | 1

    @staticmethod
    def _lcg_sequence(seed: int, size: int, multiplier: int, offset: int) -> List[int]:

        mask = _WORD_MASK
        out = [0] * size
        value = seed
        index = 0
        while index < size:
            value = (value * multiplier + offset) & mask
            out[index] = value
            index += 1
        return out

    def _lcg_call(self, seed: int, size: int) -> ast.Call:
        return ast.Call(
            func=_name(self._names['lcg']),
            args=[_constant(seed), _constant(size)],
            keywords=[],
        )

    def _lcg_function(self, multiplier: int, offset: int) -> ast.FunctionDef:

        seed_name = self._fresh()
        size_name = self._fresh()
        out_name = self._fresh()
        index_name = self._fresh()
        value_name = self._fresh()
        source = '''
def {name}({seed}, {size}):
    {out} = [0] * {size}
    {value} = {seed}
    {index} = 0
    while {index} < {size}:
        {value} = ({value} * {multiplier} + {offset}) & {mask}
        {out}[{index}] = {value}
        {index} += 1
    return {out}
'''.format(
            name=self._names['lcg'],
            seed=seed_name,
            size=size_name,
            out=out_name,
            index=index_name,
            value=value_name,
            multiplier=multiplier,
            offset=offset,
            mask=self._names['word_mask'],
        )
        function = _tag_vault_tree(ast.parse(source).body[0])
        assert isinstance(function, ast.FunctionDef)
        mark_generated_tree(
            function,
            'string_vault:lcg',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
                'flatten',
            ),
        )
        return function

    def _header_state(
        self,
        witness: int,
        headers: List[int],
        codebook_a: List[int],
        codebook_b: List[int],
        codebook_mask: int,
        header_mul: int,
    ) -> int:
        state = witness & _WORD_MASK
        for lane, value in enumerate(headers):
            state = (
                state * header_mul
                ^ value
                ^ codebook_a[(state + lane) & codebook_mask]
                ^ codebook_b[((state >> 5) + lane) & codebook_mask]
            ) & _WORD_MASK
        return state

    @staticmethod
    def _state_step(
        state: int,
        recovered: int,
        index: int,
        codebook_a: List[int],
        codebook_b: List[int],
        codebook_mask: int,
        byte_mul: int,
        state_mul: int,
        state_add: int,
    ) -> int:
        code_index_a = (state ^ recovered ^ index) & codebook_mask
        code_index_b = ((state >> 13) + recovered + index) & codebook_mask
        return (
            (state ^ ((recovered + 1) * byte_mul) ^ codebook_a[code_index_a])
            * state_mul
            + codebook_b[code_index_b]
            + state_add
            + index
        ) & _WORD_MASK

    def _payload_lanes(
        self,
        payload: bytes,
        witness: int,
        raw_state: int,
        previous: int,
        route: int,
        seal: int,
        lanes: List[List[int]],
        codebook_a: List[int],
        codebook_b: List[int],
        codebook_mask: int,
        constants: dict,
        lane_order: Sequence[int],
    ) -> List[int]:
        starts = [len(lane) for lane in lanes]
        headers = [self._rng.randrange(0, 256) for _ in lanes]
        for order_index, lane_index in enumerate(lane_order):
            lanes[lane_index].append(headers[order_index])
        header_state = self._header_state(
            witness, headers, codebook_a, codebook_b, codebook_mask,
            constants['header_mul'],
        )
        state = raw_state ^ route ^ seal ^ witness ^ header_state
        if self._module_seal_secret is not None:
            state ^= self._module_seal_secret
        lane_mask = len(lanes) - 1
        previous_byte = previous
        for index, recovered in enumerate(payload):
            shares = [
                self._rng.randrange(0, 256)
                for _ in range(self.profile.shares - 1)
            ]
            tail = recovered
            for share in shares:
                tail ^= share
            shares.append(tail)
            selected = []
            for share_counter, share in enumerate(shares):
                code_index_a = (
                    state + index + share_counter
                ) & codebook_mask
                code_index_b = (
                    (state >> 7) + index * 3 + share_counter
                ) & codebook_mask
                lane = (
                    state
                    ^ (index * constants['route_mul'])
                    ^ codebook_a[code_index_a]
                    ^ codebook_b[
                        ((state >> 9) + index + share_counter * 3)
                        & codebook_mask
                    ]
                    ^ (share_counter * constants['lane_step'])
                ) & lane_mask
                while lane in selected:
                    lane = (lane + 1) & lane_mask
                selected.append(lane)
                pad = (
                    (state >> ((share_counter * 11 + index) % 53))
                    ^ codebook_a[code_index_a]
                    ^ codebook_b[code_index_b]
                    ^ previous_byte
                ) & _BYTE_MASK
                lanes[lane].append(share ^ pad)
            state = self._state_step(
                state, recovered, index, codebook_a, codebook_b,
                codebook_mask, constants['byte_mul'],
                constants['state_mul'], constants['state_add'],
            )
            previous_byte = recovered
        return [len(payload), raw_state, previous] + starts + [route, seal]

    @staticmethod
    def _descriptor_key(
        ticket: int,
        witness: int,
        context: int,
        binding: int,
        slot: int,
        epoch: int,
        bank: int,
        module_seal: Optional[int],
        codebook_a: List[int],
        codebook_b: List[int],
        codebook_mask: int,
        copy_mul: int,
        epoch_mul: int,
        bank_mul: int,
    ) -> int:
        key = (
            ticket
            ^ witness
            ^ context
            ^ binding
            ^ slot
            ^ codebook_a[(ticket ^ witness ^ slot) & codebook_mask]
            ^ codebook_b[
                ((ticket >> 9) + witness + slot) & codebook_mask
            ]
            ^ copy_mul
            ^ ((epoch + 1) * epoch_mul)
            ^ ((bank + 1) * bank_mul)
        )
        if module_seal is not None:
            key ^= module_seal
        return key & _WORD_MASK

    def _encode_descriptor(
        self,
        fields: List[int],
        ticket: int,
        witness: int,
        context: int,
        binding: int,
        slot: int,
        epoch: int,
        bank: int,
        codebook_a: List[int],
        codebook_b: List[int],
        codebook_mask: int,
        constants: dict,
        table_source: Optional[tuple] = None,
    ) -> List[List[int]]:
        encoded = []
        key = self._descriptor_key(
            ticket, witness, context, binding, slot, epoch, bank,
            self._module_seal_secret,
            codebook_a, codebook_b, codebook_mask,
            constants['copy_mul'], constants['epoch_mul'],
            constants['bank_mul'],
        )
        for cursor, field in enumerate(fields):
            encoded.append(field ^ key)
            key = (
                key * constants['descriptor_mul']
                + codebook_a[(key + cursor) & codebook_mask]
                + codebook_b[((key >> 11) + cursor) & codebook_mask]
                + constants['descriptor_add']
            ) & _WORD_MASK

        if self.profile.descriptor_copies == 1:
            return [encoded]
        if table_source is not None:
            source_tables, source_base = table_source
            width = len(encoded)
            copies = [
                [
                    source_tables[copy][source_base + cursor]
                    for cursor in range(width)
                ]
                for copy in range(self.profile.descriptor_copies - 1)
            ]
        else:
            copies = [
                [self._rng.randrange(0, _WORD_MASK + 1) for _ in encoded]
                for _ in range(self.profile.descriptor_copies - 1)
            ]
        final = []
        for cursor, value in enumerate(encoded):
            recovered = value
            for copy_words in copies:
                recovered ^= copy_words[cursor]
            final.append(recovered)
        copies.append(final)
        return copies

    def _partition_entries(self) -> List[List[_StringEntry]]:

        entry_count = len(self._entries)
        if entry_count <= 1:
            return [list(self._entries)]
        if self.profile.name == 'adaptive':

            shard_count = 2
            if entry_count > 48:
                shard_count = 3
            if entry_count > 96:
                shard_count = 4
        else:

            lower = min(4, entry_count)
            upper = min(8, entry_count)
            shard_count = self._rng.randrange(lower, upper + 1)
        shard_count = min(entry_count, shard_count)
        shuffled = list(self._entries)
        self._rng.shuffle(shuffled)
        groups: List[List[_StringEntry]] = [[] for _ in range(shard_count)]
        for index, entry in enumerate(shuffled):
            groups[index % shard_count].append(entry)
        return groups

    def _shard_dialect(self, index: int) -> dict:

        lane_order = list(range(self.profile.lanes))
        self._rng.shuffle(lane_order)
        field_order = list(range(5 + self.profile.lanes))

        if index:
            self._rng.shuffle(field_order)

        argument_roles = ['arg_a', 'arg_b']
        if index:
            self._rng.shuffle(argument_roles)
        argument_roles.extend(('arg_c', 'arg_d', 'arg_e'))
        return {
            'name': 'record-{}-{}-{}'.format(
                'lane-rotated' if lane_order != list(range(self.profile.lanes)) else 'lane-linear',
                'field-permuted' if field_order != list(range(len(field_order))) else 'field-linear',
                'args-' + ''.join(role[-1] for role in argument_roles),
            ),
            'lane_order': tuple(lane_order),
            'field_order': tuple(field_order),
            'argument_roles': tuple(argument_roles),
        }

    def _build_vault(self) -> List[ast.stmt]:

        original_entries = self._entries
        prelude: List[ast.stmt] = []
        descriptor_slots = 0
        shard_entries: List[int] = []
        dialects: List[str] = []
        drift_consumers = 0
        try:
            for shard_index, entries in enumerate(self._partition_entries()):
                self._entries = entries
                self._allocate_shard_names()
                dialect = self._shard_dialect(shard_index)
                prelude.extend(self._build_single_vault(dialect))
                descriptor_slots += self.stats['descriptor_slots']
                drift_consumers += self.stats['integrity_drift_consumers']
                shard_entries.append(len(entries))
                dialects.append(dialect['name'])
        finally:
            self._entries = original_entries
        self.stats['descriptor_slots'] = descriptor_slots
        self.stats['integrity_drift_consumers'] = drift_consumers
        self.stats['shards'] = len(shard_entries)
        self.stats['shard_entries'] = tuple(shard_entries)
        self.stats['dialects'] = tuple(dialects)
        return prelude

    def _module_transaction_spec(
        self,
        variant_index: int = 0,
        variant_width: int = 1,
    ) -> dict:

        if variant_width <= 0 or variant_width & (variant_width - 1):
            raise ValueError('module transaction variant width must be a power of two')
        if not 0 <= variant_index < variant_width:
            raise ValueError('module transaction variant index is outside its width')
        ring_width = 2 if self.profile.name == 'adaptive' else 4
        ring_mask = ring_width - 1
        variant_mask = variant_width - 1
        codebook_a = [
            self._rng.randrange(1 << 20, _WORD_MASK) | 1
            for _ in range(ring_width)
        ]
        codebook_b = [
            self._rng.randrange(1 << 20, _WORD_MASK) | 1
            for _ in range(ring_width)
        ]
        epochs = [
            self._rng.randrange(1 << 20, 1 << 50) | 1
            for _ in range(ring_width)
        ]
        ticket = self._rng.randrange(1 << 30, _WORD_MASK)
        twist = self._rng.randrange(1 << 27, 1 << 51)
        slot_multiplier = self._odd(1 << 20, 1 << 42)
        binding_seed = (
            self._rng.randrange(1 << 30, _WORD_MASK) & ~variant_mask
        ) | variant_index

        def guard(epoch: int, turn: int) -> int:
            return (
                epoch
                ^ ticket
                ^ codebook_a[turn]
                ^ codebook_b[(turn + 1) & ring_mask]
                ^ twist
                ^ ((turn + 1) * slot_multiplier)
            ) & _WORD_MASK

        records = [
            binding_seed ^ guard(epoch, turn)
            for turn, epoch in enumerate(epochs)
        ]
        return {
            'name': self._fresh(),
            'records': self._fresh(),
            'epochs': self._fresh(),
            'turns': self._fresh(),
            'codebook_a': self._fresh(),
            'codebook_b': self._fresh(),
            'lock': self._fresh(),
            'ring_width': ring_width,
            'ring_mask': ring_mask,
            'variant_index': variant_index,
            'variant_width': variant_width,
            'variant_mask': variant_mask,
            'ticket': ticket,
            'twist': twist,
            'slot_multiplier': slot_multiplier,
            'binding_seed': binding_seed,
            'multiplier': self._odd(1 << 20, 1 << 42),
            'epoch_multiplier': self._odd(1 << 20, 1 << 42),
            'codebook_multiplier_a': self._odd(1 << 20, 1 << 42),
            'codebook_multiplier_b': self._odd(1 << 20, 1 << 42),

            'packet_multiplier': self._odd(1 << 20, 1 << 42),
            'packet_add': self._rng.randrange(1 << 25, 1 << 48),
            'codebook_a_values': codebook_a,
            'codebook_b_values': codebook_b,
            'epoch_values': epochs,
            'record_values': records,
            'initial': binding_seed,
        }

    def _module_transaction_state(self, spec: dict) -> List[ast.stmt]:
        result = [
            ast.Assign(
                targets=[_name(spec['records'], ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in spec['record_values']],
                    ctx=ast.Load(),
                ),
            ),
            ast.Assign(
                targets=[_name(spec['epochs'], ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in spec['epoch_values']],
                    ctx=ast.Load(),
                ),
            ),
            ast.Assign(
                targets=[_name(spec['turns'], ast.Store)],
                value=ast.List(elts=[_constant(0)], ctx=ast.Load()),
            ),
            ast.Assign(
                targets=[_name(spec['codebook_a'], ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in spec['codebook_a_values']],
                    ctx=ast.Load(),
                ),
            ),
            ast.Assign(
                targets=[_name(spec['codebook_b'], ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in spec['codebook_b_values']],
                    ctx=ast.Load(),
                ),
            ),
            ast.Assign(
                targets=[_name(spec['lock'], ast.Store)],
                value=ast.Call(
                    func=ast.Attribute(
                        value=_name(self._names['threading_module']),
                        attr='RLock',
                        ctx=ast.Load(),
                    ),
                    args=[],
                    keywords=[],
                ),
            ),
        ]
        for statement in result:
            mark_generated_tree(
                statement,
                'string_vault:transaction_state',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'string_vault',
                    'constant_pool',
                    'flatten',
                ),
            )
        return result

    def _module_mesh_spec(self) -> dict:

        width = 2 if self.profile.name == 'adaptive' else 4
        mask = width - 1
        codebook_a = [
            self._rng.randrange(1 << 20, _WORD_MASK) | 1
            for _ in range(width)
        ]
        codebook_b = [
            self._rng.randrange(1 << 20, _WORD_MASK) | 1
            for _ in range(width)
        ]
        epochs = [
            self._rng.randrange(1 << 20, 1 << 50) | 1
            for _ in range(width)
        ]
        ticket = self._rng.randrange(1 << 30, _WORD_MASK)
        twist = self._rng.randrange(1 << 27, 1 << 51)
        slot_multiplier = self._odd(1 << 20, 1 << 42)
        phase_seed = self._rng.randrange(1 << 30, _WORD_MASK)

        def guard(epoch: int, turn: int) -> int:
            return (
                epoch
                ^ ticket
                ^ codebook_a[turn]
                ^ codebook_b[(turn + 1) & mask]
                ^ twist
                ^ ((turn + 1) * slot_multiplier)
            ) & _WORD_MASK

        return {
            'records': self._fresh(),
            'epochs': self._fresh(),
            'turns': self._fresh(),
            'codebook_a': self._fresh(),
            'codebook_b': self._fresh(),
            'lock': self._fresh(),
            'width': width,
            'mask': mask,
            'ticket': ticket,
            'twist': twist,
            'slot_multiplier': slot_multiplier,
            'multiplier': self._odd(1 << 20, 1 << 42),
            'epoch_multiplier': self._odd(1 << 20, 1 << 42),
            'codebook_multiplier_a': self._odd(1 << 20, 1 << 42),
            'codebook_multiplier_b': self._odd(1 << 20, 1 << 42),

            'packet_multiplier': self._odd(1 << 20, 1 << 42),
            'packet_add': self._rng.randrange(1 << 25, 1 << 48),

            'packet_mismatch_multiplier': self._rng.randrange(
                1 << 19, 1 << 41,
            ) << 1,
            'codebook_a_values': codebook_a,
            'codebook_b_values': codebook_b,
            'epoch_values': epochs,
            'record_values': [
                phase_seed ^ guard(epoch, turn)
                for turn, epoch in enumerate(epochs)
            ],
            'initial': phase_seed,
        }

    def _module_mesh_state(self, spec: dict) -> List[ast.stmt]:
        result = [
            ast.Assign(
                targets=[_name(spec['records'], ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in spec['record_values']],
                    ctx=ast.Load(),
                ),
            ),
            ast.Assign(
                targets=[_name(spec['epochs'], ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in spec['epoch_values']],
                    ctx=ast.Load(),
                ),
            ),
            ast.Assign(
                targets=[_name(spec['turns'], ast.Store)],
                value=ast.List(elts=[_constant(0)], ctx=ast.Load()),
            ),
            ast.Assign(
                targets=[_name(spec['codebook_a'], ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in spec['codebook_a_values']],
                    ctx=ast.Load(),
                ),
            ),
            ast.Assign(
                targets=[_name(spec['codebook_b'], ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in spec['codebook_b_values']],
                    ctx=ast.Load(),
                ),
            ),
            ast.Assign(
                targets=[_name(spec['lock'], ast.Store)],
                value=ast.Call(
                    func=ast.Attribute(
                        value=_name(self._names['threading_module']),
                        attr='RLock',
                        ctx=ast.Load(),
                    ),
                    args=[],
                    keywords=[],
                ),
            ),
        ]
        for statement in result:
            mark_generated_tree(
                statement,
                'string_vault:mesh_state',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'string_vault',
                    'constant_pool',
                    'flatten',
                ),
            )
        return result

    def _module_transaction_wrapper(
        self,
        spec: dict,
        dialect: dict,
        vault_binding: dict,
    ) -> ast.FunctionDef:

        wrapper_roles = tuple(
            role for role in dialect['argument_roles']
            if role in {'arg_a', 'arg_b', 'arg_c'}
        )
        if set(wrapper_roles) != {'arg_a', 'arg_b', 'arg_c'}:
            raise RuntimeError('vault dialect has no complete public triplet')
        parameters = {role: self._fresh() for role in wrapper_roles}
        parameter_source = ', '.join(parameters[role] for role in wrapper_roles)
        local_roles = (
            'turn', 'epoch', 'drift', 'guard', 'binding', 'next_turn',
            'next_binding', 'next_epoch', 'a_index', 'b_index', 'next_guard',
            'base_context', 'derived_witness', 'old_gate', 'new_gate',
            'runtime_context', 'value',
        )
        generated_locals = {
            role: self._fresh() for role in local_roles
        }
        decoder_arguments = {
            'arg_a': parameters['arg_a'],
            'arg_b': generated_locals['runtime_context'],
            'arg_c': generated_locals['derived_witness'],
            'arg_d': generated_locals['binding'],
            'arg_e': generated_locals['next_binding'],
        }
        ordered_decoder_arguments = ', '.join(
            decoder_arguments[role] for role in dialect['argument_roles']
        )
        names: Dict[str, object] = {
            **spec,
            **generated_locals,
            **parameters,
            'word_mask': self._names['word_mask'],
            'decoder': self._names['decoder'],
            'vault_codebook_a': vault_binding['codebook_a'],
            'vault_codebook_b': vault_binding['codebook_b'],
            'vault_codebook_mask': vault_binding['codebook_mask'],
            'bind_mul': vault_binding['bind_mul'],
            'bind_add': vault_binding['bind_add'],
            'dispatch_mul': vault_binding['dispatch_mul'],
            'drift_source': self._runtime_drift_expression(),
            'variant_suffix': (
                '' if spec['variant_index'] == 0
                else ' | {}'.format(spec['variant_index'])
            ),
            'parameter_source': parameter_source,
            'ordered_decoder_arguments': ordered_decoder_arguments,
        }
        source = '''
def {name}({parameter_source}):
    with {lock}:
        {turn} = {turns}[0]
        {epoch} = {epochs}[{turn}]
        {drift} = ({drift_source}) & {word_mask}
        {guard} = ({epoch} ^ {ticket} ^ {codebook_a}[{turn}] ^ {codebook_b}[({turn} + 1) & {ring_mask}] ^ {twist} ^ (({turn} + 1) * {slot_multiplier}) ^ {drift}) & {word_mask}
        {binding} = {records}[{turn}] ^ {guard}
        {next_turn} = ({turn} + 1) & {ring_mask}
        {next_binding} = ((({binding} * {multiplier}) + {epoch} + {ticket} + {codebook_a}[({binding} ^ {epoch} ^ {drift}) & {ring_mask}] + {codebook_b}[(({binding} >> 7) + {turn} + {drift}) & {ring_mask}] + {twist}) & ({word_mask} ^ {variant_mask}){variant_suffix}) & {word_mask}
        {next_epoch} = ({epochs}[{next_turn}] + (({binding} ^ {next_binding} ^ {ticket} ^ {drift}) * {epoch_multiplier}) + {codebook_a}[({next_turn} + {turn}) & {ring_mask}] + {codebook_b}[({next_turn} + ({binding} >> 11)) & {ring_mask}]) & {word_mask}
        {old_gate} = ({vault_codebook_a}[({arg_a} ^ {arg_c}) & {vault_codebook_mask}] * {bind_mul} + {vault_codebook_b}[(({arg_a} >> 7) + ({arg_c} >> 11)) & {vault_codebook_mask}] + ({arg_c} + 1) * {dispatch_mul} + {bind_add}) & {word_mask}
        {base_context} = {arg_b} ^ {old_gate}
        {derived_witness} = ({arg_c} ^ {binding} ^ {codebook_a}[({binding} ^ {epoch} ^ {turn}) & {ring_mask}] ^ {codebook_b}[(({binding} >> 11) + {next_turn}) & {ring_mask}] ^ {drift} ^ {twist}) & {word_mask}
        {new_gate} = ({vault_codebook_a}[({arg_a} ^ {derived_witness}) & {vault_codebook_mask}] * {bind_mul} + {vault_codebook_b}[(({arg_a} >> 7) + ({derived_witness} >> 11)) & {vault_codebook_mask}] + ({derived_witness} + 1) * {dispatch_mul} + {bind_add}) & {word_mask}
        {runtime_context} = {base_context} ^ {new_gate}
        {value} = {decoder}({ordered_decoder_arguments})
        {a_index} = ({turn} ^ {binding} ^ {drift}) & {ring_mask}
        {b_index} = ({next_turn} ^ ({binding} >> 7) ^ {drift}) & {ring_mask}
        {codebook_a}[{a_index}] = ({codebook_a}[{a_index}] * {codebook_multiplier_a} + {next_binding} + {epoch} + {ticket} + {codebook_b}[{b_index}]) & {word_mask}
        {codebook_b}[{b_index}] = ({codebook_b}[{b_index}] * {codebook_multiplier_b} + {next_binding} + {next_epoch} + {ticket} + {codebook_a}[{a_index}]) & {word_mask}
        {next_guard} = ({next_epoch} ^ {ticket} ^ {codebook_a}[{next_turn}] ^ {codebook_b}[({next_turn} + 1) & {ring_mask}] ^ {twist} ^ (({next_turn} + 1) * {slot_multiplier}) ^ {drift}) & {word_mask}
        {records}[{next_turn}] = {next_binding} ^ {next_guard}
        {epochs}[{next_turn}] = {next_epoch}
        {turns}[0] = {next_turn}
        # Do not hand the decoded ``str`` directly to the shard-level mesh.
        # Reusing the retained decoder value keeps the transaction def-use
        # chain intact, then moves the mesh boundary to UTF-8 packet data.
        {value} = {value}.encode()
        return {value}
'''.format(**names)
        function = _tag_vault_tree(ast.parse(source).body[0])
        assert isinstance(function, ast.FunctionDef)
        mark_generated_tree(
            function,
            'string_vault:transaction_wrapper',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
                'flatten',
            ),
        )
        function._pyobf_atomic_vault_transaction = True
        return function

    def _module_mesh_router(
        self,
        mesh: dict,
        wrappers: Sequence[ast.FunctionDef],
        dialect: dict,
        constants: dict,
        codebook_mask: int,
        entry_count: int,
        entry_offsets: Sequence[int],
        entry_receipts: Sequence[int],
        entry_routes: Sequence[int],
    ) -> tuple:

        if not wrappers:
            raise ValueError('a mesh router requires at least one wrapper')
        if len(wrappers) % mesh['width']:
            raise ValueError('mesh router facade count does not match its width')
        if (
            entry_count <= 0
            or len(entry_offsets) != entry_count
            or len(entry_receipts) != entry_count
            or len(entry_routes) != entry_count
        ):
            raise ValueError('mesh router entry material does not match the vault')
        wrapper_roles = tuple(
            role for role in dialect['argument_roles']
            if role in {'arg_a', 'arg_b', 'arg_c'}
        )
        if set(wrapper_roles) != {'arg_a', 'arg_b', 'arg_c'}:
            raise RuntimeError('vault dialect has no complete mesh public triplet')
        parameters = {role: self._fresh() for role in ('arg_a', 'arg_b', 'arg_c')}
        proof = self._fresh()
        parameter_source = ', '.join(
            [parameters['arg_a'], parameters['arg_b'], parameters['arg_c'], proof]
        )
        route_table = self._fresh()
        offset_table = self._fresh()
        receipt_table = self._fresh()
        entry_route_table = self._fresh()
        generated = {
            role: self._fresh()
            for role in (
                'mesh_turn', 'mesh_epoch', 'mesh_drift', 'mesh_guard',
                'mesh_phase', 'mesh_gate', 'mesh_context', 'mesh_capability',
                'mesh_witness', 'mesh_ticket', 'mesh_entry',
                'mesh_receipt', 'mesh_entry_route', 'mesh_expected_proof',
                'mesh_phase_route', 'mesh_route', 'mesh_value', 'mesh_next_turn',
                'mesh_next_phase', 'mesh_next_epoch', 'mesh_a_index',
                'mesh_b_index', 'mesh_next_guard', 'mesh_packet',
                'mesh_packet_proof', 'mesh_packet_seed', 'mesh_packet_cursor',
            )
        }
        names: Dict[str, object] = {
            **mesh,
            **generated,
            **parameters,
            'proof': proof,
            'name': self._fresh(),
            'routes': route_table,
            'offsets': offset_table,
            'entry_receipts': receipt_table,
            'entry_routes': entry_route_table,
            'word_mask': self._names['word_mask'],
            'drift_source': self._runtime_drift_expression(),
            'parameter_source': parameter_source,
            'call_source': ', '.join(parameters[role] for role in wrapper_roles),
        }
        entry_expression = (
            '0' if entry_count == 1 else
            '({mesh_ticket} * {slot_mul} + {mesh_witness} + '
            '{vault_codebook_a}[({mesh_witness} >> 16) & {vault_codebook_mask}] + '
            '(({mesh_context} >> 17) ^ {vault_codebook_b}[({mesh_context} >> 17) & {vault_codebook_mask}])) % {entry_count}'
        ).format(
            mesh_ticket=generated['mesh_ticket'],
            mesh_witness=generated['mesh_witness'],
            vault_codebook_a=self._names['codebook_a'],
            vault_codebook_b=self._names['codebook_b'],
            mesh_context=generated['mesh_context'],
            vault_codebook_mask=codebook_mask,
            slot_mul=constants['slot_mul'],
            entry_count=entry_count,
        )
        names.update({
            'vault_codebook_a': self._names['codebook_a'],
            'vault_codebook_b': self._names['codebook_b'],
            'vault_codebook_mask': codebook_mask,
            'context_add': constants['context_add'],
            'context_inverse': constants['context_inverse'],
            'nonce': constants['nonce'],
            'slot_mul': constants['slot_mul'],
            'bind_mul': constants['bind_mul'],
            'bind_add': constants['bind_add'],
            'dispatch_mul': constants['dispatch_mul'],
            'entry_expression': entry_expression,
        })
        source = '''
def {name}({parameter_source}):
    with {lock}:
        {mesh_turn} = {turns}[0]
        {mesh_epoch} = {epochs}[{mesh_turn}]
        {mesh_drift} = ({drift_source}) & {word_mask}
        {mesh_guard} = ({mesh_epoch} ^ {ticket} ^ {codebook_a}[{mesh_turn}] ^ {codebook_b}[({mesh_turn} + 1) & {mask}] ^ {twist} ^ (({mesh_turn} + 1) * {slot_multiplier}) ^ {mesh_drift}) & {word_mask}
        {mesh_phase} = {records}[{mesh_turn}] ^ {mesh_guard}
        {mesh_gate} = ({vault_codebook_a}[({arg_a} ^ {arg_c}) & {vault_codebook_mask}] * {bind_mul} + {vault_codebook_b}[(({arg_a} >> 7) + ({arg_c} >> 11)) & {vault_codebook_mask}] + ({arg_c} + 1) * {dispatch_mul} + {bind_add}) & {word_mask}
        {mesh_context} = {arg_b} ^ {mesh_gate}
        {mesh_capability} = ((({mesh_context} - {context_add}) * {context_inverse}) & {word_mask}) ^ {arg_a}
        {mesh_witness} = {mesh_capability} ^ {nonce}
        {mesh_ticket} = {arg_a} ^ {vault_codebook_a}[{mesh_witness} & {vault_codebook_mask}] ^ {vault_codebook_b}[({mesh_witness} >> 8) & {vault_codebook_mask}]
        {mesh_entry} = {entry_expression}
        {mesh_receipt} = {entry_receipts}[{mesh_entry}]
        {mesh_entry_route} = {entry_routes}[{mesh_entry}]
        {mesh_expected_proof} = ((({mesh_receipt} * {slot_multiplier}) ^ {mesh_entry_route} ^ {arg_a} ^ ({arg_b} << 1) ^ ({arg_c} >> 1) ^ {mesh_phase} ^ {mesh_epoch} ^ {codebook_a}[({mesh_phase} ^ {arg_a} ^ {mesh_drift}) & {mask}] ^ {codebook_b}[(({mesh_phase} >> 9) + {arg_c} + {mesh_drift}) & {mask}] ^ {mesh_drift} ^ {twist}) * {packet_multiplier} + {packet_add}) & {word_mask}
        {mesh_phase_route} = ({mesh_phase} ^ {arg_a} ^ ({arg_c} << 1) ^ {proof} ^ ({mesh_expected_proof} >> 3) ^ {codebook_a}[({mesh_phase} ^ {arg_b}) & {mask}] ^ {codebook_b}[(({mesh_phase} >> 9) + {mesh_turn}) & {mask}] ^ {mesh_drift}) & {mask}
        {mesh_route} = {offsets}[{mesh_entry}] + {mesh_phase_route}
        {mesh_value} = {routes}[{mesh_route}]({call_source})
        {mesh_next_turn} = ({mesh_turn} + 1) & {mask}
        {mesh_next_phase} = (({mesh_phase} * {multiplier}) + {mesh_epoch} + {ticket} + {proof} + {mesh_expected_proof} + ({mesh_route} + 1) * {twist} + len({mesh_value}) + {codebook_a}[({mesh_phase} ^ {mesh_route} ^ {mesh_drift}) & {mask}] + {codebook_b}[(({mesh_phase} >> 7) + {mesh_turn} + {mesh_drift}) & {mask}]) & {word_mask}
        {mesh_next_epoch} = ({epochs}[{mesh_next_turn}] + (({mesh_phase} ^ {mesh_next_phase} ^ {ticket} ^ {proof} ^ {mesh_expected_proof} ^ {mesh_drift}) * {epoch_multiplier}) + {codebook_a}[({mesh_next_turn} + {mesh_turn}) & {mask}] + {codebook_b}[({mesh_next_turn} + ({mesh_phase} >> 11)) & {mask}] + {mesh_route}) & {word_mask}
        {mesh_a_index} = ({mesh_turn} ^ {mesh_phase} ^ {mesh_drift}) & {mask}
        {mesh_b_index} = ({mesh_next_turn} ^ ({mesh_phase} >> 7) ^ {mesh_drift} ^ {mesh_route}) & {mask}
        {codebook_a}[{mesh_a_index}] = ({codebook_a}[{mesh_a_index}] * {codebook_multiplier_a} + {mesh_next_phase} + {mesh_epoch} + {ticket} + {proof} + {mesh_expected_proof} + {codebook_b}[{mesh_b_index}] + {mesh_route}) & {word_mask}
        {codebook_b}[{mesh_b_index}] = ({codebook_b}[{mesh_b_index}] * {codebook_multiplier_b} + {mesh_next_phase} + {mesh_next_epoch} + {ticket} + {proof} + {mesh_expected_proof} + {codebook_a}[{mesh_a_index}] + len({mesh_value})) & {word_mask}
        {mesh_next_guard} = ({mesh_next_epoch} ^ {ticket} ^ {codebook_a}[{mesh_next_turn}] ^ {codebook_b}[({mesh_next_turn} + 1) & {mask}] ^ {twist} ^ (({mesh_next_turn} + 1) * {slot_multiplier}) ^ {mesh_drift}) & {word_mask}
        {records}[{mesh_next_turn}] = {mesh_next_phase} ^ {mesh_next_guard}
        {epochs}[{mesh_next_turn}] = {mesh_next_epoch}
        {turns}[0] = {mesh_next_turn}
        {mesh_packet} = [word for word in {mesh_value}]
        {mesh_packet_proof} = ({mesh_expected_proof} ^ (({proof} ^ {mesh_expected_proof}) * {packet_mismatch_multiplier})) & {word_mask}
        {mesh_packet_seed} = ({mesh_packet_proof} ^ {mesh_phase} ^ {mesh_epoch} ^ {arg_a} ^ ({arg_b} >> 1) ^ ({arg_c} << 1) ^ {mesh_drift}) & {word_mask}
        {mesh_packet_cursor} = 0
        while {mesh_packet_cursor} < len({mesh_packet}):
            {mesh_packet_seed} = ({mesh_packet_seed} * {packet_multiplier} + {packet_add} + {mesh_packet_cursor}) & {word_mask}
            {mesh_packet}[{mesh_packet_cursor}] ^= {mesh_packet_seed} & 255
            {mesh_packet_cursor} += 1
        return {mesh_packet}
'''.format(**names)
        function = _tag_vault_tree(ast.parse(source).body[0])
        assert isinstance(function, ast.FunctionDef)
        mark_generated_tree(
            function,
            'string_vault:mesh_router',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
                'flatten',
            ),
        )
        function._pyobf_atomic_vault_transaction = True
        route_assignment = ast.Assign(
            targets=[_name(route_table, ast.Store)],
            value=ast.Tuple(
                elts=[_name(wrapper.name) for wrapper in wrappers],
                ctx=ast.Load(),
            ),
        )
        offset_assignment = ast.Assign(
            targets=[_name(offset_table, ast.Store)],
            value=ast.List(
                elts=[_constant(offset) for offset in entry_offsets],
                ctx=ast.Load(),
            ),
        )
        receipt_assignment = ast.Assign(
            targets=[_name(receipt_table, ast.Store)],
            value=ast.List(
                elts=[_constant(value) for value in entry_receipts],
                ctx=ast.Load(),
            ),
        )
        entry_route_assignment = ast.Assign(
            targets=[_name(entry_route_table, ast.Store)],
            value=ast.List(
                elts=[_constant(value) for value in entry_routes],
                ctx=ast.Load(),
            ),
        )
        route_assignments = (
            route_assignment, offset_assignment, receipt_assignment,
            entry_route_assignment,
        )
        for statement in route_assignments:
            mark_generated_tree(
                statement,
                'string_vault:mesh_router',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'string_vault',
                    'constant_pool',
                    'flatten',
                ),
            )
        return function, route_assignments

    def _module_mesh_entry_facade(
        self,
        mesh: dict,
        core_name: str,
        entry: _StringEntry,
    ) -> ast.FunctionDef:

        roles = tuple(entry.module_mesh_argument_roles)
        if not roles or not {'ticket', 'context', 'witness'}.issubset(roles):
            raise RuntimeError('mesh entry facade lacks a public triplet')
        if len(roles) not in {3, 4, 5} or len(set(roles)) != len(roles):
            raise RuntimeError('mesh entry facade has an invalid ABI dialect')
        if entry.module_mesh_receipt is None:
            raise RuntimeError('mesh entry facade lacks a receipt')

        parameters = {role: self._fresh() for role in roles}
        generated = {
            role: self._fresh()
            for role in (
                'turn', 'epoch', 'drift', 'guard', 'phase', 'proof',
                'receipt', 'route', 'packet', 'packet_seed', 'packet_cursor',
            )
        }
        receipt_source = (
            parameters['receipt'] if 'receipt' in parameters
            else str(entry.module_mesh_receipt)
        )
        route_source = (
            parameters['route'] if 'route' in parameters
            else '((({} * {}) + {} + {}) & {})'.format(
                generated['receipt'],
                mesh['slot_multiplier'],
                parameters['ticket'],
                mesh['twist'],
                self._names['word_mask'],
            )
        )
        names: Dict[str, object] = {
            **mesh,
            **parameters,
            **generated,
            'name': self._fresh(),
            'core': core_name,

            'mesh_ticket': mesh['ticket'],
            'word_mask': self._names['word_mask'],
            'drift_source': self._runtime_drift_expression(),
            'parameter_source': ', '.join(parameters[role] for role in roles),
            'receipt_source': receipt_source,
            'route_source': route_source,
        }
        source = '''
def {name}({parameter_source}):
    with {lock}:
        {turn} = {turns}[0]
        {epoch} = {epochs}[{turn}]
        {drift} = ({drift_source}) & {word_mask}
        {guard} = ({epoch} ^ {mesh_ticket} ^ {codebook_a}[{turn}] ^ {codebook_b}[({turn} + 1) & {mask}] ^ {twist} ^ (({turn} + 1) * {slot_multiplier}) ^ {drift}) & {word_mask}
        {phase} = {records}[{turn}] ^ {guard}
        {receipt} = {receipt_source}
        {route} = {route_source}
        {proof} = ((({receipt} * {slot_multiplier}) ^ {route} ^ {ticket} ^ ({context} << 1) ^ ({witness} >> 1) ^ {phase} ^ {epoch} ^ {codebook_a}[({phase} ^ {ticket} ^ {drift}) & {mask}] ^ {codebook_b}[(({phase} >> 9) + {witness} + {drift}) & {mask}] ^ {drift} ^ {twist}) * {packet_multiplier} + {packet_add}) & {word_mask}
        {packet} = {core}({ticket}, {context}, {witness}, {proof})
        {packet_seed} = ({proof} ^ {phase} ^ {epoch} ^ {ticket} ^ ({context} >> 1) ^ ({witness} << 1) ^ {drift}) & {word_mask}
        {packet_cursor} = 0
        while {packet_cursor} < len({packet}):
            {packet_seed} = ({packet_seed} * {packet_multiplier} + {packet_add} + {packet_cursor}) & {word_mask}
            {packet}[{packet_cursor}] ^= {packet_seed} & 255
            {packet_cursor} += 1
        return bytes({packet}).decode()
'''.format(**names)
        function = _tag_vault_tree(ast.parse(source).body[0])
        assert isinstance(function, ast.FunctionDef)
        mark_generated_tree(
            function,
            'string_vault:mesh_facade',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
                'flatten',
            ),
        )
        function._pyobf_atomic_vault_transaction = True
        function._pyobf_module_vault_mesh_entry_roles = roles
        return function

    def _build_single_vault(self, dialect: dict) -> List[ast.stmt]:
        lane_count = self.profile.lanes
        if lane_count & (lane_count - 1):
            raise ValueError('string-vault lane count must be a power of two')
        codebook_words = self.profile.codebook_words
        if codebook_words & (codebook_words - 1):
            raise ValueError('string-vault codebook size must be a power of two')

        constants = {
            'nonce': self._rng.randrange(1 << 30, _WORD_MASK),
            'context_mul': self._odd(),
            'context_add': self._rng.randrange(1 << 25, 1 << 48),
            'slot_mul': self._odd(),
            'header_mul': self._odd(),
            'route_mul': self._odd(17, 1 << 20),
            'lane_step': self._rng.randrange(3, 1 << 18) | 1,
            'byte_mul': self._odd(1 << 10, 1 << 30),
            'state_mul': self._odd(),
            'state_add': self._rng.randrange(1 << 25, 1 << 48),
            'copy_mul': self._odd(),
            'epoch_mul': self._odd(),
            'bank_mul': self._odd(),
            'descriptor_mul': self._odd(),
            'descriptor_add': self._rng.randrange(1 << 25, 1 << 48),
            'split_mul': self._odd(),
            'epoch_step': self._odd(),
            'bind_mul': self._odd(),
            'bind_add': self._rng.randrange(1 << 25, 1 << 48),
            'dispatch_mul': self._odd(),
            'call_witness_mul': self._odd(),
            'call_witness_add': self._rng.randrange(1 << 25, 1 << 48),

            'payload_epoch_mul': self._odd(),
            'payload_epoch_add': self._rng.randrange(1 << 25, 1 << 48),
            'lcg_mul': self._odd(),
            'lcg_add': self._rng.randrange(1 << 25, 1 << 48),
        }
        lcg_mul = constants['lcg_mul']
        lcg_add = constants['lcg_add']
        constants['context_inverse'] = pow(
            constants['context_mul'], -1, 1 << _WORD_BITS
        )

        codebook_a = [
            self._rng.randrange(1 << 20, _WORD_MASK) | 1
            for _ in range(codebook_words)
        ]
        codebook_b = [
            self._rng.randrange(1 << 20, _WORD_MASK) | 1
            for _ in range(codebook_words)
        ]
        codebook_mask = codebook_words - 1
        base_entry_count = len(self._entries)
        mesh_width = 2 if self.profile.name == 'adaptive' else 4
        ordinary_entries = [
            entry for entry in self._entries if entry.binding_spec is None
        ]
        module_mesh = self._module_mesh_spec() if ordinary_entries else None
        entry_variant_specs: List[Sequence[dict]] = []
        for entry in self._entries:
            if entry.binding_spec is not None:
                entry_variant_specs.append(())
                continue
            specs = tuple(
                self._module_transaction_spec(index, mesh_width)
                for index in range(mesh_width)
            )
            entry.module_binding_spec = specs[0]
            entry.module_binding_specs = specs
            entry.module_mesh_spec = module_mesh
            entry_variant_specs.append(specs)
        variant_widths = [
            len(specs) if specs else 1 for specs in entry_variant_specs
        ]
        variant_offsets: List[int] = []
        expanded_entry_count = 0
        for width in variant_widths:
            variant_offsets.append(expanded_entry_count)
            expanded_entry_count += width

        alias_count = max(
            2,
            self.profile.descriptor_copies,
            int(math.ceil(
                self.profile.min_descriptor_slots / expanded_entry_count,
            )),
        )
        descriptor_slots = expanded_entry_count * alias_count
        descriptor_width = 5 + lane_count
        self.stats['descriptor_slots'] = descriptor_slots
        self.stats['integrity_drift_consumers'] = 0

        capabilities = [
            self._rng.randrange(1 << 30, _WORD_MASK)
            for _ in range(base_entry_count)
        ]
        capability_slots = list(range(base_entry_count))
        self._rng.shuffle(capability_slots)
        turns = [
            self._rng.randrange(alias_count)
            for _ in range(expanded_entry_count)
        ]
        payload_lanes: List[List[int]] = [[] for _ in range(lane_count)]
        descriptor_banks = [
            self._rng.randrange(2) for _ in range(descriptor_slots)
        ]
        descriptor_epoch_seed = None
        if self.derive_noise_tables and descriptor_slots:
            descriptor_epoch_seed = self._rng.randrange(1, _WORD_MASK)
            descriptor_epochs = self._lcg_sequence(
                descriptor_epoch_seed, descriptor_slots, lcg_mul, lcg_add,
            )
        else:
            descriptor_epochs = [
                self._rng.randrange(1 << 20, 1 << 40)
                for _ in range(descriptor_slots)
            ]
        table_size = descriptor_slots * 2 * descriptor_width
        table_seeds: List[int] = []
        if (
            self.derive_noise_tables
            and self.profile.descriptor_copies > 1
            and table_size
        ):
            table_seeds = [
                self._rng.randrange(0, _WORD_MASK + 1)
                for _ in range(self.profile.descriptor_copies - 1)
            ]
            descriptor_tables = [
                self._lcg_sequence(seed, table_size, lcg_mul, lcg_add)
                for seed in table_seeds
            ]
            descriptor_tables.append([0] * table_size)
        else:
            descriptor_tables = [
                [
                    self._rng.randrange(0, _WORD_MASK + 1)
                    for _ in range(table_size)
                ]
                for _ in range(self.profile.descriptor_copies)
            ]
        table_seeds = tuple(table_seeds)
        module_transactions: List[dict] = []
        module_wrappers: List[ast.FunctionDef] = []
        module_routes: List[ast.stmt] = []
        module_routers: List[ast.FunctionDef] = []
        module_entry_facades: List[ast.FunctionDef] = []

        module_mesh_entry_offsets = [0 for _ in range(base_entry_count)]

        module_mesh_receipts = [
            self._rng.randrange(1 << 24, _WORD_MASK)
            for _ in range(base_entry_count)
        ]
        module_mesh_routes = [
            self._rng.randrange(1 << 24, _WORD_MASK)
            for _ in range(base_entry_count)
        ]
        module_mesh_calls: List[_StringEntry] = []

        for entry_index, entry in enumerate(self._entries):
            binding_spec = entry.binding_spec
            module_binding_specs = entry_variant_specs[entry_index]
            capability_slot = capability_slots[entry_index]
            capability = capabilities[capability_slot]
            witness = capability ^ constants['nonce']
            code_value = codebook_a[(witness >> 16) & codebook_mask]

            ticket = 0
            encoded_ticket = 0
            context = 0
            witness_word_a = codebook_a[witness & codebook_mask]
            witness_word_b = codebook_b[(witness >> 8) & codebook_mask]
            slot_multiplier = constants['slot_mul']
            context_multiplier = constants['context_mul']
            context_offset = constants['context_add']
            for _ in range(max(4096, base_entry_count * 32)):
                candidate = self._rng.randrange(1 << 30, _WORD_MASK)
                candidate_encoded = candidate ^ witness_word_a ^ witness_word_b
                candidate_context = (
                    (capability ^ candidate_encoded) * context_multiplier
                    + context_offset
                ) & _WORD_MASK
                candidate_entry = (
                    candidate * slot_multiplier
                    + witness
                    + code_value
                    + (
                        (candidate_context >> 17)
                        ^ codebook_b[(candidate_context >> 17) & codebook_mask]
                    )
                ) % base_entry_count
                if candidate_entry == entry_index:
                    ticket = candidate
                    encoded_ticket = candidate_encoded
                    context = candidate_context
                    break
            else:
                raise RuntimeError(
                    'failed to allocate a context-bound vault ticket for entry {}'.format(
                        entry_index,
                    )
                )
            raw_state = self._rng.randrange(1 << 30, _WORD_MASK)
            previous = self._rng.randrange(0, 256)
            route = self._rng.randrange(1 << 30, _WORD_MASK)
            seal = self._rng.randrange(1 << 30, _WORD_MASK)
            fields = self._payload_lanes(
                entry.payload, witness, raw_state, previous, route, seal,
                payload_lanes, codebook_a, codebook_b, codebook_mask,
                constants, dialect['lane_order'],
            )
            stored_fields = [fields[field] for field in dialect['field_order']]
            descriptor_bindings = (
                (binding_spec,)
                if binding_spec is not None else module_binding_specs
            )
            for variant_index, descriptor_binding in enumerate(descriptor_bindings):
                variant_entry = variant_offsets[entry_index] + variant_index
                initial_binding = (
                    int(descriptor_binding['initial']) & _WORD_MASK
                )
                for alias in range(alias_count):
                    slot = variant_entry * alias_count + alias
                    bank = descriptor_banks[slot]
                    epoch = descriptor_epochs[slot]
                    base = (slot * 2 + bank) * descriptor_width
                    shares = self._encode_descriptor(
                        stored_fields, ticket, witness, context, initial_binding,
                        slot, epoch, bank,
                        codebook_a, codebook_b, codebook_mask, constants,
                        table_source=(
                            (descriptor_tables, base) if table_seeds else None
                        ),
                    )
                    for table, words in zip(descriptor_tables, shares):
                        table[base:base + descriptor_width] = words

            def capability_read() -> ast.Subscript:
                return ast.Subscript(
                    value=_name(self._names['capabilities']),
                    slice=_constant(capability_slot),
                    ctx=ast.Load(),
                )

            context_expression = ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=capability_read(),
                        op=ast.BitXor(),
                        right=_constant(encoded_ticket),
                    ),
                    op=ast.Mult(),
                    right=_constant(constants['context_mul']),
                ),
                op=ast.Add(),
                right=_constant(constants['context_add']),
            )
            context_expression = ast.BinOp(
                left=context_expression,
                op=ast.BitAnd(),
                right=_name(self._names['word_mask']),
            )
            static_witness = ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=ast.BinOp(
                            left=capability_read(),
                            op=ast.BitXor(),
                            right=ast.Subscript(
                                value=_name(self._names['codebook_a']),
                                slice=_constant(
                                    (encoded_ticket + capability_slot)
                                    & codebook_mask
                                ),
                                ctx=ast.Load(),
                            ),
                        ),
                        op=ast.Mult(),
                        right=_constant(constants['call_witness_mul']),
                    ),
                    op=ast.Add(),
                    right=ast.Subscript(
                        value=_name(self._names['codebook_b']),
                        slice=_constant(
                            ((capability >> 7) ^ encoded_ticket) & codebook_mask
                        ),
                        ctx=ast.Load(),
                    ),
                ),
                op=ast.Add(),
                right=_constant(constants['call_witness_add']),
            )
            static_witness = ast.BinOp(
                left=static_witness,
                op=ast.BitAnd(),
                right=_name(self._names['word_mask']),
            )
            static_witness_value = (
                (
                    capability
                    ^ codebook_a[
                        (encoded_ticket + capability_slot) & codebook_mask
                    ]
                ) * constants['call_witness_mul']
                + codebook_b[
                    ((capability >> 7) ^ encoded_ticket) & codebook_mask
                ]
                + constants['call_witness_add']
            ) & _WORD_MASK
            call_gate = ast.BinOp(
                left=ast.BinOp(
                    left=ast.BinOp(
                        left=ast.Subscript(
                            value=_name(self._names['codebook_a']),
                            slice=ast.BinOp(
                                left=ast.BinOp(
                                    left=_constant(encoded_ticket),
                                    op=ast.BitXor(),
                                    right=copy.deepcopy(static_witness),
                                ),
                                op=ast.BitAnd(),
                                right=_constant(codebook_mask),
                            ),
                            ctx=ast.Load(),
                        ),
                        op=ast.Mult(),
                        right=_constant(constants['bind_mul']),
                    ),
                    op=ast.Add(),
                    right=ast.Subscript(
                        value=_name(self._names['codebook_b']),
                        slice=ast.BinOp(
                            left=ast.BinOp(
                                left=_constant(encoded_ticket >> 7),
                                op=ast.Add(),
                                right=ast.BinOp(
                                    left=copy.deepcopy(static_witness),
                                    op=ast.RShift(),
                                    right=_constant(11),
                                ),
                            ),
                            op=ast.BitAnd(),
                            right=_constant(codebook_mask),
                        ),
                        ctx=ast.Load(),
                    ),
                ),
                op=ast.Add(),
                right=ast.BinOp(
                    left=ast.BinOp(
                        left=copy.deepcopy(static_witness),
                        op=ast.Add(),
                        right=_constant(1),
                    ),
                    op=ast.Mult(),
                    right=_constant(constants['dispatch_mul']),
                ),
            )
            call_gate = ast.BinOp(
                left=call_gate,
                op=ast.Add(),
                right=_constant(constants['bind_add']),
            )
            call_gate = ast.BinOp(
                left=call_gate, op=ast.BitAnd(), right=_name(self._names['word_mask']),
            )
            argument_values = {
                'arg_a': _constant(encoded_ticket),
                'arg_b': ast.BinOp(
                    left=context_expression,
                    op=ast.BitXor(),
                    right=call_gate,
                ),
                'arg_c': static_witness,
                'arg_d': (
                    _name(binding_spec['binding_name'])
                    if binding_spec is not None else _constant(0)
                ),
                'arg_e': (
                    _name(binding_spec['next_binding_name'])
                    if binding_spec is not None else _constant(0)
                ),
            }
            entry.call.func = _name(self._names['decoder'])
            entry.call.args = [
                argument_values[role] for role in dialect['argument_roles']
            ]
            entry.call._pyobf_vault_static_witness = static_witness_value
            entry.call._pyobf_vault_context = context_expression
            entry.call._pyobf_vault_binding = {
                'codebook_a': self._names['codebook_a'],
                'codebook_b': self._names['codebook_b'],
                'codebook_mask': codebook_mask,
                'bind_mul': constants['bind_mul'],
                'bind_add': constants['bind_add'],
                'dispatch_mul': constants['dispatch_mul'],
                'word_mask': self._names['word_mask'],
                'ticket_arg': dialect['argument_roles'].index('arg_a'),
                'context_arg': dialect['argument_roles'].index('arg_b'),
                'witness_arg': dialect['argument_roles'].index('arg_c'),
                'binding_arg': dialect['argument_roles'].index('arg_d'),
                'next_binding_arg': dialect['argument_roles'].index('arg_e'),
            }
            if module_binding_specs:
                module_mesh_entry_offsets[entry_index] = len(module_wrappers)
                for module_binding_spec in module_binding_specs:
                    wrapper = self._module_transaction_wrapper(
                        module_binding_spec, dialect,
                        entry.call._pyobf_vault_binding,
                    )
                    module_transactions.append(module_binding_spec)
                    module_wrappers.append(wrapper)
                if module_mesh is None:
                    raise RuntimeError('ordinary Vault entry has no shard mesh')

                facade_dialects = (
                    ('ticket', 'context', 'witness'),
                    ('context', 'receipt', 'ticket', 'witness'),
                    ('witness', 'route', 'ticket', 'receipt', 'context'),
                )
                facade_roles = facade_dialects[
                    entry_index % len(facade_dialects)
                ]
                entry.module_mesh_receipt = module_mesh_receipts[entry_index]
                if 'route' in facade_roles:
                    entry.module_mesh_route = module_mesh_routes[entry_index]
                else:

                    entry.module_mesh_route = (
                        entry.module_mesh_receipt * module_mesh['slot_multiplier']
                        + encoded_ticket + module_mesh['twist']
                    ) & _WORD_MASK
                    module_mesh_routes[entry_index] = entry.module_mesh_route
                entry.module_mesh_argument_roles = facade_roles
                public_values = {
                    'ticket': argument_values['arg_a'],
                    'context': argument_values['arg_b'],
                    'witness': argument_values['arg_c'],
                    'receipt': _constant(entry.module_mesh_receipt),
                    'route': _constant(entry.module_mesh_route),
                }
                entry.call.args = [
                    public_values[role] for role in facade_roles
                ]
                entry.call._pyobf_vault_binding.update({
                    'ticket_arg': facade_roles.index('ticket'),
                    'context_arg': facade_roles.index('context'),
                    'witness_arg': facade_roles.index('witness'),
                })
                entry.call._pyobf_module_vault_transaction = {
                    'transactions': tuple(
                        spec['name'] for spec in module_binding_specs
                    ),
                    'mesh_records': module_mesh['records'],
                    'mesh_epochs': module_mesh['epochs'],
                    'mesh_turns': module_mesh['turns'],
                    'mesh_codebook_a': module_mesh['codebook_a'],
                    'mesh_codebook_b': module_mesh['codebook_b'],
                    'mesh_lock': module_mesh['lock'],
                    'mesh_receipt': entry.module_mesh_receipt,
                    'mesh_route': entry.module_mesh_route,
                    'mesh_argument_roles': facade_roles,
                }
                module_mesh_calls.append(entry)

        if module_mesh is not None:
            router, route_assignments = self._module_mesh_router(
                module_mesh, module_wrappers, dialect, constants,
                codebook_mask, base_entry_count, module_mesh_entry_offsets,
                module_mesh_receipts, module_mesh_routes,
            )
            module_routers.append(router)
            module_routes.extend(route_assignments)
            for entry in module_mesh_calls:
                facade = self._module_mesh_entry_facade(
                    module_mesh, router.name, entry,
                )
                module_entry_facades.append(facade)
                entry.call.func = _name(facade.name)

        payload_epoch_lanes: List[List[int]] = []
        payload_epoch_seeds: List[Optional[int]] = []
        for lane_values in payload_lanes:
            if self.derive_noise_tables and lane_values:
                epoch_seed = self._rng.randrange(1, _WORD_MASK)
                epochs = self._lcg_sequence(
                    epoch_seed, len(lane_values), lcg_mul, lcg_add,
                )
            else:
                epoch_seed = None
                epochs = [self._rng.randrange(1, _WORD_MASK) for _ in lane_values]
            payload_epoch_seeds.append(epoch_seed)
            for cell_index, epoch in enumerate(epochs):
                lane_values[cell_index] ^= epoch
            payload_epoch_lanes.append(epochs)

        assignments: List[ast.stmt] = []
        mask_assignment = ast.Assign(
            targets=[_name(self._names['word_mask'], ast.Store)],
            value=_constant(_WORD_MASK),
        )
        mark_generated(
            mask_assignment,
            'string_vault:prelude',
            blocked_passes=('rename', 'dataflow_shield', 'string_vault', 'constant_pool'),
        )
        assignments.append(mask_assignment)
        lcg_function = self._lcg_function(lcg_mul, lcg_add)
        assignments.append(lcg_function)
        for name, values in zip(self._names['lanes'], payload_lanes):
            assignments.append(ast.Assign(
                targets=[_name(name, ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in values], ctx=ast.Load()
                ),
            ))
        assignments.append(ast.Assign(
            targets=[_name(self._names['payloads'], ast.Store)],
            value=ast.Tuple(
                elts=[_name(name) for name in self._names['lanes']],
                ctx=ast.Load(),
            ),
        ))
        for lane_index, (name, values) in enumerate(
            zip(self._names['payload_epoch_lanes'], payload_epoch_lanes)
        ):
            lane_seed = payload_epoch_seeds[lane_index]
            assignments.append(ast.Assign(
                targets=[_name(name, ast.Store)],
                value=(
                    self._lcg_call(lane_seed, len(values))
                    if lane_seed is not None else
                    ast.List(
                        elts=[_constant(value) for value in values],
                        ctx=ast.Load(),
                    )
                ),
            ))
        assignments.append(ast.Assign(
            targets=[_name(self._names['payload_epochs'], ast.Store)],
            value=ast.Tuple(
                elts=[_name(name) for name in self._names['payload_epoch_lanes']],
                ctx=ast.Load(),
            ),
        ))
        for name, values in (
            (self._names['capabilities'], capabilities),
            (self._names['codebook_a'], codebook_a),
            (self._names['codebook_b'], codebook_b),
            (self._names['turns'], turns),
            (self._names['variant_offsets'], variant_offsets),
            (self._names['variant_widths'], variant_widths),
            (self._names['descriptor_banks'], descriptor_banks),
        ):
            assignments.append(ast.Assign(
                targets=[_name(name, ast.Store)],
                value=ast.List(
                    elts=[_constant(value) for value in values], ctx=ast.Load()
                ),
            ))
        assignments.append(ast.Assign(
            targets=[_name(self._names['descriptor_epochs'], ast.Store)],
            value=(
                self._lcg_call(descriptor_epoch_seed, len(descriptor_epochs))
                if descriptor_epoch_seed is not None else
                ast.List(
                    elts=[_constant(value) for value in descriptor_epochs],
                    ctx=ast.Load(),
                )
            ),
        ))
        for copy_index, values in enumerate(descriptor_tables):
            if copy_index < len(table_seeds):
                value = self._lcg_call(table_seeds[copy_index], len(values))
            else:
                value = ast.List(
                    elts=[_constant(cell) for cell in values], ctx=ast.Load(),
                )
            assignments.append(ast.Assign(
                targets=[
                    _name(self._names['descriptors'][copy_index], ast.Store)
                ],
                value=value,
            ))
        assignments.append(ast.Assign(
            targets=[_name(self._names['descriptor_bundle'], ast.Store)],
            value=ast.Tuple(
                elts=[_name(name) for name in self._names['descriptors']],
                ctx=ast.Load(),
            ),
        ))
        assignments.append(ast.Import(names=[ast.alias(
            name='threading', asname=self._names['threading_module'],
        )]))
        assignments.append(ast.Assign(
            targets=[_name(self._names['locks'], ast.Store)],
            value=ast.List(
                elts=[ast.Call(
                    func=ast.Attribute(
                        value=_name(self._names['threading_module']),
                        attr='RLock', ctx=ast.Load(),
                    ),
                    args=[], keywords=[],
                ) for _ in range(base_entry_count)],
                ctx=ast.Load(),
            ),
        ))
        assignments.append(self._decoder_function(
            constants, codebook_mask, base_entry_count, alias_count,
            descriptor_width, dialect,
        ))
        if module_mesh is not None:
            assignments.extend(self._module_mesh_state(module_mesh))
        for transaction in module_transactions:
            assignments.extend(self._module_transaction_state(transaction))
        assignments.extend(module_wrappers)
        assignments.extend(module_routes)
        assignments.extend(module_routers)
        assignments.extend(module_entry_facades)
        self.stats['module_transactions'] += len(module_transactions)
        self.stats['module_transaction_slots'] += sum(
            transaction['ring_width'] for transaction in module_transactions
        )
        self.stats['module_transaction_rewrites'] += len(module_transactions)
        if module_mesh is not None:
            self.stats['module_meshes'] += 1
            self.stats['module_mesh_slots'] += module_mesh['width']
            self.stats['module_mesh_routes'] += len(module_routers)
        self.stats['module_mesh_rewrites'] += len(module_routers)
        self.stats['module_mesh_entry_facades'] += len(module_entry_facades)
        for statement in assignments:
            mark_generated(
                statement,
                'string_vault:prelude',
                blocked_passes=(
                    'rename',
                    'dataflow_shield',
                    'string_vault',
                    'constant_pool',
                ),
            )
        return assignments

    def _decoder_function(
        self,
        constants: dict,
        codebook_mask: int,
        entry_count: int,
        alias_count: int,
        descriptor_width: int,
        dialect: dict,
    ) -> ast.FunctionDef:
        n = dict(self._names)
        for index, role in enumerate(dialect['argument_roles']):
            n['parameter_{}'.format(index)] = n[role]
        runtime_integrity = self._runtime_integrity_expression()
        module_seal_suffix = (
            ' ^ ' + runtime_integrity
            if runtime_integrity is not None else ''
        )
        module_seal_addend = (
            ' + ' + runtime_integrity
            if runtime_integrity is not None else ''
        )
        if self._module_drift_names:

            self.stats['integrity_drift_consumers'] = 7
        descriptor_reads = ' ^ '.join(
            '{}[{} + {}]'.format(name, n['source_index'], n['cursor'])
            for name in n['descriptors']
        )
        entry_expression = (
            '0' if entry_count == 1 else
            '({ticket} * {slot_mul} + {witness} + '
            '{codebook_a}[({witness} >> 16) & {codebook_mask}] + '
            '(({context} >> 17) ^ {codebook_b}[({context} >> 17) & {codebook_mask}])) % {entry_count}'.format(
                ticket=n['ticket'], slot_mul=constants['slot_mul'],
                witness=n['witness'], codebook_a=n['codebook_a'],
                context=n['context'], codebook_b=n['codebook_b'],
                codebook_mask=codebook_mask, entry_count=entry_count,
            )
        )
        field_restore = '[{}]'.format(', '.join(
            '{}[{}]'.format(
                n['fields'], dialect['field_order'].index(field),
            )
            for field in range(descriptor_width)
        ))
        lane_order = repr(tuple(dialect['lane_order']))
        source = '''
def {decoder}({parameter_0}, {parameter_1}, {parameter_2}, {parameter_3}, {parameter_4}):
    {live_witness} = {arg_c} & {word_mask}
    {binding} = {arg_d} & {word_mask}
    {next_binding} = {arg_e} & {word_mask}
    {gate} = ({codebook_a}[({arg_a} ^ {live_witness}) & {codebook_mask}] * {bind_mul} + {codebook_b}[(({arg_a} >> 7) + ({live_witness} >> 11)) & {codebook_mask}] + ({live_witness} + 1) * {dispatch_mul} + {bind_add}) & {word_mask}
    {context} = {arg_b} ^ {gate}
    {capability} = ((({context} - {context_add}) * {context_inverse}) & {word_mask}) ^ {arg_a}
    {witness} = {capability} ^ {nonce}
    {ticket} = {arg_a} ^ {codebook_a}[{witness} & {codebook_mask}] ^ {codebook_b}[({witness} >> 8) & {codebook_mask}]
    {base_entry} = {entry_expression}
    {variant} = {binding} & ({variant_widths}[{base_entry}] - 1)
    {entry} = {variant_offsets}[{base_entry}] + {variant}
    with {locks}[{base_entry}]:
        {turn} = {turns}[{entry}]
        {slot} = {entry} * {alias_count} + {turn}
        {active_bank} = {descriptor_banks}[{slot}]
        {epoch} = {descriptor_epochs}[{slot}]
        {source_index} = ({slot} * 2 + {active_bank}) * {descriptor_width}
        {key} = ({ticket} ^ {witness} ^ {context} ^ {binding} ^ {slot} ^ {codebook_a}[({ticket} ^ {witness} ^ {slot}) & {codebook_mask}] ^ {codebook_b}[(({ticket} >> 9) + {witness} + {slot}) & {codebook_mask}] ^ {copy_mul} ^ (({epoch} + 1) * {epoch_mul}) ^ (({active_bank} + 1) * {bank_mul}){module_seal_suffix}) & {word_mask}
        {fields} = []
        {cursor} = 0
        while {cursor} < {descriptor_width}:
            {word} = ({descriptor_reads}) ^ {key}
            {fields}.append({word})
            {key} = ({key} * {descriptor_mul} + {codebook_a}[({key} + {cursor}) & {codebook_mask}] + {codebook_b}[(({key} >> 11) + {cursor}) & {codebook_mask}] + {descriptor_add}) & {word_mask}
            {cursor} += 1
        {next_turn} = ({turn} + 1) % {alias_count}
        {next_slot} = {entry} * {alias_count} + {next_turn}
        {next_bank} = {descriptor_banks}[{next_slot}] ^ 1
        {next_epoch} = ({descriptor_epochs}[{next_slot}] + ({epoch} ^ {ticket} ^ {next_binding} ^ {next_slot}{module_seal_suffix}) * {epoch_step} + {codebook_a}[({epoch} + {next_slot}) & {codebook_mask}] + {codebook_b}[(({epoch} >> 9) + {next_slot}) & {codebook_mask}]{module_seal_addend}) & {word_mask}
        {destination_index} = ({next_slot} * 2 + {next_bank}) * {descriptor_width}
        {key} = ({ticket} ^ {witness} ^ {context} ^ {next_binding} ^ {next_slot} ^ {codebook_a}[({ticket} ^ {witness} ^ {next_slot}) & {codebook_mask}] ^ {codebook_b}[(({ticket} >> 9) + {witness} + {next_slot}) & {codebook_mask}] ^ {copy_mul} ^ (({next_epoch} + 1) * {epoch_mul}) ^ (({next_bank} + 1) * {bank_mul}){module_seal_suffix}) & {word_mask}
        {cursor} = 0
        while {cursor} < {descriptor_width}:
            {encoded} = {fields}[{cursor}] ^ {key}
            {split_state} = ({key} ^ {epoch} ^ {next_epoch} ^ {next_binding} ^ {codebook_a}[({key} + {next_slot}) & {codebook_mask}] ^ {codebook_b}[(({key} >> 13) + {next_slot}) & {codebook_mask}]{module_seal_suffix}) & {word_mask}
            {copy_counter} = 0
            while {copy_counter} < {copy_stop}:
                {split} = ({split_state} * {split_mul} + {codebook_a}[({split_state} + {copy_counter} + {cursor}) & {codebook_mask}] + {codebook_b}[(({split_state} >> 9) + {copy_counter} + {cursor}) & {codebook_mask}] + {destination_index}) & {word_mask}
                {descriptor_bundle}[{copy_counter}][{destination_index} + {cursor}] = {split}
                {encoded} ^= {split}
                {split_state} = {split}
                {copy_counter} += 1
            {descriptor_bundle}[{copy_counter}][{destination_index} + {cursor}] = {encoded}
            {key} = ({key} * {descriptor_mul} + {codebook_a}[({key} + {cursor}) & {codebook_mask}] + {codebook_b}[(({key} >> 11) + {cursor}) & {codebook_mask}] + {descriptor_add}) & {word_mask}
            {cursor} += 1
        {descriptor_banks}[{next_slot}] = {next_bank}
        {descriptor_epochs}[{next_slot}] = {next_epoch}
        {turns}[{entry}] = {next_turn}
    {fields} = {field_restore}
    {length} = {fields}[0]
    {state} = {fields}[1]
    {previous} = {fields}[2]
    {cursors} = {fields}[3:{cursor_stop}]
    {route} = {fields}[{route_index}]
    {seal} = {fields}[{seal_index}]
    with {locks}[{base_entry}]:
        {header} = {witness} & {word_mask}
        {lane_counter} = 0
        while {lane_counter} < {lane_count}:
            {header_lane} = {lane_order}[{lane_counter}]
            {lane} = {cursors}[{header_lane}]
            {payload_epoch} = {payload_epochs}[{header_lane}][{lane}]
            {payload_plain} = {payloads}[{header_lane}][{lane}] ^ {payload_epoch}
            {payload_next_epoch} = ({payload_epoch} * {payload_epoch_mul} + {ticket} + {witness} + {context} + {binding} + {header_lane} + {payload_plain} + {codebook_a}[({payload_epoch} + {lane_counter}) & {codebook_mask}] + {codebook_b}[(({payload_epoch} >> 7) + {lane_counter}) & {codebook_mask}] + {payload_epoch_add}{module_seal_addend}) & {word_mask}
            {payloads}[{header_lane}][{lane}] = {payload_plain} ^ {payload_next_epoch}
            {payload_epochs}[{header_lane}][{lane}] = {payload_next_epoch}
            {word} = {payload_plain}
            {cursors}[{header_lane}] = {lane} + 1
            {header} = ({header} * {header_mul} ^ {word} ^ {codebook_a}[({header} + {lane_counter}) & {codebook_mask}] ^ {codebook_b}[(({header} >> 5) + {lane_counter}) & {codebook_mask}]) & {word_mask}
            {lane_counter} += 1
        {state} = {state} ^ {route} ^ {seal} ^ {witness} ^ {header}{module_seal_suffix}
        {output} = bytearray()
        {index} = 0
        while {index} < {length}:
            {recovered} = 0
            {selected} = []
            {share_counter} = 0
            while {share_counter} < {share_count}:
                {code_index_a} = ({state} + {index} + {share_counter}) & {codebook_mask}
                {code_index_b} = (({state} >> 7) + {index} * 3 + {share_counter}) & {codebook_mask}
                {lane} = ({state} ^ ({index} * {route_mul}) ^ {codebook_a}[{code_index_a}] ^ {codebook_b}[(({state} >> 9) + {index} + {share_counter} * 3) & {codebook_mask}] ^ ({share_counter} * {lane_step})) & {lane_mask}
                while {lane} in {selected}:
                    {lane} = ({lane} + 1) & {lane_mask}
                {selected}.append({lane})
                {cursor} = {cursors}[{lane}]
                {payload_epoch} = {payload_epochs}[{lane}][{cursor}]
                {stored} = {payloads}[{lane}][{cursor}]
                {payload_plain} = {stored} ^ {payload_epoch}
                {payload_next_epoch} = ({payload_epoch} * {payload_epoch_mul} + {state} + {previous} + {binding} + {index} + {share_counter} + {payload_plain} + {codebook_a}[({payload_epoch} + {code_index_a}) & {codebook_mask}] + {codebook_b}[(({payload_epoch} >> 9) + {code_index_b}) & {codebook_mask}] + {payload_epoch_add}{module_seal_addend}) & {word_mask}
                {payloads}[{lane}][{cursor}] = {payload_plain} ^ {payload_next_epoch}
                {payload_epochs}[{lane}][{cursor}] = {payload_next_epoch}
                {cursors}[{lane}] = {cursor} + 1
                {pad} = (({state} >> (({share_counter} * 11 + {index}) % 53)) ^ {codebook_a}[{code_index_a}] ^ {codebook_b}[{code_index_b}] ^ {previous}) & {byte_mask}
                {share} = {payload_plain} ^ {pad}
                {recovered} ^= {share}
                {share_counter} += 1
            {output}.append({recovered})
            {code_index_a} = ({state} ^ {recovered} ^ {index}) & {codebook_mask}
            {code_index_b} = (({state} >> 13) + {recovered} + {index}) & {codebook_mask}
            {state} = ((({state} ^ (({recovered} + 1) * {byte_mul}) ^ {codebook_a}[{code_index_a}]) * {state_mul} + {codebook_b}[{code_index_b}] + {state_add} + {index}) & {word_mask})
            {previous} = {recovered}
            {index} += 1
        return {output}.decode()
'''.format(
            **n,
            context_add=constants['context_add'],
            context_inverse=constants['context_inverse'],
            nonce=constants['nonce'],
            codebook_mask=codebook_mask,
            bind_mul=constants['bind_mul'],
            bind_add=constants['bind_add'],
            dispatch_mul=constants['dispatch_mul'],
            entry_expression=entry_expression,
            field_restore=field_restore,
            lane_order=lane_order,
            alias_count=alias_count,
            descriptor_width=descriptor_width,
            copy_mul=constants['copy_mul'],
            epoch_mul=constants['epoch_mul'],
            bank_mul=constants['bank_mul'],
            epoch_step=constants['epoch_step'],
            descriptor_reads=descriptor_reads,
            descriptor_mul=constants['descriptor_mul'],
            descriptor_add=constants['descriptor_add'],
            split_mul=constants['split_mul'],
            copy_stop=self.profile.descriptor_copies - 1,
            cursor_stop=3 + self.profile.lanes,
            route_index=3 + self.profile.lanes,
            seal_index=4 + self.profile.lanes,
            lane_count=self.profile.lanes,
            header_mul=constants['header_mul'],
            share_count=self.profile.shares,
            route_mul=constants['route_mul'],
            lane_step=constants['lane_step'],
            lane_mask=self.profile.lanes - 1,
            byte_mask=_BYTE_MASK,
            byte_mul=constants['byte_mul'],
            state_mul=constants['state_mul'],
            state_add=constants['state_add'],
            payload_epoch_mul=constants['payload_epoch_mul'],
            payload_epoch_add=constants['payload_epoch_add'],
            module_seal_suffix=module_seal_suffix,
            module_seal_addend=module_seal_addend,
        )
        function = _tag_vault_tree(ast.parse(source).body[0])
        mark_generated_tree(
            function,
            'string_vault:decoder',
            blocked_passes=(
                'rename',
                'dataflow_shield',
                'string_vault',
                'constant_pool',
                'flatten',
            ),
        )
        function._pyobf_string_vault_decoder = True
        return function
