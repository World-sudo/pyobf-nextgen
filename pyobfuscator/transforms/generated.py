"""In-memory metadata for transformer-generated AST nodes.

The attributes used here are deliberately ordinary private attributes on AST
objects.  ``copy.deepcopy`` preserves them, while ``ast.unparse`` and the
compiler ignore them.  No process-global registry is used: an AST owns all of
its generation metadata and an independent tree starts with a clean slate.
"""

from __future__ import annotations

import ast
from collections import Counter
from typing import Iterable, Mapping, MutableMapping, Optional

GENERATED_ATTR = '_pyobf_generated'
OWNER_ATTR = '_pyobf_generated_owner'
OWNERS_ATTR = '_pyobf_generated_owners'
BLOCKED_ATTR = '_pyobf_generated_blocked_passes'
CLAIMS_ATTR = '_pyobf_generated_passes'

# CPython reuses parser-created context/operator instances between otherwise
# unrelated ASTs.  They are structural leaves, not owned parts of a tree, so
# attaching metadata to them would leak generation state into the next build.
_NON_OWNING_AST_METADATA_TYPES = (
    ast.expr_context,
    ast.operator,
    ast.unaryop,
    ast.boolop,
    ast.cmpop,
)

def _can_own_generated_metadata(node: object) -> bool:
    return (
        isinstance(node, ast.AST) and
        not isinstance(node, _NON_OWNING_AST_METADATA_TYPES)
    )

def _as_passes(values: Iterable[str]) -> frozenset[str]:
    result = frozenset(str(value) for value in values)
    if any(not value for value in result):
        raise ValueError('generated pass names must be non-empty strings')
    return result

def is_generated(node: object) -> bool:
    """Return whether *node* belongs to a generated AST region."""

    return _can_own_generated_metadata(node) and bool(
        getattr(node, GENERATED_ATTR, False)
    )

def mark_generated(
    node: ast.AST,
    owner: str,
    blocked_passes: Iterable[str] = (),
) -> ast.AST:
    """Attach generated metadata to one AST node and return it.

    Existing metadata is merged rather than discarded.  This matters when a
    later stage adds a barrier to a dispatcher or expression that an earlier
    stage already marked.
    """

    if not isinstance(node, ast.AST):
        raise TypeError('generated metadata requires an AST node')
    if not isinstance(owner, str) or not owner:
        raise ValueError('generated owner must be a non-empty string')
    if not _can_own_generated_metadata(node):
        return node
    blocked = _as_passes(blocked_passes)
    # A generated subtree can pass through several boundary helpers.  Keep a
    # finite, deduplicated owner set instead of concatenating owner strings on
    # every visit.  The legacy singular field remains the canonical first
    # owner for callers that inspect it directly.
    old_owners = getattr(node, OWNERS_ATTR, ())
    if isinstance(old_owners, str):
        old_owners = (old_owners,)
    elif not isinstance(old_owners, (tuple, list, set, frozenset)):
        old_owners = ()
    old_owner = getattr(node, OWNER_ATTR, None)
    if isinstance(old_owner, str) and old_owner:
        old_owners = (*old_owners, old_owner)
    owners = tuple(sorted({str(value) for value in old_owners if value}))
    if owner not in owners:
        owners = tuple(sorted((*owners, owner)))
    setattr(node, GENERATED_ATTR, True)
    setattr(node, OWNERS_ATTR, owners)
    setattr(node, OWNER_ATTR, owners[0])
    setattr(
        node,
        BLOCKED_ATTR,
        frozenset(getattr(node, BLOCKED_ATTR, frozenset())) | blocked,
    )
    if not hasattr(node, CLAIMS_ATTR):
        setattr(node, CLAIMS_ATTR, frozenset())
    return node

def mark_generated_tree(
    node: ast.AST,
    owner: str,
    blocked_passes: Iterable[str] = (),
) -> ast.AST:
    """Mark *node* and every descendant as generated."""

    for child in ast.walk(node):
        mark_generated(child, owner, blocked_passes)
    return node

def is_blocked(node: object, pass_name: str) -> bool:
    """Return whether a transformer pass must leave this node untouched."""

    if not is_generated(node):
        return False
    if not isinstance(pass_name, str) or not pass_name:
        raise ValueError('pass name must be a non-empty string')
    blocked = getattr(node, BLOCKED_ATTR, frozenset())
    claimed = getattr(node, CLAIMS_ATTR, frozenset())
    return pass_name in blocked or pass_name in claimed or '*' in blocked

def claim_generated(
    node: ast.AST,
    pass_name: str,
    stats: Optional[MutableMapping[str, int]] = None,
) -> bool:
    """Claim a generated node for one pass.

    The first claim succeeds.  A second claim for the same node/pass is
    reported as a duplicate and fails, giving transformers a cheap local
    idempotence guard without a global registry.
    """

    if not isinstance(pass_name, str) or not pass_name:
        raise ValueError('pass name must be a non-empty string')
    if not is_generated(node):
        return True
    claims = set(getattr(node, CLAIMS_ATTR, frozenset()))
    if pass_name in claims:
        if stats is not None:
            stats['duplicate_processing'] = stats.get('duplicate_processing', 0) + 1
        return False
    claims.add(pass_name)
    setattr(node, CLAIMS_ATTR, frozenset(claims))
    return True

def note_generated_skip(
    node: ast.AST,
    stats: Optional[MutableMapping[str, int]],
) -> None:
    """Record one skipped generated subtree in transformer-local stats."""

    if is_generated(node) and stats is not None:
        stats['generated_skipped'] = stats.get('generated_skipped', 0) + 1

def should_skip(
    node: ast.AST,
    pass_name: str,
    stats: Optional[MutableMapping[str, int]] = None,
) -> bool:
    """Check a barrier and update local skip metrics when it applies."""

    blocked = is_blocked(node, pass_name)
    if blocked:
        note_generated_skip(node, stats)
    return blocked

def tree_metrics(root: ast.AST) -> dict:
    """Return deterministic, JSON-friendly generated-node metrics for *root*."""

    total = 0
    generated = 0
    owners = Counter()
    claims = Counter()
    for node in ast.walk(root):
        total += 1
        if not is_generated(node):
            continue
        generated += 1
        node_owners = getattr(node, OWNERS_ATTR, ())
        if isinstance(node_owners, str):
            node_owners = (node_owners,)
        if not node_owners:
            node_owners = (getattr(node, OWNER_ATTR, '<unknown>'),)
        for owner in sorted({str(value) for value in node_owners}):
            owners[owner] += 1
        for pass_name in getattr(node, CLAIMS_ATTR, frozenset()):
            claims[str(pass_name)] += 1
    return {
        'total_nodes': total,
        'generated_nodes': generated,
        'original_or_business_nodes': total - generated,
        'generated_by_owner': dict(sorted(owners.items())),
        'generated_claims': dict(sorted(claims.items())),
    }

def merge_generated_metrics(
    stats: Optional[Mapping[str, object]],
    tree: ast.AST,
) -> dict:
    """Merge transformer stats with a tree snapshot without mutating either."""

    result = dict(stats or {})
    metrics = tree_metrics(tree)
    result.setdefault('generated_nodes', metrics['generated_nodes'])
    result.setdefault(
        'original_or_business_nodes', metrics['original_or_business_nodes'],
    )
    result.setdefault('generated_by_owner', metrics['generated_by_owner'])
    result.setdefault('generated_claims', metrics['generated_claims'])
    result.setdefault('generated_skipped', 0)
    result.setdefault('duplicate_processing', 0)
    return result
