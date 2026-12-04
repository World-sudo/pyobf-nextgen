"""Shared instruction-id space for the full-bytecode VM.

The runtime dispatches on a *stored id*: ``_VM_SELECTOR[stored_id]`` names the
handler slot.  Both the encoder (which writes ids into the payload) and the
builder (which writes the selector table) derive that space from this module, so
they cannot drift apart.
"""

from __future__ import annotations

import random
from typing import Dict, List, Sequence, Tuple

from . import handlers as handler_module
from . import opcodes as op

_SHUFFLE_FACTOR = 0x564D5F52554E5449

def handler_keys() -> Tuple[str, ...]:
    return tuple(handler_module.handler_keys())

def slot_of_key() -> Dict[str, int]:
    """Slot index for every handler key.

    Every key gets its own slot, including the binary verbs: they share one
    implementation but must stay individually remappable, otherwise the payload
    could not name the operator it wants.
    """

    return {key: index for index, key in enumerate(handler_keys())}

def _permutation(seed: int) -> List[int]:
    keys = handler_keys()
    rng = random.Random(int(seed) ^ _SHUFFLE_FACTOR)
    order = list(range(len(keys)))
    rng.shuffle(order)
    # ``stored[slot] == stored_id``
    stored = [0] * len(keys)
    for stored_id, slot_index in enumerate(order):
        stored[slot_index] = stored_id
    return stored

def instruction_ids(seed: int) -> Dict[str, int]:
    """Map every handler key to the id stored in the payload."""

    stored = _permutation(seed)
    slots = slot_of_key()
    return {key: stored[slots[key]] for key in handler_keys()}

def selector_table(seed: int) -> List[int]:
    """``selector_table(stored_id) == slot`` for the runtime."""

    stored = _permutation(seed)
    selector = [0] * len(stored)
    for slot_index, stored_id in enumerate(stored):
        selector[stored_id] = slot_index
    return selector
