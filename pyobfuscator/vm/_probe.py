#!/usr/bin/env python3
"""Version probes for the full-bytecode VM encoder.

Run under each supported interpreter to print the facts the encoder needs:
the opcode inventory, jump families, and per-opcode operand kinds.
"""

from __future__ import annotations

import json
import opcode
import sys

SKIP = {'CACHE', 'RESERVED', 'EXTENDED_ARG'}

def main() -> int:
    names = opcode.opname
    hasjrel = {names[i] for i in opcode.hasjrel}
    hasjabs = {names[i] for i in opcode.hasjabs}
    print('python', '.'.join(str(part) for part in sys.version_info[:2]))
    print('hasjrel', sorted(n for n in hasjrel if n not in SKIP))
    print('hasjabs', sorted(n for n in hasjabs if n not in SKIP))
    constants = [n for n in names if not n.startswith('<') and n not in SKIP]
    print('opcode_count', len(constants))
    if hasattr(opcode, '_inline_cache_entries'):
        cached = {
            names[i]: value for i, value in enumerate(opcode._inline_cache_entries)
            if value and i < len(names) and names[i] not in SKIP
        }
        print('inline_cache_entries', json.dumps(cached, sort_keys=True))
    if hasattr(opcode, '_specializations'):
        print('has_specializations', True)
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
