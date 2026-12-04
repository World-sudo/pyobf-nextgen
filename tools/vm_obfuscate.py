#!/usr/bin/env python3
"""Full-bytecode VM obfuscator.

Virtualizes a Python file by compiling it with the running interpreter and
interpreting the resulting code objects inside a generated VM, so every
construct CPython compiles (try/except/finally, with, generators, closures,
comprehensions, classes, decorators, imports) is covered by construction.

Examples
--------

Virtualize one file with maximum coverage::

    python tools/vm_obfuscate.py examples/pure_vm_demo.py -o demo_vm.py

Report coverage without writing output::

    python tools/vm_obfuscate.py examples/pure_vm_demo.py --report-only

The generated file is self-contained: it needs no part of this package.
"""

from __future__ import annotations
# Add the repository root when this tool is executed directly.
import sys as _project_sys
from pathlib import Path as _ProjectPath
_project_root = str(_ProjectPath(__file__).resolve().parents[1])
if _project_root not in _project_sys.path:
    _project_sys.path.insert(0, _project_root)
del _project_root, _project_sys, _ProjectPath

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

def write_text(path, text, encoding='utf-8'):
    """Write ``text`` with LF line endings.

    ``Path.write_text`` only grew a ``newline`` argument in 3.10, and this tool has
    to run on 3.9 as well, so the file is opened explicitly.  LF is deliberate: the
    artifact is a script that may be copied to a POSIX target, and a CRLF copy
    would still run but would no longer be byte-identical between machines.
    """

    with open(path, 'w', encoding=encoding, newline='\n') as handle:
        handle.write(text)
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pyobfuscator.vm import VMScopeError, obfuscate_source  # noqa: E402

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Full-bytecode VM obfuscator (CPython bytecode virtualization)',
    )
    parser.add_argument('input', help='Input .py file')
    parser.add_argument(
        '-o', '--output', default=None,
        help='Output file (default: <input>_vm.py)',
    )
    parser.add_argument(
        '-s', '--seed', type=int, default=0,
        help='Build seed; drives the randomized instruction numbering',
    )
    parser.add_argument(
        '--vm-scope', choices=('all', 'selective'), default='all',
        help='all requires 100%% coverage; selective reports what it virtualized',
    )
    parser.add_argument(
        '--no-encrypt', action='store_true',
        help='Leave the payload unmasked (debugging only)',
    )
    parser.add_argument(
        '--no-anti-trace', action='store_true',
        help='等于 --anti-trace=off：完全不检测 tracer/profiler（调试用）',
    )
    parser.add_argument(
        '--anti-trace', dest='anti_trace_mode', default='decoy',
        choices=('decoy', 'refuse', 'off'),
        help='检测到 tracer/profiler/monitoring 时的行为：decoy=静默换档继续跑（默认，'
             '结果不变、不缓存解码结果）；refuse=直接拒绝运行（旧行为）；off=不检测',
    )
    parser.add_argument(
        '--no-mangle', action='store_true',
        help='Keep the runtime readable: no per-build renaming, comments and '
             'docstrings stay (debugging only)',
    )
    parser.add_argument(
        '--bind', metavar='TICKET', default=None,
        help='脚本绑定：把这个字符串混进载荷密钥，产物只在拿得到同一张票据的环境里解得开',
    )
    parser.add_argument(
        '--bind-env', metavar='NAME', default='PYO_VM_TICKET',
        help='票据所在的环境变量名（默认 PYO_VM_TICKET，只在 --bind 时生效）',
    )
    parser.add_argument(
        '--flatten', choices=('off', 'adaptive', 'maximum'), default='off',
        help='在 VM 之外再叠一层控制流平坦化（项目自己的 ControlFlowFlattener，'
             '只跑这一个变换：不加密字符串、不插垃圾块、不加完整性守卫）',
    )
    parser.add_argument(
        '--flatten-order', choices=('before', 'after'), default='before',
        help='before：先平坦化源码再虚拟化（载荷里就是状态机字节码，实测 3.2s/2.1MB）；'
             'after：先出 VM 产物再平坦化引擎（实测 63.6s/26.8MB，慢一个数量级）',
    )
    parser.add_argument(
        '--report', metavar='PATH', default=None,
        help='Write the coverage report as JSON to PATH',
    )
    parser.add_argument(
        '--report-only', action='store_true',
        help='Do not write the obfuscated output, only the report',
    )
    parser.add_argument(
        '-q', '--quiet', action='store_true', help='Suppress progress output',
    )
    return parser

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    source_path = Path(args.input)
    if not source_path.is_file():
        print('input file not found: {}'.format(source_path), file=sys.stderr)
        return 2

    output_path = Path(args.output) if args.output else source_path.with_name(
        source_path.stem + '_vm.py',
    )

    text = source_path.read_text(encoding='utf-8')
    flatten_profile = None if args.flatten == 'off' else args.flatten
    if flatten_profile and args.flatten_order == 'before':
        # 先平坦化：把源码变成状态机，再整体虚拟化——载荷里就是状态机字节码。
        from pyobfuscator.vm.compose import flatten_source
        try:
            text = flatten_source(text, seed=args.seed, profile=flatten_profile,
                                  filename=source_path.name)
        except (SyntaxError, ValueError) as error:
            print('flatten refused: {}'.format(error), file=sys.stderr)
            return 1
    try:
        result = obfuscate_source(
            text,
            filename=source_path.name,
            seed=args.seed,
            scope=args.vm_scope,
            module_name=source_path.stem,
            obfuscate_payload=not args.no_encrypt,
            require_full=args.vm_scope == 'all',
            anti_trace=('off' if args.no_anti_trace else args.anti_trace_mode),
            mangle=not args.no_mangle,
            ticket=args.bind,
            ticket_env=args.bind_env,
        )
    except VMScopeError as error:
        print('virtualization refused: {}'.format(error), file=sys.stderr)
        return 1
    if flatten_profile and args.flatten_order == 'after':
        # 先 VM 后平坦化：被平坦化的是生成出来的引擎（实测慢一个数量级）。
        from pyobfuscator.vm.compose import flatten_source
        try:
            result.source = flatten_source(result.source, seed=args.seed,
                                           profile=flatten_profile,
                                           filename=source_path.name)
        except (SyntaxError, ValueError) as error:
            print('flatten refused: {}'.format(error), file=sys.stderr)
            return 1

    report = {
        'schema': 'pyobfuscator-full-vm-v1',
        'input': str(source_path),
        'output': None if args.report_only else str(output_path),
        'seed': args.seed,
        'scope': args.vm_scope,
        'python': list(result.version),
        'coverage': result.coverage.as_dict(),
        'input_bytes': len(text.encode('utf-8')),
        'output_bytes': len(result.source.encode('utf-8')),
        'mangled_runtime': not args.no_mangle,
        'anti_trace': 'off' if args.no_anti_trace else args.anti_trace_mode,
    }

    if not args.report_only:
        write_text(output_path, result.source)
    if args.report:
        write_text(Path(args.report),
                   json.dumps(report, indent=2, sort_keys=True) + '\n')

    if not args.quiet:
        print('input      : {}'.format(source_path))
        if not args.report_only:
            print('output     : {} ({} bytes)'.format(
                output_path, report['output_bytes']))
        print('python     : {}'.format('.'.join(str(part) for part in result.version)))
        print('coverage   : {}/{} code objects ({}), handlers={}, instructions={}'.format(
            result.coverage.virtualized, result.coverage.code_objects,
            'FULL' if result.coverage.full else 'PARTIAL',
            result.coverage.handlers, result.coverage.instructions,
        ))
        for reason in result.coverage.skipped:
            print('skipped    : {}'.format(reason))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
