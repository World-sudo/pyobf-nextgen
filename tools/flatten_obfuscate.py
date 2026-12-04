#!/usr/bin/env python3
"""Control-flow flattening obfuscator（只跑平坦化，别的什么都不加）.

和 ``tools/vm_obfuscate.py`` 是同一套用法，只是被变换的不是字节码而是**语法结构**：
函数体被摊成"状态变量 + 分派循环"的状态机。只跑项目自己的 ``ControlFlowFlattener``
（``pyobfuscator/transforms/control_flow/flatten.py``）：不加密字符串、不插垃圾块、不加完整性
守卫、不做函数级 VM——所以它又快、又能再被 VM 虚拟化（``tools/vm_obfuscate.py --flatten``）。

强度分四层，开关都在 ``pyobfuscator/core/config.py``（这里只是临时覆盖，不改文件）：

* B 多维状态    ``--dims 2``      目标值拆到两张表，单表读不出"下一个块"；
* C 绕路块      ``--detours 1``   条件边进绕路块、绕路块的边回到原目标（条件真假都不改语义）；
* D 派发表形状  ``--shape mixed`` ``if`` / ``table``（tag->行号）/ ``match``（3.10+）/ 每函数随机；
* E 运行期重排  ``--retable 16``  每 N 次分派把分派表就地旋转，旋转量记在帧内。

Examples
--------

Flatten one file with the strongest profile::

    python tools/flatten_obfuscate.py examples/photo_stats.py --profile maximum

See which layers a build actually used, without writing output::

    python tools/flatten_obfuscate.py examples/photo_stats.py --report-only

Build **and** differentially check the artifact against the original::

    python tools/flatten_obfuscate.py examples/pure_vm_demo.py --check

The generated file is ordinary Python: it needs no part of this package.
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
import subprocess
import sys
import tokenize
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from pyobfuscator.vm.compose import (  # noqa: E402
    DEFAULT_FLATTEN_PROFILE,
    flatten_module,
)

# CFG_* 的名字在 CLI 上换成短参数；键名保持不变，报告里直接写 config 的名字。
LAYER_FLAGS = {
    'dims': 'CFG_STATE_DIMENSIONS',
    'detours': 'CFG_DETOUR_BLOCKS_PER_REAL',
    'shape': 'CFG_DISPATCH_SHAPE',
    'retable': 'CFG_RETABLE_EVERY',
    'opaque_equality': 'CFG_USE_OPAQUE_EQUALITY',
}

def write_text(path, text, encoding='utf-8'):
    """Write ``text`` with LF line endings.

    ``Path.write_text`` only grew a ``newline`` argument in 3.10, and this tool has to run
    on 3.9 as well, so the file is opened explicitly.  LF is deliberate: the artifact is a
    script that may be copied to a POSIX target, and a CRLF copy would still run but would
    no longer be byte-identical between machines.
    """

    with open(path, 'w', encoding=encoding, newline='\n') as handle:
        handle.write(text)

def read_source(path):
    """读源码：按文件自己声明的编码（PEP 263）解码，而不是假定 UTF-8。"""

    with tokenize.open(str(path)) as handle:
        return handle.read(), handle.encoding

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Control-flow flattening obfuscator (source-level state machine)',
    )
    parser.add_argument('input', help='Input .py file')
    parser.add_argument(
        '-o', '--output', default=None,
        help='Output file (default: <input>_flat.py)',
    )
    parser.add_argument(
        '-s', '--seed', type=int, default=0,
        help='Build seed; drives keys, tables, block order and every layer choice',
    )
    parser.add_argument(
        '--profile', choices=('adaptive', 'maximum'), default=DEFAULT_FLATTEN_PROFILE,
        help='CFG profile: adaptive is the tuned middle, maximum spends size for strength',
    )
    # 四层强度的临时覆盖（见 core/config.py 的中文说明）。不给就用 config 里的当前值。
    parser.add_argument(
        '--dims', type=int, default=None, metavar='N',
        help='B：下一个块由几路数据共同决定（1 = 关，2 = 目标值拆到两张表）',
    )
    parser.add_argument(
        '--detours', type=int, default=None, metavar='N',
        help='C：每条真实边最多插几个绕路块（0 = 关；绕路块的边回到原目标，语义不变）',
    )
    parser.add_argument(
        '--shape', choices=('if', 'table', 'match', 'mixed'), default=None,
        help='D：派发形状（match 需要 3.10+，低版本自动按 table 构建）',
    )
    parser.add_argument(
        '--retable', type=int, default=None, metavar='N',
        help='E：每多少次分派把分派表就地重排一次（0 = 关）',
    )
    parser.add_argument(
        '--runtime-detour-condition', dest='opaque_equality', action='store_true',
        default=None,
        help='C 的条件用运行期数据（id() 之类），静态不可判定（默认口径）',
    )
    parser.add_argument(
        '--constant-detour-condition', dest='opaque_equality', action='store_false',
        default=None,
        help='C 的条件退回编译期不透明式（可被常量折叠，只增加阅读量）',
    )
    parser.add_argument(
        '--check', action='store_true',
        help='差分自检：把原文件与产物各跑一遍，比较退出码与 stdout（读 stdin 的脚本喂空输入）',
    )
    parser.add_argument(
        '--check-timeout', type=float, default=300.0, metavar='SECONDS',
        help='--check 的单次运行超时（默认 300 秒）',
    )
    parser.add_argument(
        '--report', metavar='PATH', default=None,
        help='Write the build report as JSON to PATH',
    )
    parser.add_argument(
        '--report-only', action='store_true',
        help='Do not write the obfuscated output, only the report',
    )
    parser.add_argument(
        '-q', '--quiet', action='store_true', help='Suppress progress output',
    )
    return parser

def layer_options(args) -> dict:
    """CLI 参数 -> `CFG_*` 覆盖（没给的层不动，保持 config 的口径）。"""

    options = {}
    for name, config_name in LAYER_FLAGS.items():
        value = getattr(args, name)
        if value is not None:
            options[config_name] = value
    return options

def run_script(path: Path, timeout: float):
    """跑一个脚本并收敛它的可观测结果（退出码 + stdout）。

    stdin 关掉：交互式脚本在自检里会立刻 EOF，而不是把门禁挂住；cwd 取脚本所在目录，
    让"读同目录的兄弟文件"这类脚本两次看到同一套布局。
    """

    try:
        outcome = subprocess.run(
            [sys.executable, path.name],
            cwd=str(path.parent), stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None, 'timed out after {}s'.format(timeout)
    return (outcome.returncode, outcome.stdout), None

def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    source_path = Path(args.input)
    if not source_path.is_file():
        print('input file not found: {}'.format(source_path), file=sys.stderr)
        return 2

    output_path = Path(args.output) if args.output else source_path.with_name(
        source_path.stem + '_flat.py',
    )

    try:
        text, encoding = read_source(source_path)
    except (OSError, SyntaxError, UnicodeDecodeError) as error:
        print('cannot read {}: {}'.format(source_path, error), file=sys.stderr)
        return 2

    options = layer_options(args)
    if args.check and args.report_only:
        print('--check needs the artifact on disk; drop --report-only', file=sys.stderr)
        return 2
    if options.get('CFG_DISPATCH_SHAPE') == 'match' and sys.version_info < (3, 10):
        # 产物里的 match 需要 3.10+；低版本按 table 构建（行号分派仍然生效，强度不降级）。
        # 报告里要写**实际口径**，所以覆盖值本身也改掉，而不是只在 stderr 上提醒一句。
        print('note: match needs 3.10+, building as table on {}'.format(
            '.'.join(str(part) for part in sys.version_info[:2])), file=sys.stderr)
        options['CFG_DISPATCH_SHAPE'] = 'table'

    try:
        result = flatten_module(
            text, seed=args.seed, profile=args.profile,
            filename=source_path.name, layers=options,
        )
    except (SyntaxError, ValueError) as error:
        print('flatten refused: {}'.format(error), file=sys.stderr)
        return 1

    if not args.report_only:
        write_text(output_path, result.source)

    check_report = None
    if args.check:
        reference, failure = run_script(source_path, args.check_timeout)
        if failure:
            check_report = {'status': 'error', 'detail': 'original: ' + failure}
        else:
            candidate, failure = run_script(output_path, args.check_timeout)
            if failure:
                check_report = {'status': 'error', 'detail': 'artifact: ' + failure}
            elif candidate == reference:
                check_report = {
                    'status': 'match', 'returncode': reference[0],
                    'stdout_bytes': len(reference[1].encode('utf-8')),
                }
            else:
                check_report = {
                    'status': 'mismatch',
                    'original': {'returncode': reference[0], 'stdout': reference[1][:200]},
                    'artifact': {'returncode': candidate[0], 'stdout': candidate[1][:200]},
                }

    report = {
        'schema': 'pyobfuscator-flatten-v1',
        'input': str(source_path),
        'output': None if args.report_only else str(output_path),
        'input_encoding': encoding,
        'seed': args.seed,
        'profile': result.profile,
        'python': list(result.python),
        'layers': result.layers,
        'stats': result.stats,
        'input_bytes': result.input_bytes,
        'output_bytes': result.output_bytes,
        'check': check_report,
    }

    if args.report:
        write_text(Path(args.report),
                   json.dumps(report, indent=2, sort_keys=True) + '\n')
    if not args.quiet:
        stats = result.stats
        layers = result.layers
        print('input      : {} ({} bytes, {})'.format(
            source_path, result.input_bytes, encoding))
        if not args.report_only:
            print('output     : {} ({} bytes, x{:.1f})'.format(
                output_path, result.output_bytes,
                result.output_bytes / max(1, result.input_bytes)))
        print('python     : {}'.format('.'.join(str(part) for part in result.python)))
        print('profile    : {} (seed {})'.format(result.profile, result.seed))
        print('layers     : dims={}, detours={}, shape={}, retable={}, detour-cond={}'.format(
            layers.get('CFG_STATE_DIMENSIONS'), layers.get('CFG_DETOUR_BLOCKS_PER_REAL'),
            layers.get('CFG_DISPATCH_SHAPE'), layers.get('CFG_RETABLE_EVERY'),
            'runtime' if layers.get('CFG_USE_OPAQUE_EQUALITY') else 'constant',
        ))
        print('functions  : {}/{} flattened'.format(
            stats.get('flattened_functions', 0), stats.get('functions_seen', 0)))
        skipped = [
            (name[len('skipped_'):], value) for name, value in sorted(stats.items())
            if name.startswith('skipped_') and value
        ]
        if skipped:
            print('skipped    : {}'.format(
                ', '.join('{}={}'.format(name, value) for name, value in skipped)))
        print('states     : {} (extras {}), clones={}, relays={}, detours={}, '
              'descriptors={}'.format(
                  stats.get('state_blocks', 0), stats.get('extra_states', 0),
                  stats.get('clones', 0), stats.get('relays', 0),
                  stats.get('detours', 0), stats.get('descriptors', 0)))
        if check_report is not None:
            if check_report['status'] == 'match':
                print('check      : MATCH (rc {}), stdout {} bytes identical'.format(
                    check_report['returncode'], check_report['stdout_bytes']))
            elif check_report['status'] == 'mismatch':
                print('check      : MISMATCH')
                print('  original : rc {} {!r}'.format(
                    check_report['original']['returncode'],
                    check_report['original']['stdout'][:80]))
                print('  artifact : rc {} {!r}'.format(
                    check_report['artifact']['returncode'],
                    check_report['artifact']['stdout'][:80]))
            else:
                print('check      : ERROR {}'.format(check_report['detail']))

    if check_report is not None and check_report['status'] != 'match':
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
