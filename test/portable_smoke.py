#!/usr/bin/env python3

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

def _run(command, cwd, stdin, timeout):
    return subprocess.run(
        command,
        cwd=str(cwd),
        input=stdin,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding='utf-8',
        errors='backslashreplace',
        timeout=timeout,
    )

def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Run a portable PyObfuscator cross-interpreter smoke test',
    )
    parser.add_argument('source', type=Path, help='Python 3.9-compatible source file')
    parser.add_argument('--generator', default=sys.executable, help='Python used to run obfuscator.py')
    parser.add_argument('--runner', default=sys.executable, help='Python used to execute source and output')
    parser.add_argument('--profile', default='adaptive', choices=('adaptive', 'maximum'))
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--stdin-file', type=Path, help='Optional UTF-8 stdin fixture')
    parser.add_argument('--timeout', type=float, default=30.0)
    parser.add_argument('-o', '--output', type=Path, help='Keep generated output at this path')
    args = parser.parse_args(argv)

    source = args.source.resolve()
    if not source.is_file():
        parser.error('source file does not exist: {}'.format(source))
    stdin = ''
    if args.stdin_file is not None:
        try:
            stdin = args.stdin_file.read_text(encoding='utf-8')
        except (OSError, UnicodeError) as exc:
            parser.error('cannot read stdin fixture: {}'.format(exc))

    baseline = _run([args.runner, str(source)], source.parent, stdin, args.timeout)
    with tempfile.TemporaryDirectory(prefix='pyobf-portable-') as directory:
        output = args.output.resolve() if args.output else Path(directory) / 'protected.py'
        generated = _run(
            [
                args.generator, str(ROOT / 'obfuscator.py'), str(source),
                '-o', str(output), '-s', str(args.seed), '--profile', args.profile,
                '-q',
            ],
            ROOT,
            '',
            args.timeout,
        )
        if generated.returncode != 0:
            sys.stderr.write(generated.stdout + generated.stderr)
            return generated.returncode or 1
        protected = _run([args.runner, str(output)], output.parent, stdin, args.timeout)

    if (
        protected.returncode != baseline.returncode
        or protected.stdout != baseline.stdout
        or protected.stderr != baseline.stderr
    ):
        sys.stderr.write('FAIL: portable cross-interpreter semantic mismatch\n')
        sys.stderr.write('baseline returncode={} stdout={!r} stderr={!r}\n'.format(
            baseline.returncode, baseline.stdout, baseline.stderr,
        ))
        sys.stderr.write('protected returncode={} stdout={!r} stderr={!r}\n'.format(
            protected.returncode, protected.stdout, protected.stderr,
        ))
        return 1

    print(
        'PASS: generator={} runner={} profile={} seed={} output={}'.format(
            args.generator, args.runner, args.profile, args.seed,
            args.output or '<temporary>',
        )
    )
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
