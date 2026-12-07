from __future__ import annotations

import argparse
import json
import sys
from typing import List, NoReturn, Optional
from .engine import check_json_text
from .model import CheckReport


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise ValueError(message)


def format_text_report(report: CheckReport) -> str:
    lines = ['%s mode=%s events=%d errors=%d warnings=%d' % ('OK' if report.ok else 'FAIL', report.mode, report.event_count, report.error_count, report.warning_count)]
    lines.extend('%s %s %s: %s' % ('ERROR' if f.severity == 'error' else 'WARN', f.code, f.location, f.message) for f in report.findings)
    return '\n'.join(lines) + '\n'


def format_json_report(report: CheckReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + '\n'


def run_cli(argv: List[str], stdin_text: Optional[str] = None) -> int:
    parser = Parser(prog='cloudevents-check')
    parser.add_argument('file')
    parser.add_argument('--mode', choices=('auto', 'event', 'batch', 'http'), default='auto')
    parser.add_argument('--json', action='store_true')
    try:
        args = parser.parse_args(argv)
    except ValueError as exc:
        print('usage error: ' + str(exc), file=sys.stderr)
        return 2
    try:
        if args.file == '-':
            text = stdin_text if stdin_text is not None else sys.stdin.read()
        else:
            with open(args.file, encoding='utf-8') as stream:
                text = stream.read()
    except (OSError, UnicodeError) as exc:
        print('input error: ' + str(exc), file=sys.stderr)
        return 2
    try:
        report = check_json_text(text, args.mode)
    except (ValueError, RecursionError) as exc:
        print('json error: ' + str(exc), file=sys.stderr)
        return 2
    sys.stdout.write(format_json_report(report) if args.json else format_text_report(report))
    return 0 if report.ok else 1


def main() -> int:
    return run_cli(sys.argv[1:])
