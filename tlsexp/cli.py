import argparse
import datetime as dt
import json
import socket
import ssl
import sys
from pathlib import Path

from .store import Store

DEFAULT_PORT = 443


def parse_target(raw: str):
    line = raw.strip()
    if not line or line.startswith('#'):
        return None
    host, sep, port_text = line.partition(':')
    host = host.strip()
    if not host:
        raise ValueError('empty host')
    if not sep:
        return host, DEFAULT_PORT
    port_text = port_text.strip()
    if not port_text.isdigit():
        raise ValueError(f'invalid port: {port_text!r}')
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError(f'port out of range: {port}')
    return host, port


def load_targets(path: Path):
    targets = []
    for number, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        try:
            target = parse_target(raw)
        except ValueError as exc:
            raise ValueError(f'{path}:{number}: {exc}') from exc
        if target is not None:
            targets.append(target)
    if not targets:
        raise ValueError(f'{path}: no targets found')
    return targets


def cert_days_left(not_after: str, now: float | None = None) -> int:
    expires = ssl.cert_time_to_seconds(not_after)
    current = dt.datetime.now(dt.timezone.utc).timestamp() if now is None else now
    return int((expires - current) // 86400)


def classify(days_left: int, threshold: int) -> str:
    if days_left < 0:
        return 'expired'
    if days_left < threshold:
        return 'expiring'
    return 'ok'


def check_target(host: str, port: int, timeout: float) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    not_after = cert.get('notAfter')
    if not not_after:
        raise ValueError('certificate has no notAfter field')
    days_left = cert_days_left(not_after)
    return {
        'host': host,
        'port': port,
        'not_after': not_after,
        'days_left': days_left,
    }


def format_row(result: dict) -> str:
    host = result['host']
    port = result['port']
    days = result.get('days_left')
    days_text = '  ??' if days is None else f'{days:>4}'
    status = result['status']
    note = result.get('not_after') or result.get('error') or ''
    return f'{host}:{port} {days_text}d {status:<9} {note}'


def run(hosts_path: Path, threshold: int, timeout: float, db_path: Path, as_json: bool) -> int:
    targets = load_targets(hosts_path)
    results = []
    with Store(db_path) as store:
        for host, port in targets:
            try:
                item = check_target(host, port, timeout)
                item['status'] = classify(item['days_left'], threshold)
            except (OSError, ssl.SSLError, ValueError) as exc:
                item = {
                    'host': host,
                    'port': port,
                    'not_after': None,
                    'days_left': None,
                    'status': 'error',
                    'error': str(exc),
                }
            results.append(item)
            store.record(item)
    if as_json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        for item in results:
            print(format_row(item))
    return 0 if all(item['status'] == 'ok' for item in results) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='tlsexp',
        description='Check TLS certificate expiry for a host list.',
    )
    parser.add_argument('hosts', type=Path, help='file with host or host:port entries')
    parser.add_argument('--days', type=int, default=21, help='warn below this many days')
    parser.add_argument('--timeout', type=float, default=5.0, help='socket timeout in seconds')
    parser.add_argument('--db', type=Path, default=Path('tlsexp.sqlite3'), help='SQLite history path')
    parser.add_argument('--json', action='store_true', help='print JSON results')
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.days < 0:
        print('tlsexp: --days must be zero or greater', file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print('tlsexp: --timeout must be greater than zero', file=sys.stderr)
        return 2
    try:
        return run(args.hosts, args.days, args.timeout, args.db, args.json)
    except (OSError, ValueError) as exc:
        print(f'tlsexp: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
