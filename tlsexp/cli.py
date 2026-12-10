import argparse
import datetime as dt
import socket
import ssl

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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='tlsexp',
        description='Check TLS certificate expiry for a host list.',
    )
    parser.add_argument('hosts', type=str, help='file with host or host:port entries')
    parser.add_argument('--days', type=int, default=21, help='warn below this many days')
    parser.add_argument('--timeout', type=float, default=5.0, help='socket timeout in seconds')
    parser.add_argument('--db', type=str, default='tlsexp.sqlite3', help='SQLite history path')
    parser.add_argument('--json', action='store_true', help='print JSON results')
    return parser
