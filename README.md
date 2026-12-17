# tlsexp

Check TLS certificate expiry for a host list. Results are kept in SQLite so you can see the last status per target without rerunning every host. The process exits non-zero when any certificate is below the `--days` threshold.

## Quick start

```sh
python -m tlsexp hosts.txt --days 21
```

`hosts.txt` is one target per line. Blank lines and `#` comments are skipped. A bare host uses port 443; `host:port` is accepted.

```text
# production endpoints
api.internal
mail.internal:8443
```

Sample output:

```text
$ python -m tlsexp hosts.txt --days 21
api.internal:443      34d ok        Nov  2 12:00:00 2026 GMT
mail.internal:8443     8d expiring  Oct  7 12:00:00 2026 GMT
```

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | every target is at or above `--days` |
| 1 | at least one target is expiring, expired, or unreachable |
| 2 | input file, argument, or store setup failed |

## How it works

The checker opens a TLS connection, reads the peer certificate, and converts `notAfter` into a whole-day count. It never writes the certificate body; only host, port, timestamp, expiry text, days left, and status are stored.

Each run upserts one row per `host:port` in `tlsexp.sqlite3`. The store is intentionally small and disposable.

## Options

| Flag | Default | Notes |
| --- | --- | --- |
| `--days` | `21` | Warn when days left is below this value. |
| `--timeout` | `5.0` | Socket timeout in seconds. |
| `--db` | `tlsexp.sqlite3` | SQLite file for the latest result per target. |
| `--json` | off | Print structured results instead of the table. |

## Store schema

```sql
CREATE TABLE checks (
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    checked_at TEXT NOT NULL,
    not_after TEXT,
    days_left INTEGER,
    status TEXT NOT NULL,
    PRIMARY KEY (host, port)
);
```

## Development

```sh
git clone https://github.com/djavz/tlsexp
cd tlsexp
python -m unittest discover -s tests
```

The package uses only the Python standard library. Network calls are isolated in `check_target`; parsing, classification, and storage are unit tested.

## Limits

This is a point-in-time check, not a daemon. It does not verify chain trust beyond the default Python context, does not follow redirects, and does not inspect SNI beyond the host name you provide. Run it from cron or a pre-deploy hook if you need repeated checks.
