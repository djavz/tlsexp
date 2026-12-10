import sqlite3
from pathlib import Path

SCHEMA = '''
CREATE TABLE IF NOT EXISTS checks (
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    checked_at TEXT NOT NULL,
    not_after TEXT,
    days_left INTEGER,
    status TEXT NOT NULL,
    PRIMARY KEY (host, port)
);
'''


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def close(self):
        self.conn.close()

    def record(self, result: dict):
        self.conn.execute(
            '''
            INSERT INTO checks (host, port, checked_at, not_after, days_left, status)
            VALUES (?, ?, datetime('now'), ?, ?, ?)
            ON CONFLICT(host, port) DO UPDATE SET
                checked_at = excluded.checked_at,
                not_after = excluded.not_after,
                days_left = excluded.days_left,
                status = excluded.status
            ''',
            (
                result['host'],
                result['port'],
                result.get('not_after'),
                result.get('days_left'),
                result['status'],
            ),
        )
        self.conn.commit()

    def recent(self, limit: int = 20):
        rows = self.conn.execute(
            'SELECT host, port, checked_at, not_after, days_left, status '
            'FROM checks ORDER BY checked_at DESC, host ASC LIMIT ?',
            (limit,),
        )
        return [dict(row) for row in rows]
