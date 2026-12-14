import ssl
import tempfile
import unittest
from pathlib import Path

from tlsexp.cli import cert_days_left, classify, load_targets, parse_target
from tlsexp.store import Store


class ParseTargetTest(unittest.TestCase):
    def test_default_port(self):
        self.assertEqual(parse_target('api.internal'), ('api.internal', 443))

    def test_explicit_port(self):
        self.assertEqual(parse_target('mail.internal:8443'), ('mail.internal', 8443))

    def test_comment_is_ignored(self):
        self.assertIsNone(parse_target('# api.internal'))

    def test_bad_port(self):
        with self.assertRaises(ValueError):
            parse_target('api.internal:http')


class DaysLeftTest(unittest.TestCase):
    def test_whole_days(self):
        now = ssl.cert_time_to_seconds('Dec 25 00:00:00 2029 GMT')
        days = cert_days_left('Jan  1 00:00:00 2030 GMT', now=now)
        self.assertEqual(days, 7)


class ClassifyTest(unittest.TestCase):
    def test_expired(self):
        self.assertEqual(classify(-1, 21), 'expired')

    def test_expiring(self):
        self.assertEqual(classify(20, 21), 'expiring')

    def test_ok_at_threshold(self):
        self.assertEqual(classify(21, 21), 'ok')


class LoadTargetsTest(unittest.TestCase):
    def test_skips_comments_and_blank_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'hosts.txt'
            path.write_text('# comment\napi.internal\n\nmail.internal:8443\n', encoding='utf-8')
            self.assertEqual(load_targets(path), [('api.internal', 443), ('mail.internal', 8443)])


class StoreTest(unittest.TestCase):
    def test_upsert_keeps_latest_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            with Store(Path(tmp) / 'checks.sqlite3') as store:
                store.record({
                    'host': 'api.internal',
                    'port': 443,
                    'not_after': 'Jan  1 00:00:00 2030 GMT',
                    'days_left': 30,
                    'status': 'ok',
                })
                store.record({
                    'host': 'api.internal',
                    'port': 443,
                    'not_after': 'Jan  1 00:00:00 2030 GMT',
                    'days_left': 2,
                    'status': 'expiring',
                })
                rows = store.recent()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['status'], 'expiring')
            self.assertEqual(rows[0]['days_left'], 2)
