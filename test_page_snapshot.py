from contextlib import closing
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

from page_snapshot import InvalidWAL, reconstruct
from sample import captures, query


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.base, self.wal = captures(self.root)

    def test_reopen_selected_and_latest_commits(self):
        expectations = {0: [('north', 6)], 1: [('north', 11)], 2: [('north', 17), ('south', 9)]}
        for commit, rows in expectations.items():
            with self.subTest(commit=commit):
                result = reconstruct(self.base, self.wal, commit=commit)
                self.assertEqual((result.commits, result.selected, result.discarded_tail), (2, commit, None))
                self.assertEqual(query(self.root, result.image), rows)
        self.assertEqual(query(self.root, reconstruct(self.base, self.wal).image), expectations[2])

    def test_partial_next_commit_uses_prior_committed_pages(self):
        result = reconstruct(self.base, self.wal[:-1])
        self.assertEqual((result.commits, result.discarded_tail), (1, 'partial frame'))
        self.assertEqual(query(self.root, result.image), [('north', 11)])
        with self.assertRaisesRegex(InvalidWAL, 'commit unavailable'):
            reconstruct(self.base, self.wal[:-1], commit=2)

    def test_bad_frame_rejected_and_old_salt_suffix_ignored(self):
        data = bytearray(self.wal)
        data[-1] ^= 1
        with self.assertRaisesRegex(InvalidWAL, 'frame checksum mismatch'):
            reconstruct(self.base, data)
        stale = bytearray(self.wal[32:32 + 24 + 512])
        stale[8] ^= 1
        result = reconstruct(self.base, self.wal + stale)
        self.assertEqual((result.selected, result.discarded_tail), (2, 'different WAL generation'))
        self.assertEqual(query(self.root, result.image), [('north', 17), ('south', 9)])

    def test_rejects_incompatible_page_size(self):
        data = bytearray(self.wal)
        struct.pack_into('>I', data, 8, 4096)
        with self.assertRaisesRegex(InvalidWAL, 'page size mismatch'):
            reconstruct(self.base, data)

    def test_pages_from_real_uncommitted_spill_are_ignored(self):
        path = self.root / 'spill.sqlite'
        with closing(sqlite3.connect(path)) as writer:
            writer.execute('PRAGMA journal_mode=WAL')
            writer.execute('CREATE TABLE payload (body BLOB)')
            writer.execute('PRAGMA wal_checkpoint(TRUNCATE)')
            base = path.read_bytes()
            writer.execute('PRAGMA cache_size=3')
            writer.execute('BEGIN IMMEDIATE')
            writer.execute('INSERT INTO payload VALUES (zeroblob(131072))')
            wal = Path(str(path) + '-wal').read_bytes()
            self.assertGreater(len(wal), 32)
            result = reconstruct(base, wal)
            self.assertEqual((result.selected, result.discarded_tail, result.image), (0, 'uncommitted frames', base))
            writer.rollback()
