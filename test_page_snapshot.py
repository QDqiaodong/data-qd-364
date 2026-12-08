from contextlib import closing
from pathlib import Path
import sqlite3
import struct
from tempfile import TemporaryDirectory
import unittest

import page_snapshot
from page_snapshot import (ArchiveSpace, CommitUnavailable, InvalidWAL,
                           create_archive, open_archive, reconstruct)
from sample import captures, history, query


def _image(view):
    return b''.join(view.read_page(n) for n in range(1, view.page_count + 1))


def _flip_payload(wal, frame_index):
    """Flip a payload byte of a complete same-generation frame."""
    data = bytearray(wal)
    magic, version, size, _, _, _, _, _ = page_snapshot.HEADER.unpack_from(data)
    stride = page_snapshot.FRAME.size + size
    offset = 32 + frame_index * stride + page_snapshot.FRAME.size
    data[offset] ^= 1
    return bytes(data)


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


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.base, self.spilled, self.clean = history(self.root)
        self.archive_root = self.root / 'archive'

    def _open(self, wal=None, confirmed=8):
        archive = create_archive(self.archive_root, self.base,
                                 self.clean if wal is None else wal,
                                 confirmed_commit=confirmed)
        self.addCleanup(archive.close)
        return archive

    def test_creates_verifiable_commits_and_a_bounded_self_contained_archive(self):
        archive = self._open(self.spilled)
        self.assertEqual((archive.latest, archive.floor, archive.discarded_tail),
                         (8, 0, 'frame checksum mismatch'))
        expectations = {2: {'bulk': 0, 'north': 2},
                        6: {'north': 4},
                        8: {'bulk': 8, 'north': 4}}
        for commit, readings in expectations.items():
            view = archive.open_view(commit)
            image = _image(view)
            with self.subTest(commit=commit):
                rowset = {(name, reading) for name, reading, _ in
                          query(self.root, image)}
                self.assertEqual(rowset, set(readings.items()))
            view.close()
        total = len(self.base) + len(self.clean)
        self.assertLessEqual(
            sum(p.stat().st_size for p in self.archive_root.iterdir() if p.is_file()),
            2 * total + 256 * 1024)

    def test_bad_checksum_before_confirmation_rejects_the_capture(self):
        before = _flip_payload(self.clean, 4)
        self.assertEqual(page_snapshot._scan_wal(self.base, before)[3], 4)
        with self.assertRaisesRegex(InvalidWAL, 'confirmed commit'):
            create_archive(self.archive_root, self.base, before, confirmed_commit=8)
        self.assertFalse((self.archive_root / 'archive.json').exists())

    def test_archive_survives_input_removal_and_commit_zero(self):
        archive = self._open()
        view = archive.open_view(0)
        self.assertEqual(_image(view), self.base)
        view.close()
        archive.close()
        reopened = open_archive(self.archive_root)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.latest, 8)
        with self.assertRaises(CommitUnavailable):
            reopened.open_view(9)

    def test_views_are_isolated_after_shrink_and_regrow(self):
        archive = self._open()
        grown = archive.open_view(8)
        self.assertEqual(grown.page_count, len(self.base) // 4096)
        shrunk = archive.open_view(6)
        self.assertEqual(shrunk.page_count, 3)
        self.assertLess(shrunk.page_count, grown.page_count)
        for view in (grown, shrunk):
            with self.subTest(commit=view is grown):
                with self.assertRaises(IndexError):
                    view.read_page(view.page_count + 1)
                with self.assertRaises(IndexError):
                    view.read_page(0)
        shrunk.close()
        grown.close()
        with self.assertRaises(ValueError):
            shrunk.read_page(1)

    def test_close_closes_views(self):
        archive = self._open()
        view = archive.open_view(3)
        archive.close()
        with self.assertRaises(ValueError):
            view.read_page(1)

    def test_compact_discards_history_while_an_old_view_keeps_reading(self):
        archive = self._open()
        original = _image(archive.open_view(2))
        kept = archive.open_view(2)
        self.addCleanup(kept.close)
        archive.compact(8, max_bytes=768 * 1024)
        self.assertEqual(archive.floor, 8)
        self.assertEqual(_image(kept), original)
        with self.assertRaises(CommitUnavailable):
            archive.open_view(2)
        reopened = archive.open_view(8)
        self.addCleanup(reopened.close)
        self.assertEqual(_image(reopened), reconstruct(self.base, self.clean, commit=8).image)

    def test_budget_counts_the_pages_a_view_still_needs(self):
        archive = self._open()
        kept = archive.open_view(2)
        with self.assertRaises(ArchiveSpace):
            archive.compact(8, max_bytes=384 * 1024)
        self.assertEqual(archive.floor, 0)
        self.assertEqual(_image(kept), reconstruct(self.base, self.clean, commit=2).image)
        with self.assertRaises(CommitUnavailable):
            archive.open_view(9)
        archive.compact(8, max_bytes=768 * 1024)
        with self.assertRaises(ArchiveSpace):
            archive.compact(8, max_bytes=384 * 1024)
        self.assertEqual(archive.floor, 8)
        self.assertEqual(_image(kept), reconstruct(self.base, self.clean, commit=2).image)
        kept.close()
        archive.compact(8, max_bytes=384 * 1024)
        view = archive.open_view(8)
        self.addCleanup(view.close)
        self.assertEqual(_image(view), reconstruct(self.base, self.clean, commit=8).image)

    def test_compact_can_be_redone_at_the_current_floor(self):
        archive = self._open()
        archive.compact(4, max_bytes=1 << 20)
        self.assertEqual(archive.floor, 4)
        archive.compact(4, max_bytes=1 << 20)
        archive.compact(8, max_bytes=1 << 20)
        self.assertEqual(archive.floor, 8)
        for bad in (-1, 9, 100):
            with self.assertRaises(ValueError):
                archive.compact(bad, max_bytes=1 << 20)

    def test_before_publish_sees_the_unmoved_floor_and_survives_a_kill(self):
        archive = self._open()
        calls = []
        original = _image(archive.open_view(6))

        def pause():
            calls.append(archive.floor)
            self.assertEqual(archive.floor, 0)
            self.assertEqual(_image(archive.open_view(6)), original)
            raise SystemExit(9)

        with self.assertRaises(SystemExit):
            archive.compact(8, max_bytes=768 * 1024, before_publish=pause)
        self.assertEqual(calls, [0])
        self.assertEqual(archive.floor, 0)
        archive.close()

        reopened = open_archive(self.archive_root)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.floor, 0)
        view = reopened.open_view(6)
        with self.subTest(commit=6):
            self.assertEqual(_image(view), reconstruct(self.base, self.clean, commit=6).image)
        view.close()
        archived_size = sum(p.stat().st_size for p in self.archive_root.iterdir()
                            if p.is_file())
        reopened.compact(8, max_bytes=768 * 1024)
        self.assertEqual(reopened.floor, 8)
        after = sum(p.stat().st_size for p in self.archive_root.iterdir()
                    if p.is_file())
        self.assertLessEqual(after, 768 * 1024)


if __name__ == '__main__':
    unittest.main()
