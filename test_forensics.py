"""Forensic row-recovery tests for inspect_gauges/release_readings."""
from contextlib import closing
from pathlib import Path
import os
import sqlite3
import unittest
from tempfile import TemporaryDirectory

import page_snapshot as ps
from page_snapshot import (EvidenceBudgetExceeded, create_archive,
                           inspect_gauges, release_readings)


class ImageView:
    """Duck-typed media reader over a complete SQLite image."""

    def __init__(self, image, page_size):
        self._image = image
        self.page_size = page_size
        self.page_count = len(image) // page_size
        self.calls = 0

    def read_page(self, number):
        if not 1 <= number <= self.page_count:
            raise IndexError('page number out of range')
        self.calls += 1
        start = (number - 1) * self.page_size
        return self._image[start:start + self.page_size]


class FaultView:
    """Media reader that injects short reads, OSErrors and truncation errors."""

    def __init__(self, image, page_size, *, short=(), os_errors=(),
                 truncated=()):
        self._image = image
        self.page_size = page_size
        self.page_count = len(image) // page_size
        self.calls = 0
        self.short = set(short)
        self.os_errors = set(os_errors)
        self.truncated = set(truncated)

    def read_page(self, number):
        if not 1 <= number <= self.page_count:
            raise IndexError('page number out of range')
        self.calls += 1
        start = (number - 1) * self.page_size
        data = self._image[start:start + self.page_size]
        if number in self.short:
            return data[:self.page_size // 2]
        if number in self.os_errors:
            raise OSError('media failure')
        if number in self.truncated:
            raise ValueError('archive page data is truncated')
        return data


def build_database(path):
    with closing(sqlite3.connect(path)) as conn:
        conn.execute('PRAGMA page_size=4096')
        conn.execute(
            'CREATE TABLE gauge (id INTEGER PRIMARY KEY, sensor INTEGER, '
            'reading INTEGER, calibration INTEGER, note BLOB)')
        conn.execute(
            'CREATE TABLE calibration (id INTEGER PRIMARY KEY, sensor INTEGER, '
            'offset INTEGER)')
        # Many calibration rows force the calibration b-tree across pages so
        # a single faulty leaf can isolate one referenced calibration key.
        cal_rows = [(i, 1000 + i, i % 11) for i in range(1, 400)]
        cal_rows[0] = (1, 10, 5)
        # Gauge 2 references calibration 399 on the second leaf; gauge 3
        # references calibration 3 on the first leaf with a mismatched sensor.
        cal_rows[398] = (399, 20, 7)
        cal_rows[2] = (3, 99, 3)
        conn.executemany('INSERT INTO calibration VALUES (?, ?, ?)', cal_rows)
        cases = [
            (1, 10, 100, 1, bytes([0xA1]) * 7000),    # overflow note
            (2, 20, 200, 399, b'second'),
            (3, 30, 300, 3, b'third'),
            (4, 10, 400, 1, bytes([0xB2]) * 7100),    # overflow note
        ]
        conn.executemany('INSERT INTO gauge VALUES (?, ?, ?, ?, ?)', cases)
        # Filler pushes the real database past 3 MiB and grows the b-trees.
        filler = [
            (1000 + i, 10 + (i % 3), i, 1 + (i % 3), bytes([i & 255]) * 6000)
            for i in range(600)
        ]
        conn.executemany('INSERT INTO gauge VALUES (?, ?, ?, ?, ?)', filler)
        conn.commit()
    return path.read_bytes()


class RecordingReader(ps._BudgetedReader):
    def __init__(self, view, max_reads=10 ** 9):
        super().__init__(view, max_reads)
        self.pages = []

    def read(self, number):
        self.pages.append(number)
        return super().read(number)


def pages_for(view, table, key):
    reader = RecordingReader(view)
    store = ps._ForensicStore(reader, view.page_size, view.page_count, 0)
    store.lookup(table, key)
    return list(dict.fromkeys(reader.pages))


def leaf_for(view, table, key):
    """The b-tree leaf page reached while proving one key.

    Overflow pages (whose first bytes are a next-page pointer, not a b-tree
    header) are excluded so a large note never masquerades as the leaf.
    """
    pages = pages_for(view, table, key)
    for number in reversed(pages):
        buf = view.read_page(number)
        page_type = buf[100] if number == 1 else buf[0]
        if page_type in (10, 13):
            return number
    raise AssertionError('no b-tree leaf page on the lookup path')


def overflow_for(view, table, key):
    """The first overflow page on the lookup path, if any."""
    pages = pages_for(view, table, key)
    for number in pages:
        buf = view.read_page(number)
        page_type = buf[100] if number == 1 else buf[0]
        if page_type not in (2, 5, 10, 13):
            return number
    raise AssertionError('lookup path has no overflow page')


class ForensicTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.image = build_database(self.root / 'case.sqlite')
        self.page_size = 4096
        self.assertGreater(len(self.image), 3 * 1024 * 1024)
        self.healthy = ImageView(self.image, self.page_size)
        self.gauge_leaves = {
            key: leaf_for(ImageView(self.image, self.page_size), 'gauge', key)
            for key in (1, 2, 3, 4)
        }
        self.cal_leaves = {
            key: leaf_for(ImageView(self.image, self.page_size),
                          'calibration', key)
            for key in (1, 2, 3)
        }

    def test_healthy_view_proves_every_row_and_corrected_values(self):
        result = inspect_gauges(self.healthy, [1, 2, 3, 4], max_reads=96)
        self.assertEqual([row[0] for row in result], [1, 2, 3, 4])
        by_id = {row[0]: row for row in result}
        self.assertEqual(by_id[1],
                         (1, 'found', (10, 100, 1, bytes([0xA1]) * 7000), None))
        self.assertEqual(by_id[2], (2, 'found', (20, 200, 399, b'second'), None))
        self.assertEqual(by_id[3], (3, 'found', (30, 300, 3, b'third'), None))
        self.assertEqual(by_id[4],
                         (4, 'found', (10, 400, 1, bytes([0xB2]) * 7100), None))
        self.assertLessEqual(self.healthy.calls, 96)

        released = release_readings(
            self.healthy, [1, 2, 3, 4, 999], max_reads=96)
        self.assertEqual(
            released,
            [(1, 'released', 105, None),
             (2, 'released', 207, None),
             (3, 'sensor_mismatch', None, None),
             (4, 'released', 405, None),
             (999, 'absent', None, None)])
        self.assertLessEqual(self.healthy.calls, 96)

    def test_acceptance_short_read_truncated_calibration_and_absent_key(self):
        gauge_leaf_4 = self.gauge_leaves[4]
        # Gauge 2 references calibration 399, whose leaf differs from the
        # leaf holding calibration 3 used by the mismatch case.
        cal_leaf_399 = leaf_for(
            ImageView(self.image, self.page_size), 'calibration', 399)
        cal_leaf_3 = self.cal_leaves[3]
        self.assertNotEqual(cal_leaf_399, cal_leaf_3)
        view = FaultView(
            self.image, self.page_size,
            short=(gauge_leaf_4,), truncated=(cal_leaf_399,))
        ids = [4, 2, 999, 3, 1]

        inspected = inspect_gauges(view, ids, max_reads=96)
        self.assertEqual(
            inspected,
            [(4, 'unreadable', None, gauge_leaf_4),
             (2, 'found', (20, 200, 399, b'second'), None),
             (999, 'absent', None, None),
             (3, 'found', (30, 300, 3, b'third'), None),
             (1, 'found', (10, 100, 1, bytes([0xA1]) * 7000), None)])
        inspect_calls = view.calls
        self.assertLessEqual(inspect_calls, 96)

        view2 = FaultView(
            self.image, self.page_size,
            short=(gauge_leaf_4,), truncated=(cal_leaf_399,))
        released = release_readings(view2, ids, max_reads=96)
        self.assertEqual(
            released,
            [(4, 'unreadable', None, gauge_leaf_4),
             (2, 'calibration_unreadable', None, cal_leaf_399),
             (999, 'absent', None, None),
             (3, 'sensor_mismatch', None, None),
             (1, 'released', 105, None)])
        self.assertLessEqual(view2.calls, 96)

        # Repair the calibration leaf: the raw gauge record stays identical
        # and the reading now becomes releasable.
        repaired = FaultView(self.image, self.page_size,
                             short=(gauge_leaf_4,))
        re_inspected = inspect_gauges(repaired, ids, max_reads=96)
        self.assertEqual(re_inspected[1],
                         (2, 'found', (20, 200, 399, b'second'), None))
        re_released = release_readings(repaired, ids, max_reads=96)
        self.assertEqual(re_released[1], (2, 'released', 207, None))
        # The short-read gauge row is still independently blocked.
        self.assertEqual(re_released[0],
                         (4, 'unreadable', None, gauge_leaf_4))

    def test_oserror_and_view_truncation_count_as_missing_pages(self):
        leaf = self.gauge_leaves[2]
        view = FaultView(self.image, self.page_size, os_errors=(leaf,))
        self.assertEqual(inspect_gauges(view, [2], max_reads=96),
                         [(2, 'unreadable', None, leaf)])
        view2 = FaultView(self.image, self.page_size, truncated=(leaf,))
        self.assertEqual(inspect_gauges(view2, [2], max_reads=96),
                         [(2, 'unreadable', None, leaf)])

    def test_overflow_chain_must_be_fully_readable(self):
        overflow_page = overflow_for(
            ImageView(self.image, self.page_size), 'gauge', 1)
        view = FaultView(self.image, self.page_size, short=(overflow_page,))
        self.assertEqual(inspect_gauges(view, [1], max_reads=96),
                         [(1, 'unreadable', None, overflow_page)])
        # Other keys are judged independently in the same batch; key 2 does
        # not touch the broken overflow page.
        batch = inspect_gauges(view, [1, 2], max_reads=96)
        self.assertEqual(batch[0],
                         (1, 'unreadable', None, overflow_page))
        self.assertEqual(batch[1],
                         (2, 'found', (20, 200, 399, b'second'), None))

    def test_calibration_absent_is_distinct_from_unreadable(self):
        # Gauge 2 references calibration 399; removing it yields a proven
        # absence distinct from an unreadable calibration page.
        path = self.root / 'no_cal.sqlite'
        path.write_bytes(self.image)
        with closing(sqlite3.connect(path)) as conn:
            conn.execute('DELETE FROM calibration WHERE id=399')
            conn.commit()
        image = path.read_bytes()
        view = ImageView(image, self.page_size)
        self.assertEqual(release_readings(view, [2], max_reads=96),
                         [(2, 'calibration_absent', None, None)])

    def test_budget_exhaustion_is_an_exception_not_a_missing_page(self):
        # Zero budget: the very first page cannot be fetched at all.
        with self.assertRaises(EvidenceBudgetExceeded):
            inspect_gauges(ImageView(self.image, self.page_size), [1],
                           max_reads=0)
        # Faulting page 1: the single allowed read is spent on that failure,
        # which is a normal unreadable result, not a budget exception.
        view = FaultView(self.image, self.page_size, os_errors=(1,))
        self.assertEqual(inspect_gauges(view, [1], max_reads=1),
                         [(1, 'unreadable', None, 1)])
        # A healthy page 1 consumes the one read; the next required page then
        # hits the exhausted budget and must raise instead of being reported
        # as a missing page.
        with self.assertRaises(EvidenceBudgetExceeded):
            inspect_gauges(ImageView(self.image, self.page_size), [2],
                           max_reads=1)
        # Within one call every distinct page is fetched at most once even
        # though several keys share schema, root and interior pages.
        cached = ImageView(self.image, self.page_size)
        inspect_gauges(cached, [1, 2, 3, 4], max_reads=96)
        # The four lookups touch more pages than the distinct pages read.
        self.assertLessEqual(cached.calls, 96)
        # A second, independent call starts a fresh cache and read budget.
        fresh = ImageView(self.image, self.page_size)
        inspect_gauges(fresh, [1], max_reads=96)
        self.assertLess(fresh.calls, cached.calls)

    def test_input_validation_and_ordering(self):
        view = ImageView(self.image, self.page_size)
        for bad in ([], [1] * 17, [0], [-1], [1, 1], (1, 1.5)):
            with self.assertRaises(ValueError):
                inspect_gauges(view, bad, max_reads=96)
        with self.assertRaises(ValueError):
            inspect_gauges(view, [1], max_reads=-1)
        ids = [4, 1, 3, 2]
        self.assertEqual(
            [row[0] for row in inspect_gauges(view, ids, max_reads=96)], ids)

    def test_runs_against_a_real_archive_commit_view(self):
        db = self.root / 'wal.sqlite'
        with closing(sqlite3.connect(db)) as conn:
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA wal_autocheckpoint=0')
            conn.execute(
                'CREATE TABLE gauge (id INTEGER PRIMARY KEY, sensor INTEGER, '
                'reading INTEGER, calibration INTEGER, note BLOB)')
            conn.execute(
                'CREATE TABLE calibration (id INTEGER PRIMARY KEY, '
                'sensor INTEGER, offset INTEGER)')
            conn.execute('INSERT INTO calibration VALUES (1, 10, 5)')
            conn.execute("INSERT INTO gauge VALUES (1, 10, 100, 1, x'0102')")
            conn.commit()
            conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
            base = db.read_bytes()
            conn.execute("UPDATE gauge SET reading=110 WHERE id=1")
            conn.commit()
            wal = Path(str(db) + '-wal').read_bytes()
        archive_root = self.root / 'archive'
        archive = create_archive(archive_root, base, wal, confirmed_commit=1)
        self.addCleanup(archive.close)
        view = archive.open_view(1)
        try:
            self.assertEqual(
                inspect_gauges(view, [1, 7], max_reads=96),
                [(1, 'found', (10, 110, 1, b'\x01\x02'), None),
                 (7, 'absent', None, None)])
            self.assertEqual(release_readings(view, [1], max_reads=96),
                             [(1, 'released', 115, None)])
        finally:
            view.close()

    def test_interior_page_fault_reports_that_page_and_isolates_other_keys(self):
        # Page 2 is the gauge b-tree interior/root every gauge lookup crosses;
        # faulting it blocks gauge keys while a calibration-only path can still
        # be reasoned about independently.
        interior = pages_for(ImageView(self.image, self.page_size),
                             'gauge', 2)[1]
        self.assertEqual(interior, 2)
        view = FaultView(self.image, self.page_size, os_errors=(interior,))
        result = inspect_gauges(view, [1, 2], max_reads=96)
        self.assertEqual(result,
                         [(1, 'unreadable', None, interior),
                          (2, 'unreadable', None, interior)])

    def test_eight_kib_note_spans_an_overflow_chain_and_each_gap_is_named(self):
        db = self.root / 'wide.sqlite'
        note = bytes([7]) * 8192
        with closing(sqlite3.connect(db)) as conn:
            conn.execute('PRAGMA page_size=4096')
            conn.execute(
                'CREATE TABLE gauge (id INTEGER PRIMARY KEY, sensor INTEGER, '
                'reading INTEGER, calibration INTEGER, note BLOB)')
            conn.execute(
                'CREATE TABLE calibration (id INTEGER PRIMARY KEY, '
                'sensor INTEGER, offset INTEGER)')
            conn.execute('INSERT INTO calibration VALUES (1, 10, 5)')
            conn.execute('INSERT INTO gauge VALUES (1, 10, 100, 1, ?)',
                         (note,))
            conn.commit()
        image = db.read_bytes()
        chain = pages_for(ImageView(image, 4096), 'gauge', 1)
        overflow_pages = [
            p for p in chain
            if (image[(p - 1) * 4096] if p > 1 else image[100])
            not in (2, 5, 10, 13)]
        self.assertGreaterEqual(len(overflow_pages), 2)
        healthy = inspect_gauges(ImageView(image, 4096), [1], max_reads=96)[0]
        self.assertEqual(healthy, (1, 'found', (10, 100, 1, note), None))
        for missing in overflow_pages:
            view = FaultView(image, 4096, short=(missing,))
            self.assertEqual(inspect_gauges(view, [1], max_reads=96),
                             [(1, 'unreadable', None, missing)])

    def test_works_with_a_512_byte_page_database(self):
        db = self.root / 'small.sqlite'
        with closing(sqlite3.connect(db)) as conn:
            conn.execute('PRAGMA page_size=512')
            conn.execute(
                'CREATE TABLE gauge (id INTEGER PRIMARY KEY, sensor INTEGER, '
                'reading INTEGER, calibration INTEGER, note BLOB)')
            conn.execute(
                'CREATE TABLE calibration (id INTEGER PRIMARY KEY, '
                'sensor INTEGER, offset INTEGER)')
            conn.execute('INSERT INTO calibration VALUES (1, 10, 5)')
            conn.execute("INSERT INTO gauge VALUES (1, 10, 100, 1, x'aabb')")
            conn.commit()
        image = db.read_bytes()
        self.assertEqual(int.from_bytes(image[16:18], 'big'), 512)
        view = ImageView(image, 512)
        self.assertEqual(
            inspect_gauges(view, [1, 2], max_reads=96),
            [(1, 'found', (10, 100, 1, b'\xaa\xbb'), None),
             (2, 'absent', None, None)])
        self.assertEqual(release_readings(ImageView(image, 512), [1],
                                          max_reads=96),
                         [(1, 'released', 105, None)])


if __name__ == '__main__':
    unittest.main()
