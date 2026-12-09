"""Acceptance tests for recover_pair / reconcile_acknowledged.

The group-evidence packages are assembled from real SQLite baseline and
committed images plus exactly the SQLite 3 DELETE/super-journal byte layout
(validated here by running real SQLite group recovery over the assembled site
tree as an independent oracle).
"""
from contextlib import closing
import hashlib
import json
import os
import shutil
import sqlite3
import struct
import unittest
from tempfile import TemporaryDirectory

from page_snapshot import (AcknowledgementConflict, PairEvidenceError,
                           recover_pair, reconcile_acknowledged)

MAGIC = b'\xd9\xd5\x05\xf9\x20\xa1\x63\xd7'
PENDING_BYTE = 0x40000000
BOOK_2 = (2, 20, 200, 7)


def read_bytes(path):
    with open(path, 'rb') as handle:
        return handle.read()


def sha256_file(path):
    return hashlib.sha256(read_bytes(path)).hexdigest()


def checksum(page, initial):
    cksum = initial & 0xffffffff
    i = len(page) - 200
    while i > 0:
        cksum = (cksum + page[i]) & 0xffffffff
        i -= 200
    return cksum


def make_baseline(directory, page_size=4096):
    """Create the pre-incident gauge/calibration libraries with id=1."""
    directory = os.path.join(directory, 'base')
    os.makedirs(directory)
    gauge = os.path.join(directory, 'gauge.sqlite')
    calibration = os.path.join(directory, 'calibration.sqlite')
    with closing(sqlite3.connect(gauge)) as con:
        con.execute(f'PRAGMA page_size={page_size}')
        con.execute('CREATE TABLE gauge (id INTEGER PRIMARY KEY, sensor INTEGER, '
                    'reading INTEGER, calibration INTEGER, note BLOB)')
        con.execute("INSERT INTO gauge VALUES (1, 10, 100, 1, x'6e6f7465')")
        con.commit()
    with closing(sqlite3.connect(calibration)) as con:
        con.execute(f'PRAGMA page_size={page_size}')
        con.execute('CREATE TABLE calibration (id INTEGER PRIMARY KEY, '
                    'sensor INTEGER, offset INTEGER)')
        con.execute('INSERT INTO calibration VALUES (1, 10, 5)')
        con.commit()
    return gauge, calibration


def make_committed_images(base_gauge, base_cal, work_dir):
    """Run the real cross-database id=2 transaction on a copy."""
    os.makedirs(work_dir, exist_ok=True)
    gauge = os.path.join(work_dir, 'gauge.sqlite')
    calibration = os.path.join(work_dir, 'calibration.sqlite')
    shutil.copy2(base_gauge, gauge)
    shutil.copy2(base_cal, calibration)
    with closing(sqlite3.connect(gauge)) as con:
        con.execute('PRAGMA journal_mode=DELETE')
        con.execute('PRAGMA synchronous=FULL')
        con.execute('ATTACH DATABASE ? AS cal', (calibration,))
        con.execute('BEGIN')
        con.execute('INSERT INTO cal.calibration VALUES (2, 20, 7)')
        con.execute("INSERT INTO gauge VALUES (2, 20, 200, 2, x'')")
        con.commit()
    return gauge, calibration


def build_participant_journal(baseline_main, super_site, page_size,
                              modified_pages=(2, 1)):
    """Assemble a finalized two-record DELETE journal with an SJ trailer.

    ``modified_pages`` are table-leaf then page-1 before-images, matching the
    order SQLite writes them for the id=2 transaction.
    """
    n_pages = len(baseline_main) // page_size
    init = 0x12345678 ^ (n_pages * 0x9e3779b9) & 0xffffffff
    header = bytearray(512)
    header[0:8] = MAGIC
    struct.pack_into('>I', header, 8, len(modified_pages))
    struct.pack_into('>I', header, 12, init)
    struct.pack_into('>I', header, 16, n_pages)
    struct.pack_into('>I', header, 20, 512)
    struct.pack_into('>I', header, 24, page_size)
    out = bytearray(header)
    for pgno in modified_pages:
        page = baseline_main[(pgno - 1) * page_size:pgno * page_size]
        out += struct.pack('>I', pgno) + page + struct.pack(
            '>I', checksum(page, init))
    trailer_at = ((len(out) - 1) // 512 + 1) * 512
    if len(out) < trailer_at:
        out += b'\x00' * (trailer_at - len(out))
    name = super_site.encode('utf-8')
    cksum = sum(name) & 0xffffffff
    sj_pgno = PENDING_BYTE // page_size + 1
    out += struct.pack('>I', sj_pgno) + name
    out += struct.pack('>I', len(name)) + struct.pack('>I', cksum) + MAGIC
    return bytes(out)


def run_sqlite_oracle(site_dir):
    """Open both site DBs with real SQLite so its group recovery runs."""
    rows = {}
    for label in ('gauge', 'calibration'):
        path = os.path.join(site_dir, f'{label}.sqlite')
        with closing(sqlite3.connect(path)) as con:
            rows[label] = con.execute(f'SELECT id FROM {label} ORDER BY id').fetchall()
            assert con.execute('PRAGMA integrity_check').fetchone() == ('ok',)
    return rows


class PairRecoveryTests(unittest.TestCase):
    def setUp(self):
        self._td = TemporaryDirectory()
        self.root = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def _package(self, mode):
        """Build one evidence package; mode is 'present' or 'absent'."""
        case = os.path.join(self.root, mode)
        site = os.path.join(case, 'site')
        moved = os.path.join(case, 'moved')
        os.makedirs(site)
        base_g, base_c = make_baseline(case)
        base_g_bytes = read_bytes(base_g)
        base_c_bytes = read_bytes(base_c)
        commit_g, commit_c = make_committed_images(
            base_g, base_c, os.path.join(case, 'commit'))
        comm_g = read_bytes(commit_g)
        comm_c = read_bytes(commit_c)

        site_g = os.path.join(site, 'gauge.sqlite')
        site_c = os.path.join(site, 'calibration.sqlite')
        site_gj = site_g + '-journal'
        site_cj = site_c + '-journal'
        super_site = os.path.join(site, 'gauge.sqlite-mjTEST00009AB')
        # The frozen scene carries the committed main images.
        with open(site_g, 'wb') as fh:
            fh.write(comm_g)
        with open(site_c, 'wb') as fh:
            fh.write(comm_c)
        gj = build_participant_journal(base_g_bytes, super_site, 4096)
        cj = build_participant_journal(base_c_bytes, super_site, 4096)
        with open(site_gj, 'wb') as fh:
            fh.write(gj)
        with open(site_cj, 'wb') as fh:
            fh.write(cj)
        if mode == 'present':
            super_data = site_gj.encode() + b'\x00' + site_cj.encode() + b'\x00'
            with open(super_site, 'wb') as fh:
                fh.write(super_data)

        # Collector move: identical bytes under the moved directory.
        os.makedirs(moved)
        moved_files = {}
        for src, name in ((site_g, 'gauge.sqlite'), (site_c, 'calibration.sqlite'),
                          (site_gj, 'gauge.sqlite-journal'),
                          (site_cj, 'calibration.sqlite-journal')):
            dst = os.path.join(moved, name)
            shutil.copy2(src, dst)
            moved_files[os.path.basename(src)] = dst
        super_moved = None
        if mode == 'present':
            super_moved = os.path.join(moved, os.path.basename(super_site))
            shutil.copy2(super_site, super_moved)

        digests = {}
        for site_path in (site_g, site_c, site_gj, site_cj):
            digests[site_path] = sha256_file(moved_files[os.path.basename(site_path)])
        if mode == 'present':
            digests[super_site] = sha256_file(super_moved)
        evidence = {
            'participants': {'gauge': site_g, 'calibration': site_c},
            'sha256': digests,
            'super_journal': [super_site, mode, super_moved],
        }
        captures = {
            'gauge': [moved_files['gauge.sqlite'], moved_files['gauge.sqlite-journal']],
            'calibration': [moved_files['calibration.sqlite'],
                            moved_files['calibration.sqlite-journal']],
        }
        return {
            'case': case, 'site': site, 'moved': moved, 'captures': captures,
            'evidence': evidence, 'base_g': base_g_bytes, 'base_c': base_c_bytes,
            'comm_g': comm_g, 'comm_c': comm_c, 'super_site': super_site,
        }

    def test_present_super_journal_rolls_both_back_byte_exact(self):
        pkg = self._package('present')
        # Independent oracle: real SQLite group recovery on the assembled site.
        oracle_rows = run_sqlite_oracle(pkg['site'])
        self.assertEqual(oracle_rows, {'gauge': [(1,)], 'calibration': [(1,)]})
        oracle_g = read_bytes(os.path.join(pkg['site'], 'gauge.sqlite'))
        oracle_c = read_bytes(os.path.join(pkg['site'], 'calibration.sqlite'))
        self.assertEqual(oracle_g, pkg['base_g'])
        self.assertEqual(oracle_c, pkg['base_c'])

        target = os.path.join(pkg['case'], 'target')
        gp, cp = recover_pair(pkg['captures'], pkg['evidence'], target)
        self.assertEqual((gp, cp), (os.path.join(target, 'gauge.sqlite'),
                                     os.path.join(target, 'calibration.sqlite')))
        self.assertEqual(read_bytes(gp), oracle_g)
        self.assertEqual(read_bytes(cp), oracle_c)
        with closing(sqlite3.connect(gp)) as con:
            self.assertEqual(con.execute('SELECT id FROM gauge ORDER BY id').fetchall(),
                             [(1,)])
        with closing(sqlite3.connect(cp)) as con:
            self.assertEqual(con.execute('SELECT id FROM calibration ORDER BY id').fetchall(),
                             [(1,)])

        # The same confirmation book inserts exactly one new pair.
        self.assertEqual(reconcile_acknowledged((gp, cp), [BOOK_2]), (1, 0))
        self.assertEqual(reconcile_acknowledged((gp, cp), [BOOK_2]), (0, 1))
        with closing(sqlite3.connect(gp)) as con:
            self.assertEqual(
                con.execute('SELECT sensor, reading, calibration, note FROM gauge WHERE id=2')
                .fetchone(), (20, 200, 2, b''))
        with closing(sqlite3.connect(cp)) as con:
            self.assertEqual(
                con.execute('SELECT sensor, offset FROM calibration WHERE id=2').fetchone(),
                (20, 7))

    def test_absent_super_journal_keeps_committed_pair_and_skips_book(self):
        pkg = self._package('absent')
        oracle_rows = run_sqlite_oracle(pkg['site'])
        self.assertEqual(oracle_rows,
                         {'gauge': [(1,), (2,)], 'calibration': [(1,), (2,)]})
        oracle_g = read_bytes(os.path.join(pkg['site'], 'gauge.sqlite'))
        oracle_c = read_bytes(os.path.join(pkg['site'], 'calibration.sqlite'))
        self.assertEqual(oracle_g, pkg['comm_g'])
        self.assertEqual(oracle_c, pkg['comm_c'])

        target = os.path.join(pkg['case'], 'target')
        gp, cp = recover_pair(pkg['captures'], pkg['evidence'], target)
        self.assertEqual(read_bytes(gp), pkg['comm_g'])
        self.assertEqual(read_bytes(cp), pkg['comm_c'])
        self.assertEqual(reconcile_acknowledged((gp, cp), [BOOK_2]), (0, 1))
        # Existing note is never compared or rewritten.
        with closing(sqlite3.connect(gp)) as con:
            self.assertEqual(
                con.execute('SELECT note FROM gauge WHERE id=1').fetchone(), (b'note',))

    def test_conflict_batch_is_atomic(self):
        pkg = self._package('present')
        target = os.path.join(pkg['case'], 'target')
        gp, cp = recover_pair(pkg['captures'], pkg['evidence'], target)
        # One genuinely new id and one value-mismatched id.
        with self.assertRaises(AcknowledgementConflict):
            reconcile_acknowledged((gp, cp), [(77, 7, 700, 70), (1, 10, 100, 999)])
        with closing(sqlite3.connect(gp)) as con:
            self.assertEqual(con.execute('SELECT COUNT(*) FROM gauge WHERE id=77').fetchone(), (0,))
            self.assertEqual(con.execute('SELECT reading FROM gauge WHERE id=1').fetchone(), (100,))
        with closing(sqlite3.connect(cp)) as con:
            self.assertEqual(con.execute('SELECT COUNT(*) FROM calibration WHERE id=77').fetchone(), (0,))
            self.assertEqual(con.execute('SELECT offset FROM calibration WHERE id=1').fetchone(), (5,))

        # One-sided presence also rejects the whole batch.
        with closing(sqlite3.connect(gp)) as con:
            con.execute('INSERT INTO gauge VALUES (5, 5, 50, 5, x\'\')')
            con.commit()
        with self.assertRaises(AcknowledgementConflict):
            reconcile_acknowledged((gp, cp), [(6, 6, 60, 6), (5, 5, 50, 5)])
        with closing(sqlite3.connect(gp)) as con:
            self.assertEqual(con.execute('SELECT COUNT(*) FROM gauge WHERE id=6').fetchone(), (0,))
        with closing(sqlite3.connect(cp)) as con:
            self.assertEqual(con.execute('SELECT COUNT(*) FROM calibration WHERE id=6').fetchone(), (0,))

    def test_evidence_rejections_leave_target_absent(self):
        pkg = self._package('present')
        # Unknown phase.
        evidence = dict(pkg['evidence'])
        evidence['super_journal'] = [pkg['super_site'], 'unknown',
                                     pkg['evidence']['super_journal'][2]]
        target = os.path.join(pkg['case'], 'target_unknown')
        with self.assertRaises(PairEvidenceError):
            recover_pair(pkg['captures'], evidence, target)
        self.assertFalse(os.path.exists(target))

        # Digest mismatch from a replaced participant journal.
        other = self._package('absent')
        foreign = other['captures']['gauge'][1]
        mut = os.path.join(self.root, 'mut_foreign')
        shutil.copytree(pkg['moved'], mut)
        shutil.copy2(foreign, os.path.join(mut, 'gauge.sqlite-journal'))
        captures = {
            'gauge': [os.path.join(mut, 'gauge.sqlite'),
                      os.path.join(mut, 'gauge.sqlite-journal')],
            'calibration': pkg['captures']['calibration'],
        }
        target = os.path.join(pkg['case'], 'target_foreign')
        with self.assertRaises(PairEvidenceError):
            recover_pair(captures, pkg['evidence'], target)
        self.assertFalse(os.path.exists(target))

        # Truncated required journal with a refreshed manifest still fails
        # structural/checksum validation.
        mut2 = os.path.join(self.root, 'mut_trunc')
        shutil.copytree(pkg['moved'], mut2)
        journal = os.path.join(mut2, 'gauge.sqlite-journal')
        data = read_bytes(journal)
        with open(journal, 'wb') as fh:
            fh.write(data[:-4096])
        evidence = json.loads(json.dumps(pkg['evidence']))
        site_gj = pkg['evidence']['participants']['gauge'] + '-journal'
        evidence['sha256'][site_gj] = sha256_file(journal)
        captures = {
            'gauge': [os.path.join(mut2, 'gauge.sqlite'), journal],
            'calibration': pkg['captures']['calibration'],
        }
        target = os.path.join(pkg['case'], 'target_trunc')
        with self.assertRaises(PairEvidenceError):
            recover_pair(captures, evidence, target)
        self.assertFalse(os.path.exists(target))

    def test_input_validation(self):
        pkg = self._package('present')
        target = os.path.join(pkg['case'], 'target_valid')
        gp, cp = recover_pair(pkg['captures'], pkg['evidence'], target)
        for bad in ([(2, 1, 1, 1)] * 2, [(0, 1, 1, 1)],
                    [(2, True, 1, 1)], [(1 << 64, 1, 1, 1)],
                    [('x', 1, 1, 1)], list(range(129))):
            with self.assertRaises(ValueError):
                reconcile_acknowledged((gp, cp), bad)
        self.assertEqual(reconcile_acknowledged((gp, cp), []), (0, 0))


if __name__ == '__main__':
    unittest.main()
