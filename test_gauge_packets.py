"""Authenticated gauge packet and durable receipt tests."""
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
import unittest
from tempfile import TemporaryDirectory

from page_snapshot import (GaugePacketTooLarge, GaugeReceiptRejected,
                           InvalidGaugePacket, create_archive,
                           pack_gauges, read_received_gauges,
                           receive_gauges, seal_gauges, verify_gauges)


# Unrelated readings sit both below and above the authorized interval.
LOW_UNRELATED = list(range(1, 151))
HIGH_UNRELATED = list(range(2000000, 2000151))
SPARSE = {100000: 5, 500000: 119, 900000: 7, 1000000: 9}
ALLOWED = ('account-a', 1000, 1500000)
EXPECTED = [(100000, 5), (500000, 121), (900000, 7), (1000000, 9)]
EXPECTED_OLD = [(100000, 5), (500000, 120), (900000, 7), (1000000, 9)]


def build_case(root):
    """Two real commits: the same gauge id moves from 120 to 121.

    The archive also carries hundreds of unrelated readings, and the
    authorized interval crosses large rowid holes.
    """
    db = root / 'gauges.sqlite'
    with closing(sqlite3.connect(db)) as conn:
        conn.execute('PRAGMA page_size=512')
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA wal_autocheckpoint=0')
        conn.execute(
            'CREATE TABLE gauge (id INTEGER PRIMARY KEY, sensor INTEGER, '
            'reading INTEGER, calibration INTEGER, note BLOB)')
        conn.execute(
            'CREATE TABLE calibration (id INTEGER PRIMARY KEY, sensor INTEGER, '
            'offset INTEGER)')
        conn.execute('INSERT INTO calibration VALUES (1, 1, 5)')
        conn.executemany(
            "INSERT INTO gauge VALUES (?, 1, ?, 1, x'00')",
            [(rowid, rowid) for rowid in LOW_UNRELATED + HIGH_UNRELATED])
        conn.executemany(
            "INSERT INTO gauge VALUES (?, 1, ?, 1, x'00')",
            [(rowid, reading) for rowid, reading in SPARSE.items()])
        conn.commit()
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        base = db.read_bytes()
        conn.execute('UPDATE gauge SET reading=120 WHERE id=500000')
        conn.commit()
        conn.execute('UPDATE gauge SET reading=121 WHERE id=500000')
        conn.commit()
        wal = Path(str(db) + '-wal').read_bytes()
    return base, wal


def drop_row(packet, rowid):
    rows, proof = packet
    kept = [(rid, reading) for rid, reading in rows if rid != rowid]
    return (kept, proof)


def truncate_proof(packet):
    rows, proof = packet
    return (list(rows), proof[:-1])


class GaugePacketTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.base, self.wal = build_case(self.root)
        self._open(self.root / 'archive')
        self.archive_id, self.lo, self.hi = ALLOWED
        self.seal_old = seal_gauges(self.archive, self.archive_id, 1)
        self.seal_new = seal_gauges(self.archive, self.archive_id, 2)

    def _open(self, path):
        self.archive = create_archive(path, self.base, self.wal,
                                      confirmed_commit=2)
        self.addCleanup(self.archive.close)

    def _packet(self, commit, lo=None, hi=None):
        return pack_gauges(self.archive, self.archive_id, commit,
                           self.lo if lo is None else lo,
                           self.hi if hi is None else hi)

    def test_seal_is_stable_across_reopen_and_commits(self):
        self.assertEqual(self.seal_old,
                         seal_gauges(self.archive, self.archive_id, 1))
        self.assertNotEqual(self.seal_old, self.seal_new)
        # Recreating the same archive elsewhere reproduces the same seal.
        self._open(self.root / 'reopened')
        self.assertEqual(self.seal_new,
                         seal_gauges(self.archive, self.archive_id, 2))

    def test_rows_cover_the_interval_and_keep_the_raw_reading(self):
        rows, proof = self._packet(2)
        self.assertEqual(rows, EXPECTED)
        self.assertIsInstance(proof, bytes)
        # Only the raw reading is transported, never the note column.
        self.assertTrue(all(len(row) == 2 for row in rows))
        self.assertEqual(
            verify_gauges(self.seal_new, self.archive_id, 2,
                          self.lo, self.hi, (rows, proof)), EXPECTED)

    def test_empty_interval_and_interval_without_rows_verify(self):
        packet = pack_gauges(self.archive, self.archive_id, 2, 150000, 499999)
        self.assertEqual(packet[0], [])
        self.assertEqual(
            verify_gauges(self.seal_new, self.archive_id, 2,
                          150000, 499999, packet), [])
        # The authorized interval itself still has rows.
        self.assertNotEqual(self._packet(2)[0], [])

    def test_packet_over_the_row_limit_never_returns_a_partial_packet(self):
        with self.assertRaises(GaugePacketTooLarge):
            pack_gauges(self.archive, self.archive_id, 2, 1, (1 << 63) - 1)

    def test_every_interval_matches_the_committed_database(self):
        # Ground truth straight from the archive's own commit image.
        from page_snapshot import reconstruct
        db = self.root / 'ground.sqlite'
        db.write_bytes(reconstruct(self.base, self.wal,
                                   commit=2).image)
        with closing(sqlite3.connect(db.as_uri() + '?immutable=1',
                                     uri=True)) as conn:
            committed = dict(conn.execute(
                'SELECT id, reading FROM gauge').fetchall())
        ids = sorted(committed)
        for lo in ids:
            for span in (1, 2, 5):
                hi = lo + span
                expected = [(key, committed[key]) for key in ids
                            if lo <= key <= hi]
                packet = pack_gauges(self.archive, self.archive_id, 2,
                                     lo, hi)
                self.assertEqual(packet[0], expected)
                self.assertEqual(
                    verify_gauges(self.seal_new, self.archive_id, 2,
                                  lo, hi, packet), expected)

    def test_rejects_tampering_truncation_and_wrong_bindings(self):
        packet = self._packet(2)
        rows, proof = packet
        bad = [
            drop_row(packet, 500000),
            truncate_proof(packet),
            (list(rows), proof + b'\x00'),
            (rows + [(500001, 1)], proof),
            (list(reversed(rows)), proof),
            (rows + [rows[0]], proof),
            ([], proof),
            ((rows, b''), None),
        ]
        for candidate in bad:
            if candidate[1] is None:
                continue
            with self.assertRaises(InvalidGaugePacket):
                verify_gauges(self.seal_new, self.archive_id, 2,
                              self.lo, self.hi, candidate)
        # A packet sealed for a narrower interval that happens to hold the
        # same two readings must not verify under the wider interval.
        narrow = pack_gauges(self.archive, self.archive_id, 2, 900000, 1000000)
        self.assertEqual(narrow[0], [(900000, 7), (1000000, 9)])
        with self.assertRaises(InvalidGaugePacket):
            verify_gauges(self.seal_new, self.archive_id, 2,
                          900000, 1000000, (rows, proof))
        with self.assertRaises(InvalidGaugePacket):
            verify_gauges(self.seal_new, self.archive_id, 2,
                          self.lo, self.hi, narrow)
        wrong = [
            (self.seal_new, 'other-archive', 2, self.lo, self.hi),
            (self.seal_new, self.archive_id, 1, self.lo, self.hi),
            (self.seal_new, self.archive_id, 2, self.lo + 1, self.hi),
            (self.seal_new, self.archive_id, 2, self.lo, self.hi - 1),
            (self.seal_old, self.archive_id, 2, self.lo, self.hi),
        ]
        for seal, archive_id, commit, lo, hi in wrong:
            with self.assertRaises(InvalidGaugePacket):
                verify_gauges(seal, archive_id, commit, lo, hi, packet)

    def test_verification_needs_no_archive(self):
        packet = self._packet(2)
        self.archive.close()
        shutil.rmtree(self.root / 'archive')
        self.assertEqual(
            verify_gauges(self.seal_new, self.archive_id, 2,
                          self.lo, self.hi, packet), EXPECTED)
        # Verification is a pure function of the trusted seal; a second bad
        # packet still fails cleanly after the archive is gone.
        with self.assertRaises(InvalidGaugePacket):
            verify_gauges(self.seal_new, self.archive_id, 2,
                          self.lo, self.hi, drop_row(packet, 500000))

    def test_receipt_accepts_duplicate_and_rejects_older_and_wider(self):
        receipt = self.root / 'receipt.json'
        self.assertIsNone(read_received_gauges(receipt))
        new_packet = self._packet(2)
        old_packet = pack_gauges(self.archive, self.archive_id, 1,
                                 self.lo, self.hi)
        self.assertEqual(
            receive_gauges(receipt, ALLOWED, self.seal_new,
                           self.archive_id, 2, self.lo, self.hi, new_packet),
            'accepted')
        self.assertEqual(read_received_gauges(receipt), (2, EXPECTED))

        # A durable reopen followed by an authenticated packet for the older
        # commit keeps the recorded 121 reading and refuses the old packet.
        with self.assertRaises(GaugeReceiptRejected):
            receive_gauges(receipt, ALLOWED, self.seal_old,
                           self.archive_id, 1, self.lo, self.hi, old_packet)
        self.assertEqual(read_received_gauges(receipt), (2, EXPECTED))

        # A wider interval for the same new commit authenticates but is not
        # the receiver's authorization: rejected, contents unchanged.
        wider = pack_gauges(self.archive, self.archive_id, 2,
                            999, 1500001)
        self.assertEqual(
            verify_gauges(self.seal_new, self.archive_id, 2,
                          999, 1500001, wider), EXPECTED)
        with self.assertRaises(GaugeReceiptRejected):
            receive_gauges(receipt, ALLOWED, self.seal_new,
                           self.archive_id, 2, 999, 1500001, wider)
        self.assertEqual(read_received_gauges(receipt), (2, EXPECTED))

        # A valid resend of the recorded commit is a duplicate.
        self.assertEqual(
            receive_gauges(receipt, ALLOWED, self.seal_new,
                           self.archive_id, 2, self.lo, self.hi,
                           self._packet(2)), 'duplicate')
        self.assertEqual(read_received_gauges(receipt), (2, EXPECTED))

    def test_bad_packet_does_not_block_a_later_valid_receipt(self):
        receipt = self.root / 'receipt.json'
        for broken in (drop_row(self._packet(2), 500000),
                       truncate_proof(self._packet(2))):
            with self.assertRaises(InvalidGaugePacket):
                receive_gauges(receipt, ALLOWED, self.seal_new,
                               self.archive_id, 2, self.lo, self.hi, broken)
        self.assertIsNone(read_received_gauges(receipt))
        self.assertEqual(
            receive_gauges(receipt, ALLOWED, self.seal_new,
                           self.archive_id, 2, self.lo, self.hi,
                           self._packet(2)),
            'accepted')

    def test_receipt_path_is_bound_to_one_authorization(self):
        receipt = self.root / 'receipt.json'
        self.assertEqual(
            receive_gauges(receipt, ALLOWED, self.seal_new,
                           self.archive_id, 2, self.lo, self.hi,
                           self._packet(2)),
            'accepted')
        other = ('account-b', self.lo, self.hi)
        with self.assertRaises(GaugeReceiptRejected):
            receive_gauges(receipt, other, self.seal_old, self.archive_id,
                           1, self.lo, self.hi,
                           pack_gauges(self.archive, self.archive_id, 1,
                                       self.lo, self.hi))
        self.assertEqual(read_received_gauges(receipt), (2, EXPECTED))
        # The same grant accepts a further (nonexistent) newer commit and
        # keeps the recorded rows publication-atomic.
        self.assertEqual(
            receive_gauges(receipt, ALLOWED, self.seal_new,
                           self.archive_id, 2, self.lo, self.hi,
                           self._packet(2)),
            'duplicate')

    def test_input_validation(self):
        with self.assertRaises(ValueError):
            seal_gauges(self.archive, '', 2)
        with self.assertRaises(ValueError):
            seal_gauges(self.archive, self.archive_id, True)
        with self.assertRaises(ValueError):
            pack_gauges(self.archive, self.archive_id, 2, 0, self.hi)
        with self.assertRaises(ValueError):
            pack_gauges(self.archive, self.archive_id, 2, self.hi, self.lo)
        with self.assertRaises(ValueError):
            pack_gauges(self.archive, self.archive_id, 2, 1, 1 << 63)
        with self.assertRaises(ValueError):
            verify_gauges(b'', self.archive_id, 2, self.lo, self.hi,
                          self._packet(2))
        seal_b = seal_gauges(self.archive, 'account-b', 2)
        packet_b = pack_gauges(self.archive, 'account-b', 2,
                               self.lo, self.hi)
        with self.assertRaises(GaugeReceiptRejected):
            receive_gauges(self.root / 'r.json', ALLOWED, seal_b,
                           'account-b', 2, self.lo, self.hi, packet_b)


if __name__ == '__main__':
    unittest.main()
