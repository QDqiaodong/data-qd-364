from contextlib import closing
from pathlib import Path
import hashlib
import os
import sqlite3
import struct
import subprocess
import sys
import threading
import time
from tempfile import TemporaryDirectory
import unittest

import page_snapshot
from page_snapshot import (ArchiveSpace, CommitUnavailable, DeltaTooLarge,
                            InvalidDelta, InvalidWAL, ReplicaMismatch,
                            apply_delta, capture_delta, create_archive,
                            open_archive, recover_replica, reconstruct)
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


# --- Online delta capture / application -----------------------------------

def _sha256(data):
    return hashlib.sha256(bytes(data)).hexdigest()


def _build_delta_case(root, *, changed=14):
    """>2 MiB live WAL library; the selection transaction rewrites ~60 KiB."""
    db = root / 'delta-gauge.sqlite'
    writer = sqlite3.connect(db, check_same_thread=False)
    writer.execute('PRAGMA page_size=4096')
    writer.execute('PRAGMA journal_mode=WAL')
    writer.execute('PRAGMA wal_autocheckpoint=0')
    writer.execute('CREATE TABLE gauge (name TEXT PRIMARY KEY, reading INTEGER)')
    writer.execute("INSERT INTO gauge VALUES ('north', 0)")
    writer.execute('CREATE TABLE heavy (id INTEGER PRIMARY KEY, body BLOB)')
    writer.execute('INSERT INTO heavy VALUES (1, zeroblob(2500000))')
    writer.execute('CREATE TABLE readings (id INTEGER PRIMARY KEY, tag INTEGER, body BLOB)')
    for i in range(20):
        writer.execute('INSERT INTO readings VALUES (?, 0, zeroblob(3900))', (i,))
    writer.commit()
    writer.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    baseline = db.read_bytes()
    for i in range(changed):
        writer.execute('UPDATE readings SET tag=777, body=? WHERE id=?',
                       (bytes([(i * 37 + 11) & 255]) * 3900, i))
    writer.commit()
    wal = Path(str(db) + '-wal').read_bytes()
    expected = reconstruct(baseline, wal).image
    return db, writer, baseline, expected


def _start_race(db, seconds=5.0):
    stop = threading.Event()

    def race():
        conn = sqlite3.connect(db, check_same_thread=False)
        end = time.time() + seconds
        i = 0
        while time.time() < end and not stop.is_set():
            try:
                conn.execute("UPDATE gauge SET reading=? WHERE name='north'",
                             (500 + i,))
                conn.execute('PRAGMA wal_checkpoint(PASSIVE)')
                if i % 2 == 0:
                    conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                conn.commit()
            except sqlite3.Error:
                break
            i += 1
            time.sleep(0.002)
        conn.close()

    thread = threading.Thread(target=race, daemon=True)
    thread.start()
    return stop, thread


_OBSERVER_SCRIPT = r'''
import json, os, sys
replica, parent_path, target_path = sys.argv[1:4]
rep = open(replica, 'rb').read()
parent = open(parent_path, 'rb').read()
target = open(target_path, 'rb').read()
size = int.from_bytes(parent[16:18], 'big'); size = 65536 if size == 1 else size
pp, tp = len(parent)//size, len(target)//size
new, pending, torn = [], [], []
for p in range(1, max(pp, tp) + 1):
    s = (p - 1) * size
    rp = rep[s:s+size] if s + size <= len(rep) else None
    ppage = parent[s:s+size] if p <= pp else None
    tpage = target[s:s+size] if p <= tp else None
    if ppage is not None and tpage is not None and ppage != tpage:
        if rp == tpage: new.append(p)
        elif rp == ppage: pending.append(p)
        else: torn.append(p)
directory = os.path.dirname(os.path.abspath(replica))
name = os.path.basename(replica)
work = sum(e.stat().st_size for e in os.scandir(directory)
           if e.is_file(follow_symlinks=False) and e.name != name)
excess = max(0, len(rep) - max(len(parent), len(target)))
print('PARTIAL_JSON ' + json.dumps({'new': new, 'pending': pending,
                                    'torn': torn, 'usage': work + excess}))
'''

_RUNNER_SCRIPT = r'''
import os, subprocess, sys
sys.path.insert(0, PROJECT_DIR)
import page_snapshot as ps
delta = open(DELTA_PATH, 'rb').read()
def after_partial():
    proc = subprocess.run([sys.executable, '-I', OBSERVER, REPLICA,
                           PARENT, TARGET], capture_output=True, text=True)
    line = next((ln for ln in proc.stdout.splitlines()
                 if ln.startswith('PARTIAL_JSON ')), None)
    print(line)
    assert line is not None and proc.returncode == 0, proc.stderr
    import json
    obs = json.loads(line[len('PARTIAL_JSON '):])
    assert len(obs['new']) >= 2 and obs['pending'] and not obs['torn']
    assert obs['usage'] <= ps.WORK_SPACE_BUDGET, obs['usage']
    sys.stdout.flush()
    os._exit(99)
ps.apply_delta(REPLICA, delta, after_partial=after_partial)
print('UNEXPECTED_RETURN')
os._exit(88)
'''

_RECOVER_SCRIPT = r'''
import sys
sys.path.insert(0, PROJECT_DIR)
from page_snapshot import recover_replica
print('RECOVER_DIGEST', recover_replica(REPLICA))
'''


class DeltaTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.db, self.writer, self.baseline, self.expected = _build_delta_case(self.root)

    def tearDown(self):
        try:
            self.writer.close()
        except sqlite3.Error:
            pass

    def test_capture_apply_byte_exact_under_racing_checkpoints(self):
        holder = {}

        def after_select():
            stop, thread = _start_race(self.db)
            holder['stop'] = stop
            holder['thread'] = thread
            time.sleep(0.2)

        delta = capture_delta(self.db, self.baseline, after_select=after_select)
        holder['stop'].set()
        holder['thread'].join(5)

        info = page_snapshot._parse_delta(delta)
        self.assertEqual(len(info.records), 14)
        self.assertEqual(len(info.records) * info.page_size, 57344)
        self.assertEqual(info.parent_digest, _sha256(self.baseline))
        self.assertEqual(info.target_digest, _sha256(self.expected))
        self.assertLessEqual(
            len(delta), sum(len(p) for _, p in info.records) + 8192)

        rep_dir = self.root / 'forensic'
        rep_dir.mkdir()
        replica = rep_dir / 'replica.sqlite'
        replica.write_bytes(self.baseline)
        inode = replica.stat().st_ino

        digest = apply_delta(replica, delta)
        self.assertEqual(digest, _sha256(replica.read_bytes()))
        self.assertEqual(digest, info.target_digest)
        self.assertEqual(replica.read_bytes(), self.expected)
        self.assertEqual(replica.stat().st_ino, inode)

        conn = sqlite3.connect(replica.as_uri() + '?immutable=1', uri=True)
        self.assertEqual(
            conn.execute("SELECT reading FROM gauge WHERE name='north'").fetchone(),
            (0,))
        tags = [row[0] for row in conn.execute(
            'SELECT tag FROM readings ORDER BY id').fetchall()]
        self.assertEqual(tags[:14], [777] * 14)
        self.assertEqual(tags[14:], [0] * 6)
        self.assertEqual(conn.execute('PRAGMA integrity_check').fetchone(), ('ok',))
        conn.close()

        self.assertEqual(apply_delta(replica, delta), digest)
        self.assertEqual(recover_replica(replica), digest)
        self.assertEqual([p.name for p in rep_dir.iterdir()], ['replica.sqlite'])

    def test_source_validation(self):
        garbage = self.root / 'garbage.sqlite'
        garbage.write_bytes(b'not a sqlite database' * 20)
        with self.assertRaises(InvalidWAL):
            capture_delta(garbage, self.baseline)

        plain = self.root / 'plain.sqlite'
        conn = sqlite3.connect(plain)
        conn.execute('PRAGMA page_size=4096')
        conn.execute('CREATE TABLE t(x)')
        conn.execute("INSERT INTO t VALUES (1)")
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(InvalidWAL, 'WAL-mode'):
            capture_delta(plain, self.baseline)

        small = self.root / 'small.sqlite'
        conn = sqlite3.connect(small)
        conn.execute('PRAGMA page_size=512')
        conn.execute('CREATE TABLE t(x)')
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(InvalidWAL, 'page size mismatch'):
            capture_delta(self.db, small.read_bytes())

    def test_delta_too_large(self):
        case = self.root / 'large'
        case.mkdir()
        db = case / 'big.sqlite'
        writer = sqlite3.connect(db)
        writer.execute('PRAGMA page_size=4096')
        writer.execute('PRAGMA journal_mode=WAL')
        writer.execute('PRAGMA wal_autocheckpoint=0')
        writer.execute('CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB)')
        for i in range(20):
            writer.execute('INSERT INTO t VALUES (?, zeroblob(3900))', (i,))
        writer.commit()
        writer.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        base = db.read_bytes()
        for i in range(18):
            writer.execute('UPDATE t SET body=? WHERE id=?',
                           (bytes([(i % 254) + 1]) * 3900, i))
        writer.commit()
        with self.assertRaises(DeltaTooLarge):
            capture_delta(db, base)
        writer.close()

    def test_corrupt_delta_and_mismatch_reject_atomically(self):
        delta = capture_delta(self.db, self.baseline)
        rep_dir = self.root / 'reject'
        rep_dir.mkdir()
        replica = rep_dir / 'r.sqlite'
        replica.write_bytes(self.baseline)
        before = replica.read_bytes()
        for bad in (b'', b'this is not a delta', delta[:-1] + b'Z',
                    delta[:20] + b'Q' + delta[21:]):
            with self.assertRaises(InvalidDelta):
                apply_delta(replica, bad)
        self.assertEqual(replica.read_bytes(), before)
        self.assertEqual([p.name for p in rep_dir.iterdir()], ['r.sqlite'])

        other = self.root / 'other.sqlite'
        conn = sqlite3.connect(other)
        conn.execute('PRAGMA page_size=4096')
        conn.execute('CREATE TABLE gauge (name TEXT PRIMARY KEY, reading INTEGER)')
        conn.execute("INSERT INTO gauge VALUES ('north', 999)")
        conn.commit()
        conn.close()
        other_before = other.read_bytes()
        with self.assertRaises(ReplicaMismatch):
            apply_delta(other, delta)
        self.assertEqual(other.read_bytes(), other_before)

    def test_partial_callback_exception_then_recover_and_resend(self):
        delta = capture_delta(self.db, self.baseline)
        rep_dir = self.root / 'exc'
        rep_dir.mkdir()
        replica = rep_dir / 'r.sqlite'
        replica.write_bytes(self.baseline)
        inode = replica.stat().st_ino

        def bad_partial():
            raise RuntimeError('injected partial failure')

        with self.assertRaisesRegex(RuntimeError, 'injected partial failure'):
            apply_delta(replica, delta, after_partial=bad_partial)
        self.assertTrue(any(
            name.startswith('.r.sqlite.pagesnap-journal')
            for name in os.listdir(rep_dir)))

        self.assertEqual(recover_replica(replica), _sha256(self.baseline))
        self.assertEqual(replica.read_bytes(), self.baseline)
        self.assertEqual(replica.stat().st_ino, inode)
        self.assertEqual(sorted(os.listdir(rep_dir)), ['r.sqlite'])

        self.assertEqual(apply_delta(replica, delta), _sha256(self.expected))
        self.assertEqual(replica.read_bytes(), self.expected)
        self.assertEqual(replica.stat().st_ino, inode)

    def test_subprocess_hard_exit_recovery_and_resend(self):
        delta = capture_delta(self.db, self.baseline)
        case = self.root / 'crash'
        case.mkdir()
        work_dir = case / 'replica-dir'
        work_dir.mkdir()
        replica = work_dir / 'replica.sqlite'
        replica.write_bytes(self.baseline)
        inode = replica.stat().st_ino
        (case / 'baseline.bin').write_bytes(self.baseline)
        (case / 'target.bin').write_bytes(self.expected)
        delta_file = case / 'delta.bin'
        delta_file.write_bytes(delta)

        observer = case / 'observer.py'
        observer.write_text(_OBSERVER_SCRIPT)
        runner = case / 'runner.py'
        project_dir = Path(page_snapshot.__file__).parent
        runner.write_text(
            _RUNNER_SCRIPT.replace('PROJECT_DIR', repr(str(project_dir)))
            .replace('DELTA_PATH', repr(str(delta_file)))
            .replace('OBSERVER', repr(str(observer)))
            .replace('REPLICA', repr(str(replica)))
            .replace('PARENT', repr(str(case / 'baseline.bin')))
            .replace('TARGET', repr(str(case / 'target.bin'))))
        recover = case / 'recover.py'
        recover.write_text(
            _RECOVER_SCRIPT.replace('PROJECT_DIR', repr(str(project_dir)))
            .replace('REPLICA', repr(str(replica))))

        proc = subprocess.run([sys.executable, runner], capture_output=True,
                              text=True, timeout=120)
        self.assertEqual(proc.returncode, 99, proc.stdout + proc.stderr)
        self.assertIn('PARTIAL_JSON', proc.stdout)
        journal = [p for p in work_dir.iterdir()
                   if p.name.startswith('.replica.sqlite.pagesnap-journal')]
        self.assertEqual(len(journal), 1)
        work_bytes = sum(p.stat().st_size for p in work_dir.iterdir()
                         if p.is_file() and p.name != 'replica.sqlite')
        self.assertLessEqual(work_bytes, page_snapshot.WORK_SPACE_BUDGET)
        self.assertEqual(replica.stat().st_ino, inode)

        delta_file.unlink()  # the caller delta is removed before restart

        rec = subprocess.run([sys.executable, recover], capture_output=True,
                             text=True, timeout=60)
        self.assertEqual(rec.returncode, 0, rec.stderr)
        digest = next(line.split()[1] for line in rec.stdout.splitlines()
                      if line.startswith('RECOVER_DIGEST '))
        self.assertEqual(digest, _sha256(self.baseline))
        self.assertEqual(replica.read_bytes(), self.baseline)
        self.assertEqual(replica.stat().st_ino, inode)
        self.assertEqual(
            [p.name for p in work_dir.iterdir()], ['replica.sqlite'])

        self.assertEqual(apply_delta(replica, delta), _sha256(self.expected))
        self.assertEqual(replica.read_bytes(), self.expected)
        self.assertEqual(replica.stat().st_ino, inode)


if __name__ == '__main__':
    unittest.main()
