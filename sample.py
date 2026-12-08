"""Make a matched offline pair using real SQLite and synthetic gauge readings."""
from contextlib import closing
from pathlib import Path
import sqlite3


def captures(root):
    db = root / 'gauge.sqlite'
    with closing(sqlite3.connect(db)) as conn:
        conn.execute('PRAGMA page_size=512')
        conn.execute('CREATE TABLE gauge (name TEXT PRIMARY KEY, reading INTEGER)')
        conn.execute("INSERT INTO gauge VALUES ('north', 6)")
        conn.commit()
        assert conn.execute('PRAGMA journal_mode=WAL').fetchone() == ('wal',)
        conn.execute('PRAGMA wal_autocheckpoint=0')
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        base = db.read_bytes()
        conn.execute("UPDATE gauge SET reading=11 WHERE name='north'")
        conn.commit()
        conn.execute("UPDATE gauge SET reading=17 WHERE name='north'")
        conn.execute("INSERT INTO gauge VALUES ('south', 9)")
        conn.commit()
        wal = Path(str(db) + '-wal').read_bytes()
    return base, wal


def query(root, image):
    path = root / 'snapshot.sqlite'
    path.write_bytes(image)
    with closing(sqlite3.connect(path.as_uri() + '?immutable=1', uri=True)) as conn:
        assert conn.execute('PRAGMA integrity_check').fetchone() == ('ok',)
        return conn.execute('SELECT * FROM gauge ORDER BY name').fetchall()


def history(root):
    """Eight real commits, then an uncommitted spill left by a crash.

    Commit 6 shrinks the database with VACUUM and commit 7 grows it again.
    The returned WAL also contains the uncommitted tail of a ninth
    transaction performed under a tiny page cache.
    """
    db = root / 'history.sqlite'
    with closing(sqlite3.connect(db)) as conn:
        conn.execute('PRAGMA page_size=4096')
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA wal_autocheckpoint=0')
        conn.execute('CREATE TABLE gauge (name TEXT PRIMARY KEY, reading INTEGER, note TEXT)')
        conn.execute("INSERT INTO gauge VALUES ('north', 0, '')")
        conn.execute("INSERT INTO gauge VALUES ('bulk', 0, zeroblob(240000))")
        conn.commit()
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        base = db.read_bytes()
        for step in range(1, 9):
            if step == 5:
                conn.execute("DELETE FROM gauge WHERE name='bulk'")
            elif step == 6:
                conn.execute('VACUUM')
            elif step == 7:
                conn.execute("INSERT INTO gauge VALUES ('bulk', 7, zeroblob(240000))")
            elif step == 8:
                conn.execute("UPDATE gauge SET reading=8 WHERE name='bulk'")
            else:
                conn.execute("UPDATE gauge SET reading=? WHERE name='north'", (step,))
            conn.commit()
        wal = Path(str(db) + '-wal').read_bytes()
        conn.execute('PRAGMA cache_size=3')
        conn.execute('BEGIN IMMEDIATE')
        conn.execute("UPDATE gauge SET note=zeroblob(230000) WHERE name='bulk'")
        spilled = Path(str(db) + '-wal').read_bytes()
        conn.rollback()
    return base, spilled, wal
