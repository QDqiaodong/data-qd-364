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
