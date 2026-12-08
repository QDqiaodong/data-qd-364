from pathlib import Path
from tempfile import TemporaryDirectory

from page_snapshot import reconstruct
from sample import captures, query

with TemporaryDirectory() as temp:
    root = Path(temp)
    base, wal = captures(root)
    for data, expected in ((wal, [('north', 17), ('south', 9)]), (wal[:-1], [('north', 11)])):
        snapshot = reconstruct(base, data)
        rows = query(root, snapshot.image)
        assert rows == expected
        print(f'Commit {snapshot.selected}: {rows}; ignored tail={snapshot.discarded_tail}')
