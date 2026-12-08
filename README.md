# SQLite WAL page snapshots

An offline investigator uses `page_snapshot.reconstruct(database_bytes, wal_bytes, commit=None)` to produce SQLite bytes for the latest committed view, or for a specified commit. Commit zero is the main database. The tool verifies the actual SQLite WAL header, salts and rolling checksums and applies page images only when a commit frame declares the database size. It ignores an incomplete final frame, an old-generation suffix or uncommitted pages, and reports the tail condition. A complete same-generation frame with an invalid checksum raises `InvalidWAL`.

The input main file must be the matched base for that WAL generation, captured before any of the inspected frames were checkpointed into it. The WAL format does not authenticate a database file. This API accepts already-collected byte snapshots of at most 32 MiB each and holds the reconstruction in memory. Use a separate offline path and open the output with SQLite's `immutable=1` URI option.

## Durable archives

`create_archive(root, database, wal, *, confirmed_commit)` takes the same two
captures (same 32 MiB limits) and writes a self-contained archive under `root`
(a path or path-like object, which must be empty or absent). `confirmed_commit`
is the commit number the collector saw SQLite commit; it is the minimum the
archive must verify, with `0` meaning only the main file.

A capture may end with complete same-generation frames whose checksum is
wrong, typically pages the crashed writer flushed without committing. Unlike
`reconstruct`, archive creation accepts those: it keeps every full commit
strictly before the first unverifiable frame and stops there. The public
properties are `latest` (highest verified commit), `floor` (lowest commit a
new view may open, initially `0`) and `discarded_tail` (the usual tail
reason: `partial frame`, `different WAL generation`, `uncommitted frames`, or
`frame checksum mismatch`). Pages from an uncommitted transaction never enter
the archive; commits that shrink or regrow the database are recorded with their
own page counts.

A bad WAL header, a checked frame whose page layout is invalid, a verified
commit that references missing pages, or `latest < confirmed_commit` raises
`InvalidWAL`, and no openable archive is left behind. `open_archive(root)`
reopens one. Once created, the archive is self-contained and the original
captures may be removed. Its initial files total at most twice the input size
plus 256 KiB.

`archive.open_view(commit)` opens an immutable view with `page_size`,
`page_count` and `read_page(number)`. Pages are numbered from 1, `read_page`
returns `bytes`, and an out-of-range number raises `IndexError`. A view sees
exactly the pages of that commit, including after shrink and regrowth. A commit
below `floor` or above `latest` raises `CommitUnavailable`. Views opened before
a compaction keep reading their original pages, but a view opened after it must
be within the new range. `archive.close()` also closes its views; a closed view
raises `ValueError` on `read_page`. One process at a time owns an archive; any
number of views may be open across a compaction.

`archive.compact(before, *, max_bytes, before_publish=None)` advances `floor`
to `before`, keeping every commit from `before` through `latest`. A value
outside `[floor, latest]` raises `ValueError`; passing the current `floor`
simply performs the reclamation again. All archive files stay under `root`.

After a successful compact, and whenever the archive is reopened, the total
size of every regular file in the directory (including leftover staging files)
plus the deleted files still held open by views, counted once per file by
actual length, is at most `max_bytes`. Holding that total requires more space
than the budget raises `ArchiveSpace` and leaves the old `floor`, the
previously openable commits, the existing views and the previous usage intact.
During a compaction usage may temporarily exceed the budget; publishing removes
data that is no longer needed.

`before_publish` runs once the candidate is ready but before the starting point
changes. At that pause the old `floor` is still visible, an existing view in
another thread can still read pages, and a new view still sees the old commit
range. Killing the process there is safe: a fresh process that opens the same
archive sees the original `floor`, every previously openable commit and the
original usage, and can retry the compaction. After a successful return, a
fresh process sees the new `floor` and the retained commits.

Python 3.11 standard library, including SQLite. `sample.py` creates actual WAL
files from synthetic gauge readings; `history()` builds eight real commits with
a shrink and a regrowth plus an uncommitted spill. No install step is required.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo reopens commit 2 in SQLite and reads `north=17, south=9`. Truncating the last byte shows the prior commit with `north=11` and no `south` row.
