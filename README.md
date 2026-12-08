# SQLite WAL page snapshots

An offline investigator uses `page_snapshot.reconstruct(database_bytes, wal_bytes, commit=None)` to produce SQLite bytes for the latest committed view, or for a specified commit. Commit zero is the main database. The tool verifies the actual SQLite WAL header, salts and rolling checksums and applies page images only when a commit frame declares the database size. It ignores an incomplete final frame, an old-generation suffix or uncommitted pages, and reports the tail condition. A complete same-generation frame with an invalid checksum raises `InvalidWAL`.

The input main file must be the matched base for that WAL generation, captured before any of the inspected frames were checkpointed into it. The WAL format does not authenticate a database file. This API accepts already-collected byte snapshots of at most 32 MiB each and holds the reconstruction in memory. Use a separate offline path and open the output with SQLite's `immutable=1` URI option.

Python 3.11 standard library, including SQLite. `sample.py` creates actual WAL files from synthetic gauge readings. No install step is required.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo reopens commit 2 in SQLite and reads `north=17, south=9`. Truncating the last byte shows the prior commit with `north=11` and no `south` row.
