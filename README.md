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

## Online page deltas

`capture_delta(source, baseline, *, after_select=None)` samples one committed read view of a **live WAL database path** and returns a self-contained `bytes` delta that can leave the source machine. `baseline` is the complete parent image bytes held by the forensic replica (at most 32 MiB); the source and baseline must use the same page size, and the source header must identify a WAL-mode SQLite layout. A recognizable non-WAL source, an invalid layout, a budget overflow or a page-size mismatch raises `InvalidWAL`.

The call opens its own read transaction, establishes the latest committed WAL snapshot, and **only then** invokes the parameterless `after_select`. The physical main file and WAL pair are frozen into memory at selection time and assembled with the same checksum/frame rules as `reconstruct`, so the result is the exact committed physical image of the chosen view — including page 1's header bytes (the backup/VACUUM copy paths normalize header counters and are deliberately not used). Commits, checkpoints and WAL resets happening inside `after_select` cannot move the sampled pages; uncommitted frames never enter the image. The call takes no source write lock, never modifies source data, and closes its read transaction before returning.

The delta binary binds the lowercase SHA-256 hex identities of the complete parent and target images, the common page size and both page counts, and carries only target-side pages that differ from the parent or exist only in the target. Every page number that differs or exists on just one side counts one page size; a cumulative total strictly above 64 KiB raises `DeltaTooLarge`. The encoded delta is at most the target-side involved page total plus 8 KiB; parent-only trailing pages from a shrink are not transported.

`apply_delta(replica, delta, *, after_partial=None)` patches the exclusive forensic replica file **in place** (its inode is preserved). The delta is integrity-checked first: malformed or tampered bytes raise `InvalidDelta` before anything is touched. A valid delta whose replica whole-image digest is neither the bound parent nor the bound target raises `ReplicaMismatch`; on rejection the pages, length and directory contents are unchanged. Applying to an already-target replica is a successful idempotent no-op. Both `apply_delta` and `recover_replica` return the current full image's SHA-256 lowercase hex digest.

Before rewriting, apply writes a compact undo journal (old bytes of every page it will overwrite plus both image identities and the parent length) as a hidden work file in the replica's own directory and fsyncs it. Pages are then rewritten in ascending order; once at least two original pages have been rewritten, the parameterless `after_partial` runs exactly once, at which point another process reading the replica sees the two new pages and the still-pending old pages. A hard exit (or any failure) at that point leaves a mixed replica and the journal.

`recover_replica(replica)` needs only the replica path: it finds the journal beside the file and restores the complete parent (writing the saved old pages back and restoring the parent length) when the image is partial, or the complete target when the update had already finished. It then removes its work files. After recovery the same delta can be resent and reaches the target. Apply and recovery keep all work files in the replica directory and release them on normal completion; the peak extra footprint is bounded by 96 KiB of work-file lengths plus any replica length beyond the longer of parent/target (the implementation stays inside the bound; the largest journal is about 65 KiB). The caller-supplied delta is never counted.

```python
delta = capture_delta(live_wal_path, baseline_bytes, after_select=racer)
digest = apply_delta(replica_path, delta, after_partial=pause_for_kill)
# A killed apply is repaired in a fresh process:
parent_digest = recover_replica(replica_path)
apply_delta(replica_path, delta)          # same delta now reaches target
```

The new tests cover byte-exact sampling against `reconstruct` under racing commits and `wal_checkpoint(TRUNCATE)`, validation and atomic rejection, the 64 KiB boundary, in-process callback failure, and a subprocess that hard-exits inside `after_partial` followed by fresh-process recovery and resend.

## Forensic row recovery from partial views

After a media fault most pages of a committed SQLite image may still be readable, but the archived `read_page` raises on a truncated page and whole-image assembly stops there. Zero-filling the bad page and reopening the database cannot prove which resulting NULLs or missing rows are trustworthy. `inspect_gauges(view, ids, *, max_reads)` and `release_readings(view, ids, *, max_reads)` instead parse the SQLite b-tree pages directly, delivering only rows that are fully evidenced.

`view` is any object exposing the commit view's `page_size`, `page_count` and `read_page(number)` (an archive `open_view()` result or another media reader implementing the same interface). Pages are numbered from 1. A short return, an `OSError`, or the view's own page-truncation error while reading a needed page is treated as a missing page: it is never mistaken for proof that a key is absent. Each attempted `read_page` — including failed and repeated attempts — counts against `max_reads`; if the budget runs out while more evidence is required, `EvidenceBudgetExceeded` is raised rather than fabricating a missing-page result. Distinct pages needed by several keys are read once per call.

Both functions return `(id, status, value, missing_page)` tuples in the original `ids` order, where `ids` is 1–16 distinct positive integer rowids and only a fully verified `found`/`released` row carries a value. `missing_page` is one raw page number that blocked that item, or `None`.

`inspect_gauges` understands the ordinary rowid tables `gauge(id INTEGER PRIMARY KEY, sensor INTEGER, reading INTEGER, calibration INTEGER, note BLOB)` and `calibration(id INTEGER PRIMARY KEY, sensor INTEGER, offset INTEGER)`, including notes that span an overflow chain (up to 8 KiB). It reports:

- `found` with `(sensor, reading, calibration, note)` only when every page of the record (including the whole overflow chain) is readable;
- `absent` when the readable b-tree path proves the rowid does not exist;
- `unreadable` with the first blocking page number when a needed page is missing.

A record whose body spans several pages is complete only when all of it is readable; other keys are still judged independently.

`release_readings` verifies each gauge row and the calibration row its `calibration` column references in the same view (calibration values are never borrowed from another commit). Gauge `absent`/`unreadable` outcomes pass through. With a complete gauge row it then reports:

- `released` with `reading + offset` when the calibration row is complete, exists, and names the same `sensor`;
- `calibration_unreadable` with the blocking calibration page number;
- `calibration_absent` when the calibration rowid is provably absent;
- `sensor_mismatch` when the calibration row names a different sensor.

Every non-`released` result has value `None`. Both functions are read-only and leave the archive, snapshot and delta entry points untouched. The forensic tests run against a real SQLite image larger than 3 MiB within a 96-read budget, including a short-read gauge body, an unreadable calibration leaf, a provably absent key, a sensor mismatch, a releasable row, and a multi-page 8 KiB overflow note; repairing the calibration page keeps the raw reading identical while making the corrected value releasable.

## Authenticated gauge packets and receipts

`inspect_gauges` proves single rowids but only reports the ids the caller names. When a receiver holds exported readings and no archive, `seal_gauges`, `pack_gauges` and `verify_gauges` instead deliver and authenticate the **complete** set of real readings in a closed rowid interval, so the receiver can tell a genuine hole from a reading dropped in transit.

`seal_gauges(archive, archive_id, commit)` returns the trusted seal bytes for one archive and commit. `archive_id` is a caller-supplied nonempty string that is stable across commits; the seal itself binds the archive id, the commit number and the SHA-256 of the exact `commit` page image (read through a real view). The same archive, archive id and commit always produce the same seal bytes — across reopen and compaction, and independent of the archive directory's location. The trusted sealing party hands that seal to the auditor separately.

`pack_gauges(archive, archive_id, commit, lo, hi)` returns `(rows, proof)`. `lo` and `hi` are closed-interval bounds, integers in `[1, 2**63-1]`, and may enclose any number of holes. `rows` is a strictly increasing list of `(id, reading)` pairs taken from the `gauge` table's `id` and raw `reading` columns; the `note` column and any row outside `[lo, hi]` never appear in the packet. Every real reading in the interval must be present, and an interval with no readings still yields a verifiable packet. A packet carries at most 32 rows and at most 16 KiB of authenticated bytes; a complete interval that would exceed either limit raises `GaugePacketTooLarge` and never returns a partial result. A row only counts as complete when its whole record, including any overflow-note chain, is readable, matching `inspect_gauges` evidence rules.

`verify_gauges(seal, archive_id, commit, lo, hi, packet)` needs no archive or source database. It is a pure function of the trusted seal and the packet. Truncation, trailing bytes, an over-long packet, internal inconsistency between the proof's row count/boundary ids and the rows, and missing or duplicate readings all raise `InvalidGaugePacket`. The proof covers the archive id, the commit, the closed interval, the authenticated row count, the first and last rowid, and every row, so an untouched packet resubmitted for another archive, commit or closed interval is rejected even when that other interval happens to contain the same readings. After a rejection the same receiver can still accept a later valid packet.

`receive_gauges(path, allowed, seal, archive_id, commit, lo, hi, packet)` is the actual in-box path. `allowed` is the receiver's trusted `(archive_id, lo, hi)` grant; one path corresponds to exactly one grant. The packet must authenticate first; even then an archive id or closed interval that is not exactly the grant raises `GaugeReceiptRejected`. A successful receipt is published atomically to `path`, so a reader sees either the previous or the new complete receipt even if the receiving process is reopened. New data returns `accepted`, a valid resend of the already-recorded commit returns `duplicate`, and a valid packet for an older commit raises `GaugeReceiptRejected`. `read_received_gauges(path)` returns the most recently recorded `(commit, rows)`, or `None` when nothing has been received. Rejected and truncated packets leave the stored receipt untouched.

The tests drive two real commits that move the same gauge id from 120 to 121. The authorized interval crosses large holes while the archive holds hundreds of unrelated readings on both sides. After the archive is deleted the packet still verifies and is received. Dropping the moved reading or truncating the proof is rejected, a wider authenticated interval for the same commit is refused while the stored contents stay fixed, and after a valid newer commit is recorded, reopening the receiver and resending the still-valid older packet keeps the reader on 121.

## Cross-database group-transaction pair recovery

When one SQLite 3 transaction (DELETE rollback journals, `synchronous=FULL`) writes both the `gauge` and `calibration` libraries through an attached database, SQLite uses a super-journal (`<main-db>-mj<random>`). Its deletion is the group commit point: a super-journal still present at the accident time means group rollback of **both** participants to their pre-transaction pages; a collector-confirmed absence means the group committed and the surviving participant journals are cold leftovers, so **both** captured main files are the post-commit images. The phase is taken from the collector's evidence, never from whether the moved machine happens to see the group file.

`recover_pair(captures, evidence, target)` verifies and restores the uniform-phase pair and returns `(gauge_path, calibration_path)` (written as `<target>/gauge.sqlite` and `<target>/calibration.sqlite`, ready for ordinary SQLite queries). `captures` is `{'gauge': (moved_db, moved_journal), 'calibration': (...)}`. `evidence` carries `participants` (label -> on-site absolute database path; the participant journal is the SQLite default `<path>-journal`), `sha256` (lowercase hex digests of every collected file keyed by its original absolute path), and `super_journal` as `(site_absolute_path, status, moved_path_or_None)` with status `present`, `absent` or `unknown`. The routine checks every digest, the rollback-journal magic/header fields and per-record checksums, the journal/page size correspondence to its main database, the super-journal name trailer in each participant journal, and (for `present`) the NUL-terminated child journal list inside the super-journal. The restored bytes are exactly what SQLite's own group recovery produces at the original site (page bytes and length); 512-byte pages and transaction growth are handled. Any digest mismatch, broken correspondence, incomplete/uncertain required log or `unknown` phase raises `PairEvidenceError`; all validation finishes before `target` is created, so on rejection `target` does not exist, and neither the evidence files nor the digest manifest are ever written. Each input file is capped at 32 MiB.

`reconcile_acknowledged(pair, entries)` applies the returning line's independently saved confirmation book to the recovered, exclusively owned pair. `entries` is at most 128 distinct positive `id` records `(id, sensor, reading, offset)` with SQLite signed-integer fields; each entry's reading references the calibration row of the same `id`. An id absent from both tables is inserted into both (`gauge(id, sensor, reading, id, x'')` with an empty BLOB note and `calibration(id, sensor, offset)`); an id present in both whose `(sensor, reading, calibration-reference)` and `(sensor, offset)` fields all match is skipped without reading or changing its note. A one-sided presence or any reference/field mismatch raises `AcknowledgementConflict` after the whole batch is planned, so no entry of the book leaves a change; a valid batch returns `(inserted, already_present)` and a resend is judged from the stored contents.
