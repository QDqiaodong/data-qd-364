"""Reconstruct offline page snapshots from a matched SQLite database and WAL."""
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import stat
import struct
import threading
import uuid

MAX_DATABASE = 32 * 1024 * 1024
MAX_WAL = 32 * 1024 * 1024
MASK = 0xffffffff
HEADER = struct.Struct('>8I')
FRAME = struct.Struct('>6I')

MANIFEST_NAME = 'archive.json'
MANIFEST_FORMAT = 'page-snapshot-archive'
MANIFEST_VERSION = 1
_DATA_PREFIX = 'data-'
_STAGING_PREFIX = '.staging-'
_MANIFEST_TMP_PREFIX = '.manifest-'


class InvalidWAL(ValueError):
    pass


class DeltaTooLarge(ValueError):
    """The involved pages exceed the 64 KiB delta budget."""


class InvalidDelta(ValueError):
    """The transported delta is malformed or fails its integrity check."""


class ReplicaMismatch(ValueError):
    """A valid delta does not bind the replica to either identity."""


class CommitUnavailable(ValueError):
    pass


class ArchiveSpace(Exception):
    pass


class GaugePacketTooLarge(ValueError):
    """A complete gauge packet would exceed the 32-row or 16 KiB limit."""


class InvalidGaugePacket(ValueError):
    """A gauge packet is malformed, truncated or fails authentication."""


class GaugeReceiptRejected(ValueError):
    """A packet does not match the receiver's authorization or its history."""


@dataclass(frozen=True)
class Snapshot:
    image: bytes
    commits: int
    selected: int
    discarded_tail: str | None


def checksum(data, order, initial=(0, 0)):
    a, b = initial
    for x, y in struct.iter_unpack(order + 'II', data):
        a = (a + x + b) & MASK
        b = (b + y + a) & MASK
    return a, b


def page_size_of(database):
    if len(database) < 100 or database[:16] != b'SQLite format 3\0':
        raise InvalidWAL('invalid SQLite database header')
    encoded = int.from_bytes(database[16:18], 'big')
    size = 65536 if encoded == 1 else encoded
    if size < 512 or size > 65536 or size & (size - 1) or len(database) % size:
        raise InvalidWAL('invalid database page layout')
    return size


def reconstruct(database, wal, *, commit=None):
    """Return base (commit 0), a selected commit, or the latest valid commit."""
    if len(database) > MAX_DATABASE or len(wal) > MAX_WAL:
        raise InvalidWAL('input exceeds capture budget')
    if commit is not None and (type(commit) is not int or commit < 0):
        raise InvalidWAL('commit must be a nonnegative integer')
    size = page_size_of(database)
    if not wal:
        if commit not in (None, 0):
            raise InvalidWAL('commit unavailable')
        return Snapshot(bytes(database), 0, 0, None)
    if len(wal) < HEADER.size:
        raise InvalidWAL('truncated WAL header')
    magic, version, wal_page, _, salt1, salt2, a, b = HEADER.unpack_from(wal)
    if magic not in (0x377f0682, 0x377f0683) or version != 3007000 or wal_page != size:
        raise InvalidWAL('WAL format or page size mismatch')
    order = '<' if magic == 0x377f0682 else '>'
    rolling = checksum(wal[:24], order)
    if rolling != (a, b):
        raise InvalidWAL('WAL header checksum mismatch')

    image = bytearray(database)
    pending = {}
    commits = selected = 0
    tail = None
    max_pages = MAX_DATABASE // size
    raw = memoryview(wal)
    for offset in range(HEADER.size, len(wal), FRAME.size + size):
        end = offset + FRAME.size + size
        if end > len(wal):
            tail = 'partial frame'
            break
        page, count, first, second, a, b = FRAME.unpack_from(wal, offset)
        if (first, second) != (salt1, salt2):
            tail = 'different WAL generation'
            break
        payload = raw[offset + FRAME.size:end]
        rolling = checksum(raw[offset:offset + 8], order, rolling)
        rolling = checksum(payload, order, rolling)
        if rolling != (a, b):
            raise InvalidWAL(f'frame checksum mismatch at byte {offset}')
        if not 1 <= page <= max_pages or count > max_pages:
            raise InvalidWAL('frame page or database size exceeds budget')
        pending[page] = payload
        if count:
            commits += 1
            if commit is None or commits <= commit:
                # Growing beyond the base requires each new page in this commit.
                previous = len(image) // size
                if count > previous and any(page not in pending for page in range(previous + 1, count + 1)):
                    raise InvalidWAL('commit references missing pages')
                if len(image) < count * size:
                    image.extend(bytes(count * size - len(image)))
                del image[count * size:]
                for page, payload in pending.items():
                    if page <= count:
                        start = (page - 1) * size
                        image[start:start + size] = payload
                selected = commits
            pending.clear()
    if commit is not None and commit > commits:
        raise InvalidWAL('commit unavailable')
    if tail is None and pending:
        tail = 'uncommitted frames'
    return Snapshot(bytes(image), commits, selected, tail)


# --- Archival storage -------------------------------------------------------

def _scan_wal(database, wal):
    """Validate the WAL and collect the commits before the first bad frame.

    Unlike ``reconstruct`` a complete, same-generation frame with a bad
    checksum does not reject the capture: it terminates the usable prefix.
    """
    size = page_size_of(database)
    base_pages = len(database) // size
    if not wal:
        return size, base_pages, [], 0, None
    if len(wal) < HEADER.size:
        raise InvalidWAL('truncated WAL header')
    magic, version, wal_page, _, salt1, salt2, a, b = HEADER.unpack_from(wal)
    if magic not in (0x377f0682, 0x377f0683) or version != 3007000 or wal_page != size:
        raise InvalidWAL('WAL format or page size mismatch')
    order = '<' if magic == 0x377f0682 else '>'
    rolling = checksum(wal[:24], order)
    if rolling != (a, b):
        raise InvalidWAL('WAL header checksum mismatch')

    max_pages = MAX_DATABASE // size
    commits = []
    page_count = base_pages
    pending = {}
    tail = None
    offset = HEADER.size
    while offset < len(wal):
        end = offset + FRAME.size + size
        if end > len(wal):
            tail = 'partial frame'
            break
        page, count, first, second, a, b = FRAME.unpack_from(wal, offset)
        if (first, second) != (salt1, salt2):
            tail = 'different WAL generation'
            break
        payload = bytes(wal[offset + FRAME.size:end])
        rolling = checksum(wal[offset:offset + 8], order, rolling)
        rolling = checksum(payload, order, rolling)
        if rolling != (a, b):
            tail = 'frame checksum mismatch'
            break
        if not 1 <= page <= max_pages or count > max_pages:
            raise InvalidWAL('frame page or database size exceeds budget')
        pending[page] = payload
        if count:
            if count > page_count and any(
                    p not in pending for p in range(page_count + 1, count + 1)):
                raise InvalidWAL('commit references missing pages')
            pages = sorted(p for p in pending if p <= count)
            commits.append({
                'commit': len(commits) + 1,
                'page_count': count,
                'pages': pages,
                'payloads': [pending[p] for p in pages],
            })
            page_count = count
            pending.clear()
        offset = end
    if tail is None and pending:
        tail = 'uncommitted frames'
    return size, base_pages, commits, len(commits), tail


def _manifest_bytes(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(',', ':'),
                      allow_nan=False).encode('utf-8')


def _write_named(root, name, data):
    path = os.path.join(root, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path


def _publish_manifest(root, manifest):
    data = _manifest_bytes(manifest)
    temp = _MANIFEST_TMP_PREFIX + uuid.uuid4().hex
    _write_named(root, temp, data)
    os.replace(os.path.join(root, temp), os.path.join(root, MANIFEST_NAME))
    try:
        dirfd = os.open(root, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dirfd)
    finally:
        os.close(dirfd)


def _referenced_names(manifest):
    names = {manifest['base_file']}
    for entry in manifest['commits']:
        if entry['file'] is not None:
            names.add(entry['file'])
    return names


def _remove_stale(root, manifest):
    """Remove unpublished and unreferenced archive files."""
    keep = _referenced_names(manifest)
    try:
        entries = list(os.scandir(root))
    except FileNotFoundError:
        return
    for entry in entries:
        name = entry.name
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue
        if name.startswith(_STAGING_PREFIX) or name.startswith(_MANIFEST_TMP_PREFIX):
            try:
                os.unlink(entry.path)
            except FileNotFoundError:
                pass
        elif name.startswith(_DATA_PREFIX) and name not in keep:
            try:
                os.unlink(entry.path)
            except FileNotFoundError:
                pass


def _read_manifest(root):
    try:
        with open(os.path.join(root, MANIFEST_NAME), 'rb') as handle:
            manifest = json.loads(handle.read().decode('utf-8'))
    except (OSError, ValueError) as exc:
        raise ValueError('archive manifest is missing or invalid') from exc
    if (not isinstance(manifest, dict)
            or manifest.get('format') != MANIFEST_FORMAT
            or manifest.get('version') != MANIFEST_VERSION):
        raise ValueError('archive manifest is invalid')
    return manifest


def create_archive(root, database, wal, *, confirmed_commit):
    """Create a self-contained archive from a base database and its WAL."""
    database = bytes(database)
    wal = bytes(wal)
    if len(database) > MAX_DATABASE or len(wal) > MAX_WAL:
        raise InvalidWAL('input exceeds capture budget')
    if type(confirmed_commit) is not int or confirmed_commit < 0:
        raise InvalidWAL('confirmed commit must be a nonnegative integer')
    size, base_pages, commits, latest, tail = _scan_wal(database, wal)
    if latest < confirmed_commit:
        raise InvalidWAL('confirmed commit was not verified')

    root = os.fspath(root)
    if os.path.exists(root) and not os.path.isdir(root):
        raise ValueError('archive root is not a directory')
    if os.path.exists(root):
        with os.scandir(root) as entries:
            if any(entries):
                raise ValueError('archive root must be empty')
    else:
        os.makedirs(root)

    created = []
    try:
        base_file = _DATA_PREFIX + uuid.uuid4().hex
        created.append(_write_named(root, base_file, database))
        entries = [{
            'commit': 0,
            'page_count': base_pages,
            'file': None,
            'pages': [],
        }]
        for item in commits:
            data = b''.join(item['payloads'])
            name = _DATA_PREFIX + uuid.uuid4().hex
            created.append(_write_named(root, name, data))
            entries.append({
                'commit': item['commit'],
                'page_count': item['page_count'],
                'file': name,
                'pages': item['pages'],
            })
        manifest = {
            'format': MANIFEST_FORMAT,
            'version': MANIFEST_VERSION,
            'page_size': size,
            'floor': 0,
            'latest': latest,
            'discarded_tail': tail,
            'base_commit': 0,
            'base_file': base_file,
            'base_page_count': base_pages,
            'commits': entries,
        }
        _publish_manifest(root, manifest)
    except BaseException:
        for path in created:
            try:
                os.unlink(path)
            except OSError:
                pass
        try:
            os.unlink(os.path.join(root, MANIFEST_NAME))
        except OSError:
            pass
        raise
    return Archive(root, manifest)


def open_archive(root):
    """Open an existing archive, discarding interrupted compact staging."""
    root = os.fspath(root)
    manifest = _read_manifest(root)
    _remove_stale(root, manifest)
    return Archive(root, manifest)


class Archive:
    def __init__(self, root, manifest):
        self._root = root
        self._manifest = manifest
        self._views = []
        self._closed = False
        self._lock = threading.RLock()
        self._compact_lock = threading.Lock()

    @property
    def latest(self):
        return self._manifest['latest']

    @property
    def discarded_tail(self):
        return self._manifest['discarded_tail']

    @property
    def floor(self):
        return self._manifest['floor']

    def _entry(self, commit, manifest=None):
        manifest = self._manifest if manifest is None else manifest
        for entry in manifest['commits']:
            if entry['commit'] == commit:
                return entry
        return None

    def open_view(self, commit):
        with self._lock:
            if self._closed:
                raise ValueError('archive is closed')
            # Views always belong to the published manifest. A compact that
            # is still in progress has not published anything yet, so new
            # views keep seeing the previous floor and commit set.
            manifest = self._manifest
            if not (type(commit) is int
                    and manifest['floor'] <= commit <= manifest['latest']
                    and self._entry(commit, manifest) is not None):
                raise CommitUnavailable('commit unavailable')
            size = manifest['page_size']
            entry = self._entry(commit, manifest)
            handles = []
            try:
                base_path = os.path.join(self._root,
                                         manifest['base_file'])
                handle = open(base_path, 'rb')
                handles.append(handle)
                page_map = {}
                for item in manifest['commits']:
                    if item['commit'] <= manifest['base_commit']:
                        continue
                    if item['commit'] > commit:
                        break
                    if item['file'] is None:
                        continue
                    item_path = os.path.join(self._root, item['file'])
                    item_handle = open(item_path, 'rb')
                    handles.append(item_handle)
                    for index, page in enumerate(item['pages']):
                        page_map[page] = (item_handle, index * size)
                view = _ArchiveView(
                    self, commit, size, entry['page_count'], handle,
                    manifest['base_page_count'], page_map, handles)
            except BaseException:
                for opened in handles:
                    opened.close()
                raise
            self._views.append(view)
            return view

    def _view_closed(self, view):
        with self._lock:
            try:
                self._views.remove(view)
            except ValueError:
                pass

    def _image_at(self, commit, manifest=None):
        manifest = self._manifest if manifest is None else manifest
        size = manifest['page_size']
        entry = self._entry(commit, manifest)
        with open(os.path.join(self._root, manifest['base_file']), 'rb') as handle:
            image = bytearray(handle.read())
        for item in manifest['commits']:
            if item['commit'] <= manifest['base_commit'] or item['commit'] > commit:
                continue
            if item['file'] is None:
                continue
            with open(os.path.join(self._root, item['file']), 'rb') as handle:
                data = handle.read()
            count = item['page_count']
            if len(image) < count * size:
                image.extend(bytes(count * size - len(image)))
            del image[count * size:]
            for index, page in enumerate(item['pages']):
                start = (page - 1) * size
                image[start:start + size] = data[index * size:(index + 1) * size]
        if len(image) != entry['page_count'] * size:
            raise InvalidWAL('archive page layout is inconsistent')
        return bytes(image)

    def _projected_usage(self, new_manifest, manifest_data, staging_name,
                         missing=None):
        """Size of the directory plus view-held unlinked files after publishing.

        Returns ``missing`` when a file that must be counted is absent.
        """
        total = [len(manifest_data)]
        seen = set()

        def add_stat(st):
            key = (st.st_dev, st.st_ino)
            if key not in seen:
                seen.add(key)
                total[0] += st.st_size

        def add_name(name):
            try:
                add_stat(os.stat(os.path.join(self._root, name)))
            except OSError:
                return False
            return True

        keep = _referenced_names(new_manifest)
        if staging_name is not None:
            if not add_name(staging_name):
                return missing
        elif not add_name(new_manifest['base_file']):
            return missing
        for name in keep:
            if name == new_manifest['base_file']:
                continue
            if not add_name(name):
                return missing
        for entry in os.scandir(self._root):
            name = entry.name
            if not entry.is_file(follow_symlinks=False):
                continue
            if name == MANIFEST_NAME:
                continue
            if name == staging_name or name in keep:
                continue
            if name.startswith(_DATA_PREFIX):
                # Unreferenced archive data is removed on publish.
                continue
            if name.startswith(_MANIFEST_TMP_PREFIX):
                # The manifest temp file is renamed into place on publish.
                continue
            add_stat(entry.stat(follow_symlinks=False))
        for view in self._views:
            for handle in view._snapshot_handles():
                try:
                    add_stat(os.fstat(handle.fileno()))
                except (OSError, ValueError):
                    pass
        return total[0]

    def compact(self, before, *, max_bytes, before_publish=None):
        if type(before) is not int:
            raise ValueError('before must be a commit number')
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValueError('max_bytes must be a nonnegative integer')
        with self._compact_lock:
            self._compact(before, max_bytes, before_publish)

    def _compact(self, before, max_bytes, before_publish):
        with self._lock:
            if self._closed:
                raise ValueError('archive is closed')
            manifest = self._manifest
            if not manifest['floor'] <= before <= manifest['latest']:
                raise ValueError('commit outside archive range')
        _remove_stale(self._root, manifest)

        # Build the candidate base while existing views keep reading the
        # published manifest; nothing is visible until publish below.
        if before != manifest['base_commit']:
            image = self._image_at(before, manifest)
            token = uuid.uuid4().hex
            staging_name = _STAGING_PREFIX + token
            final_name = _DATA_PREFIX + token
            base_pages = len(image) // manifest['page_size']
            _write_named(self._root, staging_name, image)
        else:
            staging_name = None
            final_name = manifest['base_file']
            base_pages = manifest['base_page_count']

        try:
            new_manifest = _build_manifest(manifest, before, final_name, base_pages)
            data = _manifest_bytes(new_manifest)

            def affordable():
                decline = object()
                usage = self._projected_usage(new_manifest, data, staging_name,
                                              decline)
                if usage is decline:
                    return False
                return usage <= max_bytes

            # The callback runs outside the view lock, so it may inspect or
            # open views. Publishing re-checks the budget under the lock.
            if before_publish is not None:
                if not affordable():
                    raise ArchiveSpace('archive budget exceeded')
                before_publish()
            with self._lock:
                if self._closed:
                    raise ValueError('archive is closed')
                if not affordable():
                    raise ArchiveSpace('archive budget exceeded')
                self._publish_compact(
                    new_manifest, data, staging_name, final_name)
        except BaseException:
            if staging_name is not None:
                try:
                    os.unlink(os.path.join(self._root, staging_name))
                except OSError:
                    pass
            raise

    def _publish_compact(self, new_manifest, data, staging_name, final_name):
        renamed = False
        published = False
        try:
            if staging_name is not None:
                os.replace(os.path.join(self._root, staging_name),
                           os.path.join(self._root, final_name))
                renamed = True
            temp = _MANIFEST_TMP_PREFIX + uuid.uuid4().hex
            _write_named(self._root, temp, data)
            os.replace(os.path.join(self._root, temp),
                       os.path.join(self._root, MANIFEST_NAME))
            published = True
            try:
                dirfd = os.open(self._root, os.O_RDONLY)
                try:
                    os.fsync(dirfd)
                finally:
                    os.close(dirfd)
            except OSError:
                pass
            self._manifest = new_manifest
            keep = _referenced_names(new_manifest)
            for entry in os.scandir(self._root):
                if (entry.is_file(follow_symlinks=False)
                        and entry.name.startswith(_DATA_PREFIX)
                        and entry.name not in keep):
                    try:
                        os.unlink(entry.path)
                    except OSError:
                        pass
        except BaseException:
            if not published:
                if renamed:
                    try:
                        os.unlink(os.path.join(self._root, final_name))
                    except OSError:
                        pass
            raise

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for view in list(self._views):
                view.close()


def _build_manifest(old, before, final_name, base_pages):
    commits = [{
        'commit': before,
        'page_count': base_pages,
        'file': None,
        'pages': [],
    }]
    for item in old['commits']:
        if item['commit'] > before:
            commits.append({
                'commit': item['commit'],
                'page_count': item['page_count'],
                'file': item['file'],
                'pages': item['pages'],
            })
    return {
        'format': MANIFEST_FORMAT,
        'version': MANIFEST_VERSION,
        'page_size': old['page_size'],
        'floor': before,
        'latest': old['latest'],
        'discarded_tail': old['discarded_tail'],
        'base_commit': before,
        'base_file': final_name,
        'base_page_count': base_pages,
        'commits': commits,
    }


class _ArchiveView:
    def __init__(self, archive, commit, page_size, page_count,
                 base_handle, base_pages, page_map, handles):
        self._archive = archive
        self._commit = commit
        self._page_size = page_size
        self._page_count = page_count
        self._base_handle = base_handle
        self._base_pages = base_pages
        self._page_map = page_map
        self._handles = handles
        self._closed = False

    @property
    def page_size(self):
        return self._page_size

    @property
    def page_count(self):
        return self._page_count

    def read_page(self, number):
        if self._closed:
            raise ValueError('view is closed')
        if type(number) is not int or not 1 <= number <= self._page_count:
            raise IndexError('page number out of range')
        item = self._page_map.get(number)
        if item is not None:
            handle, offset = item
        elif number <= self._base_pages:
            handle, offset = self._base_handle, (number - 1) * self._page_size
        else:
            raise ValueError('page is unavailable in this view')
        handle.seek(offset)
        data = handle.read(self._page_size)
        if len(data) != self._page_size:
            raise ValueError('archive page data is truncated')
        return data

    def _snapshot_handles(self):
        """Open handles whose backing files may already be unlinked."""
        if self._closed:
            return []
        return list(self._handles)

    def close(self):
        if self._closed:
            return
        self._closed = True
        for handle in self._handles:
            handle.close()
        self._archive._view_closed(self)


# --- Online delta capture and forensic application ------------------------
#
# A delta binds two complete physical images: the parent (the last forensic
# collection, which is exactly the bytes currently held by the replica) and
# the target (one committed SQLite read view of the live WAL source).  Only
# target-side pages that differ from the parent, or that exist only in the
# target, are transported; parent-only trailing pages (a shrink) are dropped
# by the final truncate.

DELTA_PAGE_BUDGET = 64 * 1024
DELTA_WIRE_OVERHEAD_BUDGET = 8 * 1024
WORK_SPACE_BUDGET = 96 * 1024

_DELTA_MAGIC = b'PGSNAPD1'
_JOURNAL_MAGIC = b'PGSNAPJ1'
_DELTA_VERSION = 1
_JOURNAL_VERSION = 1
_DIGEST_SIZE = 32
_DELTA_HEADER = struct.Struct('>8sHIII64s64sI')
_JOURNAL_HEADER = struct.Struct('>8sHIII64s64sQI')
_PAGE_NUMBER = struct.Struct('>I')

_JOURNAL_SUFFIX = '-journal'
_TMP_PREFIX = '-tmp-'


def _valid_page_size(size):
    return (isinstance(size, int) and 512 <= size <= 65536
            and size & (size - 1) == 0)


def _is_hex_digest(value):
    return (isinstance(value, (bytes, bytearray)) and len(value) == 64
            and all(ch in b'0123456789abcdef' for ch in value))


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _fsync_directory(path):
    try:
        dirfd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dirfd)
    except OSError:
        pass
    finally:
        os.close(dirfd)


def _source_page_size(source):
    """Validate the live source header and return its page size."""
    path = os.fspath(source)
    try:
        st = os.stat(path)
    except OSError as exc:
        raise InvalidWAL(f'cannot stat WAL source: {exc}') from exc
    if not stat.S_ISREG(st.st_mode):
        raise InvalidWAL('WAL source is not a regular database file')
    try:
        with open(path, 'rb') as handle:
            head = handle.read(100)
    except OSError as exc:
        raise InvalidWAL(f'cannot read WAL source: {exc}') from exc
    if len(head) < 100 or head[:16] != b'SQLite format 3\x00':
        raise InvalidWAL('source has an invalid SQLite database header')
    encoded = int.from_bytes(head[16:18], 'big')
    size = 65536 if encoded == 1 else encoded
    if not _valid_page_size(size):
        raise InvalidWAL('source has an invalid database page layout')
    # Bytes 18/19 are the file format read/write versions: 2 means WAL.
    if head[18] != 2 or head[19] != 2:
        raise InvalidWAL('source is not a WAL-mode database')
    return size


def _read_file_bytes(path):
    with open(path, 'rb') as handle:
        return handle.read()


def _capture_selected_image(source, after_select):
    """Select one committed WAL read view and return its exact physical image.

    A dedicated connection opens a read transaction and establishes the WAL
    snapshot before ``after_select`` runs; that read mark pins the generation
    so later commits, checkpoints and WAL resets cannot move the view.  The
    physical main file and WAL pair are frozen into memory immediately after
    selection (before the callback may inject racing work), and the image is
    then produced with the same frame verification/assembly as
    :func:`reconstruct`.  This preserves the exact committed page bytes,
    including page 1's physical header; the backup/VACUUM copy paths normalize
    header counters and must not be used here.  The pin is closed before this
    returns, releasing the source read transaction.
    """
    source_path = os.fspath(source)
    pin = None
    try:
        pin = sqlite3.connect(source_path, isolation_level=None)
        pin.execute('BEGIN')
        # A real read establishes the WAL read mark / committed snapshot.
        pin.execute('SELECT count(*) FROM sqlite_master').fetchone()

        main_bytes = _read_file_bytes(source_path)
        wal_path = source_path + '-wal'
        wal_bytes = _read_file_bytes(wal_path) if os.path.exists(wal_path) else b''

        if after_select is not None:
            after_select()
    finally:
        if pin is not None:
            # Closing rolls back the read transaction and releases the read
            # mark; the sampler never takes a source write lock.
            pin.close()

    snapshot = reconstruct(main_bytes, wal_bytes)
    return snapshot.image


def _encode_delta(page_size, parent_pages, target_pages,
                  parent_digest, target_digest, records):
    body = bytearray()
    body += _DELTA_HEADER.pack(
        _DELTA_MAGIC, _DELTA_VERSION, page_size, parent_pages, target_pages,
        parent_digest.encode('ascii'), target_digest.encode('ascii'),
        len(records))
    for page_number, payload in records:
        body += _PAGE_NUMBER.pack(page_number)
        body += payload
    body += hashlib.sha256(bytes(body)).digest()
    return bytes(body)


@dataclass(frozen=True)
class _Delta:
    page_size: int
    parent_pages: int
    target_pages: int
    parent_digest: str
    target_digest: str
    records: tuple  # tuple of (page_number, page_bytes), ascending


def _parse_delta(delta):
    if isinstance(delta, memoryview):
        data = delta.tobytes()
    elif isinstance(delta, (bytes, bytearray)):
        data = bytes(delta)
    else:
        raise InvalidDelta('delta must be bytes')
    if len(data) < _DELTA_HEADER.size + _DIGEST_SIZE:
        raise InvalidDelta('delta is truncated')
    body = data[:-_DIGEST_SIZE]
    trailer = data[-_DIGEST_SIZE:]
    if not hmac.compare_digest(hashlib.sha256(body).digest(), trailer):
        raise InvalidDelta('delta integrity check failed')
    try:
        (magic, version, page_size, parent_pages, target_pages,
         parent_raw, target_raw, count) = _DELTA_HEADER.unpack_from(body)
    except struct.error as exc:
        raise InvalidDelta('delta header is invalid') from exc
    if magic != _DELTA_MAGIC or version != _DELTA_VERSION:
        raise InvalidDelta('delta format or version is unsupported')
    if (not _valid_page_size(page_size) or parent_pages < 1
            or target_pages < 1 or count > target_pages):
        raise InvalidDelta('delta header values are invalid')
    if not _is_hex_digest(parent_raw) or not _is_hex_digest(target_raw):
        raise InvalidDelta('delta image identity is invalid')
    records = []
    position = _DELTA_HEADER.size
    previous = 0
    for _ in range(count):
        if position + _PAGE_NUMBER.size > len(body):
            raise InvalidDelta('delta page table is truncated')
        (page_number,) = _PAGE_NUMBER.unpack_from(body, position)
        position += _PAGE_NUMBER.size
        if page_number <= previous or page_number > target_pages:
            raise InvalidDelta('delta page number is invalid')
        previous = page_number
        if position + page_size > len(body):
            raise InvalidDelta('delta page payload is truncated')
        payload = body[position:position + page_size]
        position += page_size
        records.append((page_number, bytes(payload)))
    if position != len(body):
        raise InvalidDelta('delta has unexpected trailing bytes')
    return _Delta(
        page_size=page_size,
        parent_pages=parent_pages,
        target_pages=target_pages,
        parent_digest=parent_raw.decode('ascii'),
        target_digest=target_raw.decode('ascii'),
        records=tuple(records))


def capture_delta(source, baseline, *, after_select=None):
    """Capture one committed view of a live WAL source as a portable delta.

    ``baseline`` is the complete parent image bytes held by the forensic
    replica.  The returned bytes bind the SHA-256 identities of the parent and
    the selected target physical images.  Pages that differ or exist on only
    one side each count one page size; a cumulative total above 64 KiB raises
    :class:`DeltaTooLarge`.
    """
    baseline = bytes(baseline)
    if len(baseline) > MAX_DATABASE:
        raise InvalidWAL('baseline exceeds the 32 MiB capture budget')
    parent_size = page_size_of(baseline)
    source_size = _source_page_size(source)
    if source_size != parent_size:
        raise InvalidWAL('source and baseline page size mismatch')

    target = _capture_selected_image(source, after_select)
    if len(target) > MAX_DATABASE:
        raise InvalidWAL('sampled view exceeds the 32 MiB capture budget')
    target_size = page_size_of(target)
    if target_size != parent_size:
        raise InvalidWAL('sampled view page size mismatch')

    parent_pages = len(baseline) // parent_size
    target_pages = len(target) // target_size
    parent_digest = hashlib.sha256(baseline).hexdigest()
    target_digest = hashlib.sha256(target).hexdigest()

    records = []
    involved_bytes = 0
    for page_number in range(1, max(parent_pages, target_pages) + 1):
        parent_start = (page_number - 1) * parent_size
        parent_page = (baseline[parent_start:parent_start + parent_size]
                       if page_number <= parent_pages else None)
        target_start = (page_number - 1) * target_size
        target_page = (target[target_start:target_start + target_size]
                       if page_number <= target_pages else None)
        if parent_page is None or target_page is None:
            # A page number present on only one side counts one page size.
            involved_bytes += parent_size
            if target_page is not None:
                # Target-only (grown) pages must be transported.  Parent-only
                # trailing pages (a shrink) are dropped via final truncate.
                records.append((page_number, target_page))
        elif parent_page != target_page:
            involved_bytes += parent_size
            records.append((page_number, target_page))

    if involved_bytes > DELTA_PAGE_BUDGET:
        raise DeltaTooLarge(
            f'delta touches {involved_bytes} bytes of pages, '
            f'budget is {DELTA_PAGE_BUDGET}')

    delta = _encode_delta(parent_size, parent_pages, target_pages,
                          parent_digest, target_digest, records)
    # The wire format must stay within the target-page total plus 8 KiB.
    target_involved = sum(len(payload) for _, payload in records)
    if len(delta) > target_involved + DELTA_WIRE_OVERHEAD_BUDGET:
        raise InvalidDelta('encoded delta exceeds the transport size bound')
    return delta


# --- Crash-safe replica update journal ------------------------------------

def _work_prefix(replica_name):
    return f'.{replica_name}.pagesnap'


def _journal_path(directory, replica_name):
    return os.path.join(directory, _work_prefix(replica_name) + _JOURNAL_SUFFIX)


def _encode_journal(journal):
    body = bytearray()
    body += _JOURNAL_HEADER.pack(
        _JOURNAL_MAGIC, _JOURNAL_VERSION, journal.page_size,
        journal.parent_pages, journal.target_pages,
        journal.parent_digest.encode('ascii'),
        journal.target_digest.encode('ascii'), journal.parent_length,
        len(journal.records))
    for page_number, old_page in journal.records:
        body += _PAGE_NUMBER.pack(page_number)
        body += old_page
    body += hashlib.sha256(bytes(body)).digest()
    return bytes(body)


def _decode_journal(data):
    if len(data) < _JOURNAL_HEADER.size + _DIGEST_SIZE:
        raise InvalidDelta('recovery journal is truncated')
    body = data[:-_DIGEST_SIZE]
    trailer = data[-_DIGEST_SIZE:]
    if not hmac.compare_digest(hashlib.sha256(body).digest(), trailer):
        raise InvalidDelta('recovery journal integrity check failed')
    try:
        (magic, version, page_size, parent_pages, target_pages,
         parent_raw, target_raw, parent_length, count) = (
            _JOURNAL_HEADER.unpack_from(body))
    except struct.error as exc:
        raise InvalidDelta('recovery journal header is invalid') from exc
    if magic != _JOURNAL_MAGIC or version != _JOURNAL_VERSION:
        raise InvalidDelta('recovery journal format is unsupported')
    if (not _valid_page_size(page_size) or parent_pages < 1
            or target_pages < 1 or parent_length != parent_pages * page_size):
        raise InvalidDelta('recovery journal values are invalid')
    if not _is_hex_digest(parent_raw) or not _is_hex_digest(target_raw):
        raise InvalidDelta('recovery journal identity is invalid')
    records = []
    position = _JOURNAL_HEADER.size
    for _ in range(count):
        if position + _PAGE_NUMBER.size > len(body):
            raise InvalidDelta('recovery journal table is truncated')
        (page_number,) = _PAGE_NUMBER.unpack_from(body, position)
        position += _PAGE_NUMBER.size
        if not 1 <= page_number <= parent_pages:
            raise InvalidDelta('recovery journal page number is invalid')
        if position + page_size > len(body):
            raise InvalidDelta('recovery journal page data is truncated')
        records.append((page_number, bytes(body[position:position + page_size])))
        position += page_size
    if position != len(body):
        raise InvalidDelta('recovery journal has trailing bytes')
    return _JournalRecord(
        page_size=page_size,
        parent_pages=parent_pages,
        target_pages=target_pages,
        parent_digest=parent_raw.decode('ascii'),
        target_digest=target_raw.decode('ascii'),
        parent_length=parent_length,
        records=tuple(records))


@dataclass(frozen=True)
class _JournalRecord:
    page_size: int
    parent_pages: int
    target_pages: int
    parent_digest: str
    target_digest: str
    parent_length: int
    records: tuple


def _publish_journal(directory, replica_name, journal):
    final_path = _journal_path(directory, replica_name)
    temp_name = (f'{_work_prefix(replica_name)}{_TMP_PREFIX}'
                 f'{uuid.uuid4().hex}')
    temp_path = os.path.join(directory, temp_name)
    data = _encode_journal(journal)
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, final_path)
        _fsync_directory(directory)
    except BaseException:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise
    return final_path


def _read_journal(directory, replica_name):
    with open(_journal_path(directory, replica_name), 'rb') as handle:
        return _decode_journal(handle.read())


def _remove_work_files(directory, replica_name):
    """Remove this replica's journal and leftover journal temp files."""
    prefix = _work_prefix(replica_name)
    try:
        entries = list(os.scandir(directory))
    except FileNotFoundError:
        return
    for entry in entries:
        name = entry.name
        if name == prefix + _JOURNAL_SUFFIX or name.startswith(
                prefix + _TMP_PREFIX):
            try:
                if entry.is_file(follow_symlinks=False):
                    os.unlink(entry.path)
            except FileNotFoundError:
                pass
            except OSError:
                pass
    _fsync_directory(directory)


def _open_replica(replica):
    path = os.path.abspath(os.fspath(replica))
    try:
        st = os.stat(path)
    except OSError as exc:
        raise FileNotFoundError(f'replica database not found: {path}') from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError('replica is not a regular database file')
    return path, st


def apply_delta(replica, delta, *, after_partial=None):
    """Apply a captured delta to the forensic replica in place.

    The replica inode is preserved.  A corrupt delta raises
    :class:`InvalidDelta`; a replica whose whole-image digest is neither the
    delta parent nor target raises :class:`ReplicaMismatch` without touching
    the file or its directory.  Applying to an already-target replica is a
    successful no-op.  ``after_partial`` runs once after at least two original
    pages have been rewritten, while later pages still hold parent bytes.
    Returns the current full-image SHA-256 lowercase hex digest.
    """
    info = _parse_delta(delta)
    if after_partial is not None and not callable(after_partial):
        raise TypeError('after_partial must be callable')
    path, st = _open_replica(replica)
    directory = os.path.dirname(path)
    replica_name = os.path.basename(path)

    current_digest = _sha256_file(path)
    current_length = st.st_size
    parent_length = info.parent_pages * info.page_size
    target_length = info.target_pages * info.page_size

    if current_digest == info.target_digest and current_length == target_length:
        # Idempotent completion; release any journal left by a finished run.
        _remove_work_files(directory, replica_name)
        return current_digest

    if not (current_digest == info.parent_digest
            and current_length == parent_length):
        raise ReplicaMismatch(
            'replica image is neither the delta parent nor the delta target')

    # The replica is provably the parent: any journal from a dead earlier
    # attempt is obsolete and its work files may be reclaimed.
    _remove_work_files(directory, replica_name)

    # Save the exact old bytes of every page we are about to overwrite, so a
    # crash at any point can roll the replica back to the complete parent.
    undo = []
    with open(path, 'rb') as handle:
        for page_number, _payload in info.records:
            if page_number <= info.parent_pages:
                handle.seek((page_number - 1) * info.page_size)
                old_page = handle.read(info.page_size)
                if len(old_page) != info.page_size:
                    raise InvalidDelta('replica page is truncated')
                undo.append((page_number, old_page))
    journal = _JournalRecord(
        page_size=info.page_size,
        parent_pages=info.parent_pages,
        target_pages=info.target_pages,
        parent_digest=info.parent_digest,
        target_digest=info.target_digest,
        parent_length=parent_length,
        records=tuple(undo))
    _publish_journal(directory, replica_name, journal)

    callback_fired = False
    original_pages_written = 0
    fd = os.open(path, os.O_RDWR)
    try:
        for page_number, payload in info.records:
            os.pwrite(fd, payload, (page_number - 1) * info.page_size)
            if page_number <= info.parent_pages:
                original_pages_written += 1
                if (after_partial is not None and not callback_fired
                        and original_pages_written >= 2):
                    callback_fired = True
                    # Make the two new pages visible/durable before the
                    # callback lets another process inspect the file.
                    os.fsync(fd)
                    after_partial()
        os.fsync(fd)
        if os.fstat(fd).st_size != target_length:
            # Shrink drops the trailing parent pages; growth already extended
            # the file through the final target page write.
            os.ftruncate(fd, target_length)
            os.fsync(fd)
    finally:
        os.close(fd)

    _fsync_directory(directory)
    _remove_work_files(directory, replica_name)
    digest = _sha256_file(path)
    if digest != info.target_digest:
        raise InvalidDelta('applied replica does not match the delta target')
    return digest


def recover_replica(replica):
    """Recover an interrupted ``apply_delta`` using only the replica path.

    A valid journal left beside the replica lets the file be restored to the
    complete parent (rolling rewritten pages back and undoing a growth
    truncation) or, if the update had already finished, to the complete
    target.  Work files are removed on return.  The replica inode is
    preserved.  Returns the current full-image SHA-256 lowercase hex digest.
    """
    path, st = _open_replica(replica)
    directory = os.path.dirname(path)
    replica_name = os.path.basename(path)
    current_digest = _sha256_file(path)

    journal = None
    if os.path.exists(_journal_path(directory, replica_name)):
        journal = _read_journal(directory, replica_name)

    if journal is not None:
        target_length = journal.target_pages * journal.page_size
        parent_length = journal.parent_length
        if (current_digest == journal.target_digest
                and st.st_size == target_length):
            # The update completed but cleanup did not run.
            _remove_work_files(directory, replica_name)
            return current_digest
        if (current_digest == journal.parent_digest
                and st.st_size == parent_length):
            # Nothing partial remains; the journal is stale.
            _remove_work_files(directory, replica_name)
            return current_digest

        # Mixed partial image: restore every overwritten original page and
        # restore the parent length (removes growth pages / trailing holes).
        fd = os.open(path, os.O_RDWR)
        try:
            for page_number, old_page in journal.records:
                os.pwrite(fd, old_page,
                          (page_number - 1) * journal.page_size)
            if os.fstat(fd).st_size != parent_length:
                os.ftruncate(fd, parent_length)
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_directory(directory)
        _remove_work_files(directory, replica_name)
        digest = _sha256_file(path)
        if digest != journal.parent_digest:
            raise InvalidDelta('replica recovery failed to restore parent')
        return digest

    # No journal: any interrupted journal publication left only temp files.
    _remove_work_files(directory, replica_name)
    return current_digest


# --- Forensic row recovery from partial page views -------------------------
#
# The routines below parse SQLite b-tree pages directly through a commit
# view's ``read_page`` instead of opening the image.  A short read, an
# OSError or the view's own page-truncation error is treated as a missing
# page for the row being proven, never as proof that a key is absent, and
# every attempted read counts against the caller's evidence budget.

GAUGE_ROOT = b'gauge'
CALIBRATION_ROOT = b'calibration'


class EvidenceBudgetExceeded(Exception):
    """The read budget ran out while more page evidence was required."""


class _MalformedImage(ValueError):
    """The readable pages do not form a valid SQLite image for this schema."""


class _PageMissing(Exception):
    def __init__(self, page_number):
        self.page_number = page_number


class _BudgetedReader:
    """Page fetch with a hard read budget and per-page caching."""

    def __init__(self, view, max_reads):
        self._view = view
        self._remaining = max_reads
        self._cache = {}
        self._missing = set()

    def read(self, number):
        if number in self._missing:
            # A proven-missing page stays missing without another read.
            raise _PageMissing(number)
        cached = self._cache.get(number)
        if cached is not None:
            return cached
        if self._remaining <= 0:
            raise EvidenceBudgetExceeded(
                f'page {number} still required but read budget is exhausted')
        self._remaining -= 1
        try:
            data = self._view.read_page(number)
        except _PageMissing:
            self._missing.add(number)
            raise
        except OSError as exc:
            self._missing.add(number)
            raise _PageMissing(number) from exc
        except Exception as exc:
            # The archive view reports truncated page data with ValueError;
            # any other read failure likewise means the page is unproven.
            self._missing.add(number)
            raise _PageMissing(number) from exc
        expected = self._view.page_size
        if not isinstance(data, (bytes, bytearray)) or len(data) != expected:
            self._missing.add(number)
            raise _PageMissing(number)
        payload = bytes(data)
        self._cache[number] = payload
        return payload


def _u16(buf, offset):
    return int.from_bytes(buf[offset:offset + 2], 'big')


def _u32(buf, offset):
    return int.from_bytes(buf[offset:offset + 4], 'big')


def _varint(buf, offset):
    value = 0
    for index in range(9):
        byte = buf[offset + index]
        if index == 8:
            value = (value << 8) | byte
            return value, offset + 9
        value = (value << 7) | (byte & 0x7f)
        if not byte & 0x80:
            return value, offset + index + 1
    raise _MalformedImage('unterminated varint')


def _header(buf, offset):
    """Parse one b-tree page header.

    Returns ``(page_type, ncell, header_end, right_pointer)``; the right
    pointer is zero for leaf pages.
    """
    page_type = buf[offset]
    if page_type not in (2, 5, 10, 13):
        raise _MalformedImage('page is not a b-tree page')
    ncell = _u16(buf, offset + 3)
    header_end = _u16(buf, offset + 5)
    right = _u32(buf, offset + 8) if page_type in (2, 5) else 0
    return page_type, ncell, header_end, right


def _cell_pointers(buf, offset, ncell, header_end, page_size):
    start = offset + (12 if buf[offset] in (2, 5) else 8)
    pointers = []
    for index in range(ncell):
        pointer = _u16(buf, start + 2 * index)
        if pointer == 0 or pointer >= page_size or pointer < header_end:
            raise _MalformedImage('invalid cell pointer')
        pointers.append(pointer)
    return pointers


# SQLite serial-type categories used by this schema.
_SERIAL_INT = {1, 2, 3, 4, 5, 6, 8, 9}


def _serial_length(serial):
    if serial == 0:
        return 0
    if serial in _SERIAL_INT:
        return {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 8: 0, 9: 0}[serial]
    if serial >= 12:
        return (serial - 12) // 2
    raise _MalformedImage(f'unsupported serial type {serial}')


def _decode_value(buf, offset, serial):
    if serial == 0:
        return None
    if serial == 8:
        return 0
    if serial == 9:
        return 1
    if serial in (1, 2, 3, 4, 5, 6):
        length = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}[serial]
        return int.from_bytes(buf[offset:offset + length], 'big', signed=True)
    if serial >= 13 and serial & 1:
        return bytes(buf[offset:offset + (serial - 13) // 2])
    if serial >= 12:
        # Text values (even serials) are returned as raw bytes too; this
        # forensic layer only needs byte-level evidence, and the note column
        # is declared BLOB.
        length = (serial - 12) // 2
        return bytes(buf[offset:offset + length])
    raise _MalformedImage(f'unsupported serial type {serial}')


def _parse_row(buf, cell_offset, page_start, want_note, usable):
    """Parse a table-leaf cell.

    Returns ``(rowid, values, overflow)`` where ``overflow`` is ``None`` for
    a fully local record or a ``(page, tail_length, local_prefix)`` marker
    for a gauge note continued on an overflow chain.  ``usable`` is the
    page size minus the reserved-bytes count from the database header.
    """
    payload_length, position = _varint(buf, cell_offset)
    rowid, position = _varint(buf, position)
    if position - page_start >= usable:
        raise _MalformedImage('cell header outside its page')
    record_start = position

    # Payload overflow split (record format 4 leaf table b-tree cells).
    # local_length is the number of record bytes kept on this b-tree page,
    # measured from record_start; on overflow the 4-byte next-page pointer
    # follows those bytes.  When the raw split exceeds the guaranteed local
    # area it wraps back to the minimum M, leaving room for that pointer.
    if payload_length <= usable - 35:
        local_length = payload_length
        overflow_page = 0
    else:
        minimum = ((usable - 12) * 32 // 255) - 23
        split = minimum + ((payload_length - minimum) % (usable - 4))
        local_length = split if split <= usable - 35 else minimum
        overflow_page = _u32(buf, record_start + local_length)

    local_end = record_start + local_length
    if local_end > len(buf) or (overflow_page and local_end + 4 > len(buf)):
        raise _MalformedImage('record payload runs past its page')

    header_size, header_cursor = _varint(buf, record_start)
    header_end = record_start + header_size
    if header_end > local_end:
        raise _MalformedImage('record header exceeds local payload')
    serials = []
    while header_cursor < header_end:
        serial, header_cursor = _varint(buf, header_cursor)
        serials.append(serial)
    body_cursor = header_end

    values = []
    overflow = None
    for index, serial in enumerate(serials):
        length = _serial_length(serial)
        if body_cursor + length > local_end:
            # The value continues on the overflow chain.  In this schema only
            # the gauge note (the final column) may spill; the chain carries
            # the rest of the record, i.e. the remainder of this value.
            if not (want_note and overflow_page
                    and index == len(serials) - 1):
                raise _MalformedImage('non-overflow value crosses the page edge')
            local_prefix = bytes(buf[body_cursor:local_end])
            # The overflow chain carries every record byte beyond the local
            # area, which at this final column is the remainder of this value.
            tail_length = payload_length - local_length
            if tail_length <= 0 or len(local_prefix) + tail_length != length:
                raise _MalformedImage('overflow split does not match the value')
            overflow = (overflow_page, tail_length, local_prefix)
            values.append(None)
            break
        values.append(_decode_value(buf, body_cursor, serial))
        body_cursor += length
    return rowid, values, overflow


def _follow_overflow(reader, first_page, tail_length, page_size, page_count,
                     reserved=0):
    """Read the overflow-chain tail of one record payload."""
    capacity = page_size - 4 - reserved
    pieces = []
    page_number = first_page
    remaining = tail_length
    seen = set()
    while remaining > 0:
        if page_number in seen or not 1 <= page_number <= page_count:
            raise _MalformedImage('overflow chain is invalid or cyclic')
        seen.add(page_number)
        buf = reader.read(page_number)
        next_page = _u32(buf, 0)
        chunk = buf[4:4 + min(capacity, remaining)]
        pieces.append(chunk)
        remaining -= len(chunk)
        page_number = next_page
        if remaining > 0 and next_page == 0:
            raise _MalformedImage('overflow chain ends before the record payload')
    if page_number != 0:
        raise _MalformedImage('overflow chain is longer than the payload')
    return b''.join(pieces)


class _ForensicStore:
    """Resolves root page numbers and performs bounded b-tree lookups."""

    def __init__(self, reader, page_size, page_count, reserved):
        self._reader = reader
        self.page_size = page_size
        self.page_count = page_count
        self._reserved = reserved
        self._roots = None

    def _schema_roots(self):
        if self._roots is not None:
            return self._roots
        buf = self._reader.read(1)
        if len(buf) < 21 or buf[:16] != b'SQLite format 3\x00':
            raise _MalformedImage('page 1 is not a SQLite database header')
        reserved = buf[20]
        if reserved >= self.page_size:
            raise _MalformedImage(
                'database header declares an invalid reserved area')
        self._reserved = reserved
        roots = {}
        # Walk the sqlite_schema b-tree; with these two tables it fits on
        # page 1, but interior pages are handled for completeness.
        stack = [1]
        while stack:
            page_number = stack.pop()
            page_buf = buf if page_number == 1 else self._reader.read(page_number)
            offset = 100 if page_number == 1 else 0
            page_type, ncell, header_end, right = _header(page_buf, offset)
            pointers = _cell_pointers(page_buf, offset, ncell, header_end,
                                      self.page_size)
            if page_type in (5, 2):
                children = [_u32(page_buf, pointer) for pointer in pointers]
                if right:
                    children.append(right)
                stack.extend(reversed(children))
                continue
            for pointer in pointers:
                _, values, overflow = _parse_row(
                    page_buf, pointer, offset, want_note=False,
                    usable=self.page_size - self._reserved - (100 if page_number == 1 else 0))
                if overflow is not None:
                    raise _MalformedImage('sqlite_schema rows must stay local')
                # sqlite_schema row: type, name, tbl_name, rootpage, sql
                if len(values) < 5:
                    raise _MalformedImage('malformed sqlite_schema row')
                kind, name, _tbl, rootpage, _sql = values[:5]
                if kind != b'table' or not isinstance(rootpage, int) \
                        or not 1 <= rootpage <= self.page_count:
                    continue
                if name in (GAUGE_ROOT, CALIBRATION_ROOT):
                    roots[name] = rootpage
        if GAUGE_ROOT not in roots or CALIBRATION_ROOT not in roots:
            raise _MalformedImage('required tables are missing from the schema')
        self._roots = roots
        return roots

    def lookup(self, table, key):
        """Return a proven row payload, None for a proven absence, or raise
        _PageMissing with the first blocking page."""
        if isinstance(table, str):
            table = table.encode('utf-8')
        root = self._schema_roots()[table]
        page_number = root
        while True:
            buf = self._reader.read(page_number)
            offset = 100 if page_number == 1 else 0
            page_type, ncell, header_end, right = _header(buf, offset)
            pointers = _cell_pointers(buf, offset, ncell, header_end,
                                      self.page_size)
            if page_type in (5, 2):
                # Interior page: cell i holds (child page, max rowid in that
                # child); the rightmost pointer covers keys above every cell.
                lo, hi = 0, ncell
                while lo < hi:
                    mid = (lo + hi) // 2
                    cell = pointers[mid]
                    child = _u32(buf, cell)
                    boundary, _ = _varint(buf, cell + 4)
                    if key <= boundary:
                        hi = mid
                    else:
                        lo = mid + 1
                if lo == ncell:
                    page_number = right
                else:
                    page_number = _u32(buf, pointers[lo])
                if not 1 <= page_number <= self.page_count:
                    raise _MalformedImage('b-tree child page is out of range')
                continue
            # Leaf page: locate the key among sorted rowid cells.
            lo, hi = 0, ncell
            while lo < hi:
                mid = (lo + hi) // 2
                cell = pointers[mid]
                rowid, _ = _varint(buf, _varint(buf, cell)[1])
                if rowid < key:
                    lo = mid + 1
                else:
                    hi = mid
            if lo == ncell:
                return None
            rowid, values, overflow = _parse_row(
                buf, pointers[lo], offset, want_note=(table == GAUGE_ROOT),
                usable=self.page_size - self._reserved - (100 if page_number == 1 else 0))
            if rowid != key:
                return None
            if table == GAUGE_ROOT:
                # INTEGER PRIMARY KEY is the rowid alias and occupies a NULL
                # placeholder in the record body, followed by four columns.
                if len(values) != 5 or values[0] is not None:
                    raise _MalformedImage('gauge row has an unexpected shape')
                _key_alias, sensor, reading, calibration, note = values
                for field in (sensor, reading, calibration):
                    if not isinstance(field, int):
                        raise _MalformedImage('gauge field is not an integer')
                if overflow is not None:
                    overflow_page, tail_length, local_prefix = overflow
                    tail = _follow_overflow(
                        self._reader, overflow_page, tail_length,
                        self.page_size, self.page_count, self._reserved)
                    note = local_prefix + tail
                if not isinstance(note, bytes) or len(note) > 8192:
                    raise _MalformedImage('gauge note is invalid or too long')
                return (sensor, reading, calibration, note)
            if overflow is not None:
                raise _MalformedImage('calibration rows must stay local')
            if len(values) != 3 or values[0] is not None:
                raise _MalformedImage('calibration row has an unexpected shape')
            _key_alias, sensor, offset_value = values
            if not isinstance(sensor, int) or not isinstance(offset_value, int):
                raise _MalformedImage('calibration field is not an integer')
            return (sensor, offset_value)

def _validate_ids(ids):
    if (not isinstance(ids, (list, tuple)) or not 1 <= len(ids) <= 16):
        raise ValueError('ids must contain between 1 and 16 primary keys')
    seen = set()
    normalized = []
    for key in ids:
        if type(key) is not int or key < 1:
            raise ValueError('ids must be distinct positive integers')
        if key in seen:
            raise ValueError('ids must be distinct')
        seen.add(key)
        normalized.append(key)
    return normalized


def _open_store(view, max_reads):
    if type(max_reads) is not int or max_reads < 0:
        raise ValueError('max_reads must be a nonnegative integer')
    page_size = getattr(view, 'page_size')
    page_count = getattr(view, 'page_count')
    if (type(page_size) is not int or type(page_count) is not int
            or not _valid_page_size(page_size) or page_count < 1
            or not callable(getattr(view, 'read_page', None))):
        raise ValueError('view must expose page_size, page_count and read_page')
    reader = _BudgetedReader(view, max_reads)
    return _ForensicStore(reader, page_size, page_count, None)


def inspect_gauges(view, ids, *, max_reads):
    """Prove individual gauge rows from raw pages without opening the image.

    Returns, in the original ``ids`` order, tuples of
    ``(id, status, value, missing_page)`` where status is ``found`` with a
    ``(sensor, reading, calibration, note)`` value, ``absent`` with
    ``None``, or ``unreadable`` with the first page number that blocked the
    proof.
    """
    keys = _validate_ids(ids)
    store = _open_store(view, max_reads)
    results = []
    for key in keys:
        try:
            row = store.lookup(GAUGE_ROOT, key)
        except _PageMissing as missing:
            results.append((key, 'unreadable', None, missing.page_number))
            continue
        if row is None:
            results.append((key, 'absent', None, None))
        else:
            results.append((key, 'found', row, None))
    return results


def release_readings(view, ids, *, max_reads):
    """Verify gauge rows and the calibration records they reference.

    Gauge ``absent``/``unreadable`` outcomes pass through.  A complete gauge
    row is released only when its calibration row is fully readable in the
    same view, exists, names the same sensor, and the corrected value
    ``reading + offset`` can be returned; otherwise the corresponding
    calibration status and blocking page number are reported.
    """
    keys = _validate_ids(ids)
    store = _open_store(view, max_reads)
    results = []
    for key in keys:
        try:
            gauge_row = store.lookup(GAUGE_ROOT, key)
        except _PageMissing as missing:
            results.append((key, 'unreadable', None, missing.page_number))
            continue
        if gauge_row is None:
            results.append((key, 'absent', None, None))
            continue
        sensor, reading, calibration_key, _note = gauge_row
        if type(calibration_key) is not int or calibration_key < 1:
            raise _MalformedImage('gauge calibration reference is not a rowid')
        try:
            calibration_row = store.lookup(CALIBRATION_ROOT, calibration_key)
        except _PageMissing as missing:
            results.append((key, 'calibration_unreadable', None,
                            missing.page_number))
            continue
        if calibration_row is None:
            results.append((key, 'calibration_absent', None, None))
            continue
        calibration_sensor, offset_value = calibration_row
        if calibration_sensor != sensor:
            results.append((key, 'sensor_mismatch', None, None))
            continue
        results.append((key, 'released', reading + offset_value, None))
    return results



# --- Authenticated gauge packets and durable receipts -----------------------
#
# A sealed gauge packet transports one closed rowid interval of a single
# archive commit.  The seal is a stable byte string derived from the archive
# identity, the commit number and the exact page image at that commit; the
# trusted sealing party hands the seal to the auditor separately.  The packet
# carries the rows plus an HMAC over the archive id, the commit, the interval,
# the authenticated row count, the boundary rowids and every row.  Because the
# receiver never needs the archive, it can verify a packet using only that
# trusted seal.

_GAUGE_SEAL_CONTEXT = b'page-snapshot-gauge-seal-v1\0'
_GAUGE_PACKET_CONTEXT = b'page-snapshot-gauge-packet-v1\0'
_GAUGE_PROOF_MAGIC = b'PGSNAPG1'
_GAUGE_PROOF_VERSION = 1
_GAUGE_MAX_ROWS = 32
_GAUGE_MAX_BYTES = 16 * 1024
_GAUGE_PROOF = struct.Struct('>8sBQQQ')
_GAUGE_ROW = struct.Struct('>Qq')
_GAUGE_DIGEST = struct.Struct('>II')
_RECEIPT_FORMAT = 'page-snapshot-gauge-receipt'
_RECEIPT_VERSION = 1
_RECEIPT_TMP_PREFIX = '.receipt-'


def _validate_gauge_archive_id(archive_id):
    if not isinstance(archive_id, str) or not archive_id:
        raise ValueError('archive_id must be a nonempty string')
    return archive_id


def _validate_gauge_bounds(lo, hi):
    limit = 1 << 63
    if (type(lo) is not int or type(hi) is not int
            or not 1 <= lo < limit or not 1 <= hi < limit or lo > hi):
        raise ValueError('lo and hi must be integers in [1, 2**63-1] and lo <= hi')
    return lo, hi


def _gauge_commit_image_digest(archive, commit):
    """Return the committed page image digest reached through a real view."""
    view = archive.open_view(commit)
    try:
        size = view.page_size
        count = view.page_count
        digest = hashlib.sha256()
        digest.update(_GAUGE_SEAL_CONTEXT)
        digest.update(_GAUGE_DIGEST.pack(size, count))
        for number in range(1, count + 1):
            page = view.read_page(number)
            if not isinstance(page, (bytes, bytearray)) or len(page) != size:
                raise ValueError('archive page data is truncated')
            digest.update(page)
    finally:
        view.close()
    return digest.digest()


def _gauge_seal_bytes(archive_id, image_digest):
    digest = hashlib.sha256()
    digest.update(_GAUGE_SEAL_CONTEXT)
    encoded = archive_id.encode('utf-8')
    digest.update(struct.pack('>Q', len(encoded)))
    digest.update(encoded)
    digest.update(image_digest)
    return digest.digest()


def seal_gauges(archive, archive_id, commit):
    """Return the stable seal bytes for one archive and commit.

    The same archive, archive id and commit always produce the same bytes,
    independent of compaction state or where the archive directory lives.
    """
    archive_id = _validate_gauge_archive_id(archive_id)
    if type(commit) is not int or commit < 0:
        raise CommitUnavailable('commit unavailable')
    image_digest = _gauge_commit_image_digest(archive, commit)
    return _gauge_seal_bytes(archive_id, image_digest)


def _scan_gauge_rows(store, lo, hi, limit):
    """Collect every fully evidenced ``(id, reading)`` in the closed interval.

    The b-tree is walked in rowid order.  Subtrees whose key span misses the
    interval are pruned, and a leaf stops as soon as its rowids exceed ``hi``.
    Overflow note chains are followed because a row is only evidence-complete
    when its whole record is readable, even though the packet omits the note.
    """
    reader = store._reader
    page_size = store.page_size
    root = store._schema_roots()[GAUGE_ROOT]

    def visit(page_number, lower, upper):
        if lower > hi or upper < lo:
            return []
        buf = reader.read(page_number)
        offset = 100 if page_number == 1 else 0
        page_type, ncell, header_end, right = _header(buf, offset)
        pointers = _cell_pointers(buf, offset, ncell, header_end, page_size)
        if page_type in (5, 2):
            children = []
            child_lower = lower
            for pointer in pointers:
                child = _u32(buf, pointer)
                boundary, _ = _varint(buf, pointer + 4)
                child_upper = boundary if boundary < upper else upper
                children.append((child, child_lower, child_upper))
                child_lower = boundary + 1
            if right:
                children.append((right, child_lower, upper))
            rows = []
            # Children are appended left to right, so visit them in that
            # order to keep the packet rows strictly increasing.
            for item in children:
                rows.extend(visit(*item))
                if len(rows) > limit:
                    return rows
            return rows
        if page_type != 13:
            raise _MalformedImage('gauge table did not reach a table leaf')
        usable = page_size - store._reserved - (100 if page_number == 1 else 0)
        rows = []
        for index in range(ncell):
            pointer = pointers[index]
            _payload, after_payload = _varint(buf, pointer)
            rowid, _position = _varint(buf, after_payload)
            if rowid < lo:
                continue
            if rowid > hi:
                break
            parsed_rowid, values, overflow = _parse_row(
                buf, pointer, offset, want_note=True, usable=usable)
            if parsed_rowid != rowid:
                raise _MalformedImage('gauge rowid changed while reading')
            if len(values) != 5 or values[0] is not None:
                raise _MalformedImage('gauge row has an unexpected shape')
            _alias, sensor, reading, calibration, note = values
            for field in (sensor, reading, calibration):
                if not isinstance(field, int):
                    raise _MalformedImage('gauge field is not an integer')
            if overflow is not None:
                overflow_page, tail_length, local_prefix = overflow
                tail = _follow_overflow(
                    reader, overflow_page, tail_length, page_size,
                    store.page_count, store._reserved)
                note = local_prefix + tail
            if not isinstance(note, bytes) or len(note) > 8192:
                raise _MalformedImage('gauge note is invalid or too long')
            rows.append((rowid, reading))
            if len(rows) > limit:
                return rows
        return rows

    return visit(root, 1, (1 << 63) - 1)


def _gauge_packet_message(archive_id, commit, lo, hi, count, first, last, rows):
    encoded = archive_id.encode('utf-8')
    parts = [
        _GAUGE_PACKET_CONTEXT,
        struct.pack('>Q', len(encoded)),
        encoded,
        struct.pack('>QQQQQQ', commit, lo, hi, count, first, last),
    ]
    for rowid, reading in rows:
        parts.append(_GAUGE_ROW.pack(rowid, reading))
    return b''.join(parts)


def _gauge_packet_size(rows):
    return _GAUGE_PROOF.size + 32 + _GAUGE_ROW.size * len(rows)


def pack_gauges(archive, archive_id, commit, lo, hi):
    """Return ``(rows, proof)`` covering every real gauge reading in [lo, hi].

    ``rows`` is a strictly increasing list of ``(id, reading)`` pairs using the
    raw ``reading`` column.  A complete packet is all-or-nothing: more than 32
    rows or more than 16 KiB raises ``GaugePacketTooLarge`` rather than
    returning a partial interval.
    """
    archive_id = _validate_gauge_archive_id(archive_id)
    lo, hi = _validate_gauge_bounds(lo, hi)
    if type(commit) is not int or commit < 0:
        raise CommitUnavailable('commit unavailable')
    seal = seal_gauges(archive, archive_id, commit)
    view = archive.open_view(commit)
    try:
        page_size = view.page_size
        page_count = view.page_count
        max_reads = 4 * page_count + 256
        store = _open_store(view, max_reads)
        rows = _scan_gauge_rows(store, lo, hi, _GAUGE_MAX_ROWS)
    finally:
        view.close()
    if len(rows) > _GAUGE_MAX_ROWS:
        raise GaugePacketTooLarge('gauge packet exceeds 32 rows')
    for rowid, reading in rows:
        if not 1 <= rowid < (1 << 63):
            raise _MalformedImage('gauge rowid is out of range')
        if not -(1 << 63) <= reading < (1 << 63):
            raise _MalformedImage('gauge reading is out of range')
    first = rows[0][0] if rows else 0
    last = rows[-1][0] if rows else 0
    body = _gauge_packet_message(
        archive_id, commit, lo, hi, len(rows), first, last, rows)
    digest = hmac.new(seal, body, hashlib.sha256).digest()
    proof = _GAUGE_PROOF.pack(
        _GAUGE_PROOF_MAGIC, _GAUGE_PROOF_VERSION,
        len(rows), first, last) + digest
    if _gauge_packet_size(rows) > _GAUGE_MAX_BYTES:
        raise GaugePacketTooLarge('gauge packet exceeds 16 KiB')
    return ([(rowid, reading) for rowid, reading in rows], proof)


def _decode_gauge_packet(packet, lo, hi):
    if not isinstance(packet, (tuple, list)) or len(packet) != 2:
        raise InvalidGaugePacket('packet must be a (rows, proof) pair')
    packed_rows, proof = packet
    if not isinstance(packed_rows, (list, tuple)):
        raise InvalidGaugePacket('packet rows must be a list')
    if not isinstance(proof, (bytes, bytearray)):
        raise InvalidGaugePacket('packet proof must be bytes')
    proof = bytes(proof)
    if len(proof) != _GAUGE_PROOF.size + 32:
        raise InvalidGaugePacket('packet proof is truncated or has trailing bytes')
    magic, version, count, first, last = _GAUGE_PROOF.unpack(
        proof[:_GAUGE_PROOF.size])
    if magic != _GAUGE_PROOF_MAGIC or version != _GAUGE_PROOF_VERSION:
        raise InvalidGaugePacket('packet proof header is invalid')
    if count > _GAUGE_MAX_ROWS:
        raise InvalidGaugePacket('packet declares too many rows')
    rows = []
    previous = None
    for item in packed_rows:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise InvalidGaugePacket('packet row must be an (id, reading) pair')
        rowid, reading = item
        if type(rowid) is not int or type(reading) is not int:
            raise InvalidGaugePacket('packet row values must be integers')
        if not 1 <= rowid < (1 << 63):
            raise InvalidGaugePacket('packet rowid is out of range')
        if not -(1 << 63) <= reading < (1 << 63):
            raise InvalidGaugePacket('packet reading is out of range')
        if not lo <= rowid <= hi:
            raise InvalidGaugePacket('packet row is outside the interval')
        if previous is not None and rowid <= previous:
            raise InvalidGaugePacket('packet rows are duplicate or unordered')
        previous = rowid
        rows.append((rowid, reading))
    if len(rows) != count:
        raise InvalidGaugePacket('packet row count does not match its proof')
    expected_first = rows[0][0] if rows else 0
    expected_last = rows[-1][0] if rows else 0
    if first != expected_first or last != expected_last:
        raise InvalidGaugePacket('packet boundary ids do not match its rows')
    return rows, proof, count, first, last


def verify_gauges(seal, archive_id, commit, lo, hi, packet):
    """Verify a gauge packet against a separately received trusted seal.

    Returns the authenticated ``(id, reading)`` list.  No archive is needed.
    Truncation, trailing bytes, a too-large packet, inconsistent evidence,
    missing or duplicate readings, and packets produced for another archive,
    commit or closed interval all raise ``InvalidGaugePacket``.
    """
    archive_id = _validate_gauge_archive_id(archive_id)
    lo, hi = _validate_gauge_bounds(lo, hi)
    if type(commit) is not int or commit < 0:
        raise InvalidGaugePacket('commit must be a nonnegative integer')
    if not isinstance(seal, (bytes, bytearray)) or not seal:
        raise ValueError('seal must be nonempty bytes')
    seal = bytes(seal)
    rows, proof, count, first, last = _decode_gauge_packet(packet, lo, hi)
    body = _gauge_packet_message(
        archive_id, commit, lo, hi, count, first, last, rows)
    expected = hmac.new(seal, body, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, proof[_GAUGE_PROOF.size:]):
        raise InvalidGaugePacket('packet authentication failed')
    return [(rowid, reading) for rowid, reading in rows]


def _validate_allowed(allowed):
    if not isinstance(allowed, (tuple, list)) or len(allowed) != 3:
        raise ValueError('allowed must be an (archive_id, lo, hi) tuple')
    archive_id, lo, hi = allowed
    archive_id = _validate_gauge_archive_id(archive_id)
    lo, hi = _validate_gauge_bounds(lo, hi)
    return archive_id, lo, hi


def _receipt_path(path):
    return os.fsdecode(os.fspath(path))


def _read_receipt(path):
    try:
        with open(path, 'rb') as handle:
            data = handle.read()
    except FileNotFoundError:
        return None
    if not data:
        return None
    try:
        state = json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError('gauge receipt is invalid') from exc
    if (not isinstance(state, dict)
            or state.get('format') != _RECEIPT_FORMAT
            or state.get('version') != _RECEIPT_VERSION):
        raise ValueError('gauge receipt is invalid')
    try:
        archive_id, lo, hi = _validate_allowed(state['allowed'])
        commit = state['commit']
        stored_rows = state['rows']
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError('gauge receipt is invalid') from exc
    if type(commit) is not int or commit < 0:
        raise ValueError('gauge receipt is invalid')
    rows = []
    previous = None
    if not isinstance(stored_rows, list):
        raise ValueError('gauge receipt is invalid')
    for item in stored_rows:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError('gauge receipt is invalid')
        rowid, reading = item
        if type(rowid) is not int or type(reading) is not int:
            raise ValueError('gauge receipt is invalid')
        if previous is not None and rowid <= previous:
            raise ValueError('gauge receipt is invalid')
        previous = rowid
        rows.append((rowid, reading))
    return {'allowed': (archive_id, lo, hi), 'commit': commit, 'rows': rows}


def _write_receipt(path, state):
    directory = os.path.dirname(path) or os.curdir
    data = json.dumps({
        'format': _RECEIPT_FORMAT,
        'version': _RECEIPT_VERSION,
        'allowed': list(state['allowed']),
        'commit': state['commit'],
        'rows': [[rowid, reading] for rowid, reading in state['rows']],
    }, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
    temp = os.path.join(directory, _RECEIPT_TMP_PREFIX + uuid.uuid4().hex)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        _fsync_directory(directory)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def receive_gauges(path, allowed, seal, archive_id, commit, lo, hi, packet):
    """Verify a packet, enforce one fixed authorization per path and record it.

    ``allowed`` is the receiver's trusted ``(archive_id, lo, hi)`` grant.  The
    packet must authenticate first; even then, an archive id or closed interval
    that differs from the grant raises ``GaugeReceiptRejected``.  A successful
    receipt is published atomically, so a reader sees either the previous or
    the new complete receipt.  Returns ``accepted`` for new data, ``duplicate``
    for a valid resend of the recorded commit, and raises
    ``GaugeReceiptRejected`` for an older commit.
    """
    path = _receipt_path(path)
    allowed = _validate_allowed(allowed)
    rows = verify_gauges(seal, archive_id, commit, lo, hi, packet)
    if type(commit) is not int or commit < 0:
        raise GaugeReceiptRejected('commit is not permitted')
    if allowed != (archive_id, lo, hi):
        raise GaugeReceiptRejected('packet is outside the receiver authorization')
    current = _read_receipt(path)
    if current is not None:
        if current['allowed'] != allowed:
            raise GaugeReceiptRejected('receiver path is bound to another authorization')
        if commit < current['commit']:
            raise GaugeReceiptRejected('commit is older than the recorded receipt')
        if commit == current['commit']:
            return 'duplicate'
    _write_receipt(path, {'allowed': allowed, 'commit': commit, 'rows': rows})
    return 'accepted'


def read_received_gauges(path):
    """Return the most recently recorded ``(commit, rows)`` or ``None``."""
    path = _receipt_path(path)
    state = _read_receipt(path)
    if state is None:
        return None
    return state['commit'], state['rows']


# --- Cross-database group-transaction pair recovery ------------------------
#
# One SQLite transaction that writes two rollback-journal databases (the
# ``gauge`` and ``calibration`` participants) uses a super-journal (the
# group/master journal).  The SQLite 3 DELETE-mode, FULL-sync protocol is:
#
#   1. Each participant journal accumulates the before-images of modified
#      pages; at commit finalization its header magic and record count are
#      patched in and every record checksum is verified.  A trailer appended
#      at the next sector boundary names the super-journal site path.
#   2. The super-journal lists the NUL-terminated default journal paths
#      (``<database absolute path>-journal``) of every participant and is
#      fsynced.
#   3. The new page images are written into both main databases and fsynced.
#   4. The super-journal is deleted.  That deletion is the group commit
#      point; afterwards the participant journals are cold leftovers that
#      are deleted one by one.
#
# Consequently a super-journal that was still present at the accident
# timepoint means group rollback: both participants are restored to their
# pre-transaction images.  A collector-confirmed absence means the group
# committed: both captured main files are already the post-commit images and
# the participant before-images must not be replayed.  A missing observation
# (``unknown``) on the moved machine can never decide the phase.

PAIR_LABELS = ('gauge', 'calibration')
PAIR_MAX_INPUT = MAX_DATABASE
_PAIR_JOURNAL_MAGIC = b'\xd9\xd5\x05\xf9\x20\xa1\x63\xd7'
_PAIR_PENDING_BYTE = 0x40000000
_PAIR_SUPER_STATUSES = ('present', 'absent', 'unknown')


class PairEvidenceError(Exception):
    """The pair evidence fails digest, correspondence, completeness or phase checks."""


class AcknowledgementConflict(Exception):
    """An acknowledgement book conflicts with the recovered database pair."""


def _pair_hex_digest(value):
    return (isinstance(value, str) and len(value) == 64
            and all(ch in '0123456789abcdef' for ch in value))


def _norm_site_path(path):
    """Compare site paths semantically (collapses duplicate slashes/``..``)."""
    return os.path.normpath(os.fspath(path))


def _read_pair_input(path, what):
    """Read one captured evidence file, enforcing the 32 MiB input budget."""
    path = os.fspath(path)
    try:
        st = os.stat(path)
    except OSError as exc:
        raise PairEvidenceError(f'{what} is unavailable after moving: {path}') from exc
    if not stat.S_ISREG(st.st_mode):
        raise PairEvidenceError(f'{what} is not a regular file: {path}')
    if st.st_size > PAIR_MAX_INPUT:
        raise PairEvidenceError(f'{what} exceeds the 32 MiB capture budget')
    try:
        with open(path, 'rb') as handle:
            data = handle.read()
    except OSError as exc:
        raise PairEvidenceError(f'cannot read {what}: {path}') from exc
    if len(data) != st.st_size:
        raise PairEvidenceError(f'{what} is truncated while being read: {path}')
    return data


def _pair_journal_checksum(page, initial):
    """The rollback-journal record checksum used by SQLite's pager."""
    cksum = initial & MASK
    index = len(page) - 200
    while index > 0:
        cksum = (cksum + page[index]) & MASK
        index -= 200
    return cksum


def _parse_pair_super_trailer(data):
    """Parse the optional super-journal name trailer at a journal's tail.

    Returns the decoded super-journal site path, or ``None`` when no trailer
    is present.  A trailer whose framing or name checksum is bad raises
    :class:`PairEvidenceError`.
    """
    if len(data) < 16 or data[-8:] != _PAIR_JOURNAL_MAGIC:
        return None
    name_length = struct.unpack_from('>I', data, len(data) - 16)[0]
    stored_checksum = struct.unpack_from('>I', data, len(data) - 12)[0]
    name_start = len(data) - 16 - name_length
    if name_length == 0 or name_length > len(data) - 16 or name_start < 0:
        raise PairEvidenceError('participant journal has a malformed super-journal trailer')
    name = data[name_start:len(data) - 16]
    if (sum(name) & MASK) != stored_checksum:
        raise PairEvidenceError('participant journal super-journal trailer checksum mismatch')
    try:
        return name.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise PairEvidenceError('participant journal super-journal name is not UTF-8') from exc


def _parse_pair_journal(data):
    """Validate a complete SQLite 3 DELETE rollback journal.

    Returns ``(header, records, super_name)`` where ``records`` is a list of
    ``(page_number, page_bytes)`` in journal order.  Every record checksum is
    verified and the tail super-journal trailer is parsed.
    """
    if len(data) < 28 or data[:8] != _PAIR_JOURNAL_MAGIC:
        raise PairEvidenceError('participant journal header magic is missing or invalid')
    record_count = struct.unpack_from('>I', data, 8)[0]
    checksum_initial = struct.unpack_from('>I', data, 12)[0]
    original_pages = struct.unpack_from('>I', data, 16)[0]
    sector_size = struct.unpack_from('>I', data, 20)[0]
    page_size = struct.unpack_from('>I', data, 24)[0]
    if not _valid_page_size(page_size):
        raise PairEvidenceError('participant journal declares an invalid page size')
    if not (32 <= sector_size <= 65536 and sector_size & (sector_size - 1) == 0):
        raise PairEvidenceError('participant journal declares an invalid sector size')
    if original_pages < 1 or original_pages > PAIR_MAX_INPUT // page_size + 1:
        raise PairEvidenceError('participant journal declares an invalid original page count')

    stride = page_size + 8
    records_end = sector_size + record_count * stride
    if record_count > 0 and records_end > len(data):
        raise PairEvidenceError('participant journal is incomplete: declared records are missing')
    # The SJ marker page number is reserved and must never be a real record.
    sj_page_number = _PAIR_PENDING_BYTE // page_size + 1

    records = []
    offset = sector_size
    for _ in range(record_count):
        page_number = struct.unpack_from('>I', data, offset)[0]
        page = data[offset + 4:offset + 4 + page_size]
        stored_checksum = struct.unpack_from(
            '>I', data, offset + 4 + page_size)[0]
        if page_number == 0 or page_number == sj_page_number:
            raise PairEvidenceError('participant journal contains an illegal page record')
        if _pair_journal_checksum(page, checksum_initial) != stored_checksum:
            raise PairEvidenceError(
                f'participant journal record checksum mismatch at page {page_number}')
        records.append((page_number, page))
        offset += stride

    super_name = _parse_pair_super_trailer(data)
    return {
        'record_count': record_count,
        'checksum_initial': checksum_initial,
        'original_pages': original_pages,
        'sector_size': sector_size,
        'page_size': page_size,
    }, records, super_name


def _parse_pair_super_journal(data):
    """Return the NUL-terminated child journal site paths in a super journal."""
    if not data:
        raise PairEvidenceError('super-journal is empty')
    names = []
    for part in data.split(b'\x00'):
        if not part:
            continue
        try:
            names.append(part.decode('utf-8'))
        except UnicodeDecodeError as exc:
            raise PairEvidenceError('super-journal contains a non-UTF-8 journal path') from exc
    if not names:
        raise PairEvidenceError('super-journal contains no participant journal names')
    return names


def _pair_mapping(captures, evidence):
    if not isinstance(captures, dict):
        raise PairEvidenceError('captures must be keyed by gauge/calibration labels')
    if not isinstance(evidence, dict):
        raise PairEvidenceError('evidence must be a mapping')
    participants = evidence.get('participants')
    digests = evidence.get('sha256')
    super_entry = evidence.get('super_journal')
    if not isinstance(participants, dict) or not isinstance(digests, dict):
        raise PairEvidenceError('evidence must provide participants and sha256 maps')
    if not isinstance(super_entry, (tuple, list)) or len(super_entry) != 3:
        raise PairEvidenceError('evidence.super_journal must be a (path, status, moved_path) triple')
    super_site, phase, super_moved = super_entry
    if not isinstance(super_site, str) or not super_site:
        raise PairEvidenceError('super_journal site path is invalid')
    if phase not in _PAIR_SUPER_STATUSES:
        raise PairEvidenceError(f'unknown super-journal phase status: {phase!r}')
    if phase == 'unknown':
        raise PairEvidenceError('super-journal phase is unknown; group phase cannot be decided')

    resolved = {}
    for label in PAIR_LABELS:
        if label not in captures or label not in participants:
            raise PairEvidenceError(f'missing participant label: {label}')
        capture = captures[label]
        if not isinstance(capture, (tuple, list)) or len(capture) != 2:
            raise PairEvidenceError(f'captures[{label!r}] must be (database_path, journal_path)')
        moved_db, moved_journal = capture
        site_db = participants[label]
        if not isinstance(site_db, str) or not site_db:
            raise PairEvidenceError(f'participants[{label!r}] site path is invalid')
        site_journal = site_db + '-journal'
        resolved[label] = {
            'site_db': site_db,
            'site_journal': site_journal,
            'moved_db': os.fspath(moved_db),
            'moved_journal': os.fspath(moved_journal),
        }
    return resolved, digests, super_site, phase, super_moved


def _verify_digest(digests, site_path, data, what):
    expected = digests.get(site_path)
    if not _pair_hex_digest(expected):
        raise PairEvidenceError(f'sha256 manifest has no valid digest for {site_path}')
    if hashlib.sha256(data).hexdigest() != expected:
        raise PairEvidenceError(f'SHA-256 mismatch for collected {what}: {site_path}')


def _restore_pre_transaction_image(main_bytes, header, records):
    """Play validated journal before-images back over a captured main file.

    This mirrors SQLite's hot-journal playback for the first header chunk:
    pages are overwritten in journal order and the file is truncated to the
    journal header's original database page count.
    """
    page_size = header['page_size']
    original_length = header['original_pages'] * page_size
    image = bytearray(main_bytes)
    if len(image) < original_length:
        image.extend(b'\x00' * (original_length - len(image)))
    for page_number, page in records:
        start = (page_number - 1) * page_size
        end = start + page_size
        if end > len(image):
            image.extend(b'\x00' * (end - len(image)))
        image[start:end] = page
    if len(image) > original_length:
        del image[original_length:]
    return bytes(image)


def _build_recovered_pair(captures, evidence):
    resolved, digests, super_site, phase, super_moved = _pair_mapping(
        captures, evidence)

    # The present group journal is itself a collected, digest-bound file and
    # must list exactly the two default participant journal site paths.
    super_children = None
    if phase == 'present':
        if super_moved is None:
            raise PairEvidenceError('super_journal is present but has no moved path')
        super_data = _read_pair_input(super_moved, 'super-journal')
        _verify_digest(digests, super_site, super_data, 'super-journal')
        super_children = _parse_pair_super_journal(super_data)
        expected_children = {
            _norm_site_path(resolved[label]['site_journal']) for label in PAIR_LABELS}
        if {_norm_site_path(name) for name in super_children} != expected_children:
            raise PairEvidenceError(
                'super-journal participant list does not match the gauge/calibration journals')

    images = {}
    parsed = {}
    for label in PAIR_LABELS:
        info = resolved[label]
        main_data = _read_pair_input(info['moved_db'], f'{label} database')
        journal_data = _read_pair_input(info['moved_journal'], f'{label} journal')
        _verify_digest(digests, info['site_db'], main_data, f'{label} database')
        _verify_digest(digests, info['site_journal'], journal_data,
                       f'{label} journal')

        try:
            main_page_size = page_size_of(main_data)
        except InvalidWAL as exc:
            raise PairEvidenceError(f'{label} main database has an invalid SQLite layout') from exc

        header, records, journal_super = _parse_pair_journal(journal_data)
        if header['page_size'] != main_page_size:
            raise PairEvidenceError(
                f'{label} journal page size does not match its participant database')
        if journal_super is None or _norm_site_path(journal_super) != _norm_site_path(super_site):
            raise PairEvidenceError(
                f'{label} participant journal does not reference the recorded super-journal')
        parsed[label] = (main_data, header, records)

    if phase == 'present':
        # Super journal present at the accident timepoint: SQLite's group
        # recovery rolls both participants back to the pre-transaction version.
        for label in PAIR_LABELS:
            main_data, header, records = parsed[label]
            images[label] = _restore_pre_transaction_image(
                main_data, header, records)
    else:
        # Collector-confirmed super-journal absence: the group commit point
        # was passed; both captured main files are the committed versions and
        # the surviving participant journals are cold leftovers.
        for label in PAIR_LABELS:
            images[label] = parsed[label][0]
    return images


def recover_pair(captures, evidence, target):
    """Recover the uniform-phase ``(gauge_path, calibration_path)`` pair.

    The two participants are restored either both to their pre-transaction
    images (a complete super-journal was present at the site timepoint) or
    both to their committed images (the collector confirmed the super-journal
    was gone).  Every digest, journal checksum and group correspondence check
    is performed before ``target`` is created; any failure raises
    :class:`PairEvidenceError` and leaves ``target`` absent.  The evidence
    files and manifest are only read, never modified.
    """
    images = _build_recovered_pair(captures, evidence)

    target_path = os.fspath(target)
    if os.path.lexists(target_path):
        raise FileExistsError(f'recovery target already exists: {target_path}')
    try:
        os.makedirs(target_path, exist_ok=False)
    except FileExistsError as exc:
        raise FileExistsError(f'recovery target already exists: {target_path}') from exc

    published = []
    try:
        paths = {}
        for label in PAIR_LABELS:
            final_name = f'{label}.sqlite'
            final_path = os.path.join(target_path, final_name)
            temp_name = f'.{final_name}.{uuid.uuid4().hex}.tmp'
            temp_path = os.path.join(target_path, temp_name)
            fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, 'wb') as handle:
                    handle.write(images[label])
                    handle.flush()
                    os.fsync(handle.fileno())
            except BaseException:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass
                raise
            os.replace(temp_path, final_path)
            published.append(final_path)
            paths[label] = final_path
        _fsync_directory(target_path)
    except BaseException:
        shutil.rmtree(target_path, ignore_errors=True)
        raise
    return paths['gauge'], paths['calibration']


# --- Acknowledgement-book reconciliation ----------------------------------

_ACK_MAX_ENTRIES = 128
_SQLITE_INT_MIN = -(1 << 63)
_SQLITE_INT_MAX = (1 << 63) - 1


def _validate_ack_entries(entries):
    if isinstance(entries, (bytes, bytearray, str)):
        raise ValueError('entries must be a sequence of (id, sensor, reading, offset)')
    try:
        entries = list(entries)
    except TypeError as exc:
        raise ValueError('entries must be a sequence of records') from exc
    if len(entries) > _ACK_MAX_ENTRIES:
        raise ValueError('entries must contain at most 128 records')
    normalized = []
    seen_ids = set()
    for item in entries:
        if not isinstance(item, (tuple, list)) or len(item) != 4:
            raise ValueError('each entry must be (id, sensor, reading, offset)')
        eid, sensor, reading, offset = item
        for value in (eid, sensor, reading, offset):
            if type(value) is not int:
                raise ValueError('every acknowledgement field must be a signed integer')
        if not 1 <= eid <= _SQLITE_INT_MAX:
            raise ValueError('id must be a distinct positive SQLite integer')
        for value in (sensor, reading, offset):
            if not _SQLITE_INT_MIN <= value <= _SQLITE_INT_MAX:
                raise ValueError('acknowledgement fields must be SQLite signed integers')
        if eid in seen_ids:
            raise ValueError('entry ids must be distinct')
        seen_ids.add(eid)
        normalized.append((eid, sensor, reading, offset))
    return normalized


def reconcile_acknowledged(pair, entries):
    """Reconcile a confirmed reading book against a recovered database pair.

    For each ``(id, sensor, reading, offset)`` entry:

    * absent from both tables -> insert the gauge row with
      ``calibration = id`` and an empty BLOB ``note`` plus the calibration
      row;
    * present in both with matching sensor/reading/reference and
      sensor/offset -> skip (existing notes are never read for comparison or
      modified);
    * present on only one side, or with a reference/field mismatch ->
      :class:`AcknowledgementConflict` and the whole batch is left unchanged.

    Returns ``(inserted, already_present)`` counts for this call.
    """
    try:
        gauge_path, calibration_path = pair
    except (TypeError, ValueError) as exc:
        raise ValueError('pair must be (gauge_path, calibration_path)') from exc
    gauge_path = os.fspath(gauge_path)
    calibration_path = os.fspath(calibration_path)
    book = _validate_ack_entries(entries)

    gauge_conn = sqlite3.connect(gauge_path, isolation_level=None)
    calibration_conn = sqlite3.connect(calibration_path, isolation_level=None)
    try:
        plan = []
        for eid, sensor, reading, offset in book:
            gauge_row = gauge_conn.execute(
                'SELECT sensor, reading, calibration FROM gauge WHERE id = ?',
                (eid,)).fetchone()
            calibration_row = calibration_conn.execute(
                'SELECT sensor, offset FROM calibration WHERE id = ?',
                (eid,)).fetchone()
            if gauge_row is None and calibration_row is None:
                plan.append(('insert', (eid, sensor, reading, offset)))
                continue
            if gauge_row is None or calibration_row is None:
                raise AcknowledgementConflict(
                    f'id {eid} is present on only one side of the recovered pair')
            g_sensor, g_reading, g_calibration = gauge_row
            c_sensor, c_offset = calibration_row
            if (g_sensor == sensor and g_reading == reading
                    and g_calibration == eid
                    and c_sensor == sensor and c_offset == offset):
                plan.append(('skip', (eid, sensor, reading, offset)))
                continue
            raise AcknowledgementConflict(
                f'id {eid} conflicts with the recovered gauge/calibration records')

        # Every entry is either a clean insert or a matching skip.  Only now
        # begin writing, so a conflict discovered above leaves both databases
        # exactly as they were.  An all-skip book performs no write
        # transaction at all and never touches existing notes.
        insert_plans = [item for item in plan if item[0] == 'insert']
        if not insert_plans:
            return 0, len(book)
        inserted = 0
        try:
            gauge_conn.execute('BEGIN IMMEDIATE')
            calibration_conn.execute('BEGIN IMMEDIATE')
            for _action, entry in insert_plans:
                eid, sensor, reading, offset = entry
                gauge_conn.execute(
                    'INSERT INTO gauge '
                    '(id, sensor, reading, calibration, note) '
                    'VALUES (?, ?, ?, ?, ?)',
                    (eid, sensor, reading, eid, b''))
                calibration_conn.execute(
                    'INSERT INTO calibration (id, sensor, offset) '
                    'VALUES (?, ?, ?)',
                    (eid, sensor, offset))
                inserted += 1
            gauge_conn.commit()
            calibration_conn.commit()
        except BaseException:
            gauge_conn.rollback()
            calibration_conn.rollback()
            raise
        return inserted, len(book) - inserted
    finally:
        gauge_conn.close()
        calibration_conn.close()
