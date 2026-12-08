"""Reconstruct offline page snapshots from a matched SQLite database and WAL."""
from dataclasses import dataclass
import json
import os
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


class CommitUnavailable(ValueError):
    pass


class ArchiveSpace(Exception):
    pass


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
