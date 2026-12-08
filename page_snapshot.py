"""Reconstruct offline page snapshots from a matched SQLite database and WAL."""
from dataclasses import dataclass
import struct

MAX_DATABASE = 32 * 1024 * 1024
MAX_WAL = 32 * 1024 * 1024
MASK = 0xffffffff
HEADER = struct.Struct('>8I')
FRAME = struct.Struct('>6I')


class InvalidWAL(ValueError):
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
