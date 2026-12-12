"""Decode a bounded dBASE III table without memo fields.

Besides :class:`Table`, this module provides:

* :func:`audit_rows` -- tolerant physical-row scan that reports per-field
  damage instead of aborting the whole iteration;
* :func:`recover` -- rebuild a primary table into a new DBF using healthy
  witness rows from a mirror table;
* :func:`edit` -- one resumable, all-or-nothing correction batch on the
  numeric ``VALUE`` column and the deletion flags of a healthy table;
* :func:`open_view` -- a cross-process read view pinned to one committed
  version, safe to pause and resume while later batches commit;
* :func:`checkpoint` -- materialise the latest committed version back onto
  the table path as an ordinary DBF.

All readers used by the new entry points tolerate streams whose ``read(n)``
returns fewer than ``n`` bytes; an empty bytes object marks EOF.
"""
import contextlib
import json
import os
import re
import struct
import tempfile
import time
import uuid
from dataclasses import dataclass
from decimal import Decimal
from io import BytesIO


class DbfError(ValueError):
    pass


def exact(source, length):
    data = source.read(length)
    if len(data) != length:
        raise DbfError('truncated DBF')
    return data


def read_exact(source, length):
    """Read exactly ``length`` bytes, looping over short reads.

    A short read followed by EOF (empty bytes) or an early empty result
    raises :class:`DbfError`, matching the structural validation used by
    :class:`Table`.
    """
    parts = []
    remaining = length
    while remaining > 0:
        chunk = source.read(remaining)
        if not chunk:
            break
        parts.append(chunk)
        remaining -= len(chunk)
    data = b''.join(parts)
    if len(data) != length:
        raise DbfError('truncated DBF')
    return data


def read_trailer(source):
    """Validate the optional one-byte ``0x1A`` table trailer.

    The legal trailer is either immediate EOF or a single ``0x1A`` followed
    by EOF.  Anything else is an illegal trailer.
    """
    first = source.read(1)
    if first == b'':
        return
    if first != b'\x1a':
        raise DbfError('unexpected bytes after table')
    if source.read(1):
        raise DbfError('unexpected bytes after table')


@dataclass(frozen=True)
class Field:
    name: str
    kind: str
    width: int
    decimals: int

    def value(self, data):
        try:
            text = data.decode('ascii').strip(' ')
        except UnicodeError as error:
            raise DbfError('non-ASCII field') from error
        if self.kind == 'C':
            return text
        if not text:
            return None
        if self.kind == 'L':
            if text.upper() not in ('T', 'F', 'Y', 'N', '?'):
                raise DbfError('invalid logical value')
            return None if text == '?' else text.upper() in ('T', 'Y')
        if not re.fullmatch(r'[+-]?\d+(?:\.\d+)?', text) or len(text.partition('.')[2]) > self.decimals:
            raise DbfError('invalid numeric field')
        return Decimal(text)


def load_header(source):
    """Parse and validate the DBF header and field layout.

    Returns ``(count, record_size, fields, header_bytes, descriptor_bytes)``
    where the last two are the verbatim header and field-descriptor bytes
    (with the 32-byte file header not yet patched for the record count).
    """
    header = read_exact(source, 32)
    count, size, record_size = struct.unpack_from('<IHH', header, 4)
    if (header[0] != 3 or not 33 <= size <= 2081 or (size - 33) % 32
            or count > 100000 or record_size * count > 64 << 20):
        raise DbfError('unsupported DBF format or budget')
    descriptors = bytearray()
    fields = []
    for _ in range((size - 33) // 32):
        raw = read_exact(source, 32)
        descriptors.extend(raw)
        name = raw[:11].split(b'\0', 1)[0]
        kind, width, decimals = chr(raw[11]), raw[16], raw[17]
        if not re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]{0,10}', name):
            raise DbfError('invalid field name')
        if (kind not in ('C', 'N', 'L') or not width or (kind == 'L' and width != 1)
                or (kind != 'N' and decimals) or decimals >= width):
            raise DbfError('unsupported field layout')
        fields.append(Field(name.decode('ascii'), kind, width, decimals))
    if not fields or read_exact(source, 1) != b'\r' or 1 + sum(f.width for f in fields) != record_size:
        raise DbfError('record layout mismatch')
    if len({f.name.upper() for f in fields}) != len(fields):
        raise DbfError('duplicate field')
    return count, record_size, fields, bytes(header), bytes(descriptors)


def decode_record(fields, raw):
    """Decode one complete physical record.

    Returns ``(values, bad_fields)``.  ``values`` holds every field that
    decoded successfully (including legal blank numerics and ``?`` logicals,
    both mapped to ``None``); ``bad_fields`` is the header-order tuple of
    names whose cell failed to decode.
    """
    values = {}
    bad_fields = []
    offset = 1
    for field in fields:
        cell = raw[offset:offset + field.width]
        try:
            values[field.name] = field.value(cell)
        except DbfError:
            bad_fields.append(field.name)
        offset += field.width
    return values, tuple(bad_fields)


def deletion_state(raw):
    """Return ``(marker_valid, deleted_bool_or_None)`` for a record."""
    marker = raw[:1]
    if marker == b' ':
        return True, False
    if marker == b'*':
        return True, True
    return False, None


class Table:
    def __init__(self, source):
        self.source = source
        header = exact(source, 32)
        self.count, size, self.record_size = struct.unpack_from('<IHH', header, 4)
        if (header[0] != 3 or not 33 <= size <= 2081 or (size - 33) % 32
                or self.count > 100000 or self.record_size * self.count > 64 << 20):
            raise DbfError('unsupported DBF format or budget')
        fields = []
        for _ in range((size - 33) // 32):
            raw = exact(source, 32)
            name = raw[:11].split(b'\0', 1)[0]
            kind, width, decimals = chr(raw[11]), raw[16], raw[17]
            if not re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]{0,10}', name):
                raise DbfError('invalid field name')
            if (kind not in ('C', 'N', 'L') or not width or (kind == 'L' and width != 1)
                    or (kind != 'N' and decimals) or decimals >= width):
                raise DbfError('unsupported field layout')
            fields.append(Field(name.decode('ascii'), kind, width, decimals))
        if not fields or exact(source, 1) != b'\r' or 1 + sum(f.width for f in fields) != self.record_size:
            raise DbfError('record layout mismatch')
        if len({f.name.upper() for f in fields}) != len(fields):
            raise DbfError('duplicate field')
        self.fields = fields

    def rows(self):
        for index in range(self.count):
            raw = exact(self.source, self.record_size)
            if raw[:1] not in (b' ', b'*'):
                raise DbfError('invalid deletion marker')
            data = {}
            offset = 1
            for field in self.fields:
                data[field.name] = field.value(raw[offset:offset + field.width])
                offset += field.width
            yield index + 1, raw[:1] == b'*', data
        if self.source.read(2) not in (b'', b'\x1a'):
            raise DbfError('unexpected bytes after table')


def audit_rows(source):
    """Yield ``(index, deleted, values, bad_fields)`` for every full record.

    The header and field layout are validated eagerly when the iterator is
    created (like :class:`Table`); per-record and trailer problems surface
    while the rows are consumed.  Physical rows are produced in order.  A
    corrupt cell is reported in ``bad_fields`` (header order) and omitted
    from ``values``; a corrupt deletion marker yields ``deleted is None``.
    Neither blocks later complete rows.  Structural problems (header,
    layout, a record that cannot be read in full, or an illegal trailer)
    still raise :class:`DbfError`.
    """
    count, record_size, fields, _, _ = load_header(source)
    return _audit_records(source, count, record_size, fields)


def _audit_records(source, count, record_size, fields):
    for index in range(1, count + 1):
        raw = read_exact(source, record_size)
        _, deleted = deletion_state(raw)
        values, bad_fields = decode_record(fields, raw)
        yield index, deleted, values, bad_fields
    read_trailer(source)


def _open_input(source):
    if hasattr(source, 'read'):
        return source, False
    if isinstance(source, (bytes, bytearray, memoryview)):
        return BytesIO(bytes(source)), True
    return open(os.fspath(source), 'rb'), True


def _check_recover_layout(primary_fields, mirror_fields):
    if len(primary_fields) != len(mirror_fields):
        raise DbfError('primary and mirror field layouts differ')
    for left, right in zip(primary_fields, mirror_fields):
        if (left.name != right.name or left.kind != right.kind
                or left.width != right.width or left.decimals != right.decimals):
            raise DbfError('primary and mirror field layouts differ')
    if not any(field.name == 'PROBE' and field.kind == 'C' for field in primary_fields):
        raise DbfError('recover requires a character PROBE field')


class WitnessIndex:
    """Healthy mirror witnesses keyed by ``(PROBE, deleted)``.

    Witness raw records are appended to ``spill`` as fixed ``record_size``
    slots; a witness's spill offset is its global slot ordinal times the
    record size.  The in-memory index is a dict from a collision-free
    length-prefixed key to a packed integer state:

    * low 8 bits: number of retained witnesses (always <= 16);
    * above: that many slot ordinals, each ``ordinal_bits`` wide.

    Groups with more than 16 healthy rows are stored as :data:`BANNED`
    (the whole ``(PROBE, deletion)`` group is then ineligible).  This keeps
    Python heap usage small even for tens of thousands of distinct probes.
    """

    BANNED = -1

    def __init__(self, record_size, mirror_count):
        self.record_size = record_size
        self.ordinal_bits = max(1, mirror_count.bit_length())
        self.groups = {}
        self.slot = 0

    @staticmethod
    def encode_key(probe, deleted):
        probe_bytes = probe.encode('ascii')
        return bytes([len(probe_bytes)]) + probe_bytes + (b'\x01' if deleted else b'\x00')

    def scan(self, stream, fields, spill, count):
        bits = self.ordinal_bits
        for _ in range(count):
            raw = read_exact(stream, self.record_size)
            marker_valid, deleted = deletion_state(raw)
            if not marker_valid:
                continue
            values, bad_fields = decode_record(fields, raw)
            if bad_fields:
                continue
            probe = values.get('PROBE')
            if not isinstance(probe, str) or not probe:
                continue
            key = self.encode_key(probe, deleted)
            state = self.groups.get(key)
            if state is self.BANNED:
                continue
            kept = 0 if state is None else state & 0xFF
            if kept >= 16:
                # The 17th healthy row bans the group permanently.
                self.groups[key] = self.BANNED
                continue
            ordinal = self.slot
            spill.write(raw)
            self.slot += 1
            new_state = (kept + 1) | (0 if state is None else state & ~0xFF)
            new_state |= ordinal << (8 + kept * bits)
            self.groups[key] = new_state
        spill.flush()
        read_trailer(stream)

    def repair(self, probe, deleted, fields, healthy_values, bad_names,
               primary_raw, spill):
        """Return a repaired record bytes, or ``None`` when the row is skipped.

        ``healthy_values`` holds the decoded values of every primary field
        that decoded successfully.  Qualified witnesses must match all of
        them by decoded value; all qualified witnesses must then agree on
        every bad field.  Bytes for the bad fields are spliced from one
        chosen witness; all other primary bytes are untouched.
        """
        state = self.groups.get(self.encode_key(probe, deleted))
        if state is None or state is self.BANNED:
            return None

        bits = self.ordinal_bits
        mask = (1 << bits) - 1
        kept = state & 0xFF
        qualified = []
        for i in range(kept):
            ordinal = (state >> (8 + i * bits)) & mask
            spill.seek(ordinal * self.record_size)
            witness_raw = read_exact(spill, self.record_size)
            witness_values, witness_bad = decode_record(fields, witness_raw)
            if witness_bad:
                continue
            if all(witness_values[name] == value for name, value in healthy_values.items()):
                qualified.append((witness_raw, witness_values))

        if not qualified:
            return None

        chosen_raw, chosen_values = qualified[0]
        bad_set = set(bad_names)
        for _, witness_values in qualified[1:]:
            for name in bad_names:
                if witness_values[name] != chosen_values[name]:
                    return None

        repaired = bytearray(primary_raw)
        offset = 1
        for field in fields:
            if field.name in bad_set:
                start = offset
                end = offset + field.width
                repaired[start:end] = chosen_raw[start:end]
            offset += field.width
        return bytes(repaired)


def recover(primary, mirror, target):
    """Rebuild ``target`` as an independent DBF from ``primary`` + ``mirror``.

    Healthy primary rows are copied verbatim.  A damaged primary row is
    repaired only from a consensus of eligible, value-matching mirror
    witnesses (see module/spec rules); otherwise it is omitted.  The target
    is published atomically only after both sources are fully read and
    their trailers validated; an existing target is never modified on
    failure.  Returns the number of records written to the new table.
    """
    primary_stream, primary_owned = _open_input(primary)
    mirror_stream, mirror_owned = _open_input(mirror)
    target_path = os.path.abspath(os.fspath(target))
    target_dir = os.path.dirname(target_path) or os.curdir

    output_file = None
    spill_file = None
    output_tmp = None
    spill_tmp = None
    try:
        p_count, p_record_size, p_fields, p_header, p_descriptors = load_header(primary_stream)
        m_count, m_record_size, m_fields, _, _ = load_header(mirror_stream)
        _check_recover_layout(p_fields, m_fields)

        output_fd, output_tmp = tempfile.mkstemp(
            prefix='.dbf-recover-', suffix='.tmp', dir=target_dir)
        output_file = os.fdopen(output_fd, 'wb')
        os.fchmod(output_file.fileno(), 0o644)

        spill_fd, spill_tmp = tempfile.mkstemp(
            prefix='.dbf-witness-', suffix='.bin', dir=target_dir)
        spill_file = os.fdopen(spill_fd, 'w+b')

        output_file.write(p_header + p_descriptors + b'\r')

        index = WitnessIndex(m_record_size, m_count)
        index_built = False
        written = 0
        for _ in range(p_count):
            raw = read_exact(primary_stream, p_record_size)
            marker_valid, deleted = deletion_state(raw)
            values, bad_fields = decode_record(p_fields, raw)

            if marker_valid and not bad_fields:
                # Complete healthy row: preserve every original byte.
                output_file.write(raw)
                written += 1
                continue

            # Damaged row: repair is possible only with a valid flag and a
            # decodable, non-empty PROBE.
            if not marker_valid:
                continue
            probe = values.get('PROBE')
            if not isinstance(probe, str) or not probe:
                continue

            if not index_built:
                index.scan(mirror_stream, m_fields, spill_file, m_count)
                index_built = True

            repaired = index.repair(
                probe, deleted, p_fields, values, bad_fields, raw, spill_file)
            if repaired is not None:
                output_file.write(repaired)
                written += 1

        # Primary must also be fully consumed with a legal trailer.
        read_trailer(primary_stream)

        if not index_built:
            # No repair candidate needed the mirror index, but the mirror is
            # still a source: every record must be complete and its trailer
            # legal before the new copy may be published.
            for _ in range(m_count):
                read_exact(mirror_stream, m_record_size)
            read_trailer(mirror_stream)

        output_file.write(b'\x1a')
        output_file.flush()
        output_file.seek(4)
        output_file.write(struct.pack('<I', written))
        output_file.flush()
        output_file.close()
        output_file = None
        spill_file.close()
        spill_file = None

        os.replace(output_tmp, target_path)
        output_tmp = None
        return written
    finally:
        if output_file is not None:
            output_file.close()
        if spill_file is not None:
            spill_file.close()
        if output_tmp is not None:
            try:
                os.unlink(output_tmp)
            except OSError:
                pass
        if spill_tmp is not None:
            try:
                os.unlink(spill_tmp)
            except OSError:
                pass
        if primary_owned:
            primary_stream.close()
        if mirror_owned:
            mirror_stream.close()


# ---------------------------------------------------------------------------
# Resumable batch corrections and pinned inspection views
# ---------------------------------------------------------------------------
#
# The ordinary DBF at ``path`` never changes while views exist.  Each
# committed correction batch is stored as a tiny delta in a sidecar
# directory; a view pins one committed version and reconstructs its rows by
# streaming the base table and overlaying that version's deltas.  Only
# :func:`checkpoint` -- which is refused while any view is still open --
# materialises the latest version back onto ``path`` as a plain DBF.
#
# On-disk layout (``<path>.dbview`` next to the table):
#
#   state.json        base_version, head_version and the next version id
#   delta/vNNNN.bin   one committed batch (header + up to 64 raw records)
#   journal/pending.bin
#                     a fully persisted but not yet committed batch
#   view/<token>      one open view, reclaimed when its process is gone
#   checkpoint.tmp    materialised DBF used by the two-phase checkpoint
#
# All publications are same-directory temp file + ``os.replace`` followed by
# a directory fsync, so an interruption at any point leaves either the old
# or the new complete artefact; reopening reconciles the leftovers.


class _ArchiveState:
    def __init__(self, path):
        self.path = os.path.abspath(os.fspath(path))
        self.dir = self.path + '.dbview'
        self.state_file = os.path.join(self.dir, 'state.json')
        self.delta_dir = os.path.join(self.dir, 'delta')
        self.journal_dir = os.path.join(self.dir, 'journal')
        self.view_dir = os.path.join(self.dir, 'view')
        self.checkpoint_tmp = os.path.join(self.dir, 'checkpoint.tmp')


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(target, payload):
    directory = os.path.dirname(target)
    fd, tmp = tempfile.mkstemp(prefix='.tmp-', dir=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, target)
        _sync_dir(directory)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _read_state(arch):
    with open(arch.state_file, 'r', encoding='ascii') as stream:
        data = json.load(stream)
    return (int(data['base_version']), int(data['head_version']),
            int(data['next_version']))


def _write_state(arch, base_version, head_version, next_version):
    payload = json.dumps({
        'base_version': base_version,
        'head_version': head_version,
        'next_version': next_version,
    }, sort_keys=True).encode('ascii')
    _atomic_write(arch.state_file, payload)


def _probe_table(path):
    """Full structural scan: raise :class:`DbfError` on any unhealthy table."""
    with open(path, 'rb') as stream:
        count, record_size, fields, _, _ = load_header(stream)
        for _ in range(count):
            raw = read_exact(stream, record_size)
            if raw[:1] not in (b' ', b'*'):
                raise DbfError('invalid deletion marker')
            offset = 1
            for field in fields:
                field.value(raw[offset:offset + field.width])
                offset += field.width
        read_trailer(stream)
    return count, record_size, fields


def _pack_batch(version, parent, record_size, changes):
    out = bytearray()
    out += struct.pack('<IIHI', version, parent, record_size, len(changes))
    for row_no, raw in changes:
        out += struct.pack('<I', row_no)
        if len(raw) != record_size:
            raise DbfError('corrupt delta record')
        out += raw
    return bytes(out)


def _unpack_batch(blob, expected_record_size):
    if len(blob) < 14:
        raise DbfError('corrupt batch journal')
    version, parent, record_size, total = struct.unpack_from('<IIHI', blob, 0)
    if record_size != expected_record_size or total == 0 or total > 64:
        raise DbfError('corrupt batch journal')
    changes = []
    cursor = 14
    for _ in range(total):
        if len(blob) < cursor + 4 + record_size:
            raise DbfError('corrupt batch journal')
        row_no = struct.unpack_from('<I', blob, cursor)[0]
        cursor += 4
        changes.append((row_no, blob[cursor:cursor + record_size]))
        cursor += record_size
    if cursor != len(blob):
        raise DbfError('corrupt batch journal')
    return version, parent, changes


def _delta_path(arch, version):
    return os.path.join(arch.delta_dir, 'v%08d.bin' % version)


def _list_deltas(arch):
    try:
        names = os.listdir(arch.delta_dir)
    except FileNotFoundError:
        return []
    versions = []
    for name in names:
        match = re.fullmatch(r'v(\d{8})\.bin', name)
        if match:
            versions.append(int(match.group(1)))
    return sorted(versions)


def _proc_alive(pid, start_time):
    """Process liveness for stale view/journal reclamation (local machine)."""
    try:
        with open('/proc/%d/stat' % pid, 'r', encoding='ascii') as stream:
            text = stream.read()
    except OSError:
        return False
    # The comm field may contain spaces and parentheses; starttime is the
    # 22nd field after the closing parenthesis.
    after = text[text.rfind(')') + 2:].split()
    try:
        return int(after[19]) == start_time
    except (IndexError, ValueError):
        return False


def _registry_token():
    return '%d-%d-%s' % (os.getpid(), time.time_ns(), uuid.uuid4().hex)


def _reclaim_views(arch):
    """Remove registries whose owning process no longer exists."""
    try:
        names = os.listdir(arch.view_dir)
    except FileNotFoundError:
        return
    for name in names:
        registry = os.path.join(arch.view_dir, name)
        try:
            with open(registry, 'r', encoding='ascii') as stream:
                info = json.load(stream)
            pid = int(info['pid'])
            start_time = int(info['start_time'])
        except (OSError, ValueError, KeyError):
            # A torn/unknown registry cannot belong to a live reader.
            with contextlib.suppress(OSError):
                os.unlink(registry)
                _sync_dir(arch.view_dir)
            continue
        if not _proc_alive(pid, start_time):
            with contextlib.suppress(OSError):
                os.unlink(registry)
                _sync_dir(arch.view_dir)


def _live_view_count(arch):
    try:
        return len(os.listdir(arch.view_dir))
    except FileNotFoundError:
        return 0


def _recover_checkpoint(arch):
    """Finish a checkpoint whose process died in the replace window.

    ``checkpoint.tmp`` was fully fsynced before ``path`` was replaced, so it
    is either a complete head snapshot already identical with ``path`` (the
    replace happened) or a complete snapshot still awaiting the replace.
    """
    if not os.path.exists(arch.checkpoint_tmp):
        return
    try:
        base_version, head_version, _ = _read_state(arch)
    except (OSError, ValueError, KeyError):
        # No committed state survived: the temp file cannot be a valid head.
        with contextlib.suppress(OSError):
            os.unlink(arch.checkpoint_tmp)
        return
    if head_version > base_version:
        # The state still points at the pre-checkpoint base, meaning the
        # replace cannot have been followed by a state update.  Publishing
        # the fully persisted snapshot finishes the interrupted checkpoint.
        os.replace(arch.checkpoint_tmp, arch.path)
        _sync_dir(os.path.dirname(arch.path))
        _write_state(arch, head_version, head_version, head_version + 1)
        for version in _list_deltas(arch):
            if version <= head_version:
                with contextlib.suppress(OSError):
                    os.unlink(_delta_path(arch, version))
        _sync_dir(arch.delta_dir)
    else:
        # state already advanced: the replace happened (or path matches the
        # snapshot); verify byte-for-byte before dropping the temp file.
        try:
            if _files_equal(arch.checkpoint_tmp, arch.path):
                os.unlink(arch.checkpoint_tmp)
                _sync_dir(arch.dir)
            else:
                # State says checkpoint finished but path disagrees; the
                # fsynced snapshot is the authoritative head version.
                os.replace(arch.checkpoint_tmp, arch.path)
                _sync_dir(os.path.dirname(arch.path))
        except FileNotFoundError:
            pass


def _files_equal(left, right):
    if os.path.getsize(left) != os.path.getsize(right):
        return False
    with open(left, 'rb') as a, open(right, 'rb') as b:
        while True:
            chunk_a = a.read(1 << 20)
            chunk_b = b.read(1 << 20)
            if chunk_a != chunk_b:
                return False
            if not chunk_a:
                return True


def _materialize(arch, base_version, head_version, record_size, count):
    """Write the head version as a complete standalone DBF to a temp path."""
    overrides = _load_overrides(arch, base_version, head_version, record_size)
    fd, tmp = tempfile.mkstemp(prefix='.ckpt-', dir=arch.dir)
    try:
        with os.fdopen(fd, 'wb') as out, open(arch.path, 'rb') as base:
            header = read_exact(base, 32)
            size = struct.unpack_from('<H', header, 8)[0]
            out.write(header)
            out.write(read_exact(base, size - 32))
            for row_no in range(1, count + 1):
                raw = read_exact(base, record_size)
                out.write(overrides.get(row_no, raw))
            trailer = base.read()
            if trailer not in (b'', b'\x1a'):
                raise DbfError('unexpected bytes after table')
            out.write(trailer)
            out.flush()
            os.fsync(out.fileno())
        return tmp
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _writer_open(arch):
    """Open/reconcile the archive for a serial writer and load the state."""
    if not os.path.exists(arch.path):
        raise DbfError('DBF table does not exist')
    os.makedirs(arch.delta_dir, exist_ok=True)
    os.makedirs(arch.journal_dir, exist_ok=True)
    os.makedirs(arch.view_dir, exist_ok=True)

    if not os.path.exists(arch.state_file):
        # First ever use: the table itself must be a healthy DBF.
        count, record_size, _fields = _probe_table(arch.path)
        _write_state(arch, 0, 0, 1)
        _sync_dir(arch.dir)
        return count, record_size, 0, 0, 1

    _recover_checkpoint(arch)
    base_version, head_version, next_version = _read_state(arch)

    # The base table layout must still match the deltas built on top of it.
    with open(arch.path, 'rb') as stream:
        count, record_size, _fields, _, _ = load_header(stream)

    # Validate the retained delta chain and drop deltas beyond head (they
    # can only be orphans of an interrupted commit).
    parent = base_version
    for version in _list_deltas(arch):
        if version <= base_version:
            with contextlib.suppress(OSError):
                os.unlink(_delta_path(arch, version))
            continue
        if version <= head_version:
            with open(_delta_path(arch, version), 'rb') as stream:
                blob = stream.read()
            blob_version, blob_parent, _changes = _unpack_batch(
                blob, record_size)
            if blob_version != version or blob_parent != parent:
                raise DbfError('corrupt archive state')
            parent = version
        else:
            with contextlib.suppress(OSError):
                os.unlink(_delta_path(arch, version))
    if parent != head_version:
        raise DbfError('corrupt archive state')

    # Only the single serial writer reconciles here; its own stale journals
    # from an earlier process interruption are rolled back wholesale.
    journal = os.path.join(arch.journal_dir, 'pending.bin')
    if os.path.exists(journal):
        os.unlink(journal)
        _sync_dir(arch.journal_dir)

    return count, record_size, base_version, head_version, next_version


def _load_overrides(arch, base_version, head_version, record_size):
    """Overlay every delta in ``(base_version, head_version]`` onto a dict."""
    overrides = {}
    for version in range(base_version + 1, head_version + 1):
        with open(_delta_path(arch, version), 'rb') as stream:
            blob = stream.read()
        blob_version, _parent, changes = _unpack_batch(blob, record_size)
        if blob_version != version:
            raise DbfError('corrupt archive state')
        for row_no, raw in changes:
            overrides[row_no] = raw
    return overrides


def _encode_numeric(field, value):
    if value is None:
        return b' ' * field.width
    if not isinstance(value, Decimal) or not value.is_finite():
        raise DbfError('VALUE must be a finite Decimal or None')
    quantized = value.quantize(Decimal(1).scaleb(-field.decimals))
    if quantized != value:
        raise DbfError('VALUE loses precision at the field scale')
    text = format(quantized, 'f')
    if text.startswith('-'):
        digits, sign = text[1:], '-'
    else:
        digits, sign = text, ''
    if '.' in digits:
        integer, fraction = digits.split('.')
    else:
        integer, fraction = digits, ''
    if field.decimals:
        body = integer + '.' + fraction.ljust(field.decimals, '0')
    else:
        body = integer
    if sign:
        body = '-' + body
    if len(body) > field.width:
        raise DbfError('VALUE does not fit the field width')
    encoded = body.rjust(field.width, ' ').encode('ascii')
    # Re-decode through the field rules to prove lossless round-tripping.
    if field.value(encoded) != value:
        raise DbfError('VALUE cannot be encoded losslessly')
    return encoded


def edit(path, edits, *, on_stage=None):
    """Apply one resumable correction batch to the healthy DBF at ``path``.

    Every item is ``(row_no, old_value, old_deleted, new_value,
    new_deleted)`` with one-based physical row numbers.  Preconditions are
    checked against the latest committed version; any mismatch, duplicate or
    missing row, unencodable value or invalid table raises :class:`DbfError`
    and nothing is persisted.  Returns the new committed version number.
    """
    arch = _ArchiveState(path)
    count, record_size, base_version, head_version, next_version = \
        _writer_open(arch)

    if not isinstance(edits, (list, tuple)) or not (1 <= len(edits) <= 64):
        raise DbfError('a batch must contain 1 to 64 edits')

    parsed = []
    seen_rows = set()
    for item in edits:
        if not isinstance(item, (list, tuple)) or len(item) != 5:
            raise DbfError('each edit must have five components')
        row_no, old_value, old_deleted, new_value, new_deleted = item
        if isinstance(row_no, bool) or not isinstance(row_no, int):
            raise DbfError('row number must be an integer')
        if not 1 <= row_no <= count:
            raise DbfError('row number does not exist')
        if row_no in seen_rows:
            raise DbfError('duplicate row number in batch')
        seen_rows.add(row_no)
        if (old_value is not None and (
                isinstance(old_value, bool)
                or not isinstance(old_value, Decimal)
                or not old_value.is_finite())):
            raise DbfError('old VALUE must be a finite Decimal or None')
        if (new_value is not None and (
                isinstance(new_value, bool)
                or not isinstance(new_value, Decimal)
                or not new_value.is_finite())):
            raise DbfError('new VALUE must be a finite Decimal or None')
        if not isinstance(old_deleted, bool) or not isinstance(new_deleted, bool):
            raise DbfError('deletion states must be booleans')
        parsed.append((row_no, old_value, old_deleted,
                       new_value, new_deleted))

    # Locate the VALUE field and check preconditions against the head
    # version, streaming the base table once.
    with open(arch.path, 'rb') as stream:
        header_count, header_record_size, fields, _, _ = load_header(stream)
        value_field = None
        value_offset = 1
        for field in fields:
            if field.name.upper() == 'VALUE':
                if field.kind != 'N':
                    raise DbfError('VALUE field must be numeric')
                value_field = field
                break
            value_offset += field.width
        if value_field is None:
            raise DbfError('table has no VALUE field')
        wanted = sorted(seen_rows)
        wanted_set = set(wanted)
        head_raw = {}
        overrides = _load_overrides(arch, base_version, head_version,
                                    header_record_size)
        for row_no in range(1, header_count + 1):
            raw = read_exact(stream, header_record_size)
            if row_no in wanted_set:
                head_raw[row_no] = overrides.get(row_no, raw)
        read_trailer(stream)

    new_changes = []
    for row_no, old_value, old_deleted, new_value, new_deleted in parsed:
        raw = head_raw[row_no]
        marker = raw[:1]
        if marker == b' ':
            current_deleted = False
        elif marker == b'*':
            current_deleted = True
        else:
            raise DbfError('invalid deletion marker')
        if current_deleted != old_deleted:
            raise DbfError('deletion precondition does not match')
        current_value = value_field.value(raw[value_offset:
                                              value_offset
                                              + value_field.width])
        if current_value != old_value:
            raise DbfError('VALUE precondition does not match')
        new_raw = bytearray(raw)
        new_raw[0] = ord('*' if new_deleted else ' ')
        new_raw[value_offset:value_offset + value_field.width] = \
            _encode_numeric(value_field, new_value)
        new_changes.append((row_no, bytes(new_raw)))

    journal = os.path.join(arch.journal_dir, 'pending.bin')
    payload = _pack_batch(next_version, head_version, record_size,
                          new_changes)
    _atomic_write(journal, payload)
    if on_stage is not None:
        on_stage('pending')

    delta = _delta_path(arch, next_version)
    _atomic_write(delta, payload)
    new_head = next_version
    _write_state(arch, base_version, new_head, new_head + 1)
    # The journal has served its purpose; removing it keeps the on-disk
    # footprint bounded while the committed delta is already durable.
    with contextlib.suppress(OSError):
        os.unlink(journal)
        _sync_dir(arch.journal_dir)
    if on_stage is not None:
        on_stage('committed')
    return new_head


class View:
    """A read-only handle pinned to one committed version of one table."""

    def __init__(self, arch, version, token, registry):
        self._arch = arch
        self._version = version
        self._token = token
        self._registry = registry
        self._closed = False

    @property
    def version(self):
        return self._version

    def rows(self):
        if self._closed:
            raise DbfError('view is closed')
        with open(self._arch.path, 'rb') as stream:
            count, record_size, fields, _, _ = load_header(stream)
            base_version, _head, _next = _read_state(self._arch)
            if self._version < base_version:
                # The registry blocks checkpointing while a view is open, so
                # this can only indicate tampering with the archive.
                raise DbfError('pinned view version was archived')
            overrides = _load_overrides(self._arch, base_version,
                                        self._version, record_size)
            for index in range(1, count + 1):
                raw = read_exact(stream, record_size)
                raw = overrides.get(index, raw)
                if raw[:1] not in (b' ', b'*'):
                    raise DbfError('invalid deletion marker')
                data = {}
                offset = 1
                for field in fields:
                    data[field.name] = field.value(
                        raw[offset:offset + field.width])
                    offset += field.width
                yield index, raw[:1] == b'*', data
            read_trailer(stream)

    def close(self):
        if self._closed:
            return
        self._closed = True
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._registry)
            _sync_dir(self._arch.view_dir)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()
        return False


@contextlib.contextmanager
def open_view(path):
    """Pin the latest committed version and yield a streaming :class:`View`.

    Iteration can pause at any record and resume later against the same
    version; corrections committed afterwards never change this view.  New
    views opened by other processes see those later commits.  State left by
    a process that died mid-batch or mid-checkpoint is reconciled without
    discarding any committed version.
    """
    arch = _ArchiveState(path)
    if not os.path.exists(arch.path):
        raise DbfError('DBF table does not exist')
    os.makedirs(arch.delta_dir, exist_ok=True)
    os.makedirs(arch.journal_dir, exist_ok=True)
    os.makedirs(arch.view_dir, exist_ok=True)

    if not os.path.exists(arch.state_file):
        _probe_table(arch.path)
        _write_state(arch, 0, 0, 1)
        _sync_dir(arch.dir)

    _recover_checkpoint(arch)
    _reclaim_views(arch)
    base_version, head_version, _next = _read_state(arch)

    # Validate the pinned chain eagerly so opening a view fails fast on a
    # damaged archive.
    with open(arch.path, 'rb') as stream:
        _count, record_size, _fields, _, _ = load_header(stream)
    parent = base_version
    for version in _list_deltas(arch):
        if base_version < version <= head_version:
            with open(_delta_path(arch, version), 'rb') as delta_stream:
                blob = delta_stream.read()
            blob_version, blob_parent, _changes = _unpack_batch(
                blob, record_size)
            if blob_version != version or blob_parent != parent:
                raise DbfError('corrupt archive state')
            parent = version
    if parent != head_version:
        raise DbfError('corrupt archive state')

    token = _registry_token()
    registry = os.path.join(arch.view_dir, token)
    start_time = 0
    try:
        with open('/proc/self/stat', 'r', encoding='ascii') as stat_stream:
            stat_text = stat_stream.read()
        start_time = int(
            stat_text[stat_text.rfind(')') + 2:].split()[19])
    except OSError:
        pass
    _atomic_write(registry, json.dumps({
        'pid': os.getpid(),
        'start_time': start_time,
        'version': head_version,
    }, sort_keys=True).encode('ascii'))

    view = View(arch, head_version, token, registry)
    try:
        yield view
    finally:
        view.close()


def checkpoint(path):
    """Materialise the latest version onto ``path`` as an ordinary DBF.

    Refused while any view is open (including registries left by processes
    that are still alive).  All deltas up to the new base are removed once
    the replacement table is durably in place, so the original :class:`Table`
    reads the latest result directly.
    """
    arch = _ArchiveState(path)
    count, record_size, base_version, head_version, next_version = \
        _writer_open(arch)
    _reclaim_views(arch)
    if _live_view_count(arch):
        raise DbfError('cannot checkpoint while views are open')

    if head_version == base_version:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(arch.checkpoint_tmp)
        return head_version

    tmp = _materialize(arch, base_version, head_version, record_size, count)
    try:
        # Stage the fsynced snapshot inside the archive, then publish it in
        # a two-phase window that a crash can always reconcile on reopen.
        staged = arch.checkpoint_tmp
        os.replace(tmp, staged)
        _sync_dir(arch.dir)
        os.replace(staged, arch.path)
        _sync_dir(os.path.dirname(arch.path))
        _write_state(arch, head_version, head_version, next_version)
        for version in _list_deltas(arch):
            if version <= head_version:
                with contextlib.suppress(OSError):
                    os.unlink(_delta_path(arch, version))
        _sync_dir(arch.delta_dir)
        if os.path.exists(staged):
            with contextlib.suppress(OSError):
                os.unlink(staged)
            _sync_dir(arch.dir)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return head_version
