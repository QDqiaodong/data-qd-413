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
  the table path as an ordinary DBF;
* :func:`compact` -- purge stale deleted rows (a chosen few may be kept)
  while pinned views stay open and readable, committing a renumbered new
  table version;
* :meth:`View.reinstate` -- swap deletion flags back on records identified
  through a pinned view's own row numbering, even after compaction;
* :func:`pack_columns` -- split a healthy table into a portable, per-column
  delivery package with a self-describing, integrity-checked manifest;
* :func:`project_columns` -- accept a subset of package members and rebuild
  an ordinary DBF from the selected columns, independent of the others.

All readers used by the new entry points tolerate streams whose ``read(n)``
returns fewer than ``n`` bytes; an empty bytes object marks EOF.
"""
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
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
#   state.json        base/head versions, next version id and the current
#                     generation descriptor
#   delta/gNNNN-vNNNNNNNN.bin
#                     one committed batch (header + up to 64 raw records);
#                     the generation prefix keeps chains from different
#                     physical layouts apart after a compact renumbers rows
#   journal/pending.bin
#                     a fully persisted but not yet committed edit batch
#   journal/compact.bin
#                     a fully persisted but not yet committed compact
#   generation/gNNNN.index
#                     the stable identity ids of the current head's physical
#                     rows, one 64-bit little-endian id per row
#   generation/gNNNN.pack
#                     an immutable map handed to a child generation so the
#                     parent's pinned views can still reconstruct its rows
#   generation/gNNNN.hist
#                     first pre-change raw bytes of each identity edited in
#                     that generation (consumed when a pack supersedes it)
#   view/<token>      one open view, reclaimed when its process is gone
#   checkpoint.tmp    materialised DBF used by the two-phase checkpoint
#
# Stable identities make a record trackable across compactions: every
# physical record carries an integer identity for its lifetime.  A compact
# removes rows but never renames an identity; survivors keep theirs, so a
# pinned view's old physical row number can always be mapped to the same
# original record.  Old generations stay readable through their tiny packs
# instead of full table copies, which bounds the on-disk footprint.
#
# All publications are same-directory temp file + ``os.replace`` followed by
# a directory fsync, so an interruption at any point leaves either the old
# or the new complete artefact; reopening reconciles the leftovers.

_PACK_MAGIC = b'DBFPACK1'


class _ArchiveState:
    def __init__(self, path):
        self.path = os.path.abspath(os.fspath(path))
        self.dir = self.path + '.dbview'
        self.state_file = os.path.join(self.dir, 'state.json')
        self.delta_dir = os.path.join(self.dir, 'delta')
        self.journal_dir = os.path.join(self.dir, 'journal')
        self.view_dir = os.path.join(self.dir, 'view')
        self.gen_dir = os.path.join(self.dir, 'generation')
        self.checkpoint_tmp = os.path.join(self.dir, 'checkpoint.tmp')
        self.edit_journal = os.path.join(self.journal_dir, 'pending.bin')
        self.compact_journal = os.path.join(self.journal_dir, 'compact.bin')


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
            int(data['next_version']), int(data['generation']))


def _write_state(arch, base_version, head_version, next_version, generation):
    payload = json.dumps({
        'base_version': base_version,
        'head_version': head_version,
        'next_version': next_version,
        'generation': generation,
    }, sort_keys=True).encode('ascii')
    _atomic_write(arch.state_file, payload)


def _gen_index_path(arch, generation):
    return os.path.join(arch.gen_dir, 'g%04d.index' % generation)


def _gen_pack_path(arch, generation):
    return os.path.join(arch.gen_dir, 'g%04d.pack' % generation)


def _gen_hist_path(arch, generation):
    return os.path.join(arch.gen_dir, 'g%04d.hist' % generation)


def _read_index(path):
    """Load the current generation's identity index (one uint64 per row)."""
    with open(path, 'rb') as stream:
        blob = stream.read()
    if len(blob) % 8:
        raise DbfError('corrupt generation index')
    return list(struct.unpack('<%dQ' % (len(blob) // 8), blob))


def _write_index(path, ids):
    payload = struct.pack('<%dQ' % len(ids), *ids) if ids else b''
    _atomic_write(path, payload)


def _read_hist(path):
    """Load ``{identity: earliest raw record bytes}`` for one generation."""
    if not os.path.exists(path):
        return {}
    with open(path, 'rb') as stream:
        blob = stream.read()
    if len(blob) < 4:
        raise DbfError('corrupt generation history')
    (total,) = struct.unpack_from('<I', blob, 0)
    if total > 64 << 10:
        raise DbfError('corrupt generation history')
    history = {}
    cursor = 4
    for _ in range(total):
        if len(blob) < cursor + 12:
            raise DbfError('corrupt generation history')
        identity, record_size = struct.unpack_from('<Q I', blob, cursor)
        cursor += 12
        if len(blob) < cursor + record_size:
            raise DbfError('corrupt generation history')
        history[identity] = blob[cursor:cursor + record_size]
        cursor += record_size
    if cursor != len(blob):
        raise DbfError('corrupt generation history')
    return history


def _append_hist(path, entries):
    """Append first-seen ``(identity, raw)`` pairs to a generation history.

    ``entries`` is ordered by the batch; only identities not already stored
    are appended, so the file always holds each identity's earliest
    pre-change raw record.
    """
    history = _read_hist(path)
    added = [(identity, raw) for identity, raw in entries
             if identity not in history]
    if not added:
        return
    out = bytearray(struct.pack('<I', len(history) + len(added)))
    for identity, raw in history.items():
        out += struct.pack('<Q I', identity, len(raw)) + raw
    for identity, raw in added:
        out += struct.pack('<Q I', identity, len(raw)) + raw
    _atomic_write(path, bytes(out))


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


def _delta_path(arch, generation, version):
    return os.path.join(
        arch.delta_dir, 'g%04d-v%08d.bin' % (generation, version))


def _list_deltas(arch):
    """Return ``[(generation, version), ...]`` sorted by version."""
    try:
        names = os.listdir(arch.delta_dir)
    except FileNotFoundError:
        return []
    entries = []
    for name in names:
        match = re.fullmatch(r'g(\d{4})-v(\d{8})\.bin', name)
        if match:
            entries.append((int(match.group(1)), int(match.group(2))))
    return sorted(entries, key=lambda item: item[1])


def _generation_deltas(arch, generation):
    """Return the sorted committed version numbers of one generation."""
    return [version for gen, version in _list_deltas(arch)
            if gen == generation]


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
        base_version, head_version, _next, generation = _read_state(arch)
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
        _write_state(arch, head_version, head_version, head_version + 1,
                     generation)
        for gen, version in _list_deltas(arch):
            if gen == generation and version <= head_version:
                with contextlib.suppress(OSError):
                    os.unlink(_delta_path(arch, gen, version))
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


def _materialize(arch, generation, base_version, head_version, record_size,
                 count):
    """Write the current generation's head as a standalone DBF temp file."""
    overrides = _load_overrides(arch, generation, base_version,
                                head_version, record_size)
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


def _load_overrides(arch, generation, base_version, head_version,
                    record_size):
    """Overlay one generation's deltas in ``(base, head]`` onto a dict."""
    overrides = {}
    for version in _generation_deltas(arch, generation):
        if base_version < version <= head_version:
            with open(_delta_path(arch, generation, version), 'rb') as stream:
                blob = stream.read()
            blob_version, _parent, changes = _unpack_batch(
                blob, record_size)
            if blob_version != version:
                raise DbfError('corrupt archive state')
            for row_no, raw in changes:
                overrides[row_no] = raw
    return overrides


# ---------------------------------------------------------------------------
# Generations: stable identities and immutable reconstruction packs
# ---------------------------------------------------------------------------
#
# A compact writes a brand-new physical table (the child generation).  The
# child's identity index maps each of its physical rows to the stable
# identity of the original record.  The parent generation is frozen into a
# small ``.pack`` describing, per parent physical row:
#
#   kind 0  survivor: just the row's stable identity.  Its bytes resolve by
#           walking to the child generation; the child's retained history
#           supplies the parent's own bytes whenever the row was edited in
#           the child.  Pure renumbering never creates a history entry.
#   kind 1  removed: the identity plus the full raw row bytes at compact
#           time, because the identity disappears from every later table.
#
# A pack therefore holds full bytes only for removed rows; every survivor
# costs a one-byte kind plus an eight-byte id.  Per-generation history files
# are tiny (one raw record per ever-edited identity) and are retained for the
# lifetime of the archive, which is what lets ancestor packs reconstruct
# their exact bytes through any number of later compactions.


def _read_pack(path):
    """Parse an immutable generation pack into a list of row entries."""
    with open(path, 'rb') as stream:
        blob = stream.read()
    if len(blob) < 44 or blob[:8] != _PACK_MAGIC:
        raise DbfError('corrupt generation pack')
    (magic_generation, base_version, child_generation, record_size,
     row_count) = struct.unpack_from('<I I I I I', blob, 8)
    cursor = 28
    entries = []
    for _ in range(row_count):
        if len(blob) < cursor + 9:
            raise DbfError('corrupt generation pack')
        kind = blob[cursor]
        (identity,) = struct.unpack_from('<Q', blob, cursor + 1)
        cursor += 9
        if kind == 0:
            entries.append((0, identity, None))
        elif kind == 1:
            if len(blob) < cursor + record_size:
                raise DbfError('corrupt generation pack')
            entries.append((1, identity,
                            blob[cursor:cursor + record_size]))
            cursor += record_size
        else:
            raise DbfError('corrupt generation pack')
    if len(blob) != cursor + 16:
        raise DbfError('corrupt generation pack')
    (foot_generation, foot_base, foot_child, foot_count) = \
        struct.unpack_from('<I I I I', blob, cursor)
    if (foot_generation != magic_generation or foot_base != base_version
            or foot_child != child_generation or foot_count != row_count):
        raise DbfError('corrupt generation pack')
    return {
        'generation': magic_generation,
        'base_version': base_version,
        'child': child_generation,
        'record_size': record_size,
        'entries': entries,
    }


def _pack_compact_journal(payload):
    """Parse a persisted compact journal.

    The 8-byte magic is followed by eight uint32 header fields, then one
    entry per old row in the old generation's physical order:
    ``(kind, identity[, raw])`` with kind 0 survivor and 1 removed.  It ends
    with the new generation's identity ids in the new physical order.  This
    is exactly the information needed to rebuild the immutable parent pack
    after a crash.
    """
    if len(payload) < 40 or payload[:8] != _PACK_MAGIC:
        raise DbfError('corrupt compact journal')
    (old_generation, new_generation, old_base, old_head, new_version,
     record_size, old_count, new_count) = struct.unpack_from(
        '<I I I I I I I I', payload, 8)
    cursor = 40
    entries = []
    for _ in range(old_count):
        if len(payload) < cursor + 9:
            raise DbfError('corrupt compact journal')
        kind = payload[cursor]
        (identity,) = struct.unpack_from('<Q', payload, cursor + 1)
        cursor += 9
        if kind == 0:
            entries.append((0, identity, None))
        elif kind == 1:
            if len(payload) < cursor + record_size:
                raise DbfError('corrupt compact journal')
            entries.append((1, identity,
                            payload[cursor:cursor + record_size]))
            cursor += record_size
        else:
            raise DbfError('corrupt compact journal')
    new_ids = []
    for _ in range(new_count):
        if len(payload) < cursor + 8:
            raise DbfError('corrupt compact journal')
        new_ids.append(struct.unpack_from('<Q', payload, cursor)[0])
        cursor += 8
    if cursor != len(payload):
        raise DbfError('corrupt compact journal')
    return {
        'old_generation': old_generation,
        'new_generation': new_generation,
        'old_base': old_base,
        'old_head': old_head,
        'new_version': new_version,
        'record_size': record_size,
        'old_count': old_count,
        'new_count': new_count,
        'entries': entries,
        'new_ids': new_ids,
    }


def _atomic_write_stream(target, producer):
    """Atomically publish a file written by ``producer(fd_stream)``.

    Like :func:`_atomic_write` but the payload is produced incrementally into
    a temp file, so callers never have to hold a whole large payload in the
    heap.  ``producer`` receives the open binary temp stream.
    """
    directory = os.path.dirname(target)
    fd, tmp = tempfile.mkstemp(prefix='.tmp-', dir=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            producer(stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, target)
        _sync_dir(directory)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _write_compact_journal(target, info):
    """Stream the compact journal to ``target`` without buffering it whole."""
    def producer(stream):
        stream.write(_PACK_MAGIC)
        stream.write(struct.pack(
            '<I I I I I I I I', info['old_generation'],
            info['new_generation'], info['old_base'], info['old_head'],
            info['new_version'], info['record_size'], info['old_count'],
            info['new_count']))
        for kind, identity, raw in info['entries']:
            if kind not in (0, 1):
                raise DbfError('corrupt compact entry')
            stream.write(bytes([kind]) + struct.pack('<Q', identity))
            if kind == 1:
                if raw is None or len(raw) != info['record_size']:
                    raise DbfError('corrupt compact entry')
                stream.write(raw)
        for kind, identity, _raw in info['entries']:
            if kind == 0:
                stream.write(struct.pack('<Q', identity))

    _atomic_write_stream(target, producer)


def _write_pack(target, info):
    """Stream the immutable parent pack to ``target``."""
    def producer(stream):
        stream.write(_PACK_MAGIC)
        stream.write(struct.pack(
            '<I I I I I', info['old_generation'], info['old_head'],
            info['new_generation'], info['record_size'],
            info['old_count']))
        for kind, identity, raw in info['entries']:
            stream.write(bytes([kind]) + struct.pack('<Q', identity))
            if kind == 1:
                stream.write(raw)
        stream.write(struct.pack(
            '<I I I I', info['old_generation'], info['old_head'],
            info['new_generation'], info['old_count']))

    _atomic_write_stream(target, producer)


def _open_generation(arch, generation):
    """Open the pack stream and index needed to reconstruct a generation.

    The current generation has no pack: its physical table is still on
    ``path`` and its identity index resolves rows directly.  Returns a
    context manager yielding ``(kind, info)`` where ``kind`` is ``'pack'``
    (with parsed pack info plus an open stream) or ``'current'`` (with the
    identity index).
    """
    return _GenerationReader(arch, generation)


class _GenerationReader:
    def __init__(self, arch, generation):
        self._arch = arch
        self._generation = generation
        self.info = None

    def __enter__(self):
        arch = self._arch
        _base, _head, _next, current = _read_state(arch)
        if self._generation == current:
            self.info = ('current', _read_index(
                _gen_index_path(arch, current)))
            return self.info
        # Pack generations are fully self-describing: the immutable pack
        # plus later packs/index/history reconstruct every row without
        # touching the current physical table for the pack's own metadata.
        self.info = ('pack', _read_pack(
            _gen_pack_path(arch, self._generation)))
        return self.info

    def __exit__(self, exc_type, exc, traceback):
        return False


def _generation_base_rows(arch, generation, record_size):
    """Yield each base-version raw record of ``generation`` in physical order.

    Survivor rows are resolved lazily through the child chain, so the
    generator never holds a whole table in memory; removed rows carry their
    bytes inline in the pack.
    """
    with _open_generation(arch, generation) as opened:
        if opened[0] == 'current':
            ids = opened[1]
            with open(arch.path, 'rb') as stream:
                count, table_record_size, _fields, _, _ = load_header(stream)
                if count != len(ids) or table_record_size != record_size:
                    raise DbfError('corrupt generation index')
                for identity in ids:
                    yield identity, read_exact(stream, record_size)
            return

        info = opened[1]
        if info['record_size'] != record_size:
            raise DbfError('corrupt generation pack')
        entries = info['entries']
        child = info['child']
        # Resolve every survivor by streaming the child's base once.  The
        # child yields identities in its own physical order, and survivors
        # appear in the parent in the same relative order, so a small pending
        # map matches them without holding a whole table in memory.
        survivor_ids = [identity for kind, identity, _raw in entries
                        if kind == 0]
        survivor_bytes = {}
        child_iter = iter(
            _generation_base_rows(arch, child, record_size))
        # This generation's own history holds, for every identity edited
        # while the generation was current, the bytes just before its first
        # edit -- exactly the generation's base bytes.  The recursion below
        # applies the same rule at every level of the pack chain.
        history = _read_hist(_gen_hist_path(arch, generation))
        pending = {}
        try:
            for wanted in survivor_ids:
                while wanted not in pending:
                    child_identity, child_raw = next(child_iter)
                    pending[child_identity] = child_raw
                child_raw = pending.pop(wanted)
                survivor_bytes[wanted] = history.get(wanted, child_raw)
        except StopIteration:
            raise DbfError('corrupt generation pack chain')
        # Drain the child generator so its files close deterministically.
        for _ in child_iter:
            pass
        # Re-emit in the parent generation's physical order.
        for kind, identity, raw in entries:
            if kind == 0:
                yield identity, survivor_bytes[identity]
            else:
                yield identity, raw


def _generation_rows(arch, generation, base_version, head_version,
                     record_size):
    """Yield ``(physical_no, identity, raw, deleted)`` for a pinned version.

    The base records are overlaid with the generation's committed deltas up
    to ``head_version``; deltas address physical rows of this generation.
    """
    overrides = _load_overrides(arch, generation, base_version,
                                head_version, record_size)
    for physical_no, (identity, base_raw) in enumerate(
            _generation_base_rows(arch, generation, record_size), start=1):
        raw = overrides.get(physical_no, base_raw)
        if raw[:1] not in (b' ', b'*'):
            raise DbfError('invalid deletion marker')
        yield physical_no, identity, raw, raw[:1] == b'*'


def _validate_current_chain(arch, generation, base_version, head_version,
                            record_size):
    """Validate the current generation's committed delta chain.

    Deltas belonging to older, frozen generations are history for pinned
    views and take no part in the current generation's parent chain.
    """
    parent = base_version
    for version in _generation_deltas(arch, generation):
        # Deltas older than the current base can only be retained history of
        # a previous base of the same generation (e.g. after a checkpoint).
        if version <= base_version:
            continue
        if version > head_version:
            # Orphan of an interrupted commit (delta written, state never
            # advanced); the serial writer discards it on reconciliation.
            with contextlib.suppress(OSError):
                os.unlink(_delta_path(arch, generation, version))
            _sync_dir(arch.delta_dir)
            continue
        with open(_delta_path(arch, generation, version), 'rb') as stream:
            blob = stream.read()
        blob_version, blob_parent, _changes = _unpack_batch(
            blob, record_size)
        if blob_version != version or blob_parent != parent:
            raise DbfError('corrupt archive state')
        parent = version
    if parent != head_version:
        raise DbfError('corrupt archive state')


def _finish_committed_compact(arch, journal_path):
    """Complete a compact whose process died after the durable commit."""
    with open(journal_path, 'rb') as stream:
        info = _pack_compact_journal(stream.read())
    new_generation = info['new_generation']
    new_version = info['new_version']
    # Publish the staged table if the replace did not run.
    snapshot = os.path.join(arch.gen_dir,
                            'g%04d.snapshot' % new_generation)
    if os.path.exists(snapshot):
        os.replace(snapshot, arch.path)
        _sync_dir(os.path.dirname(arch.path))
    # Freeze the old generation's pack from the journal's ordered rows.
    pack_path = _gen_pack_path(arch, info['old_generation'])
    if not os.path.exists(pack_path):
        _write_pack(pack_path, info)
    # Adopt the new identity index if the state update did not run.
    index_path = _gen_index_path(arch, new_generation)
    if not os.path.exists(index_path):
        _write_index(index_path, info['new_ids'])
    _sync_dir(arch.gen_dir)
    state = _read_state(arch)
    if state[3] != new_generation:
        _write_state(arch, new_version, new_version, new_version + 1,
                     new_generation)
    # The parent's history file is retained: ancestor packs keep resolving
    # their edited base rows through it across later compactions.
    with contextlib.suppress(OSError):
        os.unlink(arch.compact_journal)
        _sync_dir(arch.journal_dir)


def _rollback_pending_compact(arch):
    """Discard every artefact of a compact that never committed."""
    with open(arch.compact_journal, 'rb') as stream:
        info = _pack_compact_journal(stream.read())
    new_generation = info['new_generation']
    for path in (_gen_index_path(arch, new_generation),
                 os.path.join(arch.gen_dir,
                              'g%04d.snapshot' % new_generation),
                 _gen_pack_path(arch, info['old_generation'])):
        with contextlib.suppress(OSError):
            os.unlink(path)
    with contextlib.suppress(OSError):
        os.unlink(arch.compact_journal)
    _sync_dir(arch.gen_dir)
    _sync_dir(arch.journal_dir)


def _reconcile(arch, *, writer):
    """Reconcile crash leftovers and load the current archive state.

    Writers own the journal and roll pending work back; readers never remove
    a pending compact (another process may still be committing) but do finish
    an already-committed compact so new views see the newest version.
    """
    if not os.path.exists(arch.path):
        raise DbfError('DBF table does not exist')
    os.makedirs(arch.delta_dir, exist_ok=True)
    os.makedirs(arch.journal_dir, exist_ok=True)
    os.makedirs(arch.view_dir, exist_ok=True)
    os.makedirs(arch.gen_dir, exist_ok=True)

    if not os.path.exists(arch.state_file):
        # First ever use: the table itself must be a healthy DBF.
        count, record_size, _fields = _probe_table(arch.path)
        _write_state(arch, 0, 0, 1, 0)
        _write_index(_gen_index_path(arch, 0), list(range(1, count + 1)))
        _sync_dir(arch.dir)
        return count, record_size, 0, 0, 1, 0

    _recover_checkpoint(arch)

    if os.path.exists(arch.compact_journal):
        with open(arch.compact_journal, 'rb') as stream:
            info = _pack_compact_journal(stream.read())
        state = _read_state(arch)
        snapshot = os.path.join(
            arch.gen_dir, 'g%04d.snapshot' % info['new_generation'])
        # The state advertises the new generation once the commit is fully
        # recorded; earlier, the disappearance of the staged snapshot proves
        # the atomic replace onto the table path already happened, so the
        # commit must be finished rather than rolled back.
        committed = (state[3] == info['new_generation']
                     or not os.path.exists(snapshot))
        if committed:
            _finish_committed_compact(arch, arch.compact_journal)
        elif writer:
            _rollback_pending_compact(arch)
        # Readers leave a pending compact untouched: the table at path and
        # the state still describe the previous, fully committed generation.

    base_version, head_version, next_version, generation = _read_state(arch)

    with open(arch.path, 'rb') as stream:
        count, record_size, _fields, _, _ = load_header(stream)

    ids = _read_index(_gen_index_path(arch, generation))
    if len(ids) != count:
        raise DbfError('corrupt generation index')

    if writer:
        # Only the single serial writer reconciles here; its own stale edit
        # journal from an earlier interruption is rolled back wholesale.
        if os.path.exists(arch.edit_journal):
            os.unlink(arch.edit_journal)
            _sync_dir(arch.journal_dir)

    _validate_current_chain(arch, generation, base_version, head_version,
                            record_size)
    return count, record_size, base_version, head_version, next_version, \
        generation

def _writer_open(arch):
    """Open/reconcile the archive for the serial writer and load state."""
    return _reconcile(arch, writer=True)


def _reader_open(arch):
    """Open/reconcile the archive for a pinned read view."""
    return _reconcile(arch, writer=False)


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
    count, record_size, base_version, head_version, next_version, \
        generation = _writer_open(arch)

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
    ids = _read_index(_gen_index_path(arch, generation))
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
        overrides = _load_overrides(arch, generation, base_version,
                                    head_version, header_record_size)
        for row_no in range(1, header_count + 1):
            raw = read_exact(stream, header_record_size)
            if row_no in wanted_set:
                head_raw[row_no] = overrides.get(row_no, raw)
        read_trailer(stream)

    new_changes = []
    hist_entries = []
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
        # Preserve the pre-change bytes under the row's stable identity so a
        # later compact can still reconstruct this generation's base rows.
        hist_entries.append((ids[row_no - 1], raw))

    journal = arch.edit_journal
    payload = _pack_batch(next_version, head_version, record_size,
                          new_changes)
    _atomic_write(journal, payload)
    if on_stage is not None:
        on_stage('pending')

    delta = _delta_path(arch, generation, next_version)
    _atomic_write(delta, payload)
    # The history must be durable before the state advertises the commit.
    _append_hist(_gen_hist_path(arch, generation), hist_entries)
    new_head = next_version
    _write_state(arch, base_version, new_head, new_head + 1, generation)
    # The journal has served its purpose; removing it keeps the on-disk
    # footprint bounded while the committed delta is already durable.
    with contextlib.suppress(OSError):
        os.unlink(journal)
        _sync_dir(arch.journal_dir)
    if on_stage is not None:
        on_stage('committed')
    return new_head


class View:
    """A read-only handle pinned to one committed version of one table.

    The pin records both a version and the generation whose physical row
    numbering the view interprets.  A later compact renumbers rows into a new
    generation, but this view keeps reconstructing its own generation through
    the immutable generation packs, so old physical row numbers stay valid
    for the view's whole lifetime.
    """

    def __init__(self, arch, version, generation, base_version, record_size,
                 fields, token, registry):
        self._arch = arch
        self._version = version
        self._generation = generation
        self._base_version = base_version
        self._record_size = record_size
        self._fields = fields
        self._token = token
        self._registry = registry
        self._closed = False

    @property
    def version(self):
        return self._version

    def _rows(self):
        """Internal: yield ``(physical_no, identity, raw, deleted, data)``."""
        for physical_no, identity, raw, deleted in _generation_rows(
                self._arch, self._generation, self._base_version,
                self._version, self._record_size):
            data = {}
            offset = 1
            for field in self._fields:
                data[field.name] = field.value(
                    raw[offset:offset + field.width])
                offset += field.width
            yield physical_no, identity, raw, deleted, data

    def rows(self):
        if self._closed:
            raise DbfError('view is closed')
        for physical_no, _identity, _raw, deleted, data in self._rows():
            yield physical_no, deleted, data

    def reinstate(self, pairs):
        """Swap deletion flags for mistaken deletions seen through this view.

        Each pair is ``(deleted_view_row, active_view_row)`` in the view's
        own physical numbering.  The two records must still exist, carry the
        same non-empty decoded ``PROBE``, be untouched by any committed
        change since the view's version (a change back to the old value
        counts), and the probe must have exactly one active row in the whole
        current table -- the row being replaced.  All pairs swap only their
        deletion markers in one commit; any failure rejects the whole batch.
        Returns the new committed version; the view stays open and pinned.
        """
        if self._closed:
            raise DbfError('view is closed')
        if not isinstance(pairs, (list, tuple)) or not (1 <= len(pairs) <= 32):
            raise DbfError('reinstate expects 1 to 32 pairs')

        requested = []
        all_numbers = []
        for pair in pairs:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise DbfError('each reinstate item must be a pair')
            deleted_row, active_row = pair
            if isinstance(deleted_row, bool) or not isinstance(
                    deleted_row, int) or isinstance(active_row, bool) \
                    or not isinstance(active_row, int):
                raise DbfError('row numbers must be integers')
            requested.append((deleted_row, active_row))
            all_numbers.extend((deleted_row, active_row))
        if len(all_numbers) != len(set(all_numbers)):
            raise DbfError('row numbers in a batch must be distinct')

        arch = self._arch
        count, record_size, base_version, head_version, next_version, \
            current_generation = _writer_open(arch)
        if record_size != self._record_size:
            raise DbfError('table layout changed')

        # Snapshot the view's pinned version once: physical number ->
        # (identity, raw, deleted, probe).
        probe_field = None
        probe_offset = 1
        for field in self._fields:
            if field.name.upper() == 'PROBE':
                if field.kind != 'C':
                    raise DbfError('PROBE field must be character')
                probe_field = field
                break
            probe_offset += field.width
        if probe_field is None:
            raise DbfError('table has no PROBE field')

        view_count = 0
        view_rows = {}
        for physical_no, identity, raw, deleted, _data in self._rows():
            view_count += 1
            view_rows[physical_no] = (identity, raw, deleted)

        wanted = set(all_numbers)
        for number in wanted:
            if not 1 <= number <= view_count:
                raise DbfError('row number does not exist in the view')

        # Every identity named in the batch must be free of committed changes
        # after the view's version.  Scan the current generation chain and,
        # where the view predates a compact, the frozen packs' later chains.
        touched_identities = {view_rows[number][0] for number in wanted}
        self._check_unchanged(arch, touched_identities)

        # Snapshot the current head table once: identity -> (physical, raw,
        # deleted), plus the active count per probe.
        current_ids = _read_index(
            _gen_index_path(arch, current_generation))
        overrides = _load_overrides(arch, current_generation, base_version,
                                    head_version, record_size)
        current_by_identity = {}
        active_probe_count = {}
        with open(arch.path, 'rb') as stream:
            _c, _rs, fields, _, _ = load_header(stream)
            for physical_no in range(1, count + 1):
                raw = read_exact(stream, record_size)
                raw = overrides.get(physical_no, raw)
                identity = current_ids[physical_no - 1]
                deleted = raw[:1] == b'*'
                current_by_identity[identity] = (physical_no, raw, deleted)
                if not deleted:
                    probe = probe_field.value(
                        raw[probe_offset:probe_offset + probe_field.width])
                    active_probe_count[probe] = \
                        active_probe_count.get(probe, 0) + 1
            read_trailer(stream)

        changes = []
        hist_entries = []
        for deleted_row, active_row in requested:
            del_identity, del_raw, del_deleted = view_rows[deleted_row]
            act_identity, act_raw, act_deleted = view_rows[active_row]
            if not del_deleted or act_deleted:
                raise DbfError('reinstate pair has the wrong deletion states')
            del_probe = probe_field.value(
                del_raw[probe_offset:probe_offset + probe_field.width])
            act_probe = probe_field.value(
                act_raw[probe_offset:probe_offset + probe_field.width])
            if not del_probe or del_probe != act_probe:
                raise DbfError('PROBE values must match and be non-empty')

            # Both original records must still be present in the current
            # table (a removed record would be missing from the index).
            if del_identity not in current_by_identity or \
                    act_identity not in current_by_identity:
                raise DbfError('an original record no longer exists')
            del_cur_pos, del_cur_raw, del_cur_deleted = \
                current_by_identity[del_identity]
            act_cur_pos, act_cur_raw, act_cur_deleted = \
                current_by_identity[act_identity]
            if del_cur_deleted is not True or act_cur_deleted is not False:
                raise DbfError('current deletion states do not qualify')

            # Exactly one active row for that probe in the whole current
            # table, and it must be the row the pair asks to replace.
            if active_probe_count.get(del_probe, 0) != 1:
                raise DbfError('probe is active on more than one row')

            # Swap only the deletion markers; every other byte is untouched.
            new_del_raw = bytearray(del_cur_raw)
            new_del_raw[0] = ord(' ')
            new_act_raw = bytearray(act_cur_raw)
            new_act_raw[0] = ord('*')
            changes.append((del_cur_pos, bytes(new_del_raw)))
            changes.append((act_cur_pos, bytes(new_act_raw)))
            hist_entries.append((del_identity, del_cur_raw))
            hist_entries.append((act_identity, act_cur_raw))

        if len({pos for pos, _raw in changes}) != len(changes):
            raise DbfError('row numbers in a batch must be distinct')

        journal = arch.edit_journal
        payload = _pack_batch(next_version, head_version, record_size,
                              changes)
        _atomic_write(journal, payload)
        delta = _delta_path(arch, current_generation, next_version)
        _atomic_write(delta, payload)
        _append_hist(_gen_hist_path(arch, current_generation), hist_entries)
        new_head = next_version
        _write_state(arch, base_version, new_head, new_head + 1,
                     current_generation)
        with contextlib.suppress(OSError):
            os.unlink(journal)
            _sync_dir(arch.journal_dir)
        return new_head

    def _check_unchanged(self, arch, identities):
        """Fail if any identity in ``identities`` changed after the pin.

        A committed edit touching the identity invalidates the pair even when
        the new value happens to equal the old one; pure renumbering during a
        compact is not a change and is ignored.
        """
        identities = set(identities)
        _base, _head, _next, current_generation = _read_state(arch)
        current_ids = None
        pack_cache = {}
        # Current- and older-generation deltas newer than the pin.
        for gen, version in _list_deltas(arch):
            if version <= self._version:
                continue
            with open(_delta_path(arch, gen, version), 'rb') as stream:
                blob = stream.read()
            _v, _parent, batch = _unpack_batch(blob, self._record_size)
            touched_rows = {row for row, _raw in batch}
            if gen == current_generation:
                if current_ids is None:
                    current_ids = _read_index(
                        _gen_index_path(arch, gen))
                touched = {current_ids[row - 1] for row in touched_rows}
            else:
                # An older generation: map its physical rows through its pack.
                if gen not in pack_cache:
                    pack_cache[gen] = self._pack_identities(
                        arch, gen, touched_rows)
                else:
                    pack_cache[gen] |= self._pack_identities(
                        arch, gen, touched_rows)
                touched = pack_cache[gen]
            if touched & identities:
                raise DbfError('record changed after the view was pinned')

    @staticmethod
    def _pack_identities(arch, generation, physical_rows):
        info = _read_pack(_gen_pack_path(arch, generation))
        result = set()
        for physical_no, (kind, identity, _raw) in enumerate(
                info['entries'], start=1):
            if physical_no in physical_rows:
                result.add(identity)
        return result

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
    version; corrections or compactions committed afterwards never change
    this view, which keeps reconstructing its pinned generation.  New views
    opened by other processes see those later commits.  State left by a
    process that died mid-batch, mid-compact or mid-checkpoint is reconciled
    without discarding any committed version.
    """
    arch = _ArchiveState(path)
    count, record_size, base_version, head_version, _next, generation = \
        _reader_open(arch)
    _reclaim_views(arch)

    # Load the layout once; all generations share the same field layout,
    # only the record count and physical numbering differ across compacts.
    with open(arch.path, 'rb') as stream:
        _c, _rs, fields, _, _ = load_header(stream)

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
        'generation': generation,
        'base_version': base_version,
    }, sort_keys=True).encode('ascii'))

    view = View(arch, head_version, generation, base_version, record_size,
                fields, token, registry)
    try:
        yield view
    finally:
        view.close()


def compact(path, keep, *, on_stage=None):
    """Purge stale deleted rows while views stay open.

    ``keep`` is the list (up to 64 distinct numbers) of one-based physical
    row numbers, in the latest committed version, of deleted rows that must
    survive; every other deleted row is removed and all active rows survive
    in their original order.  Survivors are renumbered contiguously, the row
    bytes come from the latest committed version, and the header (apart from
    the record count), layout and trailer are unchanged.  A new strictly
    increasing version is always committed and returned, even when no row is
    removed; an empty table is deliverable as well.

    The old physical table never disappears from pinned views: stable row
    identities and an immutable generation pack let older views keep reading
    and re-traversing their own version.  ``on_stage`` mirrors :func:`edit`:
    ``'pending'`` after the work is durably staged but uncommitted (an exit
    there allows an identical retry), ``'committed'`` after the durable
    commit but before the return (an exit there preserves the new version).
    """
    arch = _ArchiveState(path)
    count, record_size, base_version, head_version, next_version, \
        generation = _writer_open(arch)

    if not isinstance(keep, (list, tuple)) or len(keep) > 64:
        raise DbfError('keep must be a list of at most 64 row numbers')
    keep_set = set()
    for row_no in keep:
        if isinstance(row_no, bool) or not isinstance(row_no, int):
            raise DbfError('keep row numbers must be integers')
        if not 1 <= row_no <= count:
            raise DbfError('keep row number does not exist')
        if row_no in keep_set:
            raise DbfError('duplicate keep row number')
        keep_set.add(row_no)

    # Stream the head version in a single pass: validate every row, decide
    # its fate, write survivors straight into the new snapshot and build the
    # compact journal entries.  Only removed rows (a handful) and identity
    # ids (eight bytes each) are retained, so a 25 MiB table never lands in
    # the Python heap.
    ids = _read_index(_gen_index_path(arch, generation))
    overrides = _load_overrides(arch, generation, base_version,
                                head_version, record_size)
    new_generation = generation + 1
    new_version = next_version
    snapshot = os.path.join(arch.gen_dir,
                           'g%04d.snapshot' % new_generation)
    fd, tmp = tempfile.mkstemp(prefix='.compact-', dir=arch.gen_dir)
    journal_entries = []
    new_count = 0
    try:
        with os.fdopen(fd, 'wb') as out, open(arch.path, 'rb') as stream:
            header = read_exact(stream, 32)
            header_size = struct.unpack_from('<H', header, 8)[0]
            layout_tail = read_exact(stream, header_size - 32)
            _c, _rs, fields, _, _ = load_header(
                BytesIO(header + layout_tail))
            new_header = bytearray(header)
            # Reserve the record-count slot; patch it after the pass.
            struct.pack_into('<I', new_header, 4, 0)
            out.write(bytes(new_header))
            out.write(layout_tail)

            for physical_no in range(1, count + 1):
                raw = read_exact(stream, record_size)
                raw = overrides.get(physical_no, raw)
                if raw[:1] not in (b' ', b'*'):
                    raise DbfError('invalid deletion marker')
                offset = 1
                for field in fields:
                    field.value(raw[offset:offset + field.width])
                    offset += field.width
                identity = ids[physical_no - 1]
                deleted = raw[:1] == b'*'
                if deleted and physical_no not in keep_set:
                    # Removed deleted row: its last committed bytes are
                    # inlined because the identity leaves every later table.
                    journal_entries.append((1, identity, raw))
                    continue
                # Survivor: carry only the identity; the parent pack resolves
                # its bytes through the child (plus retained history).
                journal_entries.append((0, identity, None))
                out.write(raw)
                new_count += 1
            trailer = stream.read()
            if trailer not in (b'', b'\x1a'):
                raise DbfError('unexpected bytes after table')
            out.write(trailer)
            out.flush()
            os.fsync(out.fileno())
            out.seek(4)
            out.write(struct.pack('<I', new_count))
            out.flush()
            os.fsync(out.fileno())

        os.replace(tmp, snapshot)
        _sync_dir(arch.gen_dir)

        # The new identity index follows the survivor order; write it in
        # bounded chunks rather than materialising one giant packed blob.
        index_path = _gen_index_path(arch, new_generation)
        index_fd, index_tmp = tempfile.mkstemp(
            prefix='.idx-', dir=arch.gen_dir)
        try:
            with os.fdopen(index_fd, 'wb') as idx:
                chunk = []
                for kind, identity, _raw in journal_entries:
                    if kind == 0:
                        chunk.append(identity)
                        if len(chunk) == 4096:
                            idx.write(struct.pack('<%dQ' % len(chunk),
                                                  *chunk))
                            chunk.clear()
                if chunk:
                    idx.write(struct.pack('<%dQ' % len(chunk), *chunk))
                idx.flush()
                os.fsync(idx.fileno())
            os.replace(index_tmp, index_path)
            _sync_dir(arch.gen_dir)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(index_tmp)
            raise

        info = {
            'old_generation': generation,
            'new_generation': new_generation,
            'old_base': base_version,
            'old_head': head_version,
            'new_version': new_version,
            'record_size': record_size,
            'old_count': count,
            'new_count': new_count,
            'entries': journal_entries,
        }

        # Durable pending stage: journal + snapshot + new index are all on
        # disk, but the state still advertises the previous generation.
        _write_compact_journal(arch.compact_journal, info)
        if on_stage is not None:
            on_stage('pending')

        # Commit: freeze the parent pack, publish the table and advance the
        # state in an order every crash can reconcile.
        _write_pack(_gen_pack_path(arch, generation), info)
        _sync_dir(arch.gen_dir)
        os.replace(snapshot, arch.path)
        _sync_dir(os.path.dirname(arch.path))
        # The compact itself is the base of the new generation.
        _write_state(arch, new_version, new_version, new_version + 1,
                     new_generation)
        # The parent's history file is retained so ancestor packs keep
        # resolving their edited rows across any number of later compacts.
        with contextlib.suppress(OSError):
            os.unlink(arch.compact_journal)
            _sync_dir(arch.journal_dir)
        if on_stage is not None:
            on_stage('committed')
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return new_version


def checkpoint(path):
    """Materialise the latest version onto ``path`` as an ordinary DBF.

    Refused while any view is open (including registries left by processes
    that are still alive).  All deltas up to the new base are removed once
    the replacement table is durably in place, so the original :class:`Table`
    reads the latest result directly.
    """
    arch = _ArchiveState(path)
    count, record_size, base_version, head_version, next_version, \
        generation = _writer_open(arch)
    _reclaim_views(arch)
    if _live_view_count(arch):
        raise DbfError('cannot checkpoint while views are open')

    if head_version == base_version:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(arch.checkpoint_tmp)
        return head_version

    tmp = _materialize(arch, generation, base_version, head_version,
                       record_size, count)
    try:
        # Stage the fsynced snapshot inside the archive, then publish it in
        # a two-phase window that a crash can always reconcile on reopen.
        staged = arch.checkpoint_tmp
        os.replace(tmp, staged)
        _sync_dir(arch.dir)
        os.replace(staged, arch.path)
        _sync_dir(os.path.dirname(arch.path))
        _write_state(arch, head_version, head_version, next_version,
                     generation)
        for gen, version in _list_deltas(arch):
            if gen == generation and version <= head_version:
                with contextlib.suppress(OSError):
                    os.unlink(_delta_path(arch, gen, version))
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


# ---------------------------------------------------------------------------
# Column-wise delivery packages
# ---------------------------------------------------------------------------
#
# A package is a single directory that can be moved off the source machine:
#
#   manifest.json     layout, physical row count, trailer form and, for every
#                     member, its file name, byte length and sha256 digest
#   <FIELD>.bin       one member per source column; the raw cell bytes of
#                     every physical row in order (count * width bytes)
#   @deleted.bin      one byte per physical row: b' ' or b'*'
#
# Members are streamed in bounded waves with bounded row blocks, so neither
# entry point ever holds a full table in memory or opens more than a handful
# of file descriptors at once.  Every member's length and sha256 digest are
# recorded in the manifest, which lets a receiver independently accept the
# subset it needs and rebuild an ordinary DBF without the other columns.

_PACKAGE_VERSION = 1
_DELETED_NAME = '@deleted'
_DELETED_FILE = '@deleted.bin'
_MANIFEST_FILE = 'manifest.json'
# At most this many member files are open at the same time; together with the
# one staging directory handle the descriptor peak stays near 10, far below
# the 24-descriptor soft limit even for 64-column tables.
_PACK_WAVE = 8
# Row blocks target about one mebibyte of buffered record bytes; the strict
# upper bound stays under two mebibytes, well inside the 4 MiB heap budget.
_BLOCK_TARGET = 1 << 20
_BLOCK_MAX = 2 << 20
_CHUNK = 1 << 16


def _block_rows(record_size):
    rows = max(1, _BLOCK_TARGET // max(1, record_size))
    if rows * record_size > _BLOCK_MAX:
        rows = max(1, _BLOCK_MAX // record_size)
    return rows


def _safe_member_name(name):
    """Reject names that could escape the package directory."""
    if not isinstance(name, str) or not name or name in ('.', '..'):
        return False
    if '/' in name or '\\' in name or '\0' in name or name.startswith('@'):
        return False
    return name not in (_MANIFEST_FILE,)


def _sha256_file(path, size):
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size != size:
            raise DbfError('package member has wrong length or type')
        remaining = size
        while remaining:
            chunk = os.read(fd, min(_CHUNK, remaining))
            if not chunk:
                raise DbfError('package member is truncated')
            digest.update(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def pack_columns(source, package_dir):
    """Split a healthy DBF stream into an independently usable package.

    The source is a caller-managed binary stream whose ``read(n)`` may short
    read; it is consumed once, without seeking or re-reading.  Every header,
    field, cell and deletion marker is validated and the trailer must be
    immediate EOF or a single ``0x1A``.  On success ``package_dir`` is created
    atomically (it must not exist beforehand) and a mapping from case
    sensitive field names (plus ``@deleted`` and ``@manifest``) to package
    file names is returned.  Any failure raises :class:`DbfError` and leaves
    no package directory behind.
    """
    package_path = os.path.abspath(os.fspath(package_dir))
    parent = os.path.dirname(package_path)
    try:
        if os.path.exists(package_path) or os.path.islink(package_path):
            raise DbfError('package directory already exists')
        staging = tempfile.mkdtemp(prefix='.dbf-pack-', dir=parent or None)
    except DbfError:
        raise
    except OSError as error:
        raise DbfError('cannot prepare package directory') from error

    try:
        count, record_size, fields, header, descriptors = load_header(source)
        member_files = [_field_file_name(field.name) for field in fields]
        for name in member_files:
            if not _safe_member_name(name[:-4]):
                raise DbfError('invalid member name')

        hashers = {name: hashlib.sha256()
                   for name in member_files + [_DELETED_FILE]}
        # Create every member up front so even an empty table ships the full
        # member set referenced by the manifest (zero-length payloads).
        for name in member_files + [_DELETED_FILE]:
            with open(os.path.join(staging, name), 'wb'):
                pass

        # (member file name, cell offset inside the raw record, width); the
        # marker occupies offset 0 in its own one-byte member.
        layout = []
        cell_offset = 1
        for field, name in zip(fields, member_files):
            layout.append((name, cell_offset, field.width))
            cell_offset += field.width
        layout.append((_DELETED_FILE, 0, 1))

        block_rows = _block_rows(record_size)
        seen = 0
        while seen < count:
            take = min(block_rows, count - seen)
            block = [read_exact(source, record_size) for _ in range(take)]
            for raw in block:
                if raw[:1] not in (b' ', b'*'):
                    raise DbfError('invalid deletion marker')
                offset = 1
                for field in fields:
                    field.value(raw[offset:offset + field.width])
                    offset += field.width
            for start in range(0, len(layout), _PACK_WAVE):
                wave = layout[start:start + _PACK_WAVE]
                handles = []
                try:
                    for name, _offset, _width in wave:
                        handles.append(open(os.path.join(staging, name), 'ab'))
                    for handle, (name, cell_start, width) in zip(
                            handles, wave):
                        if name == _DELETED_FILE:
                            payload = b''.join(raw[:1] for raw in block)
                        else:
                            payload = b''.join(
                                raw[cell_start:cell_start + width]
                                for raw in block)
                        handle.write(payload)
                        hashers[name].update(payload)
                finally:
                    for handle in handles:
                        handle.close()
            seen += take

        trailer = _read_trailer_form(source)

        manifest_members = []
        for field, name in zip(fields, member_files):
            manifest_members.append({
                'role': 'field',
                'name': field.name,
                'file': name,
                'width': field.width,
                'decimals': field.decimals,
                'kind': field.kind,
                'length': field.width * count,
                'sha256': hashers[name].hexdigest(),
            })
        manifest_members.append({
            'role': 'deleted',
            'name': _DELETED_NAME,
            'file': _DELETED_FILE,
            'length': count,
            'sha256': hashers[_DELETED_FILE].hexdigest(),
        })
        manifest = {
            'format': 'dbf-column-package',
            'version': _PACKAGE_VERSION,
            'record_count': count,
            'record_size': record_size,
            'trailer': '0x1a' if trailer else 'eof',
            'header_hex': header.hex(),
            'descriptors_hex': descriptors.hex(),
            'fields': [
                {'name': f.name, 'kind': f.kind, 'width': f.width,
                 'decimals': f.decimals}
                for f in fields
            ],
            'members': manifest_members,
        }
        manifest_path = os.path.join(staging, _MANIFEST_FILE)
        fd = os.open(manifest_path,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, json.dumps(manifest, sort_keys=True).encode('ascii'))
            os.fsync(fd)
        finally:
            os.close(fd)
        dir_fd = os.open(staging, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

        os.rename(staging, package_path)
        staging = None
        dir_fd = os.open(parent or '.', os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

        result = {field.name: name
                  for field, name in zip(fields, member_files)}
        result[_DELETED_NAME] = _DELETED_FILE
        result['@manifest'] = _MANIFEST_FILE
        return result
    except DbfError:
        raise
    except (OSError, ValueError) as error:
        raise DbfError('invalid DBF package source') from error
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)


def _read_trailer_form(source):
    """Return True when the trailer is one 0x1A byte, False at plain EOF."""
    first = source.read(1)
    if first == b'':
        return False
    if first != b'\x1a':
        raise DbfError('unexpected bytes after table')
    if source.read(1):
        raise DbfError('unexpected bytes after table')
    return True


def _field_file_name(name):
    return name + '.bin'


class _Manifest:
    pass


def _load_manifest(package_path):
    path = os.path.join(package_path, _MANIFEST_FILE)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise DbfError('invalid package manifest')
            raw = b''
            while True:
                chunk = os.read(fd, _CHUNK)
                if not chunk:
                    break
                raw += chunk
        finally:
            os.close(fd)
        data = json.loads(raw.decode('ascii'))
    except DbfError:
        raise
    except (OSError, UnicodeError, ValueError) as error:
        raise DbfError('invalid package manifest') from error

    if not isinstance(data, dict):
        raise DbfError('invalid package manifest')
    allowed = {'format', 'version', 'record_count', 'record_size',
               'trailer', 'header_hex', 'descriptors_hex', 'fields',
               'members'}
    if set(data) != allowed:
        raise DbfError('invalid package manifest')
    if data.get('format') != 'dbf-column-package' \
            or data.get('version') != _PACKAGE_VERSION:
        raise DbfError('unsupported package format')
    count = data.get('record_count')
    record_size = data.get('record_size')
    if not isinstance(count, int) or isinstance(count, bool) \
            or not 0 <= count <= 100000:
        raise DbfError('invalid package manifest')
    if not isinstance(record_size, int) or isinstance(record_size, bool) \
            or record_size <= 0:
        raise DbfError('invalid package manifest')
    if data.get('trailer') not in ('eof', '0x1a'):
        raise DbfError('invalid package manifest')
    try:
        header = bytes.fromhex(data['header_hex'])
        descriptors = bytes.fromhex(data['descriptors_hex'])
    except (TypeError, ValueError):
        raise DbfError('invalid package manifest')
    if len(header) != 32 or len(descriptors) % 32 or not descriptors:
        raise DbfError('invalid package manifest')

    fields_meta = data.get('fields')
    members_meta = data.get('members')
    if not isinstance(fields_meta, list) or not isinstance(members_meta, list):
        raise DbfError('invalid package manifest')
    if not 1 <= len(fields_meta) <= 64:
        raise DbfError('invalid package manifest')
    if len(descriptors) // 32 != len(fields_meta):
        raise DbfError('invalid package manifest')
    if len(members_meta) != len(fields_meta) + 1:
        raise DbfError('invalid package manifest')

    fields = []
    member_by_name = {}
    field_entries = members_meta[:-1]
    deleted_entry = members_meta[-1]
    expected_member_keys = {'role', 'name', 'file', 'width', 'decimals',
                            'kind', 'length', 'sha256'}
    for meta, entry in zip(fields_meta, field_entries):
        if not isinstance(meta, dict) or not isinstance(entry, dict):
            raise DbfError('invalid package manifest')
        if set(meta) != {'name', 'kind', 'width', 'decimals'}:
            raise DbfError('invalid package manifest')
        if set(entry) != expected_member_keys:
            raise DbfError('invalid package manifest')
        name = meta['name']
        if not isinstance(name, str) or not re.fullmatch(
                r'[A-Za-z_][A-Za-z0-9_]{0,10}', name):
            raise DbfError('invalid field name in manifest')
        if (entry['role'] != 'field' or entry['name'] != name
                or entry['kind'] != meta['kind']
                or entry['width'] != meta['width']
                or entry['decimals'] != meta['decimals']):
            raise DbfError('invalid package manifest')
        kind, width, decimals = meta['kind'], meta['width'], meta['decimals']
        if (not isinstance(kind, str) or not isinstance(width, int)
                or isinstance(width, bool) or not isinstance(decimals, int)
                or isinstance(decimals, bool)):
            raise DbfError('invalid package manifest')
        if (kind not in ('C', 'N', 'L') or not width
                or (kind == 'L' and width != 1)
                or (kind != 'N' and decimals) or decimals >= width):
            raise DbfError('invalid package manifest')
        file_name = entry['file']
        if (not file_name.endswith('.bin') or file_name == _DELETED_FILE
                or not _safe_member_name(file_name[:-4])):
            raise DbfError('invalid package manifest')
        length, digest = entry['length'], entry['sha256']
        if (not isinstance(length, int) or isinstance(length, bool)
                or length != width * count
                or not isinstance(digest, str)
                or not re.fullmatch(r'[0-9a-f]{64}', digest)):
            raise DbfError('invalid package manifest')
        fields.append(Field(name, kind, width, decimals))
        member_by_name[name] = entry

    if set(deleted_entry) != {'role', 'name', 'file', 'length', 'sha256'}:
        raise DbfError('invalid package manifest')
    if (deleted_entry.get('role') != 'deleted'
            or deleted_entry.get('name') != _DELETED_NAME
            or deleted_entry.get('file') != _DELETED_FILE):
        raise DbfError('invalid package manifest')
    if (not isinstance(deleted_entry.get('length'), int)
            or isinstance(deleted_entry['length'], bool)
            or deleted_entry['length'] != count
            or not isinstance(deleted_entry.get('sha256'), str)
            or not re.fullmatch(r'[0-9a-f]{64}',
                                deleted_entry['sha256'])):
        raise DbfError('invalid package manifest')
    if len({f.name.upper() for f in fields}) != len(fields):
        raise DbfError('invalid package manifest')
    if 1 + sum(f.width for f in fields) != record_size:
        raise DbfError('invalid package manifest')

    # Cross-check the verbatim header against the described layout so a
    # tampered header can never reach the rebuilt DBF.
    head_count, head_size, head_record = struct.unpack_from('<IHH', header, 4)
    if (header[0] != 3 or head_count != count
            or head_record != record_size
            or head_size != 32 + len(descriptors) + 1):
        raise DbfError('invalid package manifest')
    for index, field in enumerate(fields):
        raw = descriptors[index * 32:(index + 1) * 32]
        desc_name = raw[:11].split(b'\0', 1)[0].decode('ascii')
        if (desc_name != field.name or chr(raw[11]) != field.kind
                or raw[16] != field.width or raw[17] != field.decimals):
            raise DbfError('invalid package manifest')

    manifest = _Manifest()
    manifest.count = count
    manifest.record_size = record_size
    manifest.trailer = b'\x1a' if data['trailer'] == '0x1a' else b''
    manifest.header = header
    manifest.descriptors = descriptors
    manifest.fields = fields
    manifest.member_by_name = member_by_name
    manifest.deleted_entry = deleted_entry
    return manifest


def _verify_member(package_path, entry):
    path = os.path.join(package_path, entry['file'])
    try:
        digest = _sha256_file(path, entry['length'])
    except OSError as error:
        raise DbfError('required package member is missing or unreadable') \
            from error
    if digest != entry['sha256']:
        raise DbfError('package member content changed')


def project_columns(package_dir, fields, target):
    """Rebuild an ordinary DBF from selected package columns.

    ``fields`` are 1-64 distinct original field names, case sensitive and
    honoured in the given order.  Only the manifest, the deletion-flag member
    and the selected column members are opened; unselected columns may be
    missing or damaged.  Every required member is accepted only when its
    length and sha256 digest match the manifest, so a same-length replacement
    is still refused.  The rebuilt table preserves physical row order,
    deletion state, raw cell bytes and the source trailer form, and is
    published outside the package directory atomically; on failure an
    existing target's bytes are left untouched.
    """
    if isinstance(fields, (str, bytes)) or not isinstance(fields, (list, tuple)):
        raise DbfError('fields must be a sequence of field names')
    if not 1 <= len(fields) <= 64 or len(set(fields)) != len(fields):
        raise DbfError('expected 1 to 64 distinct field names')
    if not all(isinstance(name, str) for name in fields):
        raise DbfError('field names must be strings')

    package_path = os.path.abspath(os.fspath(package_dir))
    target_path = os.path.abspath(os.fspath(target))
    if os.path.commonpath((package_path, target_path)) == package_path:
        raise DbfError('target must be outside the package directory')
    target_dir = os.path.dirname(target_path) or os.curdir

    manifest = _load_manifest(package_path)
    available = {field.name: field for field in manifest.fields}
    selected = []
    for name in fields:
        if name not in available:
            raise DbfError('unknown field name')
        selected.append(available[name])

    # All acceptance checks happen before any target byte is touched.
    required_entries = [manifest.member_by_name[name] for name in fields]
    for entry in required_entries:
        _verify_member(package_path, entry)
    _verify_member(package_path, manifest.deleted_entry)

    output_fd, output_tmp = tempfile.mkstemp(
        prefix='.dbf-project-', suffix='.tmp', dir=target_dir)
    output = None
    try:
        try:
            os.fchmod(output_fd, 0o644)
            output = os.fdopen(output_fd, 'wb')
            output_fd = None
            # The projected table has its own layout (selected fields in the
            # requested order), so rebuild the 32-byte file header while
            # keeping the source version byte and the verbatim descriptors.
            new_size = 32 + 32 * len(selected) + 1
            new_record_size = 1 + sum(field.width for field in selected)
            new_header = bytearray(manifest.header)
            struct.pack_into('<HH', new_header, 8, new_size, new_record_size)
            struct.pack_into('<I', new_header, 4, manifest.count)
            output.write(bytes(new_header))
            descriptor_by_name = {
                field.name: manifest.descriptors[i * 32:(i + 1) * 32]
                for i, field in enumerate(manifest.fields)}
            for field in selected:
                output.write(descriptor_by_name[field.name])
            output.write(b'\r')

            count = manifest.count
            selected_widths = [field.width for field in selected]
            projected_record_size = 1 + sum(selected_widths)
            member_paths = [
                os.path.join(package_path, manifest.member_by_name[
                    field.name]['file']) for field in selected]
            deleted_path = os.path.join(package_path, _DELETED_FILE)
            nofollow = getattr(os, 'O_NOFOLLOW', 0)
            # Size the block on the projected record so the per-block column
            # buffer stays bounded even when nearly all 64 columns are picked.
            block_rows = _block_rows(projected_record_size)
            produced = 0
            while produced < count:
                take = min(block_rows, count - produced)
                # Keep only one wave of member descriptors open at a time;
                # the block buffers at most ~1 MiB of cell bytes regardless
                # of how many columns the projection selects.
                columns = [None] * len(selected)
                for start in range(0, len(member_paths), _PACK_WAVE):
                    wave_paths = member_paths[start:start + _PACK_WAVE]
                    wave_widths = selected_widths[start:start + _PACK_WAVE]
                    handles = []
                    try:
                        for wave_index, (path, width) in enumerate(
                                zip(wave_paths, wave_widths)):
                            fd = os.open(path, os.O_RDONLY | nofollow)
                            handles.append(fd)
                            columns[start + wave_index] = _read_pread(
                                fd, width * take, produced * width)
                    finally:
                        for handle in handles:
                            os.close(handle)
                fd = os.open(deleted_path, os.O_RDONLY | nofollow)
                try:
                    # The marker member holds one byte per physical row, so
                    # like every column member its slice starts at the global
                    # row ordinal times the cell width (here width 1).
                    markers = _read_pread(fd, take, produced)
                finally:
                    os.close(fd)
                if len(markers) != take or any(
                        marker not in (32, 42) for marker in markers):
                    raise DbfError('invalid deletion marker in package')
                for row in range(take):
                    record = bytearray(1 + sum(selected_widths))
                    record[0] = markers[row]
                    position = 1
                    for column_index, width in enumerate(selected_widths):
                        cell = columns[column_index][
                            row * width:(row + 1) * width]
                        record[position:position + width] = cell
                        selected[column_index].value(bytes(cell))
                        position += width
                    output.write(bytes(record))
                produced += take

            output.write(manifest.trailer)
            output.flush()
            os.fsync(output.fileno())
            output.close()
            output = None
            os.replace(output_tmp, target_path)
            output_tmp = None
            dir_fd = os.open(target_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except DbfError:
            raise
        except OSError as error:
            raise DbfError('failed to write projected DBF') from error
    finally:
        # An fd left over from an os.fdopen failure is closed directly; an
        # open wrapper is closed and the unpublished temp file is removed, so
        # an existing target's bytes are never touched.
        if output_fd is not None:
            with contextlib.suppress(OSError):
                os.close(output_fd)
        if output is not None:
            with contextlib.suppress(OSError):
                output.close()
        if output_tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(output_tmp)


def _read_pread(fd, size, offset):
    """Read exactly ``size`` bytes at ``offset``, looping over short reads.

    ``os.pread`` may return fewer bytes than requested (notably when the
    descriptor soft limit is tight); each short read advances the position
    until the full slice is materialised.  An early zero means the member is
    shorter than the manifest promised.
    """
    parts = []
    remaining = size
    position = offset
    while remaining:
        chunk = os.pread(fd, min(_CHUNK, remaining), position)
        if not chunk:
            raise DbfError('package member is truncated')
        parts.append(chunk)
        remaining -= len(chunk)
        position += len(chunk)
    return b''.join(parts)
