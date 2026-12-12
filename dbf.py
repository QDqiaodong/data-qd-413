"""Decode a bounded dBASE III table without memo fields.

Besides :class:`Table`, this module provides:

* :func:`audit_rows` -- tolerant physical-row scan that reports per-field
  damage instead of aborting the whole iteration;
* :func:`recover` -- rebuild a primary table into a new DBF using healthy
  witness rows from a mirror table.

All readers used by the new entry points tolerate streams whose ``read(n)``
returns fewer than ``n`` bytes; an empty bytes object marks EOF.
"""
import os
import re
import struct
import tempfile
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
