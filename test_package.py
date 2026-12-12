import contextlib
import json
import os
import resource
import shutil
import struct
import tempfile
import tracemalloc
import unittest
from decimal import Decimal

import dbf
from dbf import DbfError


@contextlib.contextmanager
def soft_descriptor_limit(limit):
    """Lower the soft fd limit to ``limit`` for the duration of the block.

    The hard limit is untouched, so the previous soft limit can always be
    restored.  Inputs are prepared (and their handles closed) before entering
    the block, which mirrors an edge process that starts with only the three
    standard descriptors.
    """
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard < limit:
        raise unittest.SkipTest('hard descriptor limit below %d' % limit)
    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def constrained_call(callable_, limit=24):
    """Run ``callable_`` under the fd cap and measure its heap peak growth."""
    tracemalloc.start()
    tracemalloc.clear_traces()
    baseline = tracemalloc.get_traced_memory()[0]
    try:
        with soft_descriptor_limit(limit):
            result = callable_()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, peak - baseline

class ShortReadStream:
    """Binary stream whose read(n) always returns fewer than n bytes."""

    def __init__(self, data, limit=7):
        self._data = bytes(data)
        self._pos = 0
        self._limit = limit

    def read(self, n):
        take = min(n, self._limit, len(self._data) - self._pos)
        chunk = self._data[self._pos:self._pos + take]
        self._pos += take
        return chunk


def make_wide_table(path, rows_count, *, trailer=b'\x1a', n_columns=64):
    """Build a 64-column table whose selected cells total more than 8 MiB."""
    fields = []
    widths = []
    for i in range(n_columns - 4):
        fields.append(('C%02d' % i, 'C', 32, 0))
        widths.append(32)
    fields += [('NUM1', 'N', 10, 2), ('NUM2', 'N', 8, 4),
               ('FLAG1', 'L', 1, 0), ('FLAG2', 'L', 1, 0)]
    widths += [10, 8, 1, 1]

    descriptors = []
    for name, kind, width, decimals in fields:
        raw = bytearray(32)
        raw[:len(name)] = name.encode('ascii')
        raw[11] = ord(kind)
        raw[16:18] = bytes([width, decimals])
        descriptors.append(bytes(raw))
    record_size = 1 + sum(widths)
    header_size = 32 + 32 * len(fields) + 1
    head = bytearray(32)
    head[0] = 3
    struct.pack_into('<IHH', head, 4, rows_count, header_size, record_size)

    body = bytearray()
    deleted_rows = set(range(rows_count - 40, rows_count)) | {3, 17}
    blank_numeric = {0, 5, rows_count - 1}
    unknown_logical = {1, rows_count - 2}
    for row in range(rows_count):
        marker = ord('*') if row in deleted_rows else ord(' ')
        record = bytearray(record_size)
        record[0] = marker
        offset = 1
        for column, (name, kind, width, decimals) in enumerate(fields):
            if kind == 'C':
                # Deterministic ASCII content, distinct per (row, column),
                # including spaces so raw-byte preservation is meaningful.
                seed = (row * 131 + column * 17) % 62
                alphabet = ('abcdefghijklmnopqrstuvwxyz'
                            'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')
                text = (alphabet[seed:] + alphabet[:seed])[:width - 4]
                cell = text.encode('ascii').ljust(width, b' ')
            elif name == 'NUM1':
                if row in blank_numeric:
                    cell = b' ' * width
                else:
                    value = (row % 997) - 400 + (row % 7) / 100
                    cell = ('%*.*f' % (width, decimals, value)
                            ).encode('ascii')
            elif name == 'NUM2':
                if row in blank_numeric:
                    cell = b' ' * width
                else:
                    value = ((row * 7) % 200 - 100) / 1000
                    cell = ('%*.*f' % (width, decimals, value)
                            ).encode('ascii')
            else:
                if row in unknown_logical:
                    cell = b'?'
                else:
                    cell = b'T' if (row + column) % 2 else b'F'
            record[offset:offset + width] = cell
            offset += width
        body += record

    with open(path, 'wb') as stream:
        stream.write(bytes(head) + b''.join(descriptors) + b'\r')
        stream.write(bytes(body))
        stream.write(trailer)
    return fields, widths, record_size, header_size, deleted_rows


def read_bytes(path):
    with open(path, 'rb') as stream:
        return stream.read()


def load_json(path):
    with open(path, 'r') as stream:
        return json.load(stream)


class PackageCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_wide_table_delivery_projection_tamper_and_budgets(self):
        rows_count = 9000
        source_path = os.path.join(self.tmp, 'wide.dbf')
        fields, widths, record_size, _header_size, deleted_rows = \
            make_wide_table(source_path, rows_count, trailer=b'')
        raw = read_bytes(source_path)
        char_total = rows_count * 32 * 30
        self.assertGreater(char_total, 8 << 20)

        package_dir = os.path.join(self.tmp, 'package')
        mapping, pack_growth = constrained_call(
            lambda: dbf.pack_columns(
                ShortReadStream(raw), package_dir))
        self.assertLess(pack_growth, 4 << 20)

        # Every field, the deletion marker and the manifest are delivered.
        self.assertEqual(set(mapping),
                         {name for name, *_ in fields}
                         | {'@deleted', '@manifest'})
        listed = set(os.listdir(package_dir))
        self.assertEqual(listed, set(mapping.values()))
        for name in ('@deleted', '@manifest'):
            self.assertTrue(os.path.isfile(
                os.path.join(package_dir, mapping[name])))

        manifest = load_json(os.path.join(
            package_dir, mapping['@manifest']))
        self.assertEqual(manifest['record_count'], rows_count)
        self.assertEqual(manifest['trailer'], 'eof')

        # Receiver only gets the manifest, the marker and the selected
        # columns; the other column members stay behind.
        selected = [name for name, *_ in fields[:34]]
        self.assertGreater(len(selected), 24)
        selected_bytes = rows_count * sum(
            width for name, kind, width, dec in fields if name in selected)
        self.assertGreater(selected_bytes, 8 << 20)

        receiver = os.path.join(self.tmp, 'receiver')
        os.mkdir(receiver)
        needed = {mapping['@manifest'], mapping['@deleted']}
        needed |= {mapping[name] for name in selected}
        for file_name in needed:
            shutil.copy(os.path.join(package_dir, file_name),
                        os.path.join(receiver, file_name))
        # A damaged, unselected member copied into the receiver must be
        # irrelevant to this projection.
        with open(os.path.join(receiver, 'NUM1.bin'), 'wb') as stream:
            stream.write(b'x' * (rows_count * 10))

        # Reorder the selection relative to the source header order.
        reordered = list(reversed(selected))
        target = os.path.join(self.tmp, 'projected.dbf')
        _result, project_growth = constrained_call(
            lambda: dbf.project_columns(receiver, reordered, target))
        self.assertLess(project_growth, 4 << 20)
        self.assertTrue(os.path.isfile(target))

        # The old Table opens the result and every value matches the source.
        with open(source_path, 'rb') as stream:
            source_rows = list(dbf.Table(stream).rows())
        with open(target, 'rb') as stream:
            projected_rows = list(dbf.Table(stream).rows())
        self.assertEqual(len(projected_rows), rows_count)
        for index, (src, got) in enumerate(zip(source_rows, projected_rows),
                                            start=1):
            self.assertEqual(got[0], index)
            self.assertEqual(got[1], src[1])
            for name in reordered:
                self.assertEqual(got[2][name], src[2][name], name)
        # The back-of-table deleted rows survive in their original positions.
        self.assertTrue(all(got[1] for got in projected_rows[-40:]))
        self.assertTrue(projected_rows[3][1])
        self.assertTrue(projected_rows[17][1])

        # Raw cell bytes and marker bytes are preserved verbatim.
        with open(source_path, 'rb') as stream:
            source_wide = stream.read()
        with open(target, 'rb') as stream:
            projected = stream.read()
        width_by_name = {name: width for name, _kind, width, _dec in fields}
        src_header_size = struct.unpack_from('<H', source_wide, 8)[0]
        out_header_size = struct.unpack_from('<H', projected, 8)[0]
        # Zero-based cell offsets within each record (the marker is index 0).
        src_cell = {}
        cursor = 1
        for name, _kind, width, _dec in fields:
            src_cell[name] = cursor
            cursor += width
        out_cell = {}
        cursor = 1
        for name in reordered:
            out_cell[name] = cursor
            cursor += width_by_name[name]
        out_record_size = 1 + sum(width_by_name[name] for name in reordered)
        for row in (0, 1, 3, 17, rows_count - 40, rows_count - 1):
            src_record = source_wide[
                src_header_size + row * record_size:
                src_header_size + (row + 1) * record_size]
            out_record = projected[
                out_header_size + row * out_record_size:
                out_header_size + (row + 1) * out_record_size]
            self.assertEqual(out_record[:1], src_record[:1])
            for name in reordered:
                width = width_by_name[name]
                self.assertEqual(
                    out_record[out_cell[name]:out_cell[name] + width],
                    src_record[src_cell[name]:src_cell[name] + width],
                    name)
        # EOF trailer form preserved (no 0x1A appended).
        self.assertFalse(projected.endswith(b'\x1a'))

        # Keep the same selection and target; alter only the last byte of
        # the last selected member. The retry must fail and the delivered
        # DBF must remain byte-for-byte intact.
        last_member = os.path.join(receiver, mapping[reordered[0]])
        member_bytes = bytearray(read_bytes(last_member))
        member_bytes[-1] = ord('Z') if member_bytes[-1] != ord('Z') \
            else ord('Q')
        with open(last_member, 'wb') as stream:
            stream.write(bytes(member_bytes))
        delivered = read_bytes(target)
        with self.assertRaises(DbfError):
            dbf.project_columns(receiver, reordered, target)
        self.assertEqual(read_bytes(target), delivered)

    def test_pack_rejects_bad_tables_and_leaves_no_directory(self):
        good_path = os.path.join(self.tmp, 't.dbf')
        make_wide_table(good_path, 4, n_columns=10)
        raw = read_bytes(good_path)

        # Truncated body.
        package_dir = os.path.join(self.tmp, 'p1')
        with self.assertRaises(DbfError):
            dbf.pack_columns(ShortReadStream(raw[:-9]), package_dir)
        self.assertFalse(os.path.exists(package_dir))

        # Illegal trailer.
        bad = bytearray(raw)
        bad[-1] = 0x20
        package_dir = os.path.join(self.tmp, 'p2')
        with self.assertRaises(DbfError):
            dbf.pack_columns(ShortReadStream(bytes(bad)), package_dir)
        self.assertFalse(os.path.exists(package_dir))

        # Two-byte trailer.
        bad = raw + b'\x1a'
        package_dir = os.path.join(self.tmp, 'p3')
        with self.assertRaises(DbfError):
            dbf.pack_columns(ShortReadStream(bad), package_dir)
        self.assertFalse(os.path.exists(package_dir))

        # Existing package directory is refused and left alone.
        existing = os.path.join(self.tmp, 'existing')
        os.mkdir(existing)
        marker = os.path.join(existing, 'keep')
        with open(marker, 'wb') as stream:
            stream.write(b'stay')
        with self.assertRaises(DbfError):
            dbf.pack_columns(ShortReadStream(raw), existing)
        self.assertEqual(read_bytes(marker), b'stay')

    def test_invalid_deletion_marker_and_cell_rejected(self):
        good_path = os.path.join(self.tmp, 't.dbf')
        fields, widths, record_size, header_size, _ = make_wide_table(
            good_path, 2, n_columns=10)
        raw = bytearray(read_bytes(good_path))
        raw[header_size + record_size] = 0x07  # bad marker of second row
        package_dir = os.path.join(self.tmp, 'p')
        with self.assertRaises(DbfError):
            dbf.pack_columns(ShortReadStream(bytes(raw)), package_dir)
        self.assertFalse(os.path.exists(package_dir))

        raw = bytearray(read_bytes(good_path))
        raw[header_size + 1] = ord('?')  # character cells accept '?' though
        # Damage a numeric cell instead.
        num_offset = 1 + 32 * 6
        raw[header_size + num_offset] = ord('!')
        with self.assertRaises(DbfError):
            dbf.pack_columns(ShortReadStream(bytes(raw)), package_dir)
        self.assertFalse(os.path.exists(package_dir))

    def test_projection_validation_and_failure_rollback(self):
        good_path = os.path.join(self.tmp, 't.dbf')
        fields, *_ = make_wide_table(good_path, 5, n_columns=10,
                                     trailer=b'\x1a')
        raw = read_bytes(good_path)
        package_dir = os.path.join(self.tmp, 'pkg')
        mapping = dbf.pack_columns(ShortReadStream(raw), package_dir)
        names = [name for name, *_ in fields]

        # Bad field argument shapes.
        target = os.path.join(self.tmp, 'out.dbf')
        for bad in ([], names[:2] * 2, [123], 'PROBE'):
            with self.assertRaises(DbfError):
                dbf.project_columns(package_dir, bad, target)
        with self.assertRaises(DbfError):
            dbf.project_columns(package_dir, names + ['NOPE'], target)
        self.assertFalse(os.path.exists(target))

        # Case sensitive names: a lowercased name is unknown.
        with self.assertRaises(DbfError):
            dbf.project_columns(package_dir, [names[0].lower()], target)

        # Target inside the package directory is refused.
        with self.assertRaises(DbfError):
            dbf.project_columns(package_dir, [names[0]],
                                os.path.join(package_dir, 'x.dbf'))

        # Missing required member, even with a same-length substitute: the
        # manifest digest must reject it.
        receiver = os.path.join(self.tmp, 'receiver')
        os.mkdir(receiver)
        chosen = names[:3]
        for file_name in [mapping['@manifest'], mapping['@deleted']] \
                + [mapping[n] for n in chosen]:
            shutil.copy(os.path.join(package_dir, file_name),
                        os.path.join(receiver, file_name))
        missing = mapping[chosen[-1]]
        length = os.path.getsize(os.path.join(package_dir, missing))
        os.unlink(os.path.join(receiver, missing))
        with open(os.path.join(receiver, missing), 'wb') as stream:
            stream.write(b'q' * length)
        with self.assertRaises(DbfError):
            dbf.project_columns(receiver, chosen, target)
        self.assertFalse(os.path.exists(target))

        # Manifest corruption is rejected.
        manifest_path = os.path.join(receiver, mapping['@manifest'])
        manifest = load_json(manifest_path)
        manifest['record_count'] = manifest['record_count'] + 1
        with open(manifest_path, 'w') as stream:
            json.dump(manifest, stream)
        with self.assertRaises(DbfError):
            dbf.project_columns(receiver, chosen, target)

        # Existing target bytes survive a failed projection.
        good_target = os.path.join(self.tmp, 'good.dbf')
        dbf.project_columns(package_dir, chosen, good_target)
        before = read_bytes(good_target)
        with self.assertRaises(DbfError):
            dbf.project_columns(receiver, chosen, good_target)
        self.assertEqual(read_bytes(good_target), before)

        # Symlink members are never followed.
        link = os.path.join(package_dir, mapping[chosen[0]])
        original = os.path.join(self.tmp, 'stash.bin')
        os.rename(link, original)
        os.symlink(original, link)
        with self.assertRaises(DbfError):
            dbf.project_columns(package_dir, chosen, good_target)
        self.assertEqual(read_bytes(good_target), before)
        os.unlink(link)
        os.rename(original, link)

    def test_trailer_0x1a_and_semantic_round_trip(self):
        path = os.path.join(self.tmp, 'small.dbf')
        make_wide_table(path, 6, n_columns=10, trailer=b'\x1a')
        package_dir = os.path.join(self.tmp, 'pkg')
        mapping = dbf.pack_columns(ShortReadStream(read_bytes(path)),
                                   package_dir)
        manifest = load_json(os.path.join(
            package_dir, mapping['@manifest']))
        self.assertEqual(manifest['trailer'], '0x1a')
        names = [entry['name'] for entry in manifest['fields']]
        target = os.path.join(self.tmp, 'out.dbf')
        dbf.project_columns(package_dir, names, target)
        out = read_bytes(target)
        self.assertTrue(out.endswith(b'\x1a'))
        with open(path, 'rb') as stream:
            source_rows = list(dbf.Table(stream).rows())
        with open(target, 'rb') as stream:
            out_rows = list(dbf.Table(stream).rows())
        self.assertEqual(out_rows, source_rows)
        # Numeric sign/padding and unknown logical semantics read back.
        numeric_cells = [row[2]['NUM1'] for row in out_rows]
        self.assertTrue(any(isinstance(v, Decimal) and v < 0
                            for v in numeric_cells))
        self.assertIsNone(out_rows[0][2]['NUM1'])
        self.assertIsNone(out_rows[1][2]['FLAG1'])

    def test_empty_table(self):
        path = os.path.join(self.tmp, 'empty.dbf')
        make_wide_table(path, 0, n_columns=10, trailer=b'')
        package_dir = os.path.join(self.tmp, 'pkg')
        mapping = dbf.pack_columns(ShortReadStream(read_bytes(path)),
                                   package_dir)
        # Zero-length members still exist and are listed.
        manifest = load_json(os.path.join(
            package_dir, mapping['@manifest']))
        self.assertEqual(manifest['record_count'], 0)
        for entry in manifest['members']:
            member = os.path.join(package_dir, entry['file'])
            self.assertTrue(os.path.isfile(member))
            self.assertEqual(os.path.getsize(member), 0)
        target = os.path.join(self.tmp, 'out.dbf')
        chosen = [entry['name'] for entry in manifest['fields'][:2]]
        dbf.project_columns(package_dir, chosen, target)
        with open(target, 'rb') as stream:
            self.assertEqual(list(dbf.Table(stream).rows()), [])
        self.assertFalse(read_bytes(target).endswith(b'\x1a'))

    def test_package_is_portable_and_remains_static(self):
        path = os.path.join(self.tmp, 't.dbf')
        make_wide_table(path, 8, n_columns=10)
        package_dir = os.path.join(self.tmp, 'pkg')
        mapping = dbf.pack_columns(ShortReadStream(read_bytes(path)),
                                   package_dir)
        moved = os.path.join(self.tmp, 'relocated', 'pkg')
        os.mkdir(os.path.dirname(moved))
        shutil.copytree(package_dir, moved)
        names = [name for name, *_ in make_wide_table(
            path, 8, n_columns=10)[0]]
        target = os.path.join(self.tmp, 'moved-out.dbf')
        dbf.project_columns(moved, names[:4], target)
        with open(path, 'rb') as stream:
            source_rows = list(dbf.Table(stream).rows())
        with open(target, 'rb') as stream:
            out_rows = list(dbf.Table(stream).rows())
        self.assertEqual(out_rows,
                         [(i, d, {k: v[k] for k in names[:4]})
                          for i, d, v in source_rows])

        # The package directory is untouched by a successful projection.
        before = {name: read_bytes(os.path.join(package_dir, name))
                  for name in os.listdir(package_dir)}
        dbf.project_columns(package_dir, names[2:5],
                            os.path.join(self.tmp, 'again.dbf'))
        after = {name: read_bytes(os.path.join(package_dir, name))
                 for name in os.listdir(package_dir)}
        self.assertEqual(before, after)

    def test_extreme_one_byte_short_reads(self):
        class OneByteStream:
            def __init__(self, data):
                self._data = bytes(data)
                self._pos = 0

            def read(self, n):
                take = min(1, len(self._data) - self._pos)
                chunk = self._data[self._pos:self._pos + take]
                self._pos += take
                return chunk

        path = os.path.join(self.tmp, 't.dbf')
        fields, *_ = make_wide_table(path, 60, n_columns=12)
        with open(path, 'rb') as stream:
            raw = stream.read()
        package_dir = os.path.join(self.tmp, 'pkg')
        mapping = dbf.pack_columns(OneByteStream(raw), package_dir)
        names = [name for name, *_ in fields]
        selected = names[::2]
        target = os.path.join(self.tmp, 'out.dbf')
        dbf.project_columns(package_dir, selected, target)
        with open(path, 'rb') as stream:
            source_rows = list(dbf.Table(stream).rows())
        with open(target, 'rb') as stream:
            projected = list(dbf.Table(stream).rows())
        expected = [(index, deleted, {name: values[name] for name in selected})
                    for index, deleted, values in source_rows]
        self.assertEqual(projected, expected)
        self.assertTrue(os.path.isfile(os.path.join(
            package_dir, mapping['@deleted'])))

    def test_manifest_hardening(self):
        path = os.path.join(self.tmp, 't.dbf')
        fields, *_ = make_wide_table(path, 30, n_columns=12)
        names = [name for name, *_ in fields]
        package_dir = os.path.join(self.tmp, 'pkg')
        dbf.pack_columns(ShortReadStream(read_bytes(path)),
                         package_dir)
        manifest_path = os.path.join(package_dir, 'manifest.json')
        with open(manifest_path) as stream:
            good_manifest = json.load(stream)
        target = os.path.join(self.tmp, 'out.dbf')

        def reject(mutate):
            evil = json.loads(json.dumps(good_manifest))
            mutate(evil)
            with open(manifest_path, 'w') as stream:
                json.dump(evil, stream)
            with self.assertRaises(DbfError):
                dbf.project_columns(package_dir, [names[0]], target)
            self.assertFalse(os.path.exists(target))

        reject(lambda m: m['members'][0].__setitem__(
            'file', '../escape.bin'))
        reject(lambda m: m['members'][0].__setitem__(
            'file', '/etc/passwd'))
        reject(lambda m: m.__setitem__('extra', 1))
        reject(lambda m: m.__setitem__('version', 99))
        reject(lambda m: m.__setitem__('trailer', '0x00'))
        reject(lambda m: m.__setitem__(
            'descriptors_hex', m['descriptors_hex'][:32]))
        reject(lambda m: m['members'][0].__setitem__(
            'sha256', '0' * 64))

        # A symlinked manifest is refused even though its content is valid.
        with open(manifest_path, 'w') as stream:
            json.dump(good_manifest, stream)
        moved_manifest = os.path.join(self.tmp, 'real-manifest.json')
        os.rename(manifest_path, moved_manifest)
        os.symlink(moved_manifest, manifest_path)
        with self.assertRaises(DbfError):
            dbf.project_columns(package_dir, [names[0]], target)
        os.unlink(manifest_path)
        os.rename(moved_manifest, manifest_path)
        # Restored healthy package projects again.
        dbf.project_columns(package_dir, [names[0]], target)
        self.assertTrue(os.path.isfile(target))

    def test_64_columns_under_descriptor_cap(self):
        path = os.path.join(self.tmp, 'full.dbf')
        fields, *_ = make_wide_table(path, 200, n_columns=64)
        package_dir = os.path.join(self.tmp, 'pkg')
        _mapping, pack_growth = constrained_call(lambda: dbf.pack_columns(
            ShortReadStream(read_bytes(path)), package_dir))
        self.assertLess(pack_growth, 4 << 20)
        names = [name for name, *_ in fields]
        target = os.path.join(self.tmp, 'all.dbf')
        _result, project_growth = constrained_call(
            lambda: dbf.project_columns(package_dir, names, target))
        self.assertLess(project_growth, 4 << 20)
        with open(path, 'rb') as stream:
            source_rows = list(dbf.Table(stream).rows())
        with open(target, 'rb') as stream:
            self.assertEqual(list(dbf.Table(stream).rows()), source_rows)


if __name__ == '__main__':
    unittest.main()
