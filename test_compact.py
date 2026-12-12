"""Acceptance tests for compact() and View.reinstate().

These cover the inspection/archive workflow: purging stale deleted rows while
pinned views stay open, reinstating mistaken deletions through an old view's
own row numbering, crash recovery at both staging callbacks, cross-process
readers, and the on-disk space budget on a ~25 MiB table.
"""
import json
import os
import shutil
import struct
import tempfile
import unittest
from decimal import Decimal

import dbf
from dbf import DbfError


def build_table(path, rows, value_width=8, value_decimals=2, pad=0,
                trailer=b'\x1a'):
    fields = [('PROBE', 'C', 4, 0),
              ('VALUE', 'N', value_width, value_decimals),
              ('OK', 'L', 1, 0)]
    remaining = pad
    note_no = 0
    while remaining:  # widths are single bytes, so split wide padding.
        width = min(255, remaining)
        fields.append(('N%03d' % note_no, 'C', width, 0))
        remaining -= width
        note_no += 1
    descriptors = []
    for name, kind, width, decimals in fields:
        raw = bytearray(32)
        raw[:len(name)] = name.encode('ascii')
        raw[11] = ord(kind)
        raw[16:18] = bytes([width, decimals])
        descriptors.append(bytes(raw))
    record_size = 1 + sum(width for _n, _k, width, _d in fields)
    header_size = 32 + 32 * len(fields) + 1
    head = bytearray(32)
    head[0] = 3
    struct.pack_into('<IHH', head, 4, len(rows), header_size, record_size)
    with open(path, 'wb') as stream:
        stream.write(bytes(head) + b''.join(descriptors) + b'\r')
        for probe, value, deleted in rows:
            marker = b'*' if deleted else b' '
            cell = (b' ' * value_width if value is None
                    else ('%*.*f' % (value_width, value_decimals, value)
                          ).encode('ascii'))
            stream.write(marker + probe + cell + b'T' + (b'x' * pad))
        stream.write(trailer)
    return record_size


def head_rows(path):
    with dbf.open_view(path) as view:
        return list(view.rows())


def archive_regular_file_bytes(path):
    total = 0
    seen = set()
    for dirpath, _dirs, files in os.walk(path + '.dbview'):
        for name in files:
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            key = (st.st_dev, st.st_ino)
            if key in seen:
                continue
            seen.add(key)
            total += st.st_size
    return total


class CompactCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, 't.dbf')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def acceptance_rows(self):
        # Row 2 active; deleted rows 3 and 4 share one probe and are byte
        # identical, matching the acceptance fixture description.
        return [
            (b'P1  ', 1.00, False),  # row 1 active
            (b'P2  ', 2.00, False),  # row 2 active (replacement target)
            (b'P2  ', 2.00, True),   # row 3 deleted P2
            (b'P2  ', 2.00, True),   # row 4 deleted P2, identical bytes
            (b'P5  ', 5.00, False),  # row 5 active
        ]

    def test_compact_purges_and_keeps_named_rows_with_open_view(self):
        build_table(self.path, [
            (b'P1  ', 1.00, False), (b'P2  ', 2.00, True),
            (b'P2  ', 2.00, True), (b'P3  ', 3.00, True),
            (b'P5  ', 5.00, False), (b'P6  ', 6.00, True)])
        with dbf.open_view(self.path) as old:
            self.assertEqual(next(old.rows())[0], 1)
            version = dbf.compact(self.path, [3])
            self.assertEqual(version, 1)
            # The pinned view still sees every original row at old numbers.
            self.assertEqual([r[0] for r in old.rows()],
                             [1, 2, 3, 4, 5, 6])
            self.assertEqual(len(list(old.rows())), 6)  # re-traversable
        # Plain Table reads the compacted result directly after commit.
        with open(self.path, 'rb') as stream:
            plain = list(dbf.Table(stream).rows())
        self.assertEqual([r[2]['PROBE'] for r in plain],
                         ['P1', 'P2', 'P5'])
        self.assertEqual([r[1] for r in plain], [False, True, False])
        with open(self.path, 'rb') as stream:
            self.assertEqual(
                struct.unpack_from('<I', stream.read(32), 4)[0], 3)

    def test_header_layout_trailer_and_surviving_bytes_preserved(self):
        build_table(self.path, self.acceptance_rows())
        with open(self.path, 'rb') as stream:
            before = stream.read()
        header_size = struct.unpack_from('<H', before, 8)[0]
        record_size = struct.unpack_from('<H', before, 10)[0]
        dbf.compact(self.path, [3])
        with open(self.path, 'rb') as stream:
            after = stream.read()
        self.assertEqual(before[:4], after[:4])
        self.assertEqual(before[8:header_size], after[8:header_size])
        self.assertEqual(before[-1:], after[-1:])
        # Original row 1 keeps its exact record bytes.
        self.assertEqual(after[header_size:header_size + record_size],
                         before[header_size:header_size + record_size])
        # Old active row 2 becomes compacted row 2; the kept deleted old
        # row 3 becomes compacted row 3 with its bytes unchanged.
        compacted_row2 = header_size + record_size
        old2 = header_size + record_size
        self.assertEqual(after[compacted_row2:compacted_row2 + record_size],
                         before[old2:old2 + record_size])
        compacted_row3 = header_size + 2 * record_size
        old3 = header_size + 2 * record_size
        self.assertEqual(after[compacted_row3:compacted_row3 + record_size],
                         before[old3:old3 + record_size])

    def test_noop_and_empty_table_still_commit_a_version(self):
        build_table(self.path, [])
        self.assertEqual(dbf.compact(self.path, []), 1)
        self.assertEqual(head_rows(self.path), [])
        self.assertEqual(dbf.compact(self.path, []), 2)
        build_table(self.path, self.acceptance_rows())
        shutil.rmtree(self.path + '.dbview')
        # Keep every deleted row: nothing removed, yet a version commits.
        with open(self.path, 'rb') as stream:
            before = stream.read()
        version = dbf.compact(self.path, [3, 4])
        self.assertEqual(version, 1)
        with open(self.path, 'rb') as stream:
            self.assertEqual(stream.read(), before)

    def test_keep_validation(self):
        build_table(self.path, self.acceptance_rows())
        for bad in ([1, 1], [0], [99], ['3'], [3] * 65, '3'):
            with self.assertRaises(DbfError):
                dbf.compact(self.path, bad)

    def test_reinstate_accepts_kept_identity_and_rejects_twin(self):
        # Keep original row 3: the identical row 4 is purged.
        build_table(self.path, self.acceptance_rows())
        with dbf.open_view(self.path) as view:
            dbf.compact(self.path, [3])
            version = view.reinstate([(3, 2)])
        self.assertEqual(version, 2)
        current = head_rows(self.path)
        # The kept deleted row (orig 3) is active; old active row 2 deleted.
        self.assertTrue(current[1][1])
        self.assertFalse(current[2][1])
        self.assertEqual(current[1][2]['PROBE'], 'P2')
        self.assertEqual(current[2][2]['PROBE'], 'P2')

        # Same current bytes and request, but keep the twin (orig 4): the
        # request names an identity that no longer exists, so it is refused.
        shutil.rmtree(self.path + '.dbview')
        build_table(self.path, self.acceptance_rows())
        with dbf.open_view(self.path) as view:
            dbf.compact(self.path, [4])
            with self.assertRaises(DbfError):
                view.reinstate([(3, 2)])
        # The table is untouched.
        current = head_rows(self.path)
        self.assertFalse(current[1][1])
        self.assertTrue(current[2][1])

    def test_change_then_restore_invalidates_the_record(self):
        build_table(self.path, [
            (b'P1  ', 1.00, False), (b'P2  ', 2.00, False),
            (b'P2  ', 2.00, True), (b'P5  ', 5.00, False)])
        with dbf.open_view(self.path) as view:
            dbf.edit(self.path,
                     [(2, Decimal('2.00'), False, Decimal('3.00'), False)])
            dbf.edit(self.path,
                     [(2, Decimal('3.00'), False, Decimal('2.00'), False)])
            dbf.compact(self.path, [3])
            with self.assertRaises(DbfError):
                view.reinstate([(3, 2)])

    def test_extra_active_row_of_same_probe_rejects_whole_batch(self):
        build_table(self.path, [
            (b'P1  ', 1.00, False), (b'P2  ', 2.00, False),
            (b'P2  ', 2.00, True), (b'P2  ', 7.00, False),
            (b'P5  ', 5.00, False)])
        with dbf.open_view(self.path) as view:
            dbf.compact(self.path, [3])
            with self.assertRaises(DbfError):
                view.reinstate([(3, 2)])
        # Nothing committed.
        self.assertEqual(head_rows(self.path)[1][1], False)

    def test_reinstate_argument_rules(self):
        build_table(self.path, self.acceptance_rows())
        with dbf.open_view(self.path) as view:
            for bad in ([], [(1,)], [('3', 2)], [(1, 2, 3)],
                        [(1, 1)], [(1, 2), (3, 1)], [(0, 2)],
                        [(2, 9)], [(1, 2)] * 33):
                with self.assertRaises(DbfError):
                    view.reinstate(bad)
        with dbf.open_view(self.path) as view:
            view.close()
            with self.assertRaises(DbfError):
                view.reinstate([(3, 2)])

    def test_reinstate_swap_touches_only_markers(self):
        build_table(self.path, [
            (b'P2  ', 2.00, False), (b'P2  ', 2.00, True)])
        with dbf.open_view(self.path) as view:
            view.reinstate([(2, 1)])
        current = head_rows(self.path)
        self.assertTrue(current[0][1])
        self.assertFalse(current[1][1])
        for row in current:
            self.assertEqual(row[2]['VALUE'], Decimal('2.00'))
            self.assertEqual(row[2]['OK'], True)

    def test_multi_pair_batch_is_one_atomic_commit(self):
        build_table(self.path, [
            (b'A   ', 1.0, False), (b'A   ', 1.0, True),
            (b'B   ', 2.0, False), (b'B   ', 2.0, True),
            (b'C   ', 3.0, False), (b'C   ', 3.0, True)])
        with dbf.open_view(self.path) as view:
            version = view.reinstate([(2, 1), (4, 3), (6, 5)])
        self.assertEqual(version, 1)
        self.assertEqual([r[1] for r in head_rows(self.path)],
                         [True, False, True, False, True, False])

    def test_versions_stay_strictly_monotonic_across_operations(self):
        build_table(self.path, self.acceptance_rows())
        self.assertEqual(
            dbf.edit(self.path,
                     [(1, Decimal('1.00'), False, Decimal('1.50'), False)]),
            1)
        self.assertEqual(dbf.compact(self.path, [3]), 2)
        self.assertEqual(
            dbf.edit(self.path,
                     [(4, Decimal('5.00'), False, Decimal('5.50'), False)]),
            3)
        with dbf.open_view(self.path) as view:
            self.assertEqual(view.version, 3)
            self.assertEqual(view.reinstate([(3, 2)]), 4)

    def test_edit_uses_latest_physical_numbering(self):
        build_table(self.path, [
            (b'P1  ', 1.00, False), (b'P2  ', 2.00, True),
            (b'P3  ', 3.00, False)])
        dbf.compact(self.path, [])  # deleted P2 removed; P3 becomes row 2
        self.assertEqual(
            dbf.edit(self.path,
                     [(2, Decimal('3.00'), False, Decimal('3.25'), False)]),
            2)
        self.assertEqual(head_rows(self.path)[1][2]['VALUE'],
                         Decimal('3.25'))

    def test_checkpoint_still_refused_then_archives(self):
        build_table(self.path, self.acceptance_rows())
        with dbf.open_view(self.path):
            with self.assertRaises(DbfError):
                dbf.checkpoint(self.path)
        dbf.compact(self.path, [3])
        archived = dbf.checkpoint(self.path)
        self.assertGreaterEqual(archived, 1)
        with open(self.path, 'rb') as stream:
            plain = list(dbf.Table(stream).rows())
        self.assertTrue(any(r[1] for r in plain))

    def _fork_compact_crash(self, die_at):
        pid = os.fork()
        if pid == 0:
            try:
                def callback(stage):
                    if stage == die_at:
                        os._exit(7)
                dbf.compact(self.path, [], on_stage=callback)
            finally:
                os._exit(0)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.WEXITSTATUS(status), 7)

    def test_pending_crash_allows_identical_retry(self):
        build_table(self.path, [
            (b'P1  ', 1.00, False), (b'P2  ', 2.00, True),
            (b'P3  ', 3.00, False)])
        self._fork_compact_crash('pending')
        # Previous committed version is still visible.
        self.assertEqual([r[2]['PROBE'] for r in head_rows(self.path)],
                         ['P1', 'P2', 'P3'])
        self.assertEqual(dbf.compact(self.path, []), 1)
        self.assertEqual([r[2]['PROBE'] for r in head_rows(self.path)],
                         ['P1', 'P3'])

    def test_committed_crash_preserves_the_new_version(self):
        build_table(self.path, [
            (b'P1  ', 1.00, False), (b'P2  ', 2.00, True),
            (b'P3  ', 3.00, False)])
        self._fork_compact_crash('committed')
        with open(self.path, 'rb') as stream:
            self.assertEqual(
                [r[2]['PROBE'] for r in dbf.Table(stream).rows()],
                ['P1', 'P3'])
        with dbf.open_view(self.path) as view:
            self.assertEqual(view.version, 1)

    def test_other_process_reads_committed_version_while_parked(self):
        build_table(self.path, [
            (b'P1  ', 1.00, False), (b'P2  ', 2.00, True),
            (b'P3  ', 3.00, False), (b'P4  ', 4.00, True)])
        reader, writer = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(writer)
            os.read(reader, 1)  # wait until the writer is in pending
            os.close(reader)
            with dbf.open_view(self.path) as view:
                rows = list(view.rows())
            with open(os.path.join(self.tmp, 'reader.json'), 'w') as out:
                json.dump([r[0] for r in rows], out)
            os._exit(0)
        os.close(reader)

        def parked(stage):
            if stage == 'pending':
                os.write(writer, b'x')
                os.close(writer)
                _, status = os.waitpid(pid, 0)
                self.assertEqual(os.WEXITSTATUS(status), 0)

        self.assertEqual(dbf.compact(self.path, [], on_stage=parked), 1)
        with open(os.path.join(self.tmp, 'reader.json')) as stream:
            self.assertEqual(json.load(stream), [1, 2, 3, 4])

    def test_space_budget_two_compacts_on_25mib_table(self):
        target_rows = 32000
        rows = [(b'P1  ', 1.00, False), (b'PX  ', 2.00, False),
                (b'P2  ', 2.00, True), (b'P2  ', 2.00, True)]
        rows += [(b'PN  ', float(i % 100), False)
                 for i in range(target_rows - 6)]
        rows += [(b'PD  ', 7.00, True), (b'PE  ', 8.00, True)]
        self.assertEqual(len(rows), target_rows)
        record_size = build_table(self.path, rows, pad=798)
        self.assertEqual(record_size, 812)
        initial = os.path.getsize(self.path)
        self.assertGreater(initial, 24 << 20)
        self.assertLess(initial, 26 << 20)

        sizes = []

        def measure(stage):
            if stage == 'committed':
                sizes.append(archive_regular_file_bytes(self.path))

        with dbf.open_view(self.path) as first:
            next(first.rows())  # read the first row, then pause
            # Round 1 removes the twin row plus PD/PE: three records; the
            # kept P2 survives at physical row 3 of the new generation.
            dbf.compact(self.path, [3], on_stage=measure)
            with dbf.open_view(self.path) as second:
                next(second.rows())
                # Round 2 keeps that surviving deleted row, so it is a
                # no-op on records but still commits a new version.
                dbf.compact(self.path, [3], on_stage=measure)
            self.assertEqual(len(list(first.rows())), target_rows)

        self.assertEqual(len(sizes), 2)
        self.assertLessEqual(sizes[-1], initial + (2 << 20))
        current = head_rows(self.path)
        p2 = [row for row in current if row[2]['PROBE'] == 'P2']
        self.assertEqual(len(p2), 1)
        self.assertTrue(p2[0][1])
        self.assertEqual(len(current), target_rows - 3)


if __name__ == '__main__':
    unittest.main()
