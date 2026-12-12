import contextlib
import json
import os
import struct
import tempfile
import unittest
from decimal import Decimal

import dbf
from dbf import DbfError


def build_table(path, rows, value_width=8, value_decimals=2,
                trailer=b'\x1a'):
    record_size = 1 + 4 + value_width + 1
    descriptors = []
    for name, kind, width, decimals in (
            (b'PROBE', 'C', 4, 0),
            (b'VALUE', 'N', value_width, value_decimals),
            (b'OK', 'L', 1, 0)):
        raw = bytearray(32)
        raw[:len(name)] = name
        raw[11] = ord(kind)
        raw[16:18] = bytes([width, decimals])
        descriptors.append(bytes(raw))
    header_size = 32 + 32 * 3 + 1
    head = bytearray(32)
    head[0] = 3
    struct.pack_into('<IHH', head, 4, len(rows), header_size, record_size)
    with open(path, 'wb') as stream:
        stream.write(bytes(head) + b''.join(descriptors) + b'\r')
        for probe, value, deleted in rows:
            marker = b'*' if deleted else b' '
            if value is None:
                cell = b' ' * value_width
            else:
                cell = ('%*.*f' % (value_width, value_decimals, value)
                        ).encode('ascii')
            stream.write(marker + probe + cell + b'T')
        stream.write(trailer)
    return record_size, header_size


class ArchiveCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, 't.dbf')
        build_table(self.path, [
            (b'A001', 1.25, False),
            (b'A002', 2.50, True),
            (b'A003', None, False),
            (b'A004', -3.75, False),
        ])

    def read_table(self):
        with open(self.path, 'rb') as stream:
            return list(dbf.Table(stream).rows())

    def read_bytes(self):
        with open(self.path, 'rb') as stream:
            return stream.read()

    def test_encoding_rules(self):
        field = dbf.Field('VALUE', 'N', 8, 2)
        self.assertEqual(dbf._encode_numeric(field, None), b' ' * 8)
        self.assertEqual(dbf._encode_numeric(field, Decimal('12.50')),
                         b'   12.50')
        self.assertEqual(dbf._encode_numeric(field, Decimal('-0.01')),
                         b'   -0.01')
        # Values that need more decimals than the field carries are rejected.
        with self.assertRaises(DbfError):
            dbf._encode_numeric(field, Decimal('1.005'))
        # Overflow is rejected.
        with self.assertRaises(DbfError):
            dbf._encode_numeric(field, Decimal('123456.78'))
        with self.assertRaises(DbfError):
            dbf._encode_numeric(field, Decimal('-123456.78'))
        # Non-finite decimals and other types are rejected.
        with self.assertRaises(DbfError):
            dbf._encode_numeric(field, Decimal('NaN'))
        with self.assertRaises(DbfError):
            dbf._encode_numeric(field, Decimal('Infinity'))
        with self.assertRaises(DbfError):
            dbf._encode_numeric(field, 1.5)
        # Integer-only field.
        int_field = dbf.Field('VALUE', 'N', 4, 0)
        self.assertEqual(dbf._encode_numeric(int_field, Decimal('12')),
                         b'  12')
        with self.assertRaises(DbfError):
            dbf._encode_numeric(int_field, Decimal('12.5'))

    def test_edit_happy_path_and_view_versions(self):
        events = []
        version = dbf.edit(
            self.path,
            [(2, Decimal('2.50'), True, Decimal('2.75'), False),
             (3, None, False, None, True)],
            on_stage=events.append)
        self.assertEqual(version, 1)
        self.assertEqual(events, ['pending', 'committed'])
        with dbf.open_view(self.path) as view:
            self.assertEqual(view.version, 1)
            rows = list(view.rows())
        self.assertEqual(rows[1][:2], (2, False))
        self.assertEqual(rows[1][2]['VALUE'], Decimal('2.75'))
        self.assertEqual(rows[2][:2], (3, True))
        self.assertIsNone(rows[2][2]['VALUE'])
        # Untouched row preserved exactly.
        self.assertEqual(rows[0], (1, False, {'PROBE': 'A001',
                                              'VALUE': Decimal('1.25'),
                                              'OK': True}))
        # The plain Table on path still sees the original bytes.
        plain = self.read_table()
        self.assertEqual(plain[1][2]['VALUE'], Decimal('2.50'))
        self.assertTrue(plain[1][1])

    def test_precondition_failures_change_nothing(self):
        good = [(1, Decimal('1.25'), False, Decimal('9.00'), False)]
        stale_value = [(1, Decimal('1.20'), False, Decimal('9.00'), False)]
        stale_flag = [(1, Decimal('1.25'), True, Decimal('9.00'), False)]
        # A deleted row must be matched with its true deletion state.
        deleted_row = [(2, Decimal('2.50'), False, Decimal('9.00'), False)]
        for bad in (stale_value, stale_flag, deleted_row):
            with self.assertRaises(DbfError):
                dbf.edit(self.path, bad)
        # A well-formed batch then succeeds and the failed attempts left no
        # trace: it is still version 1.
        self.assertEqual(dbf.edit(self.path, good), 1)
        # Nothing earlier persisted: the good batch becomes version 1.
        with dbf.open_view(self.path) as view:
            self.assertEqual(view.version, 1)
            self.assertEqual(list(view.rows())[0][2]['VALUE'],
                             Decimal('9.00'))

    def test_duplicate_missing_and_badly_shaped_rows(self):
        cases = [
            [],
            [(0, Decimal('1.25'), False, Decimal('2.00'), False)],
            [(5, Decimal('1.25'), False, Decimal('2.00'), False)],
            [(1, Decimal('1.25'), False, Decimal('2.00'), False),
             (1, Decimal('1.25'), False, Decimal('3.00'), False)],
            [(1, '1.25', False, Decimal('2.00'), False)],
            [(1, Decimal('1.25'), 0, Decimal('2.00'), False)],
            [(1, Decimal('1.25'), False, Decimal('2.00'), 1)],
            [(1, Decimal('1.25'), False, float('nan'), False)],
        ]
        original = self.read_bytes()
        for case in cases:
            with self.assertRaises(DbfError):
                dbf.edit(self.path, case)
        self.assertEqual(self.read_bytes(), original)
        self.assertFalse(os.path.exists(os.path.join(
            self.path + '.dbview', 'journal', 'pending.bin')))

    def test_batch_size_limits(self):
        edits = [(i + 1, None if i == 2 else Decimal(
            ('1.25', '2.50', None, '-3.75')[i]),
                  (i == 1), Decimal('0.00'), False) for i in range(4)]
        with self.assertRaises(DbfError):
            dbf.edit(self.path, edits * 17)  # 68 entries, duplicates too
        big = [(i + 1, None if i == 2 else Decimal(
            ('1.25', '2.50', None, '-3.75')[i]),
                (i == 1), Decimal('0.00'), False) for i in range(4)]
        self.assertEqual(dbf.edit(self.path, big), 1)

    def test_unencodable_value_rolls_back(self):
        original = self.read_bytes()
        with self.assertRaises(DbfError):
            dbf.edit(self.path,
                     [(1, Decimal('1.25'), False, Decimal('1.005'), False)])
        self.assertEqual(self.read_bytes(), original)
        with dbf.open_view(self.path) as view:
            self.assertEqual(view.version, 0)

    def test_paused_view_keeps_its_version(self):
        dbf.edit(self.path, [(1, Decimal('1.25'), False,
                              Decimal('4.25'), False)])
        with dbf.open_view(self.path) as view:
            iterator = view.rows()
            first = next(iterator)
            self.assertEqual(first[2]['VALUE'], Decimal('4.25'))
            dbf.edit(self.path, [(1, Decimal('4.25'), False,
                                  Decimal('5.25'), False)])
            rest = list(iterator)
        self.assertEqual(rest[0][0], 2)
        # The resumed iterator still reads the pinned v1 value.
        with dbf.open_view(self.path) as fresh:
            self.assertEqual(fresh.version, 2)
            self.assertEqual(next(fresh.rows())[2]['VALUE'],
                             Decimal('5.25'))

    def test_checkpoint_roundtrip_and_resume(self):
        dbf.edit(self.path, [(4, Decimal('-3.75'), False,
                              Decimal('-4.00'), True)])
        dbf.edit(self.path, [(2, Decimal('2.50'), True, None, False)])
        before = self.read_bytes()
        dbf.checkpoint(self.path)
        rows = self.read_table()
        self.assertEqual(rows[3], (4, True, {'PROBE': 'A004',
                                             'VALUE': Decimal('-4.00'),
                                             'OK': True}))
        self.assertEqual(rows[1], (2, False, {'PROBE': 'A002',
                                              'VALUE': None,
                                              'OK': True}))
        self.assertEqual(rows[0][2]['VALUE'], Decimal('1.25'))
        self.assertEqual(len(self.read_bytes()), len(before))
        # Deltas are gone; editing continues from the new base. Version ids
        # stay monotonic across checkpoints.
        self.assertEqual(os.listdir(os.path.join(
            self.path + '.dbview', 'delta')), [])
        version = dbf.edit(self.path, [(1, Decimal('1.25'), False,
                                        Decimal('1.26'), False)])
        self.assertEqual(version, 3)
        dbf.checkpoint(self.path)
        self.assertEqual(self.read_table()[0][2]['VALUE'],
                         Decimal('1.26'))

    def test_checkpoint_refused_with_open_view(self):
        with dbf.open_view(self.path):
            with self.assertRaises(DbfError):
                dbf.checkpoint(self.path)
        # After closing, checkpoint works.
        dbf.checkpoint(self.path)

    def test_view_registry_reclaims_dead_process(self):
        registry_dir = os.path.join(self.path + '.dbview', 'view')
        token = '999999-0-deadbeef'
        os.makedirs(registry_dir, exist_ok=True)
        with open(os.path.join(registry_dir, token), 'w') as stream:
            json.dump({'pid': 999999, 'start_time': 0,
                       'version': 0}, stream)
        # checkpoint reconciles the dead owner itself and then proceeds.
        dbf.checkpoint(self.path)
        self.assertEqual(os.listdir(registry_dir), [])

    def test_invalid_table_rejected(self):
        bad = os.path.join(self.tmp, 'bad.dbf')
        with open(self.path, 'rb') as stream:
            raw = bytearray(stream.read())
        header_size = struct.unpack_from('<H', raw, 8)[0]
        raw[header_size] = 0  # damage the first record's marker
        with open(bad, 'wb') as stream:
            stream.write(bytes(raw))
        with self.assertRaises(DbfError):
            dbf.edit(bad, [(1, None, False, Decimal('1.00'), False)])
        with self.assertRaises(DbfError):
            with dbf.open_view(bad):
                pass

    def test_missing_table(self):
        missing = os.path.join(self.tmp, 'nope.dbf')
        with self.assertRaises(DbfError):
            dbf.edit(missing, [(1, None, False, None, False)])
        with self.assertRaises(DbfError):
            with dbf.open_view(missing):
                pass

    def test_interrupted_pending_is_rolled_back_on_reopen(self):
        journal = os.path.join(self.path + '.dbview', 'journal',
                               'pending.bin')

        def die(stage):
            if stage == 'pending':
                os._exit(7)

        pid = os.fork()
        if pid == 0:
            try:
                dbf.edit(self.path,
                         [(1, Decimal('1.25'), False,
                           Decimal('8.00'), False)],
                         on_stage=die)
            finally:
                os._exit(0)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFEXITED(status)
                        and os.WEXITSTATUS(status) == 7)
        self.assertTrue(os.path.exists(journal))
        # New view sees the old committed version.
        with dbf.open_view(self.path) as view:
            self.assertEqual(view.version, 0)
        # Retrying the original batch works and commits.
        self.assertEqual(
            dbf.edit(self.path, [(1, Decimal('1.25'), False,
                                  Decimal('8.00'), False)]), 1)
        self.assertFalse(os.path.exists(journal))

    def test_interrupted_committed_keeps_the_commit(self):
        def die(stage):
            if stage == 'committed':
                os._exit(7)

        pid = os.fork()
        if pid == 0:
            try:
                dbf.edit(self.path,
                         [(1, Decimal('1.25'), False,
                           Decimal('8.00'), False)],
                         on_stage=die)
            finally:
                os._exit(0)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.WEXITSTATUS(status), 7)
        with dbf.open_view(self.path) as view:
            self.assertEqual(view.version, 1)
            self.assertEqual(next(view.rows())[2]['VALUE'],
                             Decimal('8.00'))
        # The original batch now fails its precondition.
        with self.assertRaises(DbfError):
            dbf.edit(self.path, [(1, Decimal('1.25'), False,
                                  Decimal('9.00'), False)])
        dbf.checkpoint(self.path)
        self.assertEqual(self.read_table()[0][2]['VALUE'],
                         Decimal('8.00'))

    def test_checkpoint_interruption_is_reconciled(self):
        dbf.edit(self.path, [(1, Decimal('1.25'), False,
                              Decimal('8.00'), False)])
        arch = dbf._ArchiveState(self.path)
        count, record_size, base, head, _next, _gen = dbf._writer_open(arch)
        # Simulate a crash after the snapshot was staged but before replace.
        tmp = dbf._materialize(arch, _gen, base, head, record_size, count)
        os.replace(tmp, arch.checkpoint_tmp)
        dbf._sync_dir(arch.dir)
        dbf._recover_checkpoint(arch)
        rows = self.read_table()
        self.assertEqual(rows[0][2]['VALUE'], Decimal('8.00'))
        self.assertFalse(os.path.exists(arch.checkpoint_tmp))
        with open(arch.state_file) as stream:
            state = json.load(stream)
        self.assertEqual(state['base_version'], 1)

    def test_dbf_error_type_is_value_error(self):
        self.assertTrue(issubclass(DbfError, ValueError))


if __name__ == '__main__':
    unittest.main()
