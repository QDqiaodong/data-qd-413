from io import BytesIO
import unittest
from dbf import DbfError, Table
from demo import fixture, main


class DbfTests(unittest.TestCase):
    def test_real_records(self):
        main()

    def test_bad_numeric_after_first_row(self):
        raw = fixture().replace(b'      ?', b'  0.001')
        rows = Table(BytesIO(raw)).rows()
        self.assertEqual(next(rows)[0], 1)
        with self.assertRaises(DbfError):
            next(rows)

    def test_bad_layout_and_deletion_marker(self):
        raw = bytearray(fixture())
        raw[48] = 8
        with self.assertRaisesRegex(DbfError, 'layout'):
            Table(BytesIO(raw))
        raw = bytearray(fixture())
        raw[129] = 0
        with self.assertRaisesRegex(DbfError, 'deletion'):
            list(Table(BytesIO(raw)).rows())
