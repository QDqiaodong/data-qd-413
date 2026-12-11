from decimal import Decimal
from io import BytesIO
import struct
from dbf import DbfError, Table


def fixture():
    fields = []
    for name, kind, width, decimals in ((b'PROBE', 'C', 4, 0), (b'VALUE', 'N', 6, 2), (b'OK', 'L', 1, 0)):
        raw = bytearray(32)
        raw[:len(name)] = name
        raw[11] = ord(kind)
        raw[16:18] = bytes([width, decimals])
        fields.append(raw)
    head = bytearray(32)
    head[0] = 3
    struct.pack_into('<IHH', head, 4, 2, 129, 12)
    return bytes(head) + b''.join(fields) + b'\r' + b' A1    2.50T' + b'*B2        ?' + b'\x1a'


def main():
    raw = fixture()
    rows = list(Table(BytesIO(raw)).rows())
    assert rows == [(1, False, {'PROBE': 'A1', 'VALUE': Decimal('2.50'), 'OK': True}),
                    (2, True, {'PROBE': 'B2', 'VALUE': None, 'OK': None})]
    print('Active A1: 2.50; deleted B2: empty number and unknown logical value')
    try:
        list(Table(BytesIO(raw[:-2])).rows())
    except DbfError as error:
        print('Truncated record refused:', error)
    else:
        raise AssertionError('truncated record accepted')


if __name__ == '__main__':
    main()
