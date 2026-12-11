"""Decode a bounded dBASE III table without memo fields."""
from dataclasses import dataclass
from decimal import Decimal
import re
import struct


class DbfError(ValueError):
    pass


def exact(source, length):
    data = source.read(length)
    if len(data) != length:
        raise DbfError('truncated DBF')
    return data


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
