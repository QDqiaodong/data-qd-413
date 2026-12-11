# dBASE III diagnostic record intake

`Table` decodes a dBASE III file without memo data. The supported ASCII character, numeric and logical columns occupy fixed byte ranges. Numeric fields return exact Decimal values, blank numeric fields return None, and logical question marks return None. Records include a one-based physical index and deletion flag, including deleted rows. All rows are validated as read, with limits on record count and table bytes. Use the iterator once and exhaust it to verify the trailer.

Python 3.11 standard library. The generated synthetic fixture yields active A1 with decimal 2.50 and deleted B2 with an empty number. A truncated second record is rejected.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```
