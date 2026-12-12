# dBASE III diagnostic record intake

`Table` decodes a dBASE III file without memo data. The supported ASCII character, numeric and logical columns occupy fixed byte ranges. Numeric fields return exact Decimal values, blank numeric fields return None, and logical question marks return None. Records include a one-based physical index and deletion flag, including deleted rows. All rows are validated as read, with limits on record count and table bytes. Use the iterator once and exhaust it to verify the trailer.

Python 3.11 standard library. The generated synthetic fixture yields active A1 with decimal 2.50 and deleted B2 with an empty number. A truncated second record is rejected.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

## Tolerant audit: `dbf.audit_rows(source)`

Streams may be non-seekable and non-rereadable, and `read(n)` may return fewer than `n` bytes; the reader loops until the requested length or EOF (empty bytes). The original header, field layout, record count and size budgets are reused.

Iteration yields one tuple per complete physical record in order:

```python
(index, deleted, values, bad_fields)
```

* `index` is one-based.
* `deleted` is the original boolean for a valid marker (`b' '` -> `False`, `b'*'` -> `True`), or `None` for a corrupt marker byte.
* `values` contains only fields that decoded successfully, in header order. Legal blank numerics and unknown logical values (`?`) are present with value `None`.
* `bad_fields` is the header-order tuple of field names whose cells failed to decode.

A bad cell or bad marker is reported on that row and never stops later complete rows. Structural failures still raise `DbfError`: bad/unsupported header or layout, a record that cannot be read in full, or an illegal trailer. The legal trailer is immediate EOF or a single `0x1A` at EOF. `Table.rows()` keeps its original fail-fast rejection semantics for bad cells.

## Evidence-based recovery: `dbf.recover(primary, mirror, target)`

Writes an independent, `Table`-readable DBF to the local path `target` from the primary table and a mirror witness table. `primary`/`mirror` are binary streams (paths and raw bytes are accepted as well).

* The two layouts must match exactly in field names (case-sensitive), order, type, width and decimals, and must contain a character field named `PROBE`.
* Fully healthy primary rows (valid deletion marker and every cell decodable) are copied with their original record bytes.
* A damaged primary row is eligible only when its deletion marker is valid and `PROBE` decodes to a non-empty string.
* A mirror witness must be a whole healthy row with the same `PROBE` and deletion status, and its decoded values must equal the primary's decoded values for every primary-healthy field (exact `Decimal` equality and legal `None` included).
* A `(PROBE, deletion)` group with more than 16 healthy mirror rows is barred from repair entirely.
* A row is repaired only when at least one qualified witness exists and all qualified witnesses agree on the decoded value of every bad field; all bad-field bytes are then spliced from one chosen witness, while the primary marker and healthy field bytes are preserved. Otherwise the primary row is omitted.
* Selected rows keep their relative order. With no selected rows the target is still a valid empty DBF.
* Both sources are fully consumed and their trailers validated before the new copy is published via a same-directory temp file plus atomic `os.replace`. Any `DbfError` (or other failure) leaves an existing target's bytes untouched and leaves no target when none existed; temporary files are always removed.

The mirror is streamed once into a small compact key index while witness bytes spill to a temporary file, so the 16,000-row / ~780-byte-per-row case stays within the tight `tracemalloc` budget.
