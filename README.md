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

## Resumable batch corrections: `dbf.edit(path, edits, *, on_stage=None)`

Applies one all-or-nothing batch to a healthy DBF on disk and returns the new committed version number. Each edit is a five-tuple `(row_no, old_value, old_deleted, new_value, new_deleted)`:

* `row_no` is the one-based physical row number, including deleted rows; a batch holds 1–64 distinct rows.
* values are finite `Decimal`s or `None` (a blank numeric), compared by numeric value; deletion states are booleans.
* `old_value`/`old_deleted` are preconditions against the latest committed version. A new value must encode losslessly at the field's width and scale.
* duplicate or missing row numbers, non-finite or unencodable values, any precondition mismatch, or an invalid table raise `DbfError` and the whole batch is rejected before anything is persisted.

The table bytes at `path` are never rewritten by `edit`. Each committed batch is a tiny delta (the changed raw records only) in a `<path>.dbview` sidecar directory; the physical layout, row order, trailer and every untouched byte are preserved. Writes are serialised by the caller; readers run in other processes on the same machine.

When `on_stage` is given it is called exactly twice: `on_stage("pending")` after the batch is durably staged but before commit, and `on_stage("committed")` after the commit is durable but before `edit` returns. If the archiving process exits in either callback, reopening reconciles the state automatically:

* exit at `pending`: the staged batch is rolled back, new views read the previous complete version, and the original batch can be retried;
* exit at `committed`: the commit survives, new views read the new version, and retrying the original batch raises `DbfError` once it changed a value or flag.

## Pinned inspection views: `with dbf.open_view(path) as view`

On entry the view pins the latest committed version; `view.rows()` yields the same `(index, deleted, values)` tuples as `Table.rows()`, reconstructing that version by streaming the base table and overlaying its deltas. Iteration may stop at any record and resume later and still reads the pinned version, while views opened later (also from other processes) see later commits. A view only opens files for the duration of one `rows()` call, so a paused iterator holds no table file open and another process can complete a full read while the archivist is parked in a callback. Each open view leaves a small registry file that is reclaimed when its process disappears; `checkpoint` is refused while any view is open.

## In-inspection cleanup: `dbf.compact(path, keep, *, on_stage=None)`

Purges stale deleted rows while inspection views stay open and keep reading. The table keeps a character `PROBE` column and a numeric `VALUE` column and stays inside the existing record-count and table-byte budgets.

* `keep` is a list of at most 64 distinct, one-based physical row numbers of **deleted** rows in the latest committed version that must be retained (an active row named there is simply kept like every other active row). Every other deleted row is removed; all active rows survive in their original order.
* Survivors are renumbered contiguously from one and their record bytes come from the latest committed version. Apart from the record count, the original header, field layout and table trailer are byte-for-byte unchanged; an empty table is deliverable.
* A new strictly increasing version is always committed and returned, even when no record is removed. The ordinary `edit` entry point keeps addressing rows by the latest physical numbering after every compact.
* Each physical record carries a stable identity that survives renumbering. A compact freezes the previous generation into a small immutable pack (full bytes are stored only for removed rows), so views of every earlier generation can continue reading and re-traversing their own version with their own row numbers.
* `on_stage` uses the same two callbacks as `edit`: `'pending'` means this round's data is durably persisted but not yet committed, `'committed'` means the commit is durable but the call has not returned. At either stop another process may open a fresh view and read the corresponding committed version. Exiting at `pending` leaves the original batch retryable unchanged; exiting at `committed` preserves the new version. From the commit onward, a plain `Table` on the original path reads the compacted result directly.

## Review reinstatement: `view.reinstate(pairs)`

Restores a mistakenly deleted measurement through a still-open, pinned view, using the row numbers the reviewer actually saw. Each pair is `(deleted_view_row, active_view_row)`, both interpreted in that view's own physical numbering; a batch holds 1–32 pairs and every row number in it must be a distinct integer.

* The first row must be deleted and the second active in the view; both decoded `PROBE` values must be equal and non-empty.
* Both original records must still exist, and from the view's version onward neither record's value nor deletion state may have had a committed change — a change back to the old value still invalidates it. Pure renumbering during a compact is not a change.
* For each pair, the whole current table must contain exactly one active row carrying that probe: the row being replaced. This prevents substituting a different record that happens to share a row number or identical content after compaction.
* The whole batch only swaps the two deletion markers per pair (every other byte is untouched) in a single commit, and returns the new version; the view remains open and keeps its pin. A closed view, an out-of-range number or any unmet condition raises `DbfError` and the entire batch takes no effect.

## Archiving: `dbf.checkpoint(path)`

After every view is closed, `checkpoint` materialises the latest committed version onto `path` as a plain DBF (same header, record size and trailer), removes the now-incorporated deltas, and returns the archived version. The original `Table` then reads the latest result directly, and further `edit`/`open_view`/`checkpoint` cycles keep working with monotonically increasing version numbers. A crash inside the two-phase publish window leaves a complete snapshot that the next `edit`, `open_view` or `checkpoint` call finishes reconciling. Because only delta batches are retained between checkpoints, the sidecar directory stays small regardless of table size, and view iteration streams one record at a time.

## Column-wise delivery: `dbf.pack_columns(source, package_dir)` / `dbf.project_columns(package_dir, fields, target)`

The inspection center splits one healthy dBASE III table into a self-contained package so each receiver only takes the columns it needs, yet can independently rebuild an ordinary DBF.

`pack_columns` takes a caller-managed binary stream (non-seekable, non-rereadable; `read(n)` may short read). It reuses the existing header/layout/count/body-budget validation and additionally requires every deletion marker and every cell to be valid; the trailer must be immediate EOF or a single `0x1A`. The package is assembled in a hidden staging directory and appears at `package_dir` only once complete, so any `DbfError` (bad table, truncation or illegal trailer) leaves no package directory behind. The package contains:

* `manifest.json` — format/version, physical row count, record size, trailer form, the verbatim 32-byte header and field descriptors, and for every member its file name, byte length and sha256 digest;
* one `<FIELD>.bin` member per column holding that column's raw cell bytes for every physical row in order (`width * count` bytes);
* `@deleted.bin` — one deletion-marker byte (`' '` or `'*'`) per physical row.

The return value maps each case-sensitive field name, plus `@deleted` and `@manifest`, to its file name inside the package. The directory can be moved to another machine and used without the original table.

`project_columns` takes 1–64 distinct original field names in the requested order and writes a `Table`-readable DBF outside the package directory. It opens only the manifest, the deletion member and the selected column members; missing or damaged unselected columns are irrelevant. Before writing anything it accepts the manifest (strict schema with cross-checked header/descriptors) and verifies every required member's exact length and sha256 digest, so a same-length replacement, a tampered byte or a symlinked member is refused with `DbfError`. The rebuilt table preserves physical row order, deletion state, the selected cells' original bytes, the field types/widths/decimals and the source trailer form; numeric sign and padding, blank numerics and unknown logicals keep their original semantics. The result is staged in a temp file and published with one atomic `os.replace`: an existing target's bytes are never modified on failure, and no target appears when none existed.

Both entry points stream rows in bounded blocks and open member files in waves of at most eight, so they handle the full supported table (including 64 columns) under a 24-descriptor soft limit, with measured `tracemalloc` Python-heap peak growth comfortably below 4 MiB per call.

