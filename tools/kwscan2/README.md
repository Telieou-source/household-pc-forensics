# kwscan2
Single-pass keyword + file-header-signature scan of a read-only device or image.
`python3 -I kwscan2.py <device> <out_prefix> [start_byte] [end_byte]`
- `<prefix>_hits.tsv` keyword hits (ASCII + UTF-16LE, case-insensitive) with context; `<prefix>_regf.tsv` registry base blocks at 512-aligned offsets; `<prefix>_sigs.tsv` aligned headers (EVTX file/chunk, Prefetch, SQLite, IE UrlCache).
- Keywords: built-in public-IOC list, or `KEYWORDS_FILE=/path/list.txt` (one per line).
- Hits must **start** inside `[start, end)`, and each read overlaps 4 KiB past the block, so N workers over adjacent ranges give exactly the full-run result (see `methodology/03-parallel-scanning.md`; tested in `tests/`).
