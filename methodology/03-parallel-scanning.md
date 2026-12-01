# Parallel whole-disk scanning with overlap proofs

Scanning a 1–2 TB image through a FUSE view is slow; four workers over adjacent byte ranges cut wall time, but only if the split provably loses and duplicates nothing.

**Rule:** a hit belongs to the worker whose range contains the hit's **first byte**: `start <= offset < end`. Each worker reads blocks of 64 MiB **plus a 4 KiB overlap** past the block (and past its range end), so a pattern straddling a block or range boundary is still seen in full, but only the worker owning its start writes it.

**Proof, not trust:**
- Synthetic test with patterns planted across a block edge and across the split point; the union of the split runs must equal the single full run exactly (`tests/run_tests.py`).
- On real data, a small slice was scanned both whole and split; sorted outputs compared by hash.
- Each worker prints a DONE line with bytes read and counts; the sum of bytes must equal the device size.

**Operational lessons:** one heavy job at a time on a USB-attached source; watch memory of the FUSE layer (`tools/memwatch`); record PIDs at start and wait on the PID or a DONE marker — never `pgrep -f` (see lessons log).
