# Fragment-tolerant registry hive work

Old system hives often survive only as scattered 4 KiB `hbin` blocks in unallocated space.

1. **List every `hbin` block** with its self-offset field (`tools/hbinscan`). Alignment must be checked **relative to the partition start**: an XP-era partition starting at sector 63 is not 4 KiB-aligned on disk, and a disk-aligned scan silently finds nothing there (`hbinscan_aligned`).
2. **Rebuild by references, not by guessing** (`tools/hiverebuild`): start from a `regf` header and the root key; follow every cell reference; accept a candidate block for a bin only if all pending references into it validate (signature, allocated, parent pointer, list counts, timestamps) and it is the unique passing candidate. Ties broken only by physical contiguity. Every bin's basis is logged; unresolved references are listed.
3. **Validate the method** on a hive whose intact copy exists: fragment it artificially, rebuild, compare byte-for-byte and by a full key walk with an independent parser (regipy). (In this case that validation used a carved real hive, so the fixture is not published.)
4. **When no hive can be rebuilt**, search the blocks directly for the keys you need (`tools/tcpipfrag` for Tcpip interface keys), resolving references within each block's own layout and accepting only cells with the right signature.
5. **Parse carved hives in the background** — a full parse of a 70 MB SOFTWARE hive took minutes per copy.
