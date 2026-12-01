# mftscan, mftrec, mftpaths, runowner
- `mftscan.py <device> <out.tsv> <start> <end>`: index every 1024-aligned NTFS FILE record (record/sequence numbers, parent reference, names, SI/FN times, size, ADS incl. resident Zone.Identifier). Uses `mftrec.py`.
- `mftpaths.py <out.tsv> <scan.tsv> [...]`: resolve full paths by (record, sequence) parent references, choosing the physically nearest parent copy; reports the largest child→parent gap per path as a confidence signal. See `methodology/05-mft-generations.md`.
- `runowner.py <device> <part_off> <out.tsv> <targets_file> <scan.tsv>...`: which carved records' `$DATA` runs cover given disk offsets ("who owned this cluster").
