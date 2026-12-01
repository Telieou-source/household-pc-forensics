# hbinscan, hbinscan_aligned
`hbinscan.py <device> <out_prefix> [start] [end]`: every 4096-aligned `hbin` block (disk offset, self-offset, size, first cell), literal hits (`LITERALS_FILE` or built-in list), VM-image headers.
`hbinscan_aligned.py <device> <out.tsv> <partition_start_byte> [end]`: the same `hbin` listing, aligned to 4096 **relative to a partition start**, for partitions that are not 4 KiB-aligned on disk (e.g. XP-era 63-sector starts), where the disk-aligned pass misses every block.
Outputs feed `hiverebuild` and `tcpipfrag`.
