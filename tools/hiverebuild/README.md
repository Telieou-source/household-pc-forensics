# hiverebuild
Reference-driven reassembly of a fragmented registry hive from carved `hbin` blocks.
`python3 -I hiverebuild.py <device> <regf_header_offset> <out_prefix> <hbin_list.tsv> [...]`
Bins are accepted only when every pending cell reference into them checks out (signature, allocation, parent pointer, counts, timestamps) and the candidate is unique; ties are broken only by physical contiguity, and every acceptance is logged with its basis (`_slots.tsv`). Unreferenced bins are filled only by contiguity, or left as empty placeholders. See `methodology/04-fragmented-hives.md`.
