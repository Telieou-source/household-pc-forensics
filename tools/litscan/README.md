# litscan
Whole-device literal search, case-insensitive, ASCII and UTF-16LE, every hit written with context.
`python3 -I litscan.py <device> <out.tsv> <start> <end> <literal> [...]`
Same start-in-range / 4 KiB overlap rule as kwscan2, so ranges can be split across workers.
