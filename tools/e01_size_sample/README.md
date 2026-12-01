# e01_size_sample
Read-only estimate of the compressed size of an EnCase/ewfacquire image before acquiring it (to check free space).
`python3 -I e01_size_sample.py <device> <n_samples> <out.tsv> [start:len:bitmap ...]`
Samples 1 MiB blocks, models ewfacquire's 32 KiB chunks with zlib level 1, optionally weights by the NTFS `$Bitmap` per partition, and extrapolates. An estimate: add a margin (15 % was used).
