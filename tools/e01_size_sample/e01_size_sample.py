#!/usr/bin/env python3
"""Read-only sampling estimate of EnCase/ewfacquire image size.

usage: python3 -I e01_size_sample.py <device> <n_samples> <out.tsv> [start:len:bitmap ...]
  start/len in 512-byte sectors (from mmls); bitmap = NTFS $Bitmap file (icat inode 6),
  4 KiB clusters assumed. Regions not covered by a partition are labelled "gap".

Model: each 1 MiB sample is split into 32 KiB chunks (ewfacquire default, 64 sectors);
each chunk is deflated with zlib level 1 (ewfacquire "fast"); a chunk that does not shrink
is stored raw. Per-chunk stored size = min(deflated, raw) + 4 (checksum). Extrapolated by
the ratio device_size / sampled_bytes. This is an ESTIMATE; apply the +15 % margin.
Opens the device O_RDONLY only. Prints a DONE line with totals.
"""
import os, sys, time, zlib, math

dev, n, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
parts = []
for spec in sys.argv[4:]:
    s, l, bm = spec.split(':', 2)
    with open(bm, 'rb') as f:
        parts.append((int(s) * 512, int(l) * 512, f.read(), os.path.basename(bm)))

BLK, CH = 1 << 20, 32768
fd = os.open(dev, os.O_RDONLY)
size = os.lseek(fd, 0, os.SEEK_END)

def region(off):
    for i, (ps, pl, bm, name) in enumerate(parts):
        if ps <= off < ps + pl:
            c = (off - ps) // 4096
            byte = c >> 3
            alloc = byte < len(bm) and (bm[byte] >> (c & 7)) & 1
            return f"P{i+1}_{'alloc' if alloc else 'unalloc'}"
    return "gap"

stats = {}   # region -> [samples, raw, stored, zero_blocks]
errors, t0, vals = 0, time.time(), []
with open(out, 'w') as o:
    o.write("i\toffset\tregion\tzero\tstored_bytes\tratio\tread_s\n")
    for i in range(n):
        off = (i * (size - BLK) // (n - 1)) // BLK * BLK if n > 1 else 0
        r = region(off)
        t = time.time()
        try:
            data = os.pread(fd, BLK, off)
        except OSError as e:
            errors += 1
            o.write(f"{i}\t{off}\t{r}\tERR\t{e}\t\t\n"); continue
        dt = time.time() - t
        if len(data) != BLK:
            errors += 1
            o.write(f"{i}\t{off}\t{r}\tSHORT\t{len(data)}\t\t\n"); continue
        zero = data.count(0) == BLK
        stored = sum(min(len(zlib.compress(data[j:j+CH], 1)), CH) + 4 for j in range(0, BLK, CH))
        st = stats.setdefault(r, [0, 0, 0, 0])
        st[0] += 1; st[1] += BLK; st[2] += stored; st[3] += zero
        vals.append(stored / BLK)
        o.write(f"{i}\t{off}\t{r}\t{int(zero)}\t{stored}\t{stored/BLK:.4f}\t{dt:.3f}\n")
        if (i + 1) % 250 == 0:
            print(f"progress {i+1}/{n} elapsed {time.time()-t0:.0f}s errors={errors}", flush=True)
os.close(fd)

ok = len(vals)
GiB = 2 ** 30
print(f"device={dev} size={size} samples_ok={ok} errors={errors} elapsed={time.time()-t0:.0f}s")
print("region\tsamples\tzero_blocks\tmean_ratio\test_raw_GiB\test_stored_GiB")
tot = 0.0
for r in sorted(stats):
    s, raw, stv, z = stats[r]
    share = s / ok
    est_raw = size * share
    est = est_raw * stv / raw
    tot += est / GiB
    print(f"{r}\t{s}\t{z}\t{stv/raw:.4f}\t{est_raw/GiB:.1f}\t{est/GiB:.1f}")
m = sum(vals) / ok
sd = math.sqrt(sum((v - m) ** 2 for v in vals) / (ok - 1)) if ok > 1 else 0
se = sd / math.sqrt(ok) * size / GiB
print(f"ESTIMATE total_E01_GiB={tot:.1f} (+/-{1.96*se:.1f} GiB 95% sampling) x1.15={tot*1.15:.1f} mean_ratio={m:.4f}")
print(f"DONE samples={n} ok={ok} errors={errors} bytes_read={ok*BLK} est_GiB={tot:.1f}")
