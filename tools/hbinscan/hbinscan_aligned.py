#!/usr/bin/env python3
"""hbinscan_aligned: list 'hbin' blocks aligned to 4096 relative to a partition start (for partitions not 4 KiB-aligned on disk).
usage: python3 -I hbinscan_aligned.py <device> <out.tsv> <part_start_byte> [end_byte]
Output: disk_offset, hbin_offset, size, cell0_size, cell0_sig (same columns as hbinscan.py _hbin.tsv). Read-only; DONE line."""
import os, sys, struct, time
dev, out, P = sys.argv[1], sys.argv[2], int(sys.argv[3])
fd = os.open(dev, os.O_RDONLY); size = os.lseek(fd, 0, os.SEEK_END); end = int(sys.argv[4]) if len(sys.argv) > 4 else size
BLK, OV = 64 << 20, 4096; o = open(out, 'w'); o.write('disk_offset\thbin_offset\tsize\tcell0_size\tcell0_sig\n')
pos = P; n = 0; t0 = last = time.time()
while pos < end:
    data = os.pread(fd, min(BLK + OV, end - pos + OV), pos); main = min(BLK, end - pos)
    s = data.find(b'hbin')
    while s != -1 and s < main:
        if (pos + s - P) % 4096 == 0 and len(data) >= s + 40:
            ho, sz = struct.unpack_from('<II', data, s + 4); c0 = struct.unpack_from('<i', data, s + 32)[0]
            o.write(f'{pos + s}\t{ho}\t{sz}\t{c0}\t{data[s+36:s+38].decode("latin1")}\n'); n += 1
        s = data.find(b'hbin', s + 1)
    pos += BLK
    if time.time() - last >= 300:
        last = time.time(); print(f'{time.strftime("%H:%M:%S")} at {pos/2**30:.2f} GiB hbin={n}', flush=True)
o.close(); print(f'DONE hbinscan_aligned {time.strftime("%Y-%m-%d %H:%M:%S %Z")} bytes={end-P} seconds={time.time()-t0:.0f} hbin={n}', flush=True)
