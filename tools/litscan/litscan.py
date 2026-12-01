#!/usr/bin/env python3
"""litscan: whole-device literal search (case-insensitive, ASCII + UTF-16LE), every hit written.
usage: python3 -I litscan.py <device> <out.tsv> <start> <end> <literal> [literal ...]
Hits must START in [start, end); reads overlap 4 KiB. Context: 96 B before / 128 B after (UTF-16 NULs removed).
"""
import os, sys, time
dev, outp, start, end, lits = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5:]
pats = [(k, e, k.lower().encode('utf-16le' if e == 'utf16le' else 'ascii')) for k in lits for e in ('ascii', 'utf16le')]
fd = os.open(dev, os.O_RDONLY); BLK, OV = 64 << 20, 4096; ZERO = bytes(BLK)
pr = lambda b: ''.join(chr(c) if 32 <= c < 127 else '.' for c in b)
out = open(outp, 'w'); out.write('offset\tliteral\tencoding\tcontext\n'); n = 0; t0 = last = time.time(); pos = start
print(f'START {time.strftime("%Y-%m-%d %H:%M:%S %Z")} range={start}-{end} lits={lits}', flush=True)
while pos < end:
    data = os.pread(fd, min(BLK + OV, os.lseek(fd, 0, os.SEEK_END) - pos), pos); main = min(BLK, end - pos)
    if data[:main] != ZERO[:main]:
        low = data.lower()
        for k, e, p in pats:
            i = low.find(p)
            while i != -1 and i < main:
                ctx = data[max(0, i - 96): i + len(p) + 128]
                if e == 'utf16le': ctx = ctx.replace(b'\x00', b'')
                out.write(f'{pos + i}\t{k}\t{e}\t{pr(ctx)}\n'); n += 1; i = low.find(p, i + 1)
    pos += BLK
    if time.time() - last >= 300: last = time.time(); out.flush(); print(f'{time.strftime("%H:%M:%S")} at {pos/2**30:.2f} GiB hits={n}', flush=True)
out.close(); print(f'DONE litscan {time.strftime("%Y-%m-%d %H:%M:%S %Z")} bytes={end-start} seconds={time.time()-t0:.0f} hits={n}', flush=True)
