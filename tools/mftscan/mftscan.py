#!/usr/bin/env python3
"""mftscan: index every 1024-aligned NTFS FILE record in a byte range of a read-only device.
usage: python3 -I mftscan.py <device> <out.tsv> <start> <end>
One row per record (no cap): offset, recno, seq, in_use, is_dir, parent_recno, parent_seq, name (Win32 or
first), all names, SI created/modified/mft-modified/accessed, FN created/modified, data size, ADS list
(resident Zone.Identifier text included). DONE line with counts. Hits must start in [start, end).
"""
import os, sys, time, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mftrec as M
dev, outp, start, end = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
fd = os.open(dev, os.O_RDONLY); BLK = 64 << 20; ZERO = bytes(BLK)
out = open(outp, 'w')
out.write('offset\trecno\tseq\tin_use\tis_dir\tparent_recno\tparent_seq\tname\tall_names\tSI_c\tSI_m\tSI_mft\tSI_a\tFN_c\tFN_m\tsize\tads\n')
n = bad = 0; t0 = last = time.time(); pos = start - start % 1024
print(f'START {time.strftime("%Y-%m-%d %H:%M:%S %Z")} range={start}-{end}', flush=True)
while pos < end:
    data = os.pread(fd, min(BLK, end - pos), pos)
    if not data: break
    if data != ZERO[:len(data)]:
        i = data.find(b'FILE')
        while i != -1:
            if i % 1024 == 0:
                try: r = M.parse(fd, pos + i)
                except Exception: r = None
                if r and r['names']:
                    par = r['names'][0][0]; ps = 0
                    h = os.pread(fd, 1024, pos + i)
                    w = [x for x in r['names'] if x[3] != 2] or r['names']
                    nm = w[0][1]; fnc, fnm = w[0][2][0], w[0][2][1]
                    ads = []
                    for an, v in r['ads']:
                        if v is not None and an == 'Zone.Identifier':
                            ads.append(an + '=' + v.decode('latin1').replace('\r', ' ').replace('\n', ' ').replace('\t', ' ')[:300])
                        else: ads.append(an)
                    si = r['si'] or ('',) * 4
                    out.write(f"{pos+i}\t{r['recno']}\t{r['seq']}\t{r['in_use']}\t{r['dir']}\t{w[0][0]}\t{w[0][4]}\t{nm}\t"
                              f"{'|'.join(x[1] for x in r['names'])}\t{si[0]}\t{si[1]}\t{si[2]}\t{si[3]}\t{fnc}\t{fnm}\t{r['size']}\t{'; '.join(ads)}\n")
                    n += 1
                elif r: bad += 1
            i = data.find(b'FILE', i + 1)
    pos += BLK
    if time.time() - last >= 300:
        last = time.time(); out.flush(); print(f'{time.strftime("%H:%M:%S")} at {pos} ({pos/2**30:.2f} GiB) records={n}', flush=True)
out.close()
print(f'DONE mftscan {time.strftime("%Y-%m-%d %H:%M:%S %Z")} bytes={end-start} seconds={time.time()-t0:.0f} records={n} nameless={bad}', flush=True)
