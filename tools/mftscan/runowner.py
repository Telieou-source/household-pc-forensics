#!/usr/bin/env python3
"""runowner: find carved FILE records whose unnamed $DATA runs cover given disk offsets.
usage: python3 -I runowner.py <device> <part_off> <out.tsv> <targets_file> <carve.tsv>...
targets_file: one disk offset per line. Carve tsvs: mftscan output (offset col 1, recno 2, seq 3, name 8, SI_c 10, SI_m 11, size 16).
Read-only (O_RDONLY). Every match written; DONE line with counts."""
import os, sys, bisect, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import mftrec as M
dev, po, out, tf = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
T = sorted(int(x) for x in open(tf) if x.strip())
fd = os.open(dev, os.O_RDONLY); o = open(out, 'w'); o.write('target\trec_offset\trecno\tseq\tname\tSI_c\tSI_m\tsize\trun_start\trun_len\n')
n = m = bad = 0; t0 = time.time()
for f in sys.argv[5:]:
    for l in open(f):
        p = l.rstrip('\n').split('\t')
        if p[0] == 'offset': continue
        n += 1
        try: runs = M.runlist(fd, int(p[0]), po)
        except Exception: bad += 1; continue
        for s, ln in runs:
            if ln <= 0 or s < po: continue
            i = bisect.bisect_left(T, s)
            while i < len(T) and T[i] < s + ln:
                o.write(f'{T[i]}\t{p[0]}\t{p[1]}\t{p[2]}\t{p[7]}\t{p[9]}\t{p[10]}\t{p[15]}\t{s}\t{ln}\n'); m += 1; i += 1
o.close()
print(f'DONE runowner {time.strftime("%Y-%m-%d %H:%M:%S %Z")} records={n} matches={m} parse_errors={bad} seconds={time.time()-t0:.0f}', flush=True)
