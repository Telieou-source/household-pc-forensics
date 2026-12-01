#!/usr/bin/env python3
"""mftpaths v3: resolve full paths for carved FILE records (mftscan output) by (recno, seq) parent references.
usage: python3 -I mftpaths.py <out.tsv> <w1.tsv> [w2.tsv ...]
Record numbers and sequence numbers repeat across MFT generations (e.g. factory image, first install,
reinstall, later reformat) and across physical copies. For each step the parent copy PHYSICALLY NEAREST to the current record is
used (a parent normally lives in the same MFT copy/segment). The column 'path_gap_bytes' gives the largest
child->parent distance used; large gaps mean the step crossed copies and the path is less certain.
"""
import sys, bisect, collections
out, ins = sys.argv[1], sys.argv[2:]
MAXGAP = 64 << 20   # a parent further away than this is not trusted (different MFT copy/generation)
dirs = collections.defaultdict(list)
for f in ins:
    with open(f) as fh:
        next(fh)
        for l in fh:
            p = l.split('\t', 9)
            if p[4] != '1': continue
            dirs[(int(p[1]), int(p[2]))].append((int(p[0]), p[7], int(p[5]), int(p[6]) if p[6].isdigit() else -1))
for v in dirs.values(): v.sort()
keys = {k: [x[0] for x in v] for k, v in dirs.items()}
def nearest(k, off):
    v = dirs.get(k)
    if not v: return None, None
    ks = keys[k]; i = bisect.bisect_left(ks, off); best = None
    for j in (i - 1, i):
        if 0 <= j < len(v):
            g = abs(v[j][0] - off)
            if best is None or g < best[0]: best = (g, v[j])
    return best
def path(par, ps, off):
    parts = []; gap = 0; seen = set()
    while par != 5 and len(parts) < 60:
        if (par, ps) in seen: parts.append('<loop>'); break
        seen.add((par, ps)); g, d = nearest((par, ps), off)
        if d is None: parts.append(f'<rec {par}.{ps}?>'); break
        if g > MAXGAP: parts.append(f'<rec {par}.{ps}: nearest copy {g >> 20} MiB away, "{d[1]}">'); break
        gap = max(gap, g); parts.append(d[1]); off, par, ps = d[0], d[2], d[3]
    return '\\' + '\\'.join(reversed(parts)) if parts else '', gap
n = 0
with open(out, 'w') as fo:
    for f in ins:
        with open(f) as fh:
            h = next(fh)
            if n == 0: fo.write(h.rstrip('\n') + '\tpath\tpath_gap_bytes\n')
            for l in fh:
                p = l.rstrip('\n').split('\t')
                pth, gap = path(int(p[5]), int(p[6]) if p[6].isdigit() else -1, int(p[0]))
                fo.write(l.rstrip('\n') + '\t' + (pth + '\\' + p[7]).replace('\\\\', '\\') + f'\t{gap}\n'); n += 1
print(f'DONE mftpaths v3 records={n} dir_keys={len(dirs)} dir_copies={sum(len(v) for v in dirs.values())}')
