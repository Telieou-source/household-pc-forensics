#!/usr/bin/env python3
"""hiverebuild: reference-driven reassembly of a fragmented registry hive.
usage: python3 -I hiverebuild.py <device> <regf_header_offset> <out_prefix> <hbin_list.tsv> [more hbin lists...]
  hbin lists: hbinscan *_hbin.tsv (disk_offset, hbin_offset, size, ...). Read-only on <device>.
Method (every acceptance is justified and logged; nothing is guessed):
  * bin 0.. that sit contiguously after the header with correct self-offsets are accepted ('in-place').
  * from the root key, every reference (subkey list, nk, value list, vk, value data, sk, class) is followed.
    A reference into an unfilled bin is checked against every candidate block whose own hbin offset/size
    covers it. Checks per reference: allocated cell; expected signature (nk/lf/lh/li/ri/vk/sk);
    nk parent pointer == referring key; list count == parent's subkey count; nk last-write <= hive last-write;
    cell size large enough for the expected data.
  * a candidate is accepted only if it passes ALL references pending for that bin, and it is the only
    passing candidate (byte-identical duplicates count as one). Otherwise the bin stays pending.
  * tie-break only by physical contiguity: if exactly one passing candidate sits at (accepted neighbour's
    disk offset +/- size) it is accepted with basis 'ref+contiguity'.
  * bins nobody references are filled ONLY by contiguity with an accepted neighbour ('contiguity-only'),
    labelled as such; otherwise left EMPTY (an empty hbin placeholder is written so parsers can walk).
Outputs: <prefix>.hve (rebuilt), <prefix>_slots.tsv (per-bin basis / candidates / disk offset),
         <prefix>_refs.tsv (unresolved references), DONE line with counts.
"""
import os, sys, struct, bisect, collections, datetime

dev, hdr_off, prefix = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lists = sys.argv[4:]
fd = os.open(dev, os.O_RDONLY)
H = os.pread(fd, 4096, hdr_off)
assert H[:4] == b'regf', 'no regf at header offset'
ROOT, BINS = struct.unpack_from('<II', H, 0x24)
HIVE_LW = struct.unpack_from('<Q', H, 12)[0]
E = datetime.datetime(1601, 1, 1)
ft = lambda v: E + datetime.timedelta(microseconds=v // 10)

# ---- candidates: hbin_offset -> [(disk_offset, size)]
cand = collections.defaultdict(set)
for L in lists:
    with open(L) as f:
        next(f)
        for line in f:
            p = line.split('\t')
            d, ho, sz = int(p[0]), int(p[1]), int(p[2])
            if sz >= 4096 and sz % 4096 == 0 and ho % 4096 == 0 and ho + sz <= BINS:
                cand[ho].add((d, sz))
cand = {k: sorted(v) for k, v in cand.items()}
cand_keys = sorted(cand)

acc = {}            # bin_offset -> (disk_offset, size, bytes, basis)
cache = {}
def rd(d, sz):
    k = (d, sz)
    if k not in cache:
        if len(cache) > 20000: cache.clear()
        cache[k] = os.pread(fd, sz, d)
    return cache[k]

def valid_bin(b, ho, sz):
    return len(b) == sz and b[:4] == b'hbin' and struct.unpack_from('<II', b, 4) == (ho, sz)

# ---- in-place run after the header
p = 0
while p < BINS:
    b = os.pread(fd, 8, hdr_off + 4096 + p)
    if b[:4] != b'hbin' or struct.unpack_from('<I', b, 4)[0] != p: break
    sz = struct.unpack_from('<I', os.pread(fd, 12, hdr_off + 4096 + p), 8)[0]
    if sz < 4096 or sz % 4096 or p + sz > BINS: break
    blk = os.pread(fd, sz, hdr_off + 4096 + p)
    if not valid_bin(blk, p, sz): break
    acc[p] = (hdr_off + 4096 + p, sz, blk, 'in-place'); p += sz

acc_starts = []
def rebuild_index():
    global acc_starts
    acc_starts = sorted(acc)
def find_acc(off):
    i = bisect.bisect_right(acc_starts, off) - 1
    if i >= 0:
        ho = acc_starts[i]; d, sz, b, basis = acc[ho]
        if ho <= off < ho + sz: return ho, b
    return None

def cands_for(off):
    out = []
    i = bisect.bisect_right(cand_keys, off) - 1
    while i >= 0 and off - cand_keys[i] < (1 << 20):
        ho = cand_keys[i]
        for d, sz in cand[ho]:
            if ho <= off < ho + sz: out.append((ho, d, sz))
        i -= 1
    return out

def cell_at(b, ho, off):
    r = off - ho
    if r < 32 or r + 4 > len(b): return None
    s = struct.unpack_from('<i', b, r)[0]
    if s >= 0 or -s < 8 or r + (-s) > len(b): return None
    return b[r + 4: r + (-s)]

# reference kinds: ('nk', parent_off) ('list', count) ('vlist', n) ('vk',) ('data', length) ('sk',) ('class', len)
def check(body, kind, arg):
    if body is None: return False
    if kind == 'nk':
        if body[:2] != b'nk' or len(body) < 0x4C: return False
        if arg is not None and struct.unpack_from('<I', body, 0x10)[0] != arg: return False
        ts = struct.unpack_from('<Q', body, 4)[0]
        return 0 < ts <= HIVE_LW
    if kind == 'list':
        if body[:2] not in (b'lf', b'lh', b'li', b'ri'): return False
        n = struct.unpack_from('<H', body, 2)[0]
        return n == arg if body[:2] != b'ri' and arg is not None else n > 0
    if kind == 'sublist':
        return body[:2] in (b'lf', b'lh', b'li')
    if kind == 'vlist': return len(body) >= 4 * arg
    if kind == 'vk': return body[:2] == b'vk' and len(body) >= 0x14 + struct.unpack_from('<H', body, 2)[0]
    if kind == 'data': return len(body) >= arg
    if kind == 'sk': return body[:2] == b'sk'
    if kind == 'class': return len(body) >= arg
    return False

pending = collections.defaultdict(list)   # hive offset -> [(kind, arg, from)]
page = collections.defaultdict(set)       # off//4096 -> pending offsets
def pend_in(ho, sz):
    return [o for pg in range(ho // 4096, (ho + sz) // 4096) for o in page.get(pg, ()) if o in pending]
def pend_pop(o):
    page[o // 4096].discard(o); return pending.pop(o)
done = set(); unresolved = []
queue = collections.deque([(ROOT, 'nk', None, 'root')])

def follow(off, kind, arg, frm, body):
    """enqueue the references a verified cell makes"""
    if kind == 'nk':
        nsub, = struct.unpack_from('<I', body, 0x14); sl, = struct.unpack_from('<I', body, 0x1C)
        nval, = struct.unpack_from('<I', body, 0x24); vl, = struct.unpack_from('<I', body, 0x28)
        sk, = struct.unpack_from('<I', body, 0x2C); cl, = struct.unpack_from('<I', body, 0x30)
        cll, = struct.unpack_from('<H', body, 0x4A)
        if nsub and sl != 0xFFFFFFFF: queue.append((sl, 'list', (nsub, off), off))
        if nval and vl != 0xFFFFFFFF: queue.append((vl, 'vlist', nval, off))
        if sk != 0xFFFFFFFF: queue.append((sk, 'sk', None, off))
        if cll and cl != 0xFFFFFFFF: queue.append((cl, 'class', cll, off))
    elif kind == 'list':
        nsub, parent = arg; sig = body[:2]; n = struct.unpack_from('<H', body, 2)[0]
        if sig in (b'lf', b'lh'):
            for i in range(n): queue.append((struct.unpack_from('<I', body, 4 + 8 * i)[0], 'nk', parent, off))
        elif sig == b'li':
            for i in range(n): queue.append((struct.unpack_from('<I', body, 4 + 4 * i)[0], 'nk', parent, off))
        else:
            for i in range(n): queue.append((struct.unpack_from('<I', body, 4 + 4 * i)[0], 'sublist', parent, off))
    elif kind == 'sublist':
        sig = body[:2]; n = struct.unpack_from('<H', body, 2)[0]; st = 8 if sig in (b'lf', b'lh') else 4
        for i in range(n): queue.append((struct.unpack_from('<I', body, 4 + st * i)[0], 'nk', arg, off))
    elif kind == 'vlist':
        for i in range(arg):
            v = struct.unpack_from('<I', body, 4 * i)[0]
            if v not in (0, 0xFFFFFFFF): queue.append((v, 'vk', None, off))
    elif kind == 'vk':
        ln, = struct.unpack_from('<I', body, 4); do, = struct.unpack_from('<I', body, 8)
        if not ln & 0x80000000 and ln and do != 0xFFFFFFFF:
            queue.append((do, 'data', min(ln, 16344) if ln <= 16344 else 8, off))

def chk(body, kind, arg):
    if kind == 'list': return check(body, 'list', arg[0])
    if kind == 'sublist': return check(body, 'sublist', None)
    return check(body, kind, arg)

def drain():
    prog = False
    while queue:
        off, kind, arg, frm = queue.popleft()
        if off >= BINS: unresolved.append((off, kind, frm, 'beyond hive size')); continue
        key = (off, kind)
        if key in done: continue
        a = find_acc(off)
        if a:
            body = cell_at(a[1], a[0], off)
            done.add(key)
            if chk(body, kind, arg): follow(off, kind, arg, frm, body); prog = True
            else: unresolved.append((off, kind, frm, 'fails check in accepted bin'))
        else:
            pending[off].append((kind, arg, frm)); page[off // 4096].add(off)
    return prog

def try_fill():
    """try to fill bins for pending references; returns number of bins accepted"""
    nacc = 0
    offs = sorted(o for o in pending if not find_acc(o))
    tried = set()
    for off in offs:
        if find_acc(off): continue
        cs = cands_for(off)
        if not cs: continue
        # all pending refs that any candidate bin (by ho,sz) would cover
        passing = {}
        for ho, d, sz in cs:
            if (ho, d, sz) in tried: continue
            b = rd(d, sz)
            if not valid_bin(b, ho, sz): continue
            if any(find_acc(x) for x in range(ho, ho + sz, 4096)): continue
            refs = [(o, r) for o in pend_in(ho, sz) for r in pending[o]]
            ok = all(chk(cell_at(b, ho, o), r[0], r[1]) for o, r in refs)
            strong = any(r[0] in ('nk', 'list', 'sublist', 'vk', 'sk') for o, r in refs)
            if ok and not strong:
                # value lists become strong evidence when their entries resolve to vk cells
                # (inside this candidate or in accepted bins); every resolvable entry must be a vk
                for o, r in refs:
                    if r[0] != 'vlist': continue
                    body = cell_at(b, ho, o); good = bad = 0
                    for i in range(r[1]):
                        v = struct.unpack_from('<I', body, 4 * i)[0]
                        if ho <= v < ho + sz:
                            c = cell_at(b, ho, v)
                            if c is None or c[:2] != b'vk': bad += 1
                            continue                      # internal consistency is not independent evidence
                        a = find_acc(v)
                        if not a: continue
                        c = cell_at(a[1], a[0], v)
                        if c is not None and c[:2] == b'vk': good += 1
                        else: bad += 1
                    if bad: ok = False; break
                    if good: strong = True
            if ok and strong: passing.setdefault(b, []).append((ho, d, sz))
        if not passing: continue
        if len(passing) == 1:
            b, lst = next(iter(passing.items())); ho, d, sz = lst[0]
            basis = 'ref' if len(lst) == 1 else f'ref (x{len(lst)} identical)'
        else:
            # contiguity tie-break
            near = []
            for b, lst in passing.items():
                for ho, d, sz in lst:
                    l = find_acc(ho - 1); r = find_acc(ho + sz)
                    if (l and acc[l[0]][0] + acc[l[0]][1] == d) or (r and acc[r[0]][0] == d + sz):
                        near.append((b, ho, d, sz))
            if len({n[0] for n in near}) != 1: continue
            b, ho, d, sz = near[0]; basis = f'ref+contiguity ({len(passing)} distinct passing)'
        acc[ho] = (d, sz, b, basis); rebuild_index(); nacc += 1
        for o in pend_in(ho, sz):
            for kind, arg, frm in pend_pop(o): queue.append((o, kind, arg, frm))
        drain()
    return nacc

rebuild_index(); drain()
while True:
    n = try_fill()
    if not n: break

# contiguity-only fill for unreferenced bins
def contig_fill():
    n = 0; changed = True
    while changed:
        changed = False
        for ho in sorted(acc):
            d, sz, b, basis = acc[ho]
            nxt = ho + sz
            if nxt >= BINS or find_acc(nxt): continue
            hb = os.pread(fd, 12, d + sz)
            if hb[:4] == b'hbin' and struct.unpack_from('<I', hb, 4)[0] == nxt:
                s2 = struct.unpack_from('<I', hb, 8)[0]
                if s2 >= 4096 and s2 % 4096 == 0 and nxt + s2 <= BINS:
                    blk = os.pread(fd, s2, d + sz)
                    if valid_bin(blk, nxt, s2) and not any(find_acc(x) for x in range(nxt, nxt + s2, 4096)):
                        acc[nxt] = (d + sz, s2, blk, 'contiguity-only'); rebuild_index(); n += 1; changed = True
    return n
nc = contig_fill()
# contiguity may have filled bins holding pending refs -> verify them now (refs must pass, else revert)
reverted = 0
for ho in [h for h in acc if acc[h][3] == 'contiguity-only']:
    d, sz, b, basis = acc[ho]
    refs = [(o, r) for o in pend_in(ho, sz) for r in pending[o]]
    if refs and not all(chk(cell_at(b, ho, o), r[0], r[1]) for o, r in refs):
        del acc[ho]; reverted += 1
    elif refs:
        acc[ho] = (d, sz, b, 'contiguity, refs verified')
        for o in pend_in(ho, sz):
            for kind, arg, frm in pend_pop(o): queue.append((o, kind, arg, frm))
rebuild_index(); drain()
while try_fill(): pass

# ---- final verification: re-walk the whole tree over the accepted bins; a bin holding any failed
# reference is rejected (EMPTY); 'ref' bins no longer reached from the root are dropped as unsupported.
rejected = {}
def walk():
    seen = set(); touched = set(); fails = collections.Counter()
    q = collections.deque([(ROOT, 'nk', None)])
    while q:
        off, kind, arg = q.popleft()
        if (off, kind) in seen or off >= BINS: continue
        seen.add((off, kind)); a = find_acc(off)
        if not a: continue
        body = cell_at(a[1], a[0], off)
        if not chk(body, kind, arg): fails[a[0]] += 1; continue
        touched.add(a[0])
        before = len(queue); follow(off, kind, arg, None, body)
        while len(queue) > before:
            o2, k2, a2, _ = queue.pop(); q.append((o2, k2, a2))
    return touched, fails
while True:
    touched, fails = walk()
    bad = [h for h in fails if acc[h][3] != 'in-place']
    if not bad: break
    for h in bad: rejected[h] = (acc[h][0], acc[h][3], fails[h]); del acc[h]
    rebuild_index()
unsupported = 0
for h in [h for h in acc if h not in touched and acc[h][3].startswith('ref')]:
    rejected[h] = (acc[h][0], acc[h][3] + ' [unsupported after verification]', 0); del acc[h]; unsupported += 1
rebuild_index(); queue.clear()
touched, fails = walk()

# ---- outputs
filled = sum(acc[h][1] for h in acc)
with open(prefix + '_slots.tsv', 'w') as f:
    f.write('hbin_offset\tsize\tbasis\tdisk_offset\tn_candidates\n')
    p = 0
    while p < BINS:
        if p in acc:
            d, sz, b, basis = acc[p]; f.write(f'{p}\t{sz}\t{basis}\t{d}\t{len(cand.get(p, []))}\n'); p += sz
        else:
            why = f'EMPTY (rejected: {rejected[p][1]}, {rejected[p][2]} failed refs, disk {rejected[p][0]})' if p in rejected else 'EMPTY'
            f.write(f'{p}\t4096\t{why}\t-\t{len(cand.get(p, []))}\n'); p += 4096
with open(prefix + '_refs.tsv', 'w') as f:
    f.write('hive_offset\tkind\tfrom\treason\n')
    for off, refs in sorted(pending.items()):
        for kind, arg, frm in refs: f.write(f'{off}\t{kind}\t{frm}\tbin not filled\n')
    for off, kind, frm, why in unresolved: f.write(f'{off}\t{kind}\t{frm}\t{why}\n')
with open(prefix + '.hve', 'wb') as f:
    f.write(H); p = 0
    while p < BINS:
        if p in acc: f.write(acc[p][2]); p += acc[p][1]
        else:
            ph = bytearray(4096); ph[:4] = b'hbin'; struct.pack_into('<II', ph, 4, p, 4096)
            struct.pack_into('<i', ph, 32, 4096 - 32); f.write(ph); p += 4096
basis = collections.Counter(acc[h][3].split(' (')[0] for h in acc)
print(f'hive_bins={BINS} root={ROOT:#x} lastwrite={ft(HIVE_LW)} candidates={sum(len(v) for v in cand.values())}')
print('accepted bins by basis: ' + '; '.join(f'{k}={v}' for k, v in basis.items()) + f' | reverted={reverted} rejected={len(rejected)} (unsupported={unsupported}) final_walk_fails={sum(fails.values())}')
print(f'DONE hiverebuild filled_bytes={filled}/{BINS} ({100*filled/BINS:.1f}%) refs_verified={len(done)} '
      f'refs_pending={sum(len(v) for v in pending.values())} refs_failed={len(unresolved)}')
