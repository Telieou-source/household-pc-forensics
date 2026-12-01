#!/usr/bin/env python3
"""tcpipfrag: fragment-tolerant search of hbin blocks for Tcpip interface keys (nk with a DhcpNameServer value).
Cell references are resolved as disk = block_off - hbin_selfoff + cell_off + 0x1000 - 0x1000 (i.e. relative to the
hive's first hbin, assuming the referenced bin sits at the same distance as in the hive) and accepted only if the
target cell has the right signature ('vk', value-list sizes sane). Read-only.
usage: tcpipfrag.py <device> <out.tsv> <t_from YYYY-MM-DD> <t_to YYYY-MM-DD> <hbin.tsv>... [--range start end]"""
import os, sys, struct, datetime, time
E = datetime.datetime(1601, 1, 1)
args = sys.argv[1:]; rng = None
if '--range' in args:
    i = args.index('--range'); rng = (int(args[i+1]), int(args[i+2])); args = args[:i] + args[i+3:]
dev, out, tf, tt = args[:4]; files = args[4:]
fd = os.open(dev, os.O_RDONLY)
def ft(v):
    try: return E + datetime.timedelta(microseconds=v // 10)
    except Exception: return None
TF = datetime.datetime.fromisoformat(tf); TT = datetime.datetime.fromisoformat(tt)
WANT = ('DhcpServer', 'DhcpIPAddress', 'LeaseObtainedTime', 'DhcpNameServer', 'NameServer', 'DhcpDomain', 'DhcpDefaultGateway')
def cell(base, off, n=4096):
    b = os.pread(fd, n, base + 0x1000 + off)
    if len(b) < 8: return None
    s = struct.unpack_from('<i', b, 0)[0]
    if s >= 0 or -s > 1 << 20: return None
    if -s > n: b = os.pread(fd, -s, base + 0x1000 + off)
    return b[4:-s]
def vdata(base, b):
    nl, dl, do, ty = struct.unpack_from('<HIII', b, 2)
    name = b[0x14:0x14 + nl].decode('latin1')
    if dl & 0x80000000: raw = struct.pack('<I', do)[:dl & 0x7fffffff]
    else:
        c = cell(base, do, max(4096, dl + 8)); raw = c[:dl] if c and dl <= 1 << 16 else None
    if raw is None: return name, '<unresolved>'
    if ty in (1, 2, 7): return name, raw.decode('utf-16le', 'replace').replace('\x00', ' ').strip()
    if ty == 4 and len(raw) >= 4:
        v = struct.unpack_from('<I', raw)[0]
        return name, datetime.datetime.utcfromtimestamp(v).strftime('%Y-%m-%d %H:%M:%S') if name == 'LeaseObtainedTime' else str(v)
    return name, raw.hex()
o = open(out, 'w'); o.write('nk_disk_off\tnk_lastwrite\tkey\tfield\tvalue\n'); nb = nk = hits = 0; t0 = time.time()
for f in files:
    for l in open(f):
        p = l.split('\t')
        if p[0] == 'offset' or not p[0].isdigit(): continue
        d, ho, sz = int(p[0]), int(p[1]), int(p[2])
        if rng and not (rng[0] <= d < rng[1]): continue
        if not (4096 <= sz <= 1 << 24): continue
        b = os.pread(fd, sz, d); nb += 1; base = d - ho - 0x1000
        q = 32
        while q + 8 <= len(b):
            s = struct.unpack_from('<i', b, q)[0]
            if s == 0 or abs(s) < 8 or q + abs(s) > len(b): break
            if s < 0 and b[q+4:q+6] == b'nk':
                c = b[q+4:q-s]
                if len(c) >= 0x50:
                    t = ft(struct.unpack_from('<Q', c, 4)[0]); nv, vl = struct.unpack_from('<II', c, 0x24)
                    if t and TF <= t <= TT and 3 <= nv <= 80:
                        nk += 1; lst = cell(base, vl, 8 + 4 * nv)
                        if lst and len(lst) >= 4 * nv:
                            vals = {}
                            for k in range(nv):
                                vo = struct.unpack_from('<I', lst, 4 * k)[0]; vc = cell(base, vo)
                                if not vc or vc[:2] != b'vk': continue
                                try: n, v = vdata(base, vc)
                                except Exception: continue
                                vals[n] = v
                            if 'DhcpNameServer' in vals or ('NameServer' in vals and 'DhcpServer' in vals):
                                nl = struct.unpack_from('<H', c, 0x48)[0]; kn = c[0x4C:0x4C+nl].decode('latin1')
                                hits += 1
                                for w in WANT:
                                    if w in vals: o.write(f'{d+q}\t{t:%Y-%m-%d %H:%M:%S}\t{kn}\t{w}\t{vals[w]}\n')
            q += abs(s)
o.close(); print(f'DONE tcpipfrag {time.strftime("%Y-%m-%d %H:%M:%S %Z")} blocks={nb} nk_in_window={nk} interface_keys={hits} seconds={time.time()-t0:.0f}', flush=True)
