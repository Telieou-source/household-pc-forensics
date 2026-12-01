#!/usr/bin/env python3
"""kwscan2: single-pass keyword + file-header-signature scan of a read-only block device or image.
Keywords: built-in public-IOC/generic list below, or one keyword per line from the file named by the
KEYWORDS_FILE environment variable (replaces the built-in list).

usage: python3 -I kwscan2.py <device> <out_prefix> [start_byte] [end_byte]
Outputs (every hit written, no cap):
  <prefix>_hits.tsv  keyword hits: offset, keyword, encoding, context (ASCII + UTF-16LE, case-insensitive)
  <prefix>_regf.tsv  'regf' base blocks at 512-aligned offsets, with seq numbers, FILETIME and embedded name
  <prefix>_sigs.tsv  header signatures at 512-aligned offsets (ElfFile, ElfChnk, SCCA, SQLite, UrlCache),
                     with decoded header fields. Unaligned occurrences are COUNTED (DONE line), not listed:
                     a file header on NTFS non-resident data always starts on a sector boundary.
Ranges: hits must START in [start_byte, end_byte); each read overlaps 4 KiB past the block.
Read-only: opens the device O_RDONLY; never writes to it. Progress every 300 s; DONE line with totals.
"""
import os, sys, time, struct

KEYWORDS = [
    # generic OS strings
    'Windows Vista', 'Windows 7 ', 'Windows(R) 7', 'Windows Server 2008',
    # Vobfus/VBNA worm (public indicators)
    'buebud', 'woaurud', 'laqeg', 'pjsieq', 'ShellExec_RunDLL', 'VBNA',
    # Fraudpack / DNSChanger-type component (public indicators)
    '93.174.90.26', 'base10.php', 'keynots.com', 'z00clicker', 'Copyright asdas', 'genuinehollywood',
    # DNSChanger rogue DNS (FBI-published ranges; prefixes, filter by full regex later)
    '85.255.115.68', '85.255.112.171', '85.255.11', '85.255.12',
    '67.210.', '93.188.16', '77.67.83.', '213.109.', '64.28.1',
]
if os.environ.get('KEYWORDS_FILE'):
    KEYWORDS = [l.rstrip('\n') for l in open(os.environ['KEYWORDS_FILE'], encoding='utf-8') if l.strip()]

pats = []
for k in KEYWORDS:
    pats.append((k, 'ascii', k.lower().encode()))
    pats.append((k, 'utf16le', k.lower().encode('utf-16le')))

SIGS = [  # (name, bytes, offset of the signature inside the file header)
    ('ElfFile', b'ElfFile\x00', 0),
    ('ElfChnk', b'ElfChnk\x00', 0),
    ('SCCA', b'SCCA', 4),
    ('SQLite', b'SQLite format 3\x00', 0),
    ('UrlCache', b'Client UrlCache MMF Ver ', 0),
]

def finds(hay, needle):
    i = hay.find(needle)
    while i != -1:
        yield i
        i = hay.find(needle, i + 1)

def printable(b):
    return ''.join(chr(c) if 32 <= c < 127 else '.' for c in b)

def u16name(b):
    s = b.decode('utf-16le', 'replace').split('\x00')[0]
    return ''.join(c if c.isprintable() else '.' for c in s)

def decode_sig(name, h):
    try:
        if name == 'ElfFile':
            first, last, nxt, hsz, minor, major = struct.unpack_from('<QQQIHH', h, 8)
            return f'first_chunk={first} last_chunk={last} next_record={nxt} ver={major}.{minor}'
        if name == 'ElfChnk':
            fe, le, fi, li = struct.unpack_from('<QQQQ', h, 8)
            return f'first_rec={fe} last_rec={le} first_id={fi} last_id={li}'
        if name == 'SCCA':
            ver, = struct.unpack_from('<I', h, 0)
            fsz, = struct.unpack_from('<I', h, 12)
            return f'version={ver} file_size={fsz} exe={u16name(h[16:76])}'
        if name == 'SQLite':
            ps, = struct.unpack_from('>H', h, 16)
            npages, = struct.unpack_from('>I', h, 28)
            return f'page_size={65536 if ps == 1 else ps} pages_hdr={npages}'
        if name == 'UrlCache':
            return f'ver={printable(h[24:28])}'
    except struct.error:
        pass
    return 'short'

dev, prefix = sys.argv[1], sys.argv[2]
fd = os.open(dev, os.O_RDONLY)
size = os.lseek(fd, 0, os.SEEK_END)
start = int(sys.argv[3]) if len(sys.argv) > 3 else 0
end = int(sys.argv[4]) if len(sys.argv) > 4 else size
BLK, OV = 64 << 20, 4096
ZERO = bytes(BLK)
hits = open(prefix + '_hits.tsv', 'w'); regf = open(prefix + '_regf.tsv', 'w'); sigf = open(prefix + '_sigs.tsv', 'w')
hits.write('offset\tkeyword\tencoding\tcontext\n')
regf.write('offset\tseq1\tseq2\tlast_written_filetime\thive_name\n')
sigf.write('offset\tsignature\tmod4096\tfields\n')
counts = {}; nregf = 0; zero_blocks = 0; sig_al = {n: 0 for n, _, _ in SIGS}; sig_un = {n: 0 for n, _, _ in SIGS}
t0 = last = time.time(); pos = start
print(f'START {time.strftime("%Y-%m-%d %H:%M:%S %Z")} dev={dev} range={start}-{end} size={size} '
      f'keywords={len(KEYWORDS)} sigs={len(SIGS)}', flush=True)
while pos < end:
    n = min(BLK + OV, size - pos)
    data = os.pread(fd, n, pos)
    if len(data) != n:
        raise IOError(f'short read at {pos}: {len(data)}/{n}')
    main = min(BLK, end - pos)
    if data[:main] == ZERO[:main] and data[main:].count(0) == len(data) - main:
        zero_blocks += 1
    else:
        low = data.lower()
        for k, enc, p in pats:
            for st in finds(low, p):
                if st >= main:
                    break
                ctx = data[max(0, st - 48): st + len(p) + 80]
                if enc == 'utf16le':
                    ctx = ctx.replace(b'\x00', b'')
                hits.write(f'{pos + st}\t{k}\t{enc}\t{printable(ctx)}\n')
                counts[(k, enc)] = counts.get((k, enc), 0) + 1
        for s in finds(data, b'regf'):
            if s >= main:
                break
            if (pos + s) % 512:
                continue
            h = data[s:s + 512]
            if len(h) < 512:
                h = os.pread(fd, 512, pos + s)
            s1, s2, ft = struct.unpack_from('<IIQ', h, 4)
            regf.write(f'{pos + s}\t{s1}\t{s2}\t{ft}\t{u16name(h[48:112])}\n'); nregf += 1
        for name, sig, rel in SIGS:
            for s in finds(data, sig):
                hs = s - rel                       # start of the file header
                if s >= main:
                    break
                if hs < 0 or (pos + hs) % 512:
                    sig_un[name] += 1
                    continue
                h = data[hs:hs + 512]
                if len(h) < 512:
                    h = os.pread(fd, 512, pos + hs)
                sigf.write(f'{pos + hs}\t{name}\t{(pos + hs) % 4096}\t{decode_sig(name, h)}\n')
                sig_al[name] += 1
    pos += BLK
    if time.time() - last >= 300:
        last = time.time(); el = last - t0
        print(f'{time.strftime("%H:%M:%S")} at {pos/2**30:.0f} GiB of {end/2**30:.0f} '
              f'({(pos-start)/el/2**20:.0f} MiB/s) hits={sum(counts.values())} regf={nregf} '
              f'sigs={sum(sig_al.values())}', flush=True)
        hits.flush(); regf.flush(); sigf.flush()
os.close(fd); hits.close(); regf.close(); sigf.close()
el = time.time() - t0
print('COUNTS ' + '; '.join(f'{k}/{e}={v}' for (k, e), v in sorted(counts.items())), flush=True)
print('SIGS aligned ' + '; '.join(f'{k}={v}' for k, v in sig_al.items()) +
      ' | unaligned (counted only) ' + '; '.join(f'{k}={v}' for k, v in sig_un.items()), flush=True)
print(f'DONE kwscan2 {time.strftime("%Y-%m-%d %H:%M:%S %Z")} bytes={end-start} seconds={el:.0f} '
      f'hits={sum(counts.values())} regf={nregf} sigs={sum(sig_al.values())} zero_blocks={zero_blocks}', flush=True)
