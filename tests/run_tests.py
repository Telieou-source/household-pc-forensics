#!/usr/bin/env python3
"""Synthetic tests for the scanning tools. All test data is generated here from zeros plus planted
structures and neutral strings; nothing is derived from real evidence. Files are written to a temp
directory that is removed afterwards.

usage: python3 -I tests/run_tests.py        (from the repository root)
"""
import os, struct, subprocess, sys, tempfile, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = lambda *p: os.path.join(ROOT, 'tools', *p)
MiB = 1 << 20
failures = []


def check(name, cond, detail=''):
    print(('PASS ' if cond else 'FAIL ') + name + ('' if cond else f'  -- {detail}'))
    if not cond:
        failures.append(name)


def run(args, env=None):
    e = dict(os.environ, **(env or {}))
    r = subprocess.run([sys.executable, '-I'] + args, capture_output=True, text=True, env=e)
    if r.returncode != 0:
        print(r.stdout, r.stderr)
    return r


def rows(path):
    with open(path) as f:
        return [l.rstrip('\n').split('\t') for l in f.readlines()[1:]]


def put(buf, off, data):
    buf[off:off + len(data)] = data


def test_kwscan2(d):
    img = os.path.join(d, 'kw.bin'); kwf = os.path.join(d, 'kw.txt')
    b = bytearray(130 * MiB)
    put(b, 1000, b'xx samplekeyword xx')                                   # ASCII hit
    put(b, 64 * MiB - 5, 'ExampleHost'.encode('utf-16le'))                  # UTF-16LE hit straddling the 64 MiB block edge
    hdr = bytearray(512); hdr[0:4] = b'regf'; struct.pack_into('<IIQ', hdr, 4, 7, 7, 132000000000000000)
    n = 'SYSTEM'.encode('utf-16le'); hdr[48:48 + len(n)] = n
    put(b, 5 * MiB, bytes(hdr))                                             # aligned regf base block
    put(b, 100 * MiB + 3, b'regf')                                          # unaligned regf: must be ignored
    put(b, 10 * MiB, b'SQLite format 3\x00')                                # aligned SQLite header
    put(b, 96 * MiB - 6, b'samplekeyword')                                  # straddles the 96 MiB split used below
    put(b, 20 * MiB, b'ElfFile\x00')                                        # aligned EVTX file header
    put(b, 20 * MiB + 4096, b'ElfChnk\x00')                                 # aligned EVTX chunk header
    put(b, 20 * MiB + 8192 + 7, b'ElfChnk\x00')                             # unaligned chunk: counted, not listed
    open(img, 'wb').write(b)
    open(kwf, 'w').write('samplekeyword\nExampleHost\n')
    env = {'KEYWORDS_FILE': kwf}
    r = run([T('kwscan2', 'kwscan2.py'), img, os.path.join(d, 'full')], env)
    check('kwscan2 runs and prints DONE', r.returncode == 0 and 'DONE' in r.stdout, r.stdout[-300:])
    hits = rows(os.path.join(d, 'full_hits.tsv'))
    got = sorted((int(h[0]), h[1].lower(), h[2]) for h in hits)
    want = sorted([(1000 + 3, 'samplekeyword', 'ascii'), (64 * MiB - 5, 'examplehost', 'utf16le'),
                   (96 * MiB - 6, 'samplekeyword', 'ascii')])
    check('kwscan2 keyword hits (incl. block-edge straddle)', got == want, got)
    regf = rows(os.path.join(d, 'full_regf.tsv'))
    check('kwscan2 aligned regf listed, unaligned ignored', [int(x[0]) for x in regf] == [5 * MiB], regf)
    sigs = rows(os.path.join(d, 'full_sigs.tsv'))
    check('kwscan2 SQLite header at aligned offset', any(int(s[0]) == 10 * MiB and s[1] == 'SQLite' for s in sigs), sigs)
    evtx = sorted((int(s[0]), s[1]) for s in sigs if s[1].startswith('Elf'))
    check('kwscan2 EVTX file/chunk headers: aligned listed, unaligned not listed',
          evtx == [(20 * MiB, 'ElfFile'), (20 * MiB + 4096, 'ElfChnk')], evtx)
    # split run: [0, 96 MiB) + [96 MiB, end) must equal the full run exactly (no loss, no duplicates)
    run([T('kwscan2', 'kwscan2.py'), img, os.path.join(d, 'a'), '0', str(96 * MiB)], env)
    run([T('kwscan2', 'kwscan2.py'), img, os.path.join(d, 'b'), str(96 * MiB)], env)
    split = sorted(tuple(h) for p in ('a', 'b') for h in rows(os.path.join(d, p + '_hits.tsv')))
    check('kwscan2 split ranges == full run', split == sorted(tuple(h) for h in hits), (len(split), len(hits)))


def test_litscan(d):
    img = os.path.join(d, 'lt.bin')
    b = bytearray(70 * MiB)
    put(b, 100, b'xx SampleWord yy')
    put(b, 5000, 'SAMPLEWORD'.encode('utf-16le'))
    put(b, 64 * MiB - 3, b'sampleword')                                     # straddles the block edge
    open(img, 'wb').write(b)
    out = os.path.join(d, 'lt.tsv')
    r = run([T('litscan', 'litscan.py'), img, out, '0', str(70 * MiB), 'sampleword'])
    check('litscan runs and prints DONE', r.returncode == 0 and 'DONE' in r.stdout, r.stdout[-300:])
    got = sorted((int(x[0]), x[2]) for x in rows(out))
    check('litscan finds ASCII, UTF-16LE and straddling hits', got == [(103, 'ascii'), (5000, 'utf16le'), (64 * MiB - 3, 'ascii')], got)


def hbin_block(self_off, size=4096, cell_size=-120, sig=b'nk'):
    h = bytearray(size); h[0:4] = b'hbin'; struct.pack_into('<II', h, 4, self_off, size)
    struct.pack_into('<i', h, 32, cell_size); h[36:38] = sig
    return bytes(h)


def test_hbinscan(d):
    img = os.path.join(d, 'hb.bin'); lf = os.path.join(d, 'lits.txt')
    b = bytearray(2 * 64 * MiB)
    put(b, 8192, hbin_block(4096))                                          # 4096-aligned hbin: listed
    put(b, 8192 + 100, b'hbin')                                             # unaligned: ignored
    put(b, 20000, b'..SampleLiteral..')
    open(img, 'wb').write(b); open(lf, 'w').write('SampleLiteral\n')
    r = run([T('hbinscan', 'hbinscan.py'), img, os.path.join(d, 'hb')], {'LITERALS_FILE': lf})
    check('hbinscan runs and prints DONE', r.returncode == 0 and 'DONE' in r.stdout, r.stdout[-300:])
    hb = rows(os.path.join(d, 'hb_hbin.tsv'))
    check('hbinscan lists only the aligned hbin', [x[:5] for x in hb] == [['8192', '4096', '4096', '-120', 'nk']], hb)
    lit = rows(os.path.join(d, 'hb_lit.tsv'))
    check('hbinscan literal from LITERALS_FILE', [(int(x[0]), x[2]) for x in lit] == [(20002, 'ascii')], lit)


def test_hbinscan_aligned(d):
    img = os.path.join(d, 'hba.bin'); P = 63 * 512                          # partition start not 4 KiB-aligned on disk
    b = bytearray(8 * MiB)
    put(b, P + 3 * 4096, hbin_block(0))                                     # aligned to the partition: listed
    put(b, 2 * 4096, hbin_block(4096))                                      # aligned to the disk only: not listed
    open(img, 'wb').write(b)
    out = os.path.join(d, 'hba.tsv')
    r = run([T('hbinscan', 'hbinscan_aligned.py'), img, out, str(P)])
    check('hbinscan_aligned runs and prints DONE', r.returncode == 0 and 'DONE' in r.stdout, r.stdout[-300:])
    got = [int(x[0]) for x in rows(out)]
    check('hbinscan_aligned uses partition-relative alignment', got == [P + 3 * 4096], got)


if __name__ == '__main__':
    d = tempfile.mkdtemp(prefix='casetools_test_')
    try:
        for t in (test_kwscan2, test_litscan, test_hbinscan, test_hbinscan_aligned):
            t(d)
    finally:
        shutil.rmtree(d)
    print(f'{"ALL PASSED" if not failures else str(len(failures)) + " FAILED"}')
    sys.exit(1 if failures else 0)
