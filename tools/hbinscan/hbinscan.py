#!/usr/bin/env python3
"""hbinscan: whole-device pass for hive reassembly + literals (built-in list, or LITERALS_FILE env var) + VM-image headers.
usage: python3 -I hbinscan.py <device> <out_prefix> [start_byte] [end_byte]
Outputs (every hit written, no cap):
  <prefix>_hbin.tsv  every 4096-aligned 'hbin' block: disk_offset, hbin_offset_field, size_field, first_cell_size, first_cell_sig
  <prefix>_lit.tsv   literal hits (case-insensitive, ASCII + UTF-16LE): offset, literal, encoding, context
  <prefix>_vm.tsv    VM-image signatures at 512-aligned offsets: offset, kind, fields
Ranges: hits must START in [start, end); each read overlaps 4 KiB past the block. Read-only (O_RDONLY).
"""
import os, sys, time, struct
LITS = ['hzzx.net.cn/ktyjz', 'kk5567.vicp', 'OfficeScan Client', 'fix163.com/bbs', 'matong.htm',
        'WebEnhancements', 'Click Coupon', 'BrowserCoupons', 'Viasheep', 'Search Dock',
        'migwiz', 'MigLog', 'loadstate', 'scanstate', 'STOPzilla', 'iS3\\Anti-Spyware',
        'Virtual Box\\', '.vdi', 'w7x86']
if os.environ.get('LITERALS_FILE'):
    LITS = [l.rstrip('\n') for l in open(os.environ['LITERALS_FILE'], encoding='utf-8') if l.strip()]
pats = []
for k in LITS:
    pats.append((k, 'ascii', k.lower().encode())); pats.append((k, 'utf16le', k.lower().encode('utf-16le')))
VM = [('VDI', b'<<< Oracle VM VirtualBox Disk Image >>>', 0), ('VMDK_sparse', b'KDMV', 0), ('VMDK_desc', b'# Disk DescriptorFile', 0),
      ('VHD_footer', b'conectix', 0), ('VHDX', b'vhdxfile', 0), ('VBOX_xml', b'<VirtualBox xmlns=', None)]
def finds(h, n):
    i = h.find(n)
    while i != -1:
        yield i; i = h.find(n, i + 1)
def pr(b): return ''.join(chr(c) if 32 <= c < 127 else '.' for c in b)
dev, prefix = sys.argv[1], sys.argv[2]
fd = os.open(dev, os.O_RDONLY); size = os.lseek(fd, 0, os.SEEK_END)
start = int(sys.argv[3]) if len(sys.argv) > 3 else 0; end = int(sys.argv[4]) if len(sys.argv) > 4 else size
BLK, OV = 64 << 20, 4096; ZERO = bytes(BLK)
fh = open(prefix + '_hbin.tsv', 'w'); fl = open(prefix + '_lit.tsv', 'w'); fv = open(prefix + '_vm.tsv', 'w')
fh.write('disk_offset\thbin_offset\tsize\tcell0_size\tcell0_sig\n'); fl.write('offset\tliteral\tencoding\tcontext\n'); fv.write('offset\tkind\tfields\n')
nh = nl = nv = zb = 0; t0 = last = time.time(); pos = start
print(f'START {time.strftime("%Y-%m-%d %H:%M:%S %Z")} dev={dev} range={start}-{end}', flush=True)
while pos < end:
    n = min(BLK + OV, size - pos); data = os.pread(fd, n, pos)
    if len(data) != n: raise IOError(f'short read at {pos}')
    main = min(BLK, end - pos)
    if data[:main] == ZERO[:main]: zb += 1
    else:
        for s in finds(data, b'hbin'):
            if s >= main: break
            if (pos + s) % 4096: continue
            ho, hs = struct.unpack_from('<II', data, s + 4)
            if len(data) >= s + 40:
                cs = struct.unpack_from('<i', data, s + 32)[0]; sig = pr(data[s + 36:s + 38])
            else: cs, sig = 0, ''
            fh.write(f'{pos + s}\t{ho}\t{hs}\t{cs}\t{sig}\n'); nh += 1
        low = data.lower()
        for k, enc, p in pats:
            for st in finds(low, p):
                if st >= main: break
                ctx = data[max(0, st - 64): st + len(p) + 96]
                if enc == 'utf16le': ctx = ctx.replace(b'\x00', b'')
                fl.write(f'{pos + st}\t{k}\t{enc}\t{pr(ctx)}\n'); nl += 1
        for kind, sig, _ in VM:
            for s in finds(data, sig):
                if s >= main: break
                if kind != 'VBOX_xml' and (pos + s) % 512: continue
                h = data[s:s + 512]
                f = ''
                if kind == 'VDI' and len(h) >= 0x190:
                    f = f'ver={struct.unpack_from("<I", h, 0x44)[0]:#x} disk_size={struct.unpack_from("<Q", h, 0x170)[0]}'
                elif kind == 'VMDK_sparse' and len(h) >= 20:
                    f = f'capacity_sectors={struct.unpack_from("<Q", h, 12)[0]}'
                elif kind == 'VHD_footer' and len(h) >= 72:
                    ts = struct.unpack_from('>I', h, 24)[0]; f = f'created_utc_epoch2000={ts} cur_size={struct.unpack_from(">Q", h, 48)[0]} type={struct.unpack_from(">I", h, 60)[0]}'
                else:
                    f = pr(h[:160])
                fv.write(f'{pos + s}\t{kind}\t{f}\n'); nv += 1
    pos += BLK
    if time.time() - last >= 300:
        last = time.time(); fh.flush(); fl.flush(); fv.flush()
        print(f'{time.strftime("%H:%M:%S")} at {pos} ({pos/2**30:.2f} GiB) hbin={nh} lit={nl} vm={nv}', flush=True)
fh.close(); fl.close(); fv.close()
print(f'DONE hbinscan {time.strftime("%Y-%m-%d %H:%M:%S %Z")} bytes={end-start} seconds={time.time()-t0:.0f} hbin={nh} lit={nl} vm={nv} zero_blocks={zb}', flush=True)
