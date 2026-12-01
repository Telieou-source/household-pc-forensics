#!/usr/bin/env python3
"""mftrec: parse one NTFS FILE record at a disk offset (read-only)."""
import os, struct, datetime
E = datetime.datetime(1601, 1, 1)
def ts(v):
    try: return (E + datetime.timedelta(microseconds=v // 10)).strftime('%Y-%m-%d %H:%M:%S')
    except Exception: return '?'
def parse(fd, off):
    h = bytearray(os.pread(fd, 1024, off))
    if h[:4] != b'FILE': return None
    us, usn = struct.unpack_from('<HH', h, 4)
    for i in range(1, usn):
        if 512 * i <= 1024: h[512 * i - 2:512 * i] = h[us + 2 * i:us + 2 * i + 2]
    flags = struct.unpack_from('<H', h, 22)[0]
    rec = {'off': off, 'in_use': flags & 1, 'dir': (flags >> 1) & 1, 'recno': struct.unpack_from('<I', h, 44)[0],
           'seq': struct.unpack_from('<H', h, 16)[0], 'si': None, 'names': [], 'ads': [], 'size': None}
    a = struct.unpack_from('<H', h, 20)[0]
    while a + 16 < 1024:
        ty, ln = struct.unpack_from('<II', h, a)
        if ty == 0xFFFFFFFF or ln == 0 or a + ln > 1024: break
        nonres = h[a + 8]; nlen = h[a + 9]; noff = struct.unpack_from('<H', h, a + 10)[0]
        an = h[a + noff:a + noff + 2 * nlen].decode('utf-16le', 'replace') if nlen else ''
        if not nonres:
            co = struct.unpack_from('<H', h, a + 20)[0]; v = bytes(h[a + co:a + co + struct.unpack_from('<I', h, a + 16)[0]])
            if ty == 0x10 and len(v) >= 32: rec['si'] = tuple(ts(x) for x in struct.unpack_from('<QQQQ', v, 0))
            if ty == 0x30 and len(v) >= 66:
                fl = v[64]; rec['names'].append((struct.unpack_from('<Q', v, 0)[0] & 0xFFFFFFFFFFFF, v[66:66 + 2 * fl].decode('utf-16le', 'replace'),
                                                 tuple(ts(x) for x in struct.unpack_from('<QQQQ', v, 8)), v[65], struct.unpack_from('<Q', v, 0)[0] >> 48))
            if ty == 0x80:
                if an: rec['ads'].append((an, v))
                else: rec['size'] = len(v)
        elif ty == 0x80:
            if an: rec['ads'].append((an, None))
            else: rec['size'] = struct.unpack_from('<Q', h, a + 48)[0]
        a += ln
    return rec
def best_name(r):
    if not r or not r['names']: return (0, '')
    n = [x for x in r['names'] if x[3] != 2] or r['names']   # prefer Win32 over DOS 8.3
    return n[0][0], n[0][1]
def path(fd, base, recno, limit=40):
    parts = []; seen = set()
    while limit and recno not in seen:
        seen.add(recno); limit -= 1
        r = parse(fd, base + recno * 1024)
        if not r or r['recno'] != recno: parts.append(f'<rec {recno} missing>'); break
        p, n = best_name(r)
        if recno == 5: break
        parts.append(n); recno = p
    return '\\'.join(reversed(parts))

def runlist(fd, off, part_off, cluster=4096):
    """data runs of the unnamed non-resident $DATA of the FILE record at off -> [(disk_offset, length_bytes)]"""
    h = bytearray(os.pread(fd, 1024, off)); us, usn = struct.unpack_from('<HH', h, 4)
    for i in range(1, usn):
        if 512 * i <= 1024: h[512 * i - 2:512 * i] = h[us + 2 * i:us + 2 * i + 2]
    a = struct.unpack_from('<H', h, 20)[0]
    while a + 16 < 1024:
        ty, ln = struct.unpack_from('<II', h, a)
        if ty == 0xFFFFFFFF or ln == 0: break
        if ty == 0x80 and h[a + 8] and h[a + 9] == 0:
            p = a + struct.unpack_from('<H', h, a + 32)[0]; lcn = 0; runs = []
            while h[p]:
                lsz, osz = h[p] & 15, h[p] >> 4
                n = int.from_bytes(h[p + 1:p + 1 + lsz], 'little')
                d = int.from_bytes(h[p + 1 + lsz:p + 1 + lsz + osz], 'little', signed=True) if osz else 0
                lcn += d; runs.append((part_off + lcn * cluster, n * cluster)); p += 1 + lsz + osz
            return runs
        a += ln
    return []

class MFT:
    """an MFT copy described by its record-0 runlist: recno -> disk offset"""
    def __init__(self, fd, rec0_off, part_off):
        self.fd = fd; self.runs = runlist(fd, rec0_off, part_off)
    def off(self, recno):
        b = recno * 1024
        for d, ln in self.runs:
            if b < ln: return d + b
            b -= ln
        return None
    def rec(self, recno):
        o = self.off(recno)
        return parse(self.fd, o) if o is not None else None
    def path(self, recno, limit=40):
        parts = []; seen = set()
        while limit and recno not in seen:
            seen.add(recno); limit -= 1
            r = self.rec(recno)
            if not r or r['recno'] != recno: parts.append(f'<rec {recno} missing>'); break
            if recno == 5: break
            p, n = best_name(r); parts.append(n); recno = p
        return '\\'.join(reversed(parts))
