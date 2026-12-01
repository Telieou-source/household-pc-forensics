#!/usr/bin/env python3
"""authverify: offline Authenticode check of a PE file (no network, no trust-store chain check).
usage: python3 -I authverify.py <pe_file> [...]
Per file prints: sha256, cert-table position, trailing bytes, computed Authenticode digest (alg from the signature),
signed digest from SpcIndirectDataContent, PKCS#7 signer verification (openssl smime -verify -noverify), signer CN,
signing time(s). Verdict: VALID (digest match + PKCS#7 verify OK), INVALID, or UNSIGNED.
Temporary files go to a private temp dir that is removed on exit."""
import sys, os, hashlib, subprocess, tempfile, shutil, re
import pefile

OIDS = {'1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.1': 'sha256'}

def der_len(d):
    n = d[1] & 0x7f
    return (2 + n + int.from_bytes(d[2:2 + n], 'big')) if d[1] & 0x80 else 2 + d[1]

def check(path, tmp):
    d = open(path, 'rb').read()
    out = {'file': path, 'sha256': hashlib.sha256(d).hexdigest()}
    try:
        pe = pefile.PE(data=d, fast_load=True)
    except Exception as e:
        out['verdict'] = f'NOT_PE ({e.__class__.__name__})'; return out
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]; off, sz = sec.VirtualAddress, sec.Size
    if not off or not sz:
        out['verdict'] = 'UNSIGNED'; return out
    out['trailing'] = len(d) - (off + sz)
    blob = d[off + 8: off + sz]; blob = blob[:der_len(blob)]
    sig = os.path.join(tmp, 'sig.p7'); open(sig, 'wb').write(blob)
    cont = os.path.join(tmp, 'content.bin')
    r = subprocess.run(['openssl', 'smime', '-verify', '-noverify', '-inform', 'DER', '-in', sig, '-binary', '-out', cont],
                       capture_output=True, text=True)
    out['pkcs7_verify'] = 'OK' if 'Verification successful' in (r.stdout + r.stderr) else 'FAIL'
    c = open(cont, 'rb').read() if os.path.exists(cont) else b''
    alg = None; signed = None
    for oid, name in OIDS.items():
        enc = {'sha1': bytes.fromhex('06052b0e03021a'), 'sha256': bytes.fromhex('0609608648016503040201')}[name]
        i = c.find(enc)
        if i >= 0:
            j = c.find(b'\x04', i + len(enc)); L = c[j + 1]; signed = c[j + 2:j + 2 + L].hex(); alg = name; break
    cs = pe.OPTIONAL_HEADER.get_file_offset() + 64
    dd = pe.OPTIONAL_HEADER.get_file_offset() + (96 if pe.OPTIONAL_HEADER.Magic == 0x10b else 112) + 4 * 8
    h = hashlib.new(alg or 'sha1'); h.update(d[:cs]); h.update(d[cs + 4:dd]); h.update(d[dd + 8:off])
    out['alg'] = alg; out['computed'] = h.hexdigest(); out['signed'] = signed
    certs = subprocess.run(['openssl', 'pkcs7', '-inform', 'DER', '-in', sig, '-print_certs', '-noout'], capture_output=True, text=True).stdout
    out['subjects'] = [l.split('CN=')[-1] for l in certs.splitlines() if l.startswith('subject=')]
    asn = subprocess.run(['openssl', 'asn1parse', '-inform', 'DER', '-in', sig], capture_output=True, text=True).stdout
    out['times'] = sorted(set(re.findall(r'UTCTIME\s+:(\d{12}Z)', asn)))
    out['verdict'] = 'VALID' if (out['pkcs7_verify'] == 'OK' and signed and signed == out['computed']) else 'INVALID'
    return out

tmp = tempfile.mkdtemp(prefix='authverify_')
try:
    for p in sys.argv[1:]:
        r = check(p, tmp)
        print('\n'.join(f'{k}: {v}' for k, v in r.items())); print('--')
finally:
    shutil.rmtree(tmp)
