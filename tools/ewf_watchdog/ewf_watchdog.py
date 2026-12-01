#!/usr/bin/env python3
"""Watch a running ewfacquire's device reads (/proc/<pid>/io read_bytes).
Exits (so the caller is notified) on: ewfacquire exit (END), or no read progress for
STALL_S seconds after reads have started (STALL), or no reads at all within GRACE_S (NOSTART).
Finds the process by exact /proc/<pid>/comm, never by command-line match."""
import os, time
STALL_S, GRACE_S, STEP = 90, 300, 15
def ts(): return time.strftime('%Y-%m-%d %H:%M:%S %Z')
def find():
    for p in os.listdir('/proc'):
        if p.isdigit():
            try:
                if open('/proc/%s/comm' % p).read().strip() == 'ewfacquire': return p
            except OSError: pass
pid = find()
if not pid: print(ts(), 'WATCHDOG: ewfacquire not found', flush=True); raise SystemExit(1)
print(ts(), 'WATCHDOG: watching pid', pid, flush=True)
t0, last, still, started = time.time(), -1, 0, False
while True:
    try:
        rb = int([l for l in open('/proc/%s/io' % pid) if l.startswith('read_bytes')][0].split()[1])
    except OSError:
        print(ts(), 'WATCHDOG END: ewfacquire exited; last read_bytes', last, flush=True); break
    if rb > 0 and not started:
        started = True; print(ts(), 'WATCHDOG: reads started after %.0fs' % (time.time() - t0), flush=True)
    if started:
        still = still + STEP if rb == last else 0
        if still >= STALL_S:
            print(ts(), 'WATCHDOG STALL: no device reads for %ds at read_bytes=%d (%.2f GiB)' % (still, rb, rb / 2**30), flush=True); break
    elif time.time() - t0 > GRACE_S:
        print(ts(), 'WATCHDOG NOSTART: no reads within %ds' % GRACE_S, flush=True); break
    last = rb
    time.sleep(STEP)
