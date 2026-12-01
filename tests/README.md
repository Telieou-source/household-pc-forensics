# Tests

`run_tests.py` builds small synthetic disk images (zeros plus planted structures and neutral strings) in a
temporary directory, runs the tools on them, checks the outputs, and deletes the directory.

Covered: `kwscan2` (keywords incl. a block-edge straddle, aligned/unaligned `regf`, SQLite header, and that a
split run over two ranges equals the full run exactly), `litscan` (ASCII, UTF-16LE, straddle), `hbinscan`
(aligned vs unaligned `hbin`, literals from `LITERALS_FILE`), `hbinscan_aligned` (partition-relative alignment).

Not yet covered by a synthetic test: `hiverebuild`, `mftscan`/`mftpaths`/`runowner`, `tcpipfrag` (they were
validated on real data during the case; synthetic fixtures are future work), `authverify` (needs signed PE files),
`e01_size_sample` and `ewf_watchdog` (need a device / a running ewfacquire).
