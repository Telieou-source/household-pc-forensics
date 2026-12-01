# tcpipfrag
Fragment-tolerant search of carved `hbin` blocks for Tcpip interface keys (DHCP server, DNS, lease times), when no whole SYSTEM hive survives.
`tcpipfrag.py <device> <out.tsv> <from YYYY-MM-DD> <to YYYY-MM-DD> <hbin.tsv>... [--range start end]`
References are resolved within the block's own hive layout and accepted only if the target cell has the expected signature. Used for the router-DNS method (`methodology/06-router-dns-method.md`).
