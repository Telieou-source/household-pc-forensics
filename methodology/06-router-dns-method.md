# Identifying a hijacked home router from host artefacts

The router itself was gone; the question was whether it had served rogue DNS, when, and whether it was the same device across machines and years.

1. **DHCP leases per interface** (Tcpip `Interfaces\{GUID}`: `DhcpServer`, `DhcpNameServer`, `DhcpIPAddress`, lease obtained/expiry times) from every available SYSTEM hive copy: live hive, **XP System Restore points** (each `RPnnn` snapshot has its own SYSTEM/SOFTWARE), and carved fragments (`tools/tcpipfrag`). Rogue DNS shows as known-bad resolvers in `DhcpNameServer` while `DhcpServer` is the LAN gateway.
2. **Which access point was associated at those times:** XP Wireless Zero Config stores preferred networks in the restore-point SOFTWARE hives as binary blobs (SSID at 0x14, BSSID at 0x08, last-connected FILETIME at 0x2B8). Matching the BSSID against the rogue-lease times ties the leases to one access point.
3. **The gateway's MAC on later systems:** Windows 7+ `NetworkList\Signatures` record `DefaultGatewayMac` per network; matching it across machines and years shows whether the same router stayed in service.
4. **Bounds, not dates:** first and last rogue observations bound the hijack ("at least … to at least …"), the first clean observation bounds the fix. Leases obtained directly from the ISP (public address, ISP DHCP domain) show times the router was bypassed.
5. **Context:** compare rogue resolvers with published takedown ranges (DNSChanger, 85.255.112.0/20 and others). A carved DNSChanger-type component with a default-credential dictionary is a *possible* cause, not proof of execution.
