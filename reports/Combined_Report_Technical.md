# Combined Final Report (Technical): Evidence #001–#003

| | |
|---|---|
| Scope | Three household computers: #001 netbook, #002 desktop system disk (2 TB), #003 desktop disk (1 TB) |
| Status | Sanitised public copy of the combined technical report. Names, hostnames, account strings, serials, network identifiers, image hashes and personal testimony are replaced by neutral labels or omitted |
| References | References such as '#001 §3.1', 'F1' or 'Addendum 1' point to private case reports that are not published. |
| Labels | Hostnames: NETBOOK-XP / NETBOOK-W7 (#001), DESKTOP-A / DESKTOP-B (#003 before / after a reinstall), DESKTOP-C (#002), HOUSEHOLD-PC-B/C/D (other LAN machines) |

---

## 1. The questions and the short answers

The owner asked whether, when and how their computers were compromised, beginning with problems after setting up a home network in late 2010 **[T]**, and whether a worm or the home router had spread problems between machines.

1. **The netbook (#001) was infected by a USB worm** (Vobfus/VBNA, "buebud") from 2009-11-29 under Windows XP. It spread to removable media until at least 2010-12-01. Infection and execution are confirmed. **[E]** §4.1.
2. **The home router (NETGEAR, MAC MAC-1) handed out rogue DNS servers** (DNSChanger range) to the LAN from at least 2010-09-22 to at least 2011-01-04. It was normal by 2011-07-04 and stayed in service until at least 2014-10. How it was changed and how it was fixed are not shown. **[E]/[I]** §4.2.
3. **The Acer desktop's disk (#003) was DESKTOP-A's system disk** (2011-03-26 → 2012-01-21). Its "acting up" was an **adware/browser-modifier bundle** installed 2011-07-14 and removed by Windows Defender on 2012-01-15, plus other toolbars. **No remote control, rootkit, bootkit or worm trace** was found in what survives. **[E]/[I]** §4.4.
4. **DESKTOP-C (#002) shows no evidence of compromise.** Its one residual risk is a known-vulnerable Intel driver from Intel's own network software. **[E]/[I]** §4.7.
5. **No machine-to-machine infection is shown.** The worm-carrying USB stick and a 2012-01-08 Easy Transfer link #001 to DESKTOP-A, but no infection crossed either route in the surviving records. Those records are incomplete (§8). **[E]/[I]** §4.3.
6. **A password-recovery tool session on the netbook (2012-01-19/20)**, two days before DESKTOP-A was reinstalled, was reconstructed in detail; its target computer and the person are not established. **[E]/[I]** §4.5.

## 2. The evidence

| # | Device | Drive | Imaging | Verification |
|---|---|---|---|---|
| #001 | Netbook | 2.5" SATA, 160 GB | EnCase 6 (E01), MD5 + SHA-256 | ewfverify SUCCESS (repeated) |
| #002 | Custom desktop | 3.5" SATA, 2 TB (made 2016) | EnCase 6, three verified pieces | ewfverify / chunk-checked range export per piece |
| #003 | Desktop | 3.5" SATA, 1 TB (made 2010) | EnCase 6, SHA-256 | ewfverify SUCCESS |

All images were deleted after the reports were issued; a small retained set (notes, reports, manifests, results) is kept privately. Drive serials and image hashes are withheld from this copy.

## 3. How the work was done

- **No hardware write-blocker.** Each drive sat in a USB dock passed to WSL2 Kali. Windows automount was disabled (NoAutoMount=1) and the SAN policy set to OfflineAll. Each disk was set read-only in Windows and with `blockdev --setro` in Linux before imaging. **[E]**
  - One lapse: #002 was auto-mounted read-write by the examination PC's Windows for about 4 minutes before acquisition. Its journals show only `$TxfLog` writes, with no file changed (#002 Acquisition Record Addendum 1). Before #003 was connected, NoAutoMount was found absent and was re-applied before connection.
- **Imaging and verification:** ewfacquire (EnCase 6, SHA-256), then ewfverify. All analysis ran on read-only views of the images: ewfmount plus read-only loop or device-mapper devices; ntfs-3g `ro,norecover` mounts only where file access was needed.
- **Carving and parsing:** The Sleuth Kit; plaso (#001, #002); RegRipper and regipy; whole-disk literal and signature scans run as parallel workers with overlap proofs; fragment-tolerant registry hive reading; MFT record carving with path resolution across MFT generations (#003).
- **Malware rules:** nothing executed; **VirusTotal hash lookups only, no uploads**; static unpacking only with the owner's approval per item. A ClamAV name alone is not a finding: vendor files are cleared by a valid Authenticode signature or catalog match, and carved files stay "unverifiable" without a second source.
- **Record-keeping:** append-only case notes, with every entry's hash logged; reports hashed on issue and changed only by addenda. Recorded mistakes were corrected in later entries, never by editing (e.g. estimated times, a mis-scaled number, a combined date range read per host).

## 4. Findings

### 4.1 The USB worm on #001 (Windows XP era) [E]

- **Vobfus/VBNA ("buebud")**, VB6, polymorphic. First written to the netbook's recovery partition on **2009-11-29 18:18:18Z**. Kaspersky detected it as `Worm.Win32.VBNA.iwz` with the recovered sample's SHA-1, and a recovered process list shows it running. (#001 §3.1.)
- **Spread:** random-case `autorun.inf` keys for 8 removable volumes, last seen 2009-12-29 → 2010-12-01, including the **SanDisk Cruzer U3 SERIAL-6**. Remediation attempts in 2010-04/05 (TDSSKiller, AutoRun disabled).
- **Initial vector: undetermined** (infected media or a drive-by).

### 4.2 The router DNS hijack [E]/[I]

- **Finding** (#001 Addendum 1): "The home router (NETGEAR, gateway MAC MAC-1) handed out rogue DNS servers by DHCP from at least 2010-09-22 to at least 2011-01-04 (#001). It was the same router in service 2010-12 → 2014-10. Its DHCP DNS was normal by 2011-07-04 (#001) and on every later observation (#001, #003). How it was changed and how it was fixed are not shown by host evidence. #001 had a static DNS (OpenDNS) from 2010-09-28, so the netbook itself did not use the rogue servers after that date. LAN machines on DHCP DNS during 2010-09 → at least 2011-01-04 would have."
- **Router identification.** The netbook was associated with access point BSSID MAC-1 at 33 of the 37 rogue-lease times (2010 restore points). Its Windows 7 install recorded that MAC as the default gateway and DHCP server from 2010-12-14. #003 recorded the same gateway MAC from 2011-03-26 to 2014-10. **Supported by evidence**; the residual possibility is a different 2010 gateway behind the same access point, with no evidence for it. **[E]/[I]**
- **Rogue servers:** 85.255.115.68 and 85.255.112.171 (FBI-listed DNSChanger range 85.255.112.0/20).
- **DESKTOP-A's exposure** (first boot 2011-03-26, DHCP DNS): possible from 2011-03-26 up to at most 2011-07-04; **undetermined** (no 2011 lease survives on #003). **[I]**
- **Possible cause [I]:** a DNSChanger-type component found carved on #001 (ClamAV `Win.Trojan.Fraudpack-4114`). Statically, it attacks routers with a default-credential dictionary and also steals stored credentials. **Its execution and date are not established** (#001 §3.2). No artefact dates the router change.
- **Testimony:** the owner did not know the router model or whether its password had been changed **[T]**; the router was discarded around 2017–2018 **[T]**. Router-side state cannot be examined.
- **Direct ISP connections** (bypassing the router): #001 2011-02-18 and 2012-01-20; DESKTOP-A 2012-01-12 and 2012-01-16. **[E]**

### 4.3 Links between the machines [E]/[I]

- **USB sticks:** the worm-marked Cruzer U3 SERIAL-6 and Generic Flash Disk SERIAL-10 were connected to DESKTOP-A (2011-03-26 → 2012-01-10). The activator stick SM_USB20 SERIAL-9 (#001, 2010-12-30) was later connected to DESKTOP-B (by 2014-09). **Connection is shown; infection is not.**
- **Easy Transfer #001 → DESKTOP-A, 2012-01-08** (source SID SID-6 = #001). Its log on #003 is overwritten, so what was transferred is unknown. A second Easy Transfer (cable) followed on 2012-03-01 to DESKTOP-B.
- **No user-level worm trace on #003** (no random-named executable plus autorun.inf pair; the worm's other file names absent). The user registry hive that would hold MountPoints2 is lost. **Result: neither route is shown to have carried an infection; not excluded.**
- **#003 as DESKTOP-C's data drive:** #003's "Acer" volume (SERIAL-12) was DESKTOP-C's (then DESKTOP-C0's) F: drive and File History target from 2017-08-31. Kali ISOs were opened from it in 2021. **[E]**

### 4.4 DESKTOP-A (#003): what "acting up" was [E]/[I]

- **Identity:** computer name DESKTOP-A; Windows 7 Home Premium SP1 from an Acer factory image laid down 2011-01-21 and first booted by the owner 2011-03-26; machine SID SID-4; event records "DESKTOP-A". **[E]** (#003 §4.)
- **The adware bundle** ("WebEnhancements"/"Click Coupon", Microsoft name **BrowserModifier:Win32/WebEnhancementsMedia**) was installed **2011-07-14 05:01Z**, probably in the Xvid codec install session **[I]**. It was registered for IE, Chrome and Firefox. Chrome, installed per-user on 2011-09-19, picked up its extensions at first run. **Defender detected and removed it on 2012-01-15 04:13–04:15Z.** **[E]** (#003 F1; Addendum 1.)
- **The web problems** therefore span **about July 2011 → mid-January 2012**. That fits the owner's account that the loss of control was "mainly on web-sites" **[T]**. **[I]** The cause was adware from freeware installers, not DNS (the router was normal by 2011-07-04) and not remote control.
- **Other PUPs/adware:** finalmediaplayer (InstallIQ/W3i, VT 49), videora (OpenCandy, 33), FCTBSetup (Freecorder/Conduit toolbar, 26), Games.com and Search toolbars, McAfee Security Scan; STOPzilla installed 2011-07-21. **[E]** (#003 F2.)
- **Checks with no adverse result:** no remote-control tool, Remote Desktop off, no RDP logon; standard MBR and boot sectors (byte-identical to Microsoft references); no IFEO/Winlogon/AppInit hijack; no disabled security services; no proxy, rogue LSP or added untrusted root. The hosts file changed on 2011-07-21 (+36 bytes, 6 minutes after STOPzilla's install); its content is overwritten. **[E]** (#003 F3.)
- **ClamAV sweep of #003's allocated files** (13,995 files, 118 GiB): **no malware confirmed.** Five detections in Acer factory images and an HP driver backup were false positives: four confirmed by valid vendor signatures, one unsigned NVIDIA file judged a likely false positive. 4 files over 2 GiB were not scanned and 8 archives were partly scanned. **[E]** (#003 F3; Addendum 1.)
- **The owner's remediation** in the last week: Avast searches 2012-01-12, UAC raised, McAfee removed, Defender scan 2012-01-15, then the **non-format reinstall as DESKTOP-B on 2012-01-21** (the old system kept in Windows.old, still present on 2015-06-28). **[E]/[I]**

### 4.5 A password-recovery tool session (#001, 2012-01-19/20) [E]/[I]

- **Method:** browser download history, Prefetch, jump lists, program install records and file-system times on the netbook were merged into one timeline; the other machine's event logs for the same window were checked separately, because the two clocks are independent.
- **Result:** password-recovery tools and a bootable reset image were downloaded and installed; disc-burning software ran, but **no burn is recorded**; no copied SAM files or password dumps were found. DESKTOP-A, running at the time, shows system-only activity and wrote no SAM or SECURITY hive before its reinstall.
- **Interpretation [I]:** consistent with a password-recovery attempt that was not completed, followed by a reinstall. **Target computer and person not established.**

### 4.6 The netbook's Windows 7 era and later use (#001) [E]

- **No confirmed malware.** Full ClamAV scan of allocated files: 9 verified false positives and 5 hacktools. Carved files: AV-definition remnants and unverifiable vendor carves.
- **Windows activation-bypass tools:** a Windows 7 "keygen" (a fake), RemoveWAT and 7Loader (VT 32–39). The GRUB4DOS activator patched the boot sector's loader name from NTLDR to GRLDR (an activator change, not a bootkit). Microsoft Security Essentials was removed on 2010-12-30, about 10 minutes after the activator was copied from a USB stick (18:41 → 18:50:57). (#001 §4; Addendum 1 §6.)
- **Post-2014 session** (clock reset to 2001): the owner's PC HOUSEHOLD-PC-D copied photos and music. Benign.

### 4.7 DESKTOP-C (#002) [E]/[I]

- **Lineage:** Windows 8.1 Pro installed 2017-08-13 and upgraded through Windows 10 20H2; known as DESKTOP-C0 earlier. Last use 2022-03-13, when it was **cloned with Acronis to a Crucial SSD**. That SSD now holds the owner's current Windows 11 install, a later clean install.
- **No evidence of compromise:** scoped ClamAV scan 0 detections; event logs never cleared; no inbound remote sessions (RealVNC outbound only); hosts and DNS clean; persistence explained as vendor software.
- **Residual risk:** Intel PROSet's `iqvw64e.sys` ("Nal Service"), Intel-signed, a known-vulnerable driver loaded at boot. No misuse seen.
- **#002 was never DESKTOP-A's disk** (made 2016-08; no DESKTOP-A or Windows 7 traces). (#002 report; Addendum 2.)

### 4.8 Other machines and later eras [E]

- **DESKTOP-B (#003, 2012-01-21 → 2017-08-30):** no Defender detections in surviving records; Avast from 2012-09; only anonymous LAN logons; no RDP. The "w7x86" VMs of 2015-06-27 are Avast's sandbox.
- **LAN peers:** HOUSEHOLD-PC-B (another household member's computer; network artefacts only: anonymous SMB/browse logons to DESKTOP-B 2012-06 → 2013-02); NETBOOK-W7 (#001); **HOUSEHOLD-PC-C** (a default name, probably more than one machine: a 2010-08 HomeGroup creator, a 2011-01-16 LAN peer; and a 2015 LAN peer).
- **#003 after 2017:** DESKTOP-C's data drive (VirtualBox and Kali downloads in 2020, the owner's own activity **[T]**); on 2022-03-16 its boot manager was set to boot the Acronis clone; it was attached again in 2023–2026.

## 5. Overall conclusion [I]

- The household's confirmed compromises are: **a USB worm on the netbook (2009–2010)**; **a router whose DHCP DNS was hijacked (2010 to early 2011)**; and **adware/browser-modifier bundles on DESKTOP-A (2011–2012)**, with junkware on the netbook.
- None of the surviving evidence shows remote control of any machine, a rootkit or bootkit, or malware on DESKTOP-C.
- The sense of "not having control" on DESKTOP-A is explained by the browser-modifier adware and its timing. Possible DNS exposure in spring 2011 is undetermined.
- The links between machines (USB sticks, Easy Transfer) are shown as connections, not infections.

## 6. Combined timeline (UTC)

| Date | Machine | Event | Label |
|---|---|---|---|
| 2009-11-29 18:18 | #001 XP | Worm first written to the recovery partition | [E] |
| 2009-12 → 2010-12-01 | #001 | Worm autorun keys on 8 removable volumes (incl. Cruzer U3) | [E] |
| 2010-04-23/25 | #001 | TDSSKiller runs; AutoRun disabled 05-11 | [E] |
| 2010-08-14 | LAN | HomeGroup "HOMEGROUP-1" created by HOUSEHOLD-PC-C | [E] |
| ≤ 2010-09-22 → ≥ 2011-01-04 | router | Rogue DHCP DNS on the home LAN | [E] |
| 2010-09-28 | #001 | Static OpenDNS set; STOPzilla installed | [E] |
| 2010-12-14 | #001 | Windows 7 installed over XP (activation-bypass tool) | [E] |
| 2010-12-24 | #003 | Drive manufactured | [E] |
| 2011-01-21 | #003 | Acer factory image laid down | [E] |
| 2011-01-04 → 2011-07-04 | router | DHCP DNS corrected in this window | [E] |
| 2011-03-26 | #003 | DESKTOP-A first owner boot | [E]/[T] |
| **2011-07-14 05:01** | #003 | **Adware bundle installed** | [E] |
| 2011-07-21 | #003 | STOPzilla installed; hosts file changed | [E] |
| 2011-09-19 | #003 | Chrome (per-user) installed; bundle extensions activated | [E] |
| 2011-11-13, 12-17 | #003 | Freecorder and Games.com toolbars | [E] |
| 2012-01-08 | #001 → #003 | Easy Transfer | [E] |
| **2012-01-15 04:14** | #003 | **Defender removes the bundle** | [E] |
| 2012-01-19/20 | #001 | Password-recovery tool session (target and person not established) | [E]/[I] |
| 2012-01-21 | #003 | Last DESKTOP-A shutdown 03:02; DESKTOP-B installed 05:50 | [E] |
| 2012-03-01 | #001 → #003 | Easy Transfer to DESKTOP-B | [E] |
| 2012-05-17 | #001 | Last dated Windows 7 use (clock fails afterwards) | [E] |
| 2014-10 | router | Last sighting of the NETGEAR gateway (DESKTOP-B) | [E] |
| 2015-06-27/28 | #003 | Avast sandbox VMs; Windows.old files read | [E] |
| 2016-08 | #002 | Drive manufactured | [E] |
| 2017-08-13 | #002 | Windows 8.1 installed (DESKTOP-C0, later DESKTOP-C) | [E] |
| 2017-08-30/31 | #003 | Last DESKTOP-B record; reformatted as DESKTOP-C's data drive | [E] |
| 2020-11-25 | #003 | VirtualBox and Kali downloaded (owner) | [E]/[T] |
| 2022-03-13 | #002 | Cloned to the Crucial SSD; last use | [E] |
| 2022-03-16 | #003 | Boot manager set to boot the clone | [E] |

## 7. Indicators (for future checks)

| Type | Value | Source |
|---|---|---|
| Worm sample SHA-1 | `37b1a84ba5af61a36d61b0aef14cf130befa59c4`, `5874eddd75332c5dfefb47a1e0c1244862d57b2b` | #001 |
| Worm names/traits | `BUEbuD.Exe`, `woauruD.exe`, `LaqeG.exe`, `PJSiEq.EXe`; random-case `autorun.inf`; MountPoints2 `ShellExec_RunDLL` | #001 |
| Fraudpack DLL SHA-256 | `e44f578fbcef49618186ae943bebaddc2184a50db3143e3d5d8401886d28447c` | #001 |
| Rogue DNS | 85.255.115.68, 85.255.112.171 (85.255.112.0/20) | #001 |
| Adware | BHO {513ECFF3-C9D8-421E-B216-7C9D594942EE}; Chrome extensions `bafifnlhnfejjknohcgdigahkgppeole`, `jabhfkkjljmmfigaojpghoefhbbcofac` | #003 |
| Adware installers SHA-256 | finalmediaplayer_919 `f754161eef0e5414cb3fe4fa923a8bb65a5e9bf4ff064292978869185cab8d59`; videora `1ccd3f7e5b80153d15727b4c1982ffb8ef122b68cd92fb739ef7ae2f50aca516`; FCTBSetup `4ecb952cfd1546b5807a75e109633ba4114a7e24af299817fdcd99ef2dfdd8eb` | #003 |

## 8. Limitations

1. **No hardware write-blocker**; software controls, with integrity confirmed by repeated verification. #002 had one 4-minute pre-acquisition read-write mount by Windows (no file changes found).
2. **Lost records:**
   - **#001:** browser history for the 2009 infection window; the worm's initial vector.
   - **#003:** DESKTOP-A's user registry hive (MountPoints2, Run, UserAssist), its System and Security logs, the Easy Transfer log, STOPzilla logs, and the modified hosts file's content.
   - **#002:** logs before February 2022.
3. **Router-side state is not observable**, and the router is gone. DNSChanger's public dates were cited without new lookups.
4. **Static analysis only.** The Fraudpack DLL's inner layers and the worm's C2 were not examined dynamically.
5. **Unattributed events stay unattributed:** the 2012-01-19/20 session, the 2015 HOUSEHOLD-PC-C, and the 2015 Windows.old reads.
6. **AV coverage:**
   - #001 had a full scan of allocated files;
   - #002 had a scoped scan;
   - #003 had a full scan of allocated files (4 files over 2 GiB unscanned) and targeted carved executables;
   - unallocated space was not AV-scanned as a whole on any drive.
7. **All three images are deleted.** Further work would need a re-image of the original drives.
8. **Separate clocks** on each machine; #001's clock failed after 2012-05-17.
9. **The adware carrier installer was not recovered**; the #003 604 GB data blob is undecoded (likely antivirus/web-reputation data).

## 9. Public context [P]

This section is background from public sources, labelled **[P]**. It is not evidence from these drives. Each figure was checked against the cited page on 2026-12-01; figures no reachable source confirmed were left out. Case links are marked **[E]** or **[I]** as in the rest of the report.

**DNSChanger and Operation Ghost Click**

- **Who and how [P]:** an Estonian group working through Rove Digital, a company based in Tartu, ran DNSChanger from 2007 until 2011. Infected PCs were pointed at rogue DNS servers, which hijacked clicks and replaced adverts; the group earned at least $14 million [S2]. More than 4 million computers were infected [S2], in about 100 countries [S4], about 500,000 of them in the US [S5] (CSO's 2012 figure was at least 568,000 [S6]).
- **Rogue servers [P]:** the FBI's list of rogue DNS servers includes 85.255.112.0–85.255.127.255, i.e. 85.255.112.0/20 [S1].
- **Routers [P]:** the FBI warned that DNSChanger also tried to log in to home routers with common default usernames and passwords and, if it succeeded, changed the DNS servers the router hands out, affecting every computer on the network [S1].
- **Takedown [P]:** the FBI announced Operation Ghost Click on 2011-11-09 [S3]. Data centers in New York City and Chicago were raided and more than 100 command servers taken down [S2]. Court-appointed clean replacement DNS servers were planned for 120 days [S2] ("four months" in the FBI guidance [S1]); a judge then moved the shutdown from 2012-03-08 to 2012-07-09 [S6].
- **Sentence [P]:** the leader, Vladimir Tsastsin, pleaded guilty in July 2015 and was sentenced in April 2016 to 87 months in prison [S4][S5].
- **Case link:**
  - The two rogue DNS servers recorded on #001 (85.255.115.68 and 85.255.112.171) lie inside the FBI-listed range. **[E]**
  - The router was handing out normal DNS by 2011-07-04, about four months before the takedown was announced, so the household's fix did not depend on the takedown or the clean servers. **[I]**
  - The Fraudpack component carved from #001 carries a dictionary of default router credentials. That matches the router behaviour the FBI describes, but no artifact ties its execution to the router change. **[I]**

**Vobfus/VBNA and Beebone (Changeup)**

- **How it works [P]:** Vobfus spreads by copying itself and an `autorun.inf` to removable drives and network shares (including mapped drives) and starts from a registry Run key. Once on a PC it downloads Beebone, a downloader that fetches further malware, including fresh Vobfus variants, and joins the PC to a botnet [S7]. A US DHS advisory gives Vobfus, Beebone and Changeup as names for the same threat [S8].
- **Takedown [P]:** the Beebone botnet was taken down in April 2015 by Dutch police, Europol's EC3, the FBI and other agencies, with security firms. The domain names used to control it were seized and sinkholed [S8].
- **Case link:**
  - The #001 worm ("buebud", Kaspersky `Worm.Win32.VBNA.iwz`) is this family; its oldest copy on #001 is dated 2009-11-29. **[E]**
  - **Beebone/Changeup search (2026-12-01):** all 737 files of the retained #001 set (AV logs and names, Prefetch, carved-file lists, timelines, hibernation strings; ASCII and UTF-16LE, including inside compressed files) were searched for "beebone" and "changeup": **0 hits**. The control term "vbna" was found in 11 files. **[E]**
  - So there is no record that the second stage ran on #001. It is not excluded, because the images are deleted and the retained results were not built to look for it. **[I]**

**Intel `iqvw64e.sys` (#002, §4.7)**

- **Vulnerability [P]:** CVE-2015-2291 covers `IQVW32.sys` and `IQVW64.sys` before version 1.3.1.0 in Intel's Ethernet diagnostics driver: a local user can crash the system or possibly run code with kernel privileges through crafted IOCTL calls (CVSS 3.1: 7.8) [S9]. CISA added it to the Known Exploited Vulnerabilities catalog on 2023-02-10 [S9].
- **Abuse [P]:** in January 2023 CrowdStrike reported that Scattered Spider tried to use this CVE in the Intel Ethernet diagnostics driver to load a malicious kernel driver and blind endpoint security software [S10].
- **Blocklist [P]:** Microsoft's vulnerable driver blocklist blocks `iQVW64.SYS` versions 0.0.0.0–1.4.0.21 signed through Intel's and COMODO's certificate chains. Since the Windows 11 2022 update the blocklist is on by default [S11].
- **Case link:**
  - The #002 file is `iqvw64e.sys` with internal name `iQVW64.SYS`, version 1.03.1.0, signed through Intel External Basic Policy CA. **[E]**
  - 1.03.1.0 is the first version NVD treats as fixed, so on NVD's wording this file is **outside** CVE-2015-2291's affected range, and the CVE link is not shown. It does fall inside Microsoft's blocklist range and signer, so Windows would refuse to load it where the blocklist is enforced. **[I]**
  - **Case action, current Windows 11 PC (owner check):** no `iqvw64e`/"Nal Service" driver is present (Win32_SystemDriver query: empty), and the Microsoft Vulnerable Driver Blocklist is on (`VulnerableDriverBlocklistEnable = 1`). **[T]**

**Sources**

| | Source | Used for |
|---|---|---|
| S1 | FBI, "DNSChanger Malware": https://www.fbi.gov/file-repository/dns-changer-malware.pdf | Rogue DNS ranges, router behaviour, four-month clean servers |
| S2 | SecurityWeek, 2011-11-10: https://www.securityweek.com/authorities-disrupt-massive-botnet-international-cybercrime-bust/ | Rove Digital, Tartu, 2007–2011, $14M, >4M PCs, NYC/Chicago raids, >100 servers, 120 days |
| S3 | Spamhaus, 2011-11-09: https://submit.spamhaus.org/resources/targeting-rove-digital-operation-ghost-click/ | Announcement date 2011-11-09 |
| S4 | GovInfoSecurity, 2016-04-28: https://www.govinfosecurity.com/click-fraud-kingpin-receives-7-year-sentence-a-9072 | About 100 countries, plea July 2015, 87 months |
| S5 | Network World, 2016-04-28: https://www.networkworld.com/article/950952/estonian-man-gets-over-7-years-in-prison-for-role-in-global-dns-hijacking-botnet-2.html | About 500,000 in the US; sentenced April 2016 |
| S6 | CSO, 2012-04-24: https://www.csoonline.com/article/535714/malware-cybercrime-fbi-safety-net-servers-come-with-expiration-date.html | Clean servers extended from 2012-03-08 to 2012-07-09; ≥568,000 in the US |
| S7 | SecurityWeek, 2013-07-02: https://www.securityweek.com/malware-duo-tag-teams-systems-persistent-infection/ | Vobfus spreading and the Vobfus/Beebone cycle |
| S8 | Security Affairs, 2015-04-09: https://securityaffairs.com/35839/cyber-crime/beebone-botnet-take-down.html | Beebone takedown, agencies, Changeup alias |
| S9 | NVD, CVE-2015-2291: https://nvd.nist.gov/vuln/detail/CVE-2015-2291 (read through the NVD API) | Affected versions, impact, CVSS, CISA KEV date |
| S10 | CrowdStrike, 2023-01-10: https://www.crowdstrike.com/blog/scattered-spider-attempts-to-avoid-detection-with-bring-your-own-vulnerable-driver-tactic/ | Scattered Spider abuse |
| S11 | Microsoft, "Microsoft recommended driver block rules": https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules and its blocklist download (https://aka.ms/VulnerableDriverBlockList, policy 10.0.29545.0) | iQVW64.SYS rule; on by default since Windows 11 2022 |

---
*End of report (sanitised copy).*
