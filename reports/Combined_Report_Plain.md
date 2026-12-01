# What Happened to the Three Computers: Summary Report

**Covers:** three household computers: a netbook (#001), a custom desktop's 2 TB disk (#002) and a desktop's 1 TB disk (#003)
**Who this is for:** a reader without a technical background. This is a sanitised public copy: names, computer names, account details, serial numbers and network details are replaced by neutral labels.

References such as '#001 §3.1', 'F1' or 'Addendum 1' point to private case reports that are not published.

---

## 1. What was examined, and how

Each computer's hard drive was copied exactly (a "forensic image"), and all the work was done on those copies. The original drives were protected from changes while they were copied, and each copy was checked against a fingerprint (a hash) to prove it had not changed. No suspicious program was ever run; suspicious files were only looked at and checked by their fingerprints against public malware databases. Nothing was uploaded.

The aim was to answer: was anything hacked or infected, when, how, and did problems spread from one computer to another or come from the home router?

## 2. The short answers

1. **The netbook caught a USB worm in November 2009** (a common worm of the time that spreads through USB sticks and memory cards). It ran on the netbook, and its marks are on eight USB sticks, memory cards and drives connected up to December 2010.
2. **The home router was tampered with in 2010.** From at least September 2010 to at least January 2011, the router told every computer on the home network to use rogue internet "address books" (DNS servers). Those servers belonged to a large criminal operation known as DNSChanger, which could send people to fake or ad-filled websites. The router was back to normal by July 2011. The netbook itself had been switched to a safe DNS service in September 2010, so it was protected from then on.
3. **The Acer desktop (DESKTOP-A) was "acting up" because of adware**, not hackers. On 14 July 2011 a bundle of advertising browser add-ons ("Web Enhancements" and "Click Coupon") was installed, most likely hidden inside a free video-codec installer. These add-ons inject ads and coupons and change web pages, which matches the owner's memory that the problems were "mainly on web-sites". Windows Defender found and removed them on 15 January 2012. More toolbars arrived in November and December 2011.
4. **No sign of anyone remotely controlling any of the computers** was found, and no deeply hidden malware (rootkit) was found either.
5. **The DESKTOP-C desktop (#002) shows no sign of being compromised.** One leftover risk is an outdated Intel network driver that is known to be weak. It came from Intel's own software, and nothing misused it.
6. **Nothing shows an infection spreading between computers.** The worm-carrying USB stick was later plugged into the Acer desktop, and files were moved from the netbook to the desktop with Windows Easy Transfer in January 2012. But no infection is shown to have travelled either way. The records that could prove it either way partly no longer exist.

## 3. The computers' life stories

| Computer | Period | What it was |
|---|---|---|
| Netbook (#001) | about 2008 → Dec 2010 | Windows XP (worm infection 2009–2010) |
| | Dec 2010 → May 2012 | Windows 7 (activated with an activation-bypass tool) |
| | after 2014 | one brief use to copy photos and music |
| Acer desktop disk (#003) | Mar 2011 → Jan 2012 | **DESKTOP-A**, the owner's main desktop (adware problems) |
| | Jan 2012 → Aug 2017 | reinstalled as **DESKTOP-B** (no infections found) |
| | Aug 2017 → Mar 2022 | storage and backup drive for DESKTOP-C |
| DESKTOP-C disk (#002) | Aug 2017 → Mar 2022 | the owner's custom-built desktop (also named DESKTOP-C0 earlier); copied to a new SSD in March 2022 |

## 4. The router, in more detail

The router was a NETGEAR. Its unique network address shows it was the same device from 2010 until at least October 2014. In 2010 it was handing out the rogue DNS servers. How the criminals changed it cannot be seen from the computers. A common method was to log in with the router's factory-default password, and a program designed to do exactly that was found in the netbook's deleted files. Whether that program ever ran could not be proven.

When the Acer desktop was first switched on in March 2011, the router may or may not have been fixed yet. So the desktop may have used the rogue servers for a few weeks or months in spring 2011, but this cannot be determined. The adware problem started in July 2011, after the router was already back to normal, so the two are not connected.

On a few occasions in 2011 and 2012, the netbook and the desktop were plugged straight into the internet modem, skipping the router.

## 5. A password-recovery attempt in January 2012

Two days before the desktop was reinstalled, password-recovery tools were downloaded and installed on the netbook, together with a "password reset" boot disk and disc-burning software, but **no disc was actually burned**. The desktop, which was running at the time, showed only routine background activity and its passwords were not changed. It looks like an attempt to get back into a computer that wasn't completed, followed by reinstalling Windows. Which computer was the target, and who was at the keyboard, cannot be determined.

## 6. Other things worth knowing

- **Junk software:** several free media players and toolbars installed on the desktop in 2011 came with advertising software (three of them are flagged by 26–49 antivirus engines). A "DLL fixer" program on the netbook is classed as unwanted software.
- **Activation-bypass tools on the netbook:** a Windows 7 activator and a fake "keygen" were found; these are flagged by antivirus programs. One of them changed a startup file in a harmless way.
- **Other computers on the home network** (two other household PCs) appear only as ordinary home-network traffic (browsing shared folders and media). Nothing suggests they were used to break in.

## 7. What could not be determined

- How the worm first got onto the netbook in 2009.
- How and exactly when the router was changed, and exactly when it was fixed.
- Which installer brought the adware to the desktop (the file no longer exists).
- Who ran the password tools in January 2012, and on which computer.
- Some of the desktop's records from 2011 were overwritten by later use, including its user settings and security logs. So "nothing found" there means "nothing found in what survives".

---
*End of report (sanitised copy).*
