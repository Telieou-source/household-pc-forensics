# Household PC forensics: tools, methods and a sanitised case report

Tools and working methods from a private, owner-authorised examination of three old household computers
(a netbook and two desktop disks, Windows XP / 7 / 8.1 / 10 eras), done on a single Windows PC with
WSL2 (Kali) and no hardware write-blocker. Published as a worked example; all personal data is removed.

| Folder | Contents |
|---|---|
| `tools/` | Read-only scanners and parsers written for the case (Python 3, stdlib unless noted), each with a short README |
| `methodology/` | How the work was done: write protection on WSL, acquisition and verification, parallel scanning with overlap proofs, fragment-tolerant registry work, MFT-generation path resolution, the router-DNS method, and a log of mistakes and lessons |
| `reports/` | Sanitised combined report: technical and plain-language versions |
| `tests/` | Synthetic tests (all data generated at run time; nothing derived from evidence) |
| `homeguard/` | **HomeGuard**, a desktop app for Windows, macOS and Linux: security check, live network dashboard, intrusion detection with Suricata, whole-home monitoring with an optional sensor, and a phone page that works at home and away. See its [README](homeguard/README.md); installers are under [Releases](https://github.com/Telieou-source/household-pc-forensics/releases) |

Run the tests: `python3 -I tests/run_tests.py` (needs about 300 MB of temporary disk space).
HomeGuard has its own: `node homeguard/tests/run.js`.

## Requirements
- Python 3.8+
- libewf (`ewfmount`)
- The Sleuth Kit
- ntfs-3g
- ClamAV

Use only on systems and media you own or are authorised to examine.

## Ground rules used throughout
- Evidence is opened read-only (`O_RDONLY`, read-only loop devices, `ro,norecover` mounts); tools never write to the source.
- Every long job prints an explicit `DONE` line with totals; no silent caps on hit counts.
- Samples are never executed; malware checks are hash-only lookups (no uploads); static analysis only.
- Findings are labelled **[E]** evidence, **[I]** interpretation, **[T]** testimony.

## Not included
Evidence, images, carved files, samples, case notes and anything identifying the household. Names, hostnames,
serials, network identifiers and image hashes in the reports are replaced by neutral labels (DESKTOP-A, MAC-1, …).
Public indicators (malware hashes, DNSChanger ranges) are kept.
