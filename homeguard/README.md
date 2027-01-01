# HomeGuard

Security check for a **running** computer, as a desktop app for Windows, macOS and Linux. The rest of this repository examines
old disks offline; this part follows the same rules: read-only by default, say what was not checked, and label findings **[E]**
(observed) or **[I]** (needs a human look).

| | Windows 10/11 | macOS | Linux |
|---|---|---|---|
| Security settings, accounts, DNS, hosts file, startup items, connections | yes | yes | yes |
| Pending updates | date of last update | settings only | apt systems only |
| Scheduled tasks | yes | your crontab | cron |
| Services | yes | as LaunchDaemons | systemd |
| One-click fixes | yes, each confirmed in a Windows box | no, steps are shown | no, steps are shown |

**Dashboard:** a live view in the style of a network security monitor: traffic, most active programs, top destinations and ports,
live connections, open ports, and alerts for unsigned programs online, unusual ports, new open ports, possible scans and regular
check-ins. It samples every 5 seconds, so very short connections can be missed, and it sees who talks to where, not the content.
Destination names come from the Windows DNS cache; macOS and Linux show addresses. History lasts while the app is open.

**Install** from [Releases](https://github.com/Telieou-source/household-pc-forensics/releases). The macOS version has not been tried on a Mac yet.
- Windows: run `HomeGuard-…-win-x64.exe`. macOS: unzip (`arm64` for Apple M chips, `x64` for Intel) and move HomeGuard to Applications.
  Linux: `sudo apt install ./HomeGuard-…-linux-amd64.deb`, or make the AppImage executable and open it.
- The builds are not signed by a registered publisher, so Windows and macOS warn before the first start.

**Claude (optional):** `homeguard.mcpb` adds the same checks to Claude Desktop. Results go to Claude only when you ask for a
check, with your account name, computer name, account IDs and obvious passwords hidden. The desktop app sends nothing anywhere.

**Limits:** not an antivirus and not proof that a computer is clean. No file scan, UDP or router check. Some items need admin
rights and are then listed as not checked. On macOS, open ports of system programs are not visible. Software already running as you can hide from it.

**Build:** `npm install`, `npm start`, `npm test`, `npm run dist`. All test data is synthetic.
