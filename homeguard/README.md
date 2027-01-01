# HomeGuard

A free security app for your own computers and home network. It checks a computer's security settings, shows live network activity
in the style of a network security monitor, runs the [Suricata](https://suricata.io) intrusion detection engine, and can watch every
device in the house with a small sensor. Windows, macOS and Linux.

![Dashboard with simulated data](docs/dashboard.png)

*All screenshots show simulated data.*

**Contents:** [Quick start](#quick-start) · [What it does](#what-it-does) · [Intrusion detection](#intrusion-detection) ·
[Whole-home monitoring](#whole-home-monitoring) · [Claude](#claude-optional) · [Privacy](#privacy) · [Limits](#limits) ·
[Troubleshooting](#troubleshooting) · [Build](#build-from-source) · [Status](#status)

## Quick start

Download from [Releases](https://github.com/Telieou-source/household-pc-forensics/releases), or [build it yourself](#build-from-source).

| System | File | Install |
|---|---|---|
| Windows 10/11 | `HomeGuard-…-win-x64.exe` | Run it |
| Mac, Apple M chip | `HomeGuard-…-mac-arm64.zip` | Unzip, move to Applications |
| Mac, Intel | `HomeGuard-…-mac-x64.zip` | Unzip, move to Applications |
| Ubuntu, Debian, Mint | `HomeGuard-…-linux-amd64.deb` | `sudo apt install ./HomeGuard-…-linux-amd64.deb` |
| Other Linux | `HomeGuard-…-linux-x86_64.AppImage` | Make it executable, open it |
| Network sensor | `homeguard-sensor-…-all.deb` | See [Whole-home monitoring](#whole-home-monitoring) |

The builds are not signed by a registered publisher, so Windows and macOS warn before the first start. Compare the file with
`SHA256SUMS.txt` in the same release.

Then open HomeGuard and:
1. Watch the **Dashboard** fill in.
2. Press **Check this computer** and read the findings.
3. On **Home network**, press **This is my home** to be told when a new device joins.

## What it does

- **Security check:** antivirus, firewall, updates, accounts, remote access, DNS, hosts file, startup items, scheduled tasks, services
  and connections. Findings say whether they were observed or need your judgement, and anything that could not be checked is listed.
- **Live dashboard:** traffic, busiest programs, top destinations and ports, live connections, open ports, and alerts for unsigned
  programs online, unusual ports, new open ports, possible scans and regular check-ins.
- **What changed:** save a state you are happy with and see later what is new.
- **Fixes (Windows only):** a fixed list, such as turning on the firewall or stopping a startup program. Each opens a Windows box with
  the exact change, and No is the default. Startup, scheduled-task and IP-block changes can be undone.

| Differences by system | Windows | macOS | Linux |
|---|---|---|---|
| Updates | date of the last one | settings only | pending ones, apt systems only |
| Scheduled tasks | yes | your crontab | cron |
| Services | yes | as LaunchDaemons | systemd |
| Destination names | yes | addresses, or names while intrusion detection runs | same as macOS |
| Fixes | yes | steps are shown | steps are shown |

## Intrusion detection

![Intrusion detection with simulated alerts](docs/intrusion-detection.png)

Compares this computer's traffic with known attack patterns, using Suricata and the free Emerging Threats Open rules. It warns; it
does not block. Setup is on the app's **Intrusion detection** page.

- **Windows:** install [Npcap](https://npcap.com) with its default options and [Suricata](https://suricata.io/download/), press
  **Get rules**, then **Start detection**. Npcap may not be bundled with HomeGuard; its free license covers up to 5 computers.
  Detection runs only while HomeGuard is open.
- **macOS, Linux:** run Suricata as a service. HomeGuard reads its `eve.json`.
- Press **Test detection** (when HomeGuard runs Suricata itself) to see a harmless test alert.

## Whole-home monitoring

![Home network page with simulated devices](docs/home-network.png)

| Level | You get | You need |
|---|---|---|
| 1. Device list | What is connected, and a warning about new devices | The app |
| 2. Linked computers | Alerts from your other computers on one dashboard | The app on each, and its pairing code |
| 3. Network sensor | Suricata alerts and internet use for every device, including phones and TVs | A sensor computer and a managed switch |

**Linking:** press **Share** on one computer and paste its code on the other. Links work only inside the home, are encrypted with the
pairing code, and are read-only. Treat the code like a password.

**Sensor:** a router sends each device only its own traffic, so one computer cannot see the others. A sensor can, if a switch gives
it a copy of everything:

```
 internet ── router ──[1] managed switch [3]── Wi-Fi access point, computers, TV
                            │      │
          mirror of port 1 [7]    [8] normal port
                            │      │
                          sensor (2 network sockets)
```

1. Use a managed switch with port mirroring (SPAN) and an always-on Raspberry Pi 4/5 (4 GB or more) or other Debian/Ubuntu computer
   with Node.js 18 or newer. A USB network adapter works as the second socket.
2. If the router has built-in Wi-Fi, turn that off and use a separate access point, or wireless devices will be missed.
3. On the sensor:
   ```
   sudo apt install ./homeguard-sensor-0.5.0-all.deb
   sudo homeguard-sensor setup     # choose the mirror port, get the pairing code
   sudo homeguard-sensor status    # does it see more than one device?
   ```
4. Paste the code into HomeGuard under **Home network**.

The sensor service runs without root and refreshes its rules weekly. **Monitor only a network you run, and tell the people who use it.**

## Claude (optional)

`homeguard.mcpb` adds the security check to Claude Desktop: Settings > Extensions > Advanced settings > Install Extension. Results go to
Claude only when you ask for a check, with your account name, computer name, account IDs and obvious passwords hidden. Claude can ask
for a fix, but only your click on the computer makes it happen.

## Privacy

- No account, no telemetry. The app goes to the internet only when you press **Get rules** (rules.emergingthreats.net) or
  **Test detection** (one made-up DNS lookup). The sensor downloads rules by itself.
- Inside your home it looks for devices only when you ask, or regularly on the one network you mark as home.
- Linked computers and sensors send alerts, program names and totals, not lists of visited sites. An alert can name a site.
- Live history stays in memory. The saved state, device list, links and fix log stay in your user profile. Suricata's log is deleted
  when detection stops or the next time the app opens.

## Limits

- Not an antivirus, and a good result is not proof that a computer is clean. Software already running as you can hide from it.
- No file scan and no check of the router itself. The live dashboard covers TCP only, samples every 5 seconds and can miss very short
  connections. Encrypted content cannot be read.
- Some checks need admin rights and are then listed as not checked.
- An alert is a reason to look, not proof of an attack.

## Troubleshooting

| Problem | Try |
|---|---|
| `homeguard.mcpb` opens in Notepad | Install it from inside Claude Desktop, as above |
| "Suricata could not load Npcap" | Install Npcap, then start detection again |
| "Did not allow packet capture" on Windows | Reinstall Npcap without the "administrators only" option |
| A linked computer does not answer | Open HomeGuard there, check that sharing is on, and allow it on private networks in the firewall |
| A link stopped working | The other computer's address may have changed. Reserve it in the router and link again |
| The sensor sees only one device | Check the switch's mirror setting, and that Wi-Fi goes through the switch |
| The sensor is not running | `journalctl -u homeguard-sensor` |

## Build from source

Needs Node.js 22.12 or newer.

```
git clone https://github.com/Telieou-source/household-pc-forensics
cd household-pc-forensics/homeguard
npm install
npm start                  # run it
npm test                   # synthetic tests; set PWSH to a PowerShell 7 path to include the Windows scripts
npm run dist               # installers for this system, in dist/
sh sensor/build-deb.sh     # sensor package (needs dpkg-deb)
```

| Folder | Contents |
|---|---|
| `app/` | The window |
| `server/` | Checks, rules, monitor, Suricata, linking, and the Claude connector |
| `sensor/` | The network sensor |
| `tests/` | Synthetic tests |

## Status

Version 0.5.0, early software. Reports are welcome in [Issues](https://github.com/Telieou-source/household-pc-forensics/issues).

| Part | Tried on |
|---|---|
| Security check and dashboard | Windows; Linux in a test machine |
| Intrusion detection | Linux with Suricata 7.0.3; not yet confirmed on Windows |
| Home network, linking, sensor | A simulated network on Linux; not yet on a real switch or Raspberry Pi |
| macOS version | Builds, not yet run on a Mac |

## Credits

MIT license (see the repository). Uses [Electron](https://www.electronjs.org). Device makers come from
[oui-data](https://github.com/silverwind/oui-data) (BSD-2-Clause) and the IEEE list. Suricata, Npcap and the Emerging Threats rules are
separate downloads under their own licenses.
