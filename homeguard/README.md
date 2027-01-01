# HomeGuard

A free security app for your own computers and home network. It checks a computer's security settings, shows live network activity
in the style of a network security monitor, runs the [Suricata](https://suricata.io) intrusion detection engine, and can watch every
device in the house with a small sensor. Windows, macOS and Linux.

![Dashboard with simulated data](docs/dashboard.png)

*All screenshots show simulated data.*

**Contents:** [Quick start](#quick-start) · [What it does](#what-it-does) · [Intrusion detection](#intrusion-detection) ·
[Whole-home monitoring](#whole-home-monitoring) · [Tuning alerts](#tuning-alerts) · [Phones](#phones-iphone-ipad-android) · [Claude](#claude-optional) · [Privacy](#privacy) · [Limits](#limits) ·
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
- **Tune alerts:** mark a harmless alert as **Expected** and it stops taking your attention. See [Tuning alerts](#tuning-alerts).
- **Copy or ask an AI about alerts:** every alert has **Copy** and **Ask AI**. You see the exact text first, with home addresses, device
  names and computer names hidden, and paste it into Claude or any other AI yourself. The app sends nothing.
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
   sudo apt install ./homeguard-sensor-0.10.1-all.deb
   sudo homeguard-sensor setup     # choose the mirror port, get the pairing code
   sudo homeguard-sensor status    # does it see more than one device?
   ```
4. Paste the code into HomeGuard under **Home network**.

The sensor service runs without root and refreshes its rules weekly. **Monitor only a network you run, and tell the people who use it.**

## Tuning alerts

Some alerts are right but harmless, such as Steam being used. Press **Expected** on one and choose what it covers, narrowest first: this
rule on this device for this site, this rule on this device, or this rule everywhere. You can add a reason and an end date.

- Expected alerts are hidden, not deleted. The Dashboard counts them under **Expected alerts**, where **Show again** undoes it.
- A more serious alert from the same rule is always shown.
- High alerts get only the narrowest choice, need a confirmation, and come back after 30 days at most.
- Choices are made only by a click in HomeGuard. Text inside an alert cannot make one.
- Linked computers and sensors still send everything, so each HomeGuard decides for itself what to hide.

Alerts also say in plain words what they mean and, for this computer, which program was behind the traffic when HomeGuard saw it. Very
short connections can be missed. Workplace rules about games, chat and similar apps rank low. HomeGuard keeps up to 1,000 alert lines; when
that is full, the least serious ones make room first.

## Phones (iPhone, iPad, Android)

See your home network from a phone. On the computer, open **Home network > See it on your phone** and press **Add a phone**. Scan the square
code with the phone's camera and tap the link. The phone adds itself and shows devices, alerts, traffic and linked computers. It cannot
change anything.

**Keep it as an app.** The phone shows the steps after it is added.

- **iPhone, iPad:** Share > **Add to Home Screen**. The icon adds itself the first time you open it.
- **Android:** install the HomeGuard certificate once (the page has the button and the steps), then tap **Install HomeGuard**. Without the
  certificate, **Add to Home screen** gives an icon that opens in a Chrome tab.

Good to know:

- Off until you turn it on, and answers only addresses inside your home, plus your own Tailscale network if you allow it. Each phone has its own key, which you can remove.
- Works while the computer is on with HomeGuard open. Nothing goes through a cloud service unless you allow access from away. There are no
  push notifications. When you install the Android app, Chrome asks Google to build it, which sends Google the app's name,
  icon and home address, but no key and none of your data.
- The first time, the browser warns that the connection is not private, because the computer makes its own certificate. Continue only for
  the exact address shown in HomeGuard. The traffic is still encrypted.
- The certificate is limited to home network addresses and, if used, this computer's Tailscale address, and the key that made it is never saved, so it cannot be used to imitate other
  sites. HomeGuard shows its fingerprint to compare. To undo it, remove the certificate in the phone's settings.
- If the router gives the computer another address, the icon stops working. Reserve the address in the router, or scan a new code.

### Away from home

HomeGuard has a private link built in, made with [Tailscale](https://tailscale.com)'s open-source library. The phone then works anywhere,
without opening a port on your router and without installing anything else on the computer.

1. In HomeGuard, open **See it on your phone > Away from home** and press **Turn on access from away**. Your browser opens Tailscale's
   sign-in page. Sign in or make a free account.
2. Get the Tailscale app on the phone (HomeGuard shows a square code for it) and sign in with the same account. Phones only let a real app
   make a private link, so this part cannot be built in.
3. Press **Add a phone** and scan the HomeGuard square, even if the phone was added before. The address is new, and so is the certificate.

Good to know:

- Off by default. The link passes on the phone page and nothing else on your computer, and each phone still needs its own key.
- Anyone you share your Tailscale network with can reach the page but sees nothing without a code.
- The computer must be on and awake, with HomeGuard open. Tailscale asks for a new sign-in from time to time, normally every 180 days.
- Tailscale is a separate company with its own account, terms and privacy policy. It sees your devices' names and addresses, not the
  page. The link's activity logs are turned off. Its saved keys are encrypted, like HomeGuard's other keys. **Sign out** removes this computer from your network there.
- If the Tailscale app is already connected on the computer, HomeGuard uses that instead.
- **Never forward HomeGuard's port on your router.**
- **From 0.9.0 or 0.10.0:** the saved link keys are encrypted the first time the link starts again. You stay signed in.

HomeGuard is not made or endorsed by Tailscale. To build the link from source: install [Go](https://go.dev) and run `npm run link`.

## Claude (optional)

`homeguard.mcpb` adds the security check to Claude Desktop: Settings > Extensions > Advanced settings > Install Extension. Results go to
Claude only when you ask for a check, with your account name, computer name, account IDs and obvious passwords hidden. Claude can ask
for a fix, but only your click on the computer makes it happen.

## Privacy

- No account, no telemetry. The app goes to the internet only when you press **Get rules** (rules.emergingthreats.net) or
  **Test detection** (one made-up DNS lookup). The sensor downloads rules by itself.
- Inside your home it looks for devices only when you ask, or regularly on the one network you mark as home.
- The phone page is for phones you add yourself, and shows them the same alerts as the Dashboard.
- Linked computers and sensors send alerts, program names and totals, not lists of visited sites. An alert can name a site.
- Live history stays in memory. The saved state, device list, links and fix log stay in your user profile. Suricata's log is deleted
  when detection stops or the next time the app opens.

## Limits

- Not an antivirus, and a good result is not proof that a computer is clean. Software already running as you can hide from it.
- No file scan and no check of the router itself. The live dashboard covers TCP only, samples every 5 seconds and can miss very short
  connections. Encrypted content cannot be read.
- Some checks need admin rights and are then listed as not checked.
- An alert is a reason to look, not proof of an attack.
- **Ask AI** hides home addresses, hardware addresses, known device names, names such as `printer.local` and account names in paths. It cannot
  know every private word, so read the text before you paste it.

## Troubleshooting

| Problem | Try |
|---|---|
| `homeguard.mcpb` opens in Notepad | Install it from inside Claude Desktop, as above |
| "Suricata could not load Npcap" | Install Npcap, then start detection again |
| "Did not allow packet capture" on Windows | Reinstall Npcap without the "administrators only" option |
| A linked computer does not answer | Open HomeGuard there, check that sharing is on, and allow it on private networks in the firewall |
| A link stopped working | The other computer's address may have changed. Reserve it in the router and link again |
| The phone cannot open the page away from home | Check that Tailscale is connected on the phone and that HomeGuard says **Away from home: on** |
| The phone cannot open the page | Use the home Wi-Fi, not mobile data or a guest network, and allow HomeGuard on private networks in the firewall |
| It worked before on a network that Windows calls public | The Windows installer limits HomeGuard's firewall rule to private networks. Set your home network to **Private** in Windows settings |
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
npm run link               # private link for access from away (needs Go)
npm run dist               # installers for this system, in dist/
sh sensor/build-deb.sh     # sensor package (needs dpkg-deb)
```

| Folder | Contents |
|---|---|
| `app/` | The window |
| `server/` | Checks, rules, monitor, Suricata, linking, and the Claude connector |
| `link/` | The private link for access from away (Go) |
| `build/` | Windows installer step for the firewall |
| `sensor/` | The network sensor |
| `tests/` | Synthetic tests |

## Status

Version 0.10.1, early software. Reports are welcome in [Issues](https://github.com/Telieou-source/household-pc-forensics/issues).

| Part | Tried on |
|---|---|
| Security check and dashboard | Windows; Linux in a test machine |
| Intrusion detection | Windows with Suricata 8.0.9; Linux with Suricata 7.0.3 |
| Home network, linking, sensor | A simulated network on Linux; not yet on a real switch or Raspberry Pi |
| Phone page | Simulated phone sizes in a browser; not yet on a real iPhone or Android phone |
| Link away from home | Linux, over a real encrypted link to a stand-in server; Windows up to Tailscale's sign-in page; not yet with a real Tailscale account |
| macOS version | Builds, not yet run on a Mac |

## Credits

MIT license (see the repository). Uses [Electron](https://www.electronjs.org) and
[qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT). The private link uses
[Tailscale](https://github.com/tailscale/tailscale) (BSD-3-Clause) and its dependencies, listed in `link/LICENSES.txt`. Device makers come from
[oui-data](https://github.com/silverwind/oui-data) (BSD-2-Clause) and the IEEE list. Suricata, Npcap and the Emerging Threats rules are
separate downloads under their own licenses.
