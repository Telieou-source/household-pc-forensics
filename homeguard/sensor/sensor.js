#!/usr/bin/env node
'use strict';
// HomeGuard sensor: runs Suricata on a mirror port and shares its alerts and per-device totals with HomeGuard on another computer.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const lib = fs.existsSync(path.join(__dirname, 'server')) ? './server/' : '../server/';
const link = require(`${lib}link.js`); const { createIds } = require(`${lib}ids.js`);

const CONF = process.env.HOMEGUARD_SENSOR_CONF || '/etc/homeguard-sensor.conf'; const STATE = process.env.STATE_DIRECTORY || '/var/lib/homeguard-sensor'; const KEY = path.join(STATE, 'key');
const VERSION = '0.10.0'; const WEEK = 7 * 864e5; const UNIT = 'homeguard-sensor.service';
const conf = () => { const o = {}; try { for (const l of fs.readFileSync(CONF, 'utf8').split('\n')) { const m = /^([A-Z]+)=([\w.:-]+)$/.exec(l.trim()); if (m) o[m[1]] = m[2]; } } catch { /* not set up */ } return o; };
const port = () => +(conf().PORT || link.PORT);
const cards = () => fs.readdirSync('/sys/class/net').filter((n) => n !== 'lo' && fs.existsSync(`/sys/class/net/${n}/device`));
const addresses = () => Object.entries(os.networkInterfaces()).flatMap(([name, a]) => a.filter((x) => x.family === 'IPv4' && !x.internal && link.isLan(x.address)).map((x) => ({ name, address: x.address })));
const die = (t) => { console.error(t); process.exit(1); };
const rootOnly = () => { if (process.getuid() !== 0) die('Run this with sudo.'); };

async function runService() {
  const nic = conf().INTERFACE; if (!nic) die('Not set up yet. Run: sudo homeguard-sensor setup');
  if (!fs.existsSync(KEY)) fs.writeFileSync(KEY, link.newKey(), { mode: 0o600 });
  const ids = createIds({ dataDir: STATE, device: nic, canCapture: true, flows: true, names: false });
  const keepUp = async () => {
    const r = await ids.read();
    if (!r.rules || Date.now() - r.rules.at > WEEK) { if (!r.updating && Date.now() - (keepUp.tried || 0) > 3600000) { keepUp.tried = Date.now(); await ids.updateAndWait(); const q = await ids.read(); console.log(q.message); if (q.state !== 'off' && q.rules && (!r.rules || q.rules.at > r.rules.at)) ids.stop(); } }
    const s = await ids.read(); if (s.state === 'off' && s.rules) { if (s.message && s.message !== keepUp.said) { keepUp.said = s.message; console.log(s.message); } await ids.startAndWait(); }
  };
  await link.serve({ key: fs.readFileSync(KEY, 'utf8').trim(), port: port(), payload: async () => link.summary({ name: os.hostname(), kind: 'sensor', version: VERSION, monitor: null, ids: await ids.read(), alerts: ids.alerts() }) });
  console.log(`Sensor ready on ${nic}, port ${port()}.`);
  const loop = () => keepUp().catch((e) => console.error(e.message)).finally(() => setTimeout(loop, 30000)); loop();
  for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { ids.stop(); setTimeout(() => process.exit(0), 1500); });
}
function code() {
  rootOnly(); if (!fs.existsSync(KEY)) die('The sensor has not started yet. Run: sudo homeguard-sensor setup');
  const a = addresses().filter((x) => x.name !== conf().INTERFACE); if (!a.length) die('This sensor has no home network address. Connect its first network socket to your switch.');
  console.log('\nPaste this into HomeGuard under Home network > Linked computers and sensors:\n'); for (const x of a) console.log(`  ${link.makeCode(x.address, port(), fs.readFileSync(KEY, 'utf8').trim())}`);
  console.log('\nTreat it like a password. Give this sensor a fixed address in your router so the code keeps working.');
}
async function setup(given) {
  rootOnly(); const list = cards(); let nic = given; const used = addresses().map((x) => x.name);
  if (!nic) {
    console.log('Network sockets on this computer:'); for (const n of list) console.log(`  ${n}${used.includes(n) ? '  (in use for your home network)' : ''}`);
    const free = list.filter((n) => !used.includes(n)); const rl = require('readline').createInterface({ input: process.stdin, output: process.stdout });
    nic = (await new Promise((r) => rl.question(`Which one is plugged into the mirror port?${free.length === 1 ? ` [${free[0]}]` : ''} `, r))).trim() || (free.length === 1 ? free[0] : ''); rl.close();
  }
  if (!/^[\w.:-]{1,15}$/.test(nic || '') || !fs.existsSync(`/sys/class/net/${nic}`)) die('There is no network socket with that name.');
  if (used.includes(nic) && list.length > 1) console.log(`Note: ${nic} is also your home network connection. A separate socket for the mirror port works better.`);
  fs.writeFileSync(CONF, `INTERFACE=${nic}\nPORT=${port()}\n`);
  execFileSync('systemctl', ['enable', UNIT], { stdio: 'inherit' }); execFileSync('systemctl', ['restart', UNIT], { stdio: 'inherit' });
  for (let i = 0; i < 20 && !fs.existsSync(KEY); i++) await new Promise((r) => setTimeout(r, 500));
  code(); console.log('The detection rules are downloading now. Check in a few minutes with: sudo homeguard-sensor status');
  try { if (execFileSync('systemctl', ['is-active', 'suricata.service']).toString().trim() === 'active') console.log('\nA separate Suricata service is also running here. Unless you use it, turn it off to save memory:\n  sudo systemctl disable --now suricata'); } catch { /* not running */ }
}
async function status() {
  rootOnly(); if (!fs.existsSync(KEY)) die('Not set up yet. Run: sudo homeguard-sensor setup');
  const d = await link.fetchOnce({ host: '127.0.0.1', port: port(), key: fs.readFileSync(KEY, 'utf8').trim() }).catch((e) => die(`The sensor is not running. ${e.message}\nLook at: journalctl -u ${UNIT}`));
  console.log(`Detection: ${d.idsOn ? 'on' : 'off'}. ${d.ids || ''}`); console.log(`Devices seen using the internet: ${d.devices.length}${d.idsOn && d.devices.length < 2 ? '. If this stays below 2, check the mirror port on your switch.' : ''}`); console.log(`Alerts: ${d.alerts.length}`); for (const a of d.alerts.slice(0, 10)) console.log(`  ${a.severity.padEnd(6)} ${a.title} (${a.count})`);
}
const cmd = process.argv[2];
({ run: runService, setup: () => setup(process.argv[3]), code, status }[cmd] || (() => { console.log(`HomeGuard sensor ${VERSION}\n  sudo homeguard-sensor setup    choose the mirror port and start\n  sudo homeguard-sensor code     show the pairing code\n  sudo homeguard-sensor status   see whether it works`); }))();
