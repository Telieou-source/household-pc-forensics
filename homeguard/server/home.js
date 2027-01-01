'use strict';
// The home network: which devices are on it, and HomeGuard on other computers and sensors linked to this one.
const { execFile } = require('child_process');
const dgram = require('dgram');
const fs = require('fs');
const os = require('os');
const path = require('path');
const link = require('./link');

const WIN = process.platform === 'win32'; const SCAN_EVERY = 5 * 60000;
const num = (ip) => ip.split('.').reduce((a, x) => a * 256 + +x, 0); const dot = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');
const sys32 = (f) => path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', f);
const run = (c, a) => new Promise((ok) => execFile(c, a, { timeout: 10000, windowsHide: true, maxBuffer: 1 << 22, env: { ...process.env, LC_ALL: 'C' } }, (_e, out) => ok(String(out || ''))));

let makers = null;
function maker(mac) {
  if (!makers) { makers = new Map(); for (const [n, p] of Object.entries(require('./makers.json'))) for (let i = 0; i < p.length; i += 6) makers.set(p.slice(i, i + 6), n); }
  return makers.get(mac.replace(/:/g, '').slice(0, 6).toUpperCase()) || null;
}
const isRandom = (mac) => (parseInt(mac.slice(0, 2), 16) & 2) === 2; // phones use made-up addresses for privacy

// Reads "address, hardware address" pairs from arp output of any system and language.
function parseArp(t) {
  const out = new Map();
  for (const l of t.split('\n')) {
    const ip = /(?:^|[\s(])(\d{1,3}(?:\.\d{1,3}){3})(?=[\s)])/.exec(l); const m = /(?:^|\s)((?:[0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2})(?=\s|$)/i.exec(l); if (!ip || !m) continue;
    const f = l.trim().split(/\s+/); if (f[2] === '0x0') continue; // Linux: incomplete
    const mac = m[1].toLowerCase().split(/[:-]/).map((x) => x.padStart(2, '0')).join(':');
    if (mac === '00:00:00:00:00:00' || parseInt(mac.slice(0, 2), 16) & 1) continue; // empty, broadcast, multicast
    out.set(ip[1], mac);
  }
  return out;
}
const readArp = async () => parseArp(process.platform === 'linux' ? fs.readFileSync('/proc/net/arp', 'utf8') : await run(WIN ? sys32('arp.exe') : '/usr/sbin/arp', WIN ? ['-a'] : ['-an']));
async function gateway() {
  if (WIN) { const r = [...(await run(sys32('route.exe'), ['print', '-4', '0.0.0.0'])).matchAll(/^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d[\d.]+)\s+(\d[\d.]+)\s+(\d+)/gm)].sort((a, b) => a[3] - b[3])[0]; return r ? r[1] : null; }
  if (process.platform === 'darwin') { const m = /gateway:\s*(\d[\d.]+)/.exec(await run('/sbin/route', ['-n', 'get', 'default'])); return m ? m[1] : null; }
  const r = fs.readFileSync('/proc/net/route', 'utf8').split('\n').slice(1).map((l) => l.split('\t')).filter((f) => f[1] === '00000000' && f[2] !== '00000000').sort((a, b) => a[6] - b[6])[0];
  return r ? r[2].match(/../g).reverse().map((h) => parseInt(h, 16)).join('.') : null;
}
function subnetOf(gw) { // the network this computer shares with its router
  for (const [name, l] of Object.entries(os.networkInterfaces())) for (const a of l) {
    if (a.family !== 'IPv4' || a.internal || !link.isLan(a.address)) continue;
    const bits = a.netmask.split('.').reduce((n, x) => n + (+x).toString(2).replace(/0/g, '').length, 0); const size = 2 ** (32 - bits); const base = Math.floor(num(a.address) / size) * size;
    if (num(gw) >= base && num(gw) < base + size) return { name, address: a.address, mac: a.mac, bits, base, size, cidr: `${dot(base)}/${bits}` };
  }
  return null;
}
// One tiny UDP packet to each address makes the system ask "who has it?"; whoever is there answers. No ports are probed.
async function knock(n) {
  const first = n.size > 1024 ? Math.floor(num(n.address) / 256) * 256 : n.base; const size = Math.min(n.size, 1024);
  const s = dgram.createSocket('udp4'); s.on('error', () => {}); await new Promise((r) => s.bind(0, n.address, r));
  for (let i = 1; i < size - 1; i++) { const ip = dot(first + i); if (ip !== n.address) await new Promise((r) => s.send('', 9, ip, () => r())); if (i % 64 === 0) await new Promise((r) => setTimeout(r, 40)); }
  await new Promise((r) => setTimeout(r, 1800)); try { s.close(); } catch { /* closed */ }
}
const routerName = (ip, gw) => new Promise((ok) => { const r = new (require('dns').Resolver)({ timeout: 1500, tries: 1 }); try { r.setServers([gw]); r.reverse(ip, (e, n) => ok(!e && n && n[0] ? n[0].replace(/\.(lan|home|local|localdomain|home\.arpa|fritz\.box)\.?$/i, '').slice(0, 80) : null)); } catch { ok(null); } });

function createHome({ dataDir, seal = (x) => x, unseal = (x) => x, name = os.hostname(), version = '', getMonitor = () => null, getIds = async () => null, getAlerts = () => [], probe = null } = {}) {
  const FILE = path.join(dataDir, 'network.json'); let st = { home: null, devices: {}, links: [], share: null }; let message = ''; let scanning = false; let net = null; let server = null; const live = new Map(); let timers = [];
  try { st = { ...st, ...JSON.parse(fs.readFileSync(FILE, 'utf8')) }; } catch (e) { if (e.code !== 'ENOENT') { message = 'The saved network list could not be read, so a new one was started.'; try { fs.renameSync(FILE, `${FILE}.damaged`); } catch { /* keep going */ } } }
  const save = () => { fs.mkdirSync(dataDir, { recursive: true }); fs.writeFileSync(`${FILE}.tmp`, JSON.stringify({ ...st, devices: Object.fromEntries(Object.entries(st.devices).filter(([, d]) => st.home && d.net === st.home)) }, null, 1), { mode: 0o600 }); fs.renameSync(`${FILE}.tmp`, FILE); };
  const look = probe || (async (active) => { const gw = await gateway(); const n = gw && subnetOf(gw); if (!n) return null; if (active) await knock(n); const arp = await readArp(); return { ...n, gateway: gw, gatewayMac: arp.get(gw) || null, arp, name: (ip) => routerName(ip, gw) }; });
  const atHome = () => !!(net && st.home && net.gatewayMac === st.home);

  async function scan(active) {
    if (scanning) return; scanning = true;
    try {
      const n = await look(active); net = n; if (!n) { message = 'This computer is not connected to a home network right now.'; return; }
      if (message.startsWith('This computer is not')) message = '';
      if (!active) return;
      const t = Date.now(); const found = [...n.arp].filter(([ip]) => num(ip) > n.base && num(ip) < n.base + n.size - 1); const watched = atHome();
      for (const [ip, mac] of found) {
        let d = st.devices[mac]; if (!d) d = st.devices[mac] = { first: t, known: !watched, label: '' };
        // Forgotten unless the person marked this as home: lists from cafes and hotels are not kept.
        d.ip = ip; d.last = t; d.net = n.gatewayMac; if (!d.name || t - (d.asked || 0) > 864e5) { d.asked = t; d.name = (await n.name(ip)) || d.name || null; }
      }
      if (n.mac && st.devices[n.mac] === undefined) st.devices[n.mac] = { first: t, known: true, label: '', name };
      if (n.mac) Object.assign(st.devices[n.mac], { ip: n.address, last: t, net: n.gatewayMac, known: true });
      if (watched) save();
    } catch (e) { message = `Looking for devices failed. ${e.message}`; } finally { scanning = false; }
  }
  const mine = () => Object.entries(st.devices).filter(([, d]) => net && d.net === net.gatewayMac);
  const title = (mac, d) => d.label || d.name || (maker(mac) ? `${maker(mac)} device` : isRandom(mac) ? 'Phone or tablet (private address)' : 'Unknown device');

  // On another computer, "this computer" means that one. Its devices get the names used here.
  const linked = (l, t) => { if (t.device === 'self' || t.kind === 'own') return { ...t, device: `link:${l.id}`, deviceName: l.name }; const k = /^mac:/.test(t.device) ? who(null, t.device.slice(4)) : null; return k ? { ...t, deviceName: k.title } : t; };
  const who = (ip, mac) => { const d = mac ? st.devices[mac] && [mac, st.devices[mac]] : mine().find(([, x]) => x.ip === ip); return d ? { key: `mac:${d[0]}`, title: title(d[0], d[1]) } : null; };
  async function poll() {
    await Promise.all(st.links.map(async (l) => {
      const e = live.get(l.id) || {}; if (e.busy) return; e.busy = true; live.set(l.id, e);
      try { e.data = await link.fetchOnce({ host: l.host, port: l.port, key: unseal(l.key) }); e.ok = Date.now(); e.error = null; if (l.name !== e.data.name) { l.name = e.data.name; save(); } } catch (x) { e.error = x.message; } e.busy = false;
    }));
  }
  async function shareOn(save_ = true) {
    if (server) return; const s = st.share || { key: seal(link.newKey()), port: link.PORT };
    try { server = await link.serve({ key: unseal(s.key), port: s.port, payload: async () => { const m = getMonitor(); const i = await getIds(); return link.summary({ name, kind: 'computer', version, monitor: m, ids: i, alerts: getAlerts() }); } }); st.share = { ...s, on: true }; if (save_) save(); message = ''; } catch (e) { message = e.code === 'EADDRINUSE' ? `Another program is using port ${s.port}, so sharing could not start.` : `Sharing could not start. ${e.message}`; }
  }
  const api = {
    start() { scan(false).then(() => atHome() && scan(true)); timers = [setInterval(async () => { await scan(false); if (atHome()) scan(true); }, SCAN_EVERY), setInterval(poll, 5000)]; poll(); if (st.share && st.share.on) shareOn(false); },
    stop() { timers.forEach(clearInterval); timers = []; if (server) { server.close(); server = null; } },
    address: () => (net ? net.address : null), who,
    scan: () => { scan(true); }, scanAndWait: () => scan(true), poll,
    async setHome(on) { if (!on) { st.home = null; save(); return; } await scan(true); if (!net || !net.gatewayMac) throw new Error('The router could not be identified. Check the connection and try again.'); st.home = net.gatewayMac; for (const [m, d] of Object.entries(st.devices)) { if (d.net === st.home) d.known = true; else delete st.devices[m]; } save(); },
    label({ mac, label }) { const d = st.devices[mac]; if (d) { d.label = String(label || '').slice(0, 60); if (d.label) d.known = true; if (st.home) save(); } },
    known(mac) { if (st.devices[mac]) { st.devices[mac].known = true; save(); } },
    forget(mac) { delete st.devices[mac]; save(); },
    async add(code) { const c = link.parseCode(code); if (st.links.length >= 30) throw new Error('30 links is the limit.'); const d = await link.fetchOnce(c); st.links = st.links.filter((l) => !(l.host === c.host && l.port === c.port)); const l = { id: require('crypto').randomUUID(), name: d.name, host: c.host, port: c.port, key: seal(c.key) }; st.links.push(l); live.set(l.id, { data: d, ok: Date.now(), error: null }); save(); },
    remove(id) { st.links = st.links.filter((l) => l.id !== id); live.delete(id); save(); },
    shareOn: () => shareOn(), shareOff() { if (server) { server.close(); server = null; } if (st.share) { st.share = null; save(); } }, // a new code next time, so old links stop working
    alerts() {
      const out = atHome() ? mine().filter(([, d]) => !d.known).map(([mac, d]) => ({ severity: 'medium', title: `New device on your network: ${title(mac, d)}`, detail: `${d.ip}, hardware address ${mac}${maker(mac) ? `, made by ${maker(mac)}` : ''}. If you do not recognise it, change your Wi-Fi password.`, first: d.first, last: d.first, count: 1 })) : [];
      for (const l of st.links) { const e = live.get(l.id); if (e && e.data) out.push(...e.data.alerts.map((a) => ({ ...a, title: `${l.name}: ${a.title}`, tune: a.tune && linked(l, a.tune) }))); }
      return out;
    },
    read() {
      const devs = mine().map(([mac, d]) => ({ mac, ip: d.ip, title: title(mac, d), label: d.label, maker: maker(mac), random: isRandom(mac), first: d.first, last: d.last, known: d.known, online: Date.now() - d.last < SCAN_EVERY * 2.2, self: !!net && mac === net.mac, router: !!net && mac === net.gatewayMac })).sort((a, b) => a.known - b.known || num(a.ip) - num(b.ip));
      const byKey = new Map(devs.flatMap((d) => [[d.mac, d], [d.ip, d]]));
      const links = st.links.map((l) => { const e = live.get(l.id) || {}; const x = e.data || null; return { id: l.id, name: l.name, host: l.host, error: e.error || null, ok: e.ok || null, kind: x && x.kind, now: x && x.now, idsOn: !!x && x.idsOn, ids: x && x.ids, programs: x ? x.programs : [], alerts: x ? x.alerts.filter((a) => a.severity === 'high' || a.severity === 'medium').length : 0 }; });
      const traffic = st.links.flatMap((l) => { const x = (live.get(l.id) || {}).data; return x && x.kind === 'sensor' ? [{ sensor: l.name, on: x.idsOn, devices: x.devices.map((v) => { const d = byKey.get(v.mac) || v.ips.map((i) => byKey.get(i)).find(Boolean); return { ...v, title: d ? d.title : v.mac && maker(v.mac) ? `${maker(v.mac)} device` : 'Unknown device' }; }).sort((a, b) => b.down + b.up - a.down - a.up) }] : []; });
      const own6 = Object.values(os.networkInterfaces()).flat().filter((x) => x.family === 'IPv6' && !x.internal && /^[23]/.test(x.address)).map((x) => x.address);
      return { own6, net: net && { cidr: net.cidr, gateway: net.gateway, big: net.size > 1024 }, home: atHome(), homeElsewhere: !!st.home && !atHome(), scanning, message, devices: devs, links, traffic, share: server && st.share ? link.makeCode(net ? net.address : '?', st.share.port, unseal(st.share.key)) : null };
    },
  };
  return api;
}
module.exports = { createHome, parseArp, gateway, subnetOf, maker, isRandom };
