'use strict';
// Intrusion detection with Suricata (https://suricata.io), which the person installs separately.
// HomeGuard writes its own small Suricata configuration, runs it while the app is open, and reads its event log.
// Detection only: nothing is blocked. Packet contents are never written to disk.
const { spawn, execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const net = require('net');
const { isLan } = require('./link'); const { leastOf } = require('./rules');

const WIN = process.platform === 'win32';
const SEV = { 1: 'high', 2: 'medium', 3: 'low' };
const MAX_LOG = 300 * 1024 * 1024;
const LINKS = { suricata: 'https://suricata.io/download/', npcap: 'https://npcap.com/#download', rules: 'https://rules.emergingthreats.net/open/' };
// Rule groups for servers and factories, left out to save memory on a home computer.
const SKIP = /^(emerging-)?(web_server|web_specific_apps|sql|scada|scada_special|deleted|icmp|icmp_info)\.rules$/;
const TEST_NAME = 'homeguard-ids-test.example.com';
const TEST_RULE = `alert dns any any -> any any (msg:"HomeGuard test: detection is working"; dns.query; content:"${TEST_NAME}"; nocase; classtype:not-suspicious; sid:9000001; rev:1;)\n`;

const exists = (p) => { try { return fs.statSync(p).isFile(); } catch { return false; } };
function findSuricata() {
  const c = WIN ? [process.env.ProgramFiles, process.env.ProgramW6432, process.env['ProgramFiles(x86)']].filter(Boolean).map((d) => path.join(d, 'Suricata', 'suricata.exe'))
    : ['/usr/bin/suricata', '/usr/sbin/suricata', '/opt/homebrew/bin/suricata', '/usr/local/bin/suricata'];
  return c.find(exists) || null;
}
const npcapDir = () => path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'Npcap');
const hasNpcap = () => !WIN || exists(path.join(npcapDir(), 'wpcap.dll'));
const env = () => (WIN ? { ...process.env, PATH: `${npcapDir()};${process.env.PATH || process.env.Path || ''}` } : process.env);
const version = (exe) => new Promise((ok) => execFile(exe, ['-V'], { env: env(), timeout: 15000, windowsHide: true }, (_e, out, err) => { const m = /version (\d+\.\d+\.\d+)/.exec(`${out}${err}`); ok(m ? m[1] : null); }));
const interfaces = () => Object.entries(os.networkInterfaces()).flatMap(([name, a]) => a.filter((x) => x.family === 'IPv4' && !x.internal && !x.address.startsWith('169.254.')).map((x) => ({ name, address: x.address })));
// Which address the system would use for the internet. Connecting a UDP socket sends nothing.
const mainAddress = () => new Promise((ok) => { const s = require('dgram').createSocket('udp4'); const end = (v) => { try { s.close(); } catch { /* closed */ } ok(v); }; s.on('error', () => end(null)); s.connect(53, '192.0.2.1', () => end(s.address().address)); });

// Reads regular files out of a .tar buffer. Only plain names under rules/ are returned, so paths in the archive are never used.
function readTar(buf) {
  const out = new Map();
  for (let p = 0; p + 512 <= buf.length;) {
    const h = buf.subarray(p, p + 512); if (h[0] === 0) break;
    const name = h.toString('latin1', 0, 100).replace(/\0.*$/s, ''); const size = parseInt(h.toString('latin1', 124, 136).replace(/[\0 ]+$/, ''), 8);
    if (!Number.isSafeInteger(size) || size < 0 || p + 512 + size > buf.length) throw new Error('The rules file is damaged.');
    const m = /^(?:\.\/)?rules\/([\w.-]+)$/.exec(name);
    if (m && (h[156] === 0x30 || h[156] === 0)) out.set(m[1], buf.subarray(p + 512, p + 512 + size));
    p += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}
function joinRules(files) {
  let text = ''; let count = 0; const skipped = [];
  for (const [n, b] of [...files].sort((a, c) => (a[0] < c[0] ? -1 : 1))) {
    if (!n.endsWith('.rules')) continue;
    if (SKIP.test(n)) { skipped.push(n); continue; }
    const on = b.toString('utf8').split(/\r?\n/).filter((l) => /^(alert|drop|reject|pass)\s/.test(l)).map((l) => l.replace(/^(drop|reject)\b/, 'alert'));
    count += on.length; text += on.length ? `${on.join('\n')}\n` : '';
  }
  return { text, count, skipped };
}
function download(url, max = 100 * 1024 * 1024) {
  return new Promise((ok, bad) => {
    const q = require('https').get(url, { timeout: 30000, headers: { 'User-Agent': 'HomeGuard' } }, (r) => {
      if (r.statusCode !== 200) { r.resume(); return bad(new Error(`The rules site answered with code ${r.statusCode}.`)); }
      const c = []; let n = 0; r.on('data', (d) => { n += d.length; if (n > max) q.destroy(new Error('The rules file is larger than expected.')); else c.push(d); }); r.on('end', () => ok(Buffer.concat(c))); r.on('error', bad);
    });
    q.on('timeout', () => q.destroy(new Error('The rules site did not answer.'))); q.on('error', bad);
  });
}
function config({ dir, classification, reference, home, flows }) {
  const s = (v) => JSON.stringify(v); // a JSON string is a valid YAML string, backslashes included
  const srv = ['HTTP', 'SMTP', 'SQL', 'DNS', 'TELNET', 'DC'].map((n) => `    ${n}_SERVERS: "$HOME_NET"`).concat(['AIM_SERVERS'].map((n) => `    ${n}: "$EXTERNAL_NET"`), ['DNP3_SERVER', 'DNP3_CLIENT', 'MODBUS_CLIENT', 'MODBUS_SERVER', 'ENIP_CLIENT', 'ENIP_SERVER'].map((n) => `    ${n}: "$HOME_NET"`));
  return `%YAML 1.1
---
# Written by HomeGuard each time detection starts. Changes here are lost.
vars:
  address-groups:
    HOME_NET: ${s(`[${home.join(',')}]`)}
    EXTERNAL_NET: "!$HOME_NET"
${srv.join('\n')}
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544
    SIP_PORTS: "[5060, 5061]"
default-log-dir: ${s(dir)}
classification-file: ${s(classification)}
reference-config-file: ${s(reference)}
logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes
stats:
  enabled: no
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      ethernet: ${flows ? 'yes' : 'no'}
      types:
        - alert:
            payload: no
            packet: no
        - dns
        - tls
        - http
${flows ? '        - flow\n' : ''}app-layer:
  protocols:
    tls:
      enabled: yes
      ja3-fingerprints: yes
stream:
  checksum-validation: no
pcap:
  - interface: default
    checksum-checks: no
unix-command:
  enabled: no
host-mode: sniffer-only
detect:
  profile: low
`;
}

// Some rules rank high only for offices ("corporate privacy", such as Steam being used) while their authors mark them informational.
const informational = (a) => [].concat((a.metadata && a.metadata.signature_severity) || []).some((x) => /^informational$/i.test(x));

// Rules about app use that matter in an office. At home they are normal, so they rank low. Mining, remote control and hiding tools keep their rank.
const office = (a) => /corporate privacy/i.test(a.category || '') && /^ET (GAMES|CHAT|P2P|USER_AGENTS|INFO|POLICY) /.test(a.signature || '') && !/miner|mining|coin|remote|vnc|teamviewer|anydesk|vpn|proxy|\btor\b|tunnel/i.test(a.signature || '');
// Suricata's rule groups, in plain words.
const ABOUT = [[/corporate privacy/i, 'A rule written for workplaces that control which apps people use. At home it usually just means an app is being used.'], [/trojan|malware command/i, 'Looks like traffic that malware makes. Take this one seriously.'], [/targeted malicious|exploit kit|credential theft|phishing|social engineering/i, 'Looks like an attempt to trick or break into a device. Take this one seriously.'], [/administrator privilege|user privilege|web application attack/i, 'Looks like an attempt to break into a device or service.'], [/cryptocurrency|crypto ?currency|coin ?mining/i, 'Looks like a device mining digital coins. That is a problem unless you set it up.'], [/information leak/i, 'Something may have shown more about a device than it should.'], [/network scan|reconnaissance/i, 'Something is looking for open services. Expected if you run a scanner.'], [/denial of service/i, 'Looks like traffic meant to overload a device.'], [/potentially bad|bad traffic|misc attack/i, 'Unusual or from an address with a poor reputation. Often harmless, worth a look if it repeats.'], [/protocol command decode|protocol anomaly/i, 'Traffic that does not quite follow the rules. Usually a faulty or unusual program.'], [/not suspicious|misc activity|unknown traffic|device retrieving external/i, 'Noted for information. On its own this is rarely a problem.']];
const about = (c) => (ABOUT.find(([r]) => r.test(c || '')) || [])[1] || '';
const ownNow = () => new Set(Object.values(os.networkInterfaces()).flat().filter((x) => !x.internal).map((x) => x.address.replace(/%.*$/, '')));

// Turns Suricata's events into what the page shows.
class Events {
  constructor(onName = () => {}, { names = true, isHome = isLan, now = Date.now, own = ownNow, deviceOf = () => null } = {}) { this.now = now; this.own = own; this.ownAt = 0; this.deviceOf = deviceOf; this.variants = new Map(); this.onName = onName; this.keepNames = names; this.isHome = isHome; this.devices = new Map(); this.sigs = new Map(); this.names = []; this.total = 0; this.seen = { dns: 0, tls: 0, http: 0 }; }
  name(t, kind, name, ip, src) {
    if (!name || !this.keepNames) return; name = String(name).slice(0, 255);
    const last = this.names.find((x) => x.name === name && x.kind === kind); if (last) { last.count++; last.t = t; this.names.splice(this.names.indexOf(last), 1); this.names.unshift(last); return; }
    this.names.unshift({ t, kind, name, ip: ip || null, src: src || null, count: 1 }); if (this.names.length > 200) this.names.pop();
  }
  // The home device an alert is about: this computer, or another by hardware address where known.
  device(t, e) {
    if (!this.mine || t - this.ownAt > 10000) { this.mine = this.own(); this.ownAt = t; }
    const src = this.isHome(e.src_ip) || this.mine.has(e.src_ip); const ip = src ? e.src_ip : this.isHome(e.dest_ip) || this.mine.has(e.dest_ip) ? e.dest_ip : e.src_ip; const from = ip === e.src_ip;
    if (this.mine.has(ip)) return { key: 'self', title: 'this computer', port: from ? e.src_port : e.dest_port, remote: from ? e.dest_ip : e.src_ip };
    const mac = e.ether && (from ? e.ether.src_mac : e.ether.dest_mac); const k = this.deviceOf(ip, mac ? String(mac).toLowerCase() : null); return k || (mac ? { key: `mac:${String(mac).toLowerCase()}`, title: ip } : { key: `ip:${ip}`, title: ip || 'an unknown device' });
  }
  line(l) {
    let e; try { e = JSON.parse(l); } catch { return; }
    const t = this.now(); // events are read within seconds; Suricata on Windows can write the wrong UTC offset
    if (e.event_type === 'alert' && e.alert) {
      const a = e.alert; this.total++; const rule = `${a.gid || 1}:${a.signature_id}`; const dev = this.device(t, e);
      let site = (e.tls && e.tls.sni) || (e.http && e.http.hostname) || (e.dns && ((e.dns.query && e.dns.query[0] && e.dns.query[0].rrname) || (e.dns.queries && e.dns.queries[0] && e.dns.queries[0].rrname) || e.dns.rrname)) || null; if (site) site = String(site).toLowerCase().slice(0, 255);
      // One line per rule, device and site, so each can be marked on its own. After 12 sites the rest share a line.
      const group = `${rule}|${dev.key}`; let key = `${group}|${site || ''}`; let s = this.sigs.get(key); let many = false;
      if (!s && site) { const n = this.variants.get(group) || 0; if (n >= 12) { many = true; key = `${group}|*`; s = this.sigs.get(key); } else { this.variants.set(group, n + 1); if (this.variants.size > 5000) this.variants.delete(this.variants.keys().next().value); } }
      if (!s) { s = { rule, sid: a.signature_id, title: String(a.signature || 'Unnamed rule').slice(0, 300), category: a.category || '', about: a.signature_id === 9000001 ? '' : about(a.category), severity: a.signature_id === 9000001 || informational(a) ? 'info' : office(a) ? 'low' : SEV[a.severity] || 'info', first: t, count: 0, site: many ? null : site, device: dev.key }; this.sigs.set(key, s); if (this.sigs.size > 1000) { const [k, old] = leastOf(this.sigs); this.sigs.delete(k); if (old.site) { const g = `${old.rule}|${old.device}`; const n = this.variants.get(g) - 1; if (n > 0) this.variants.set(g, n); else this.variants.delete(g); } } }
      const ep = (ip, p) => (p ? (String(ip).includes(':') ? `[${ip}]:${p}` : `${ip}:${p}`) : ip || 'unknown');
      Object.assign(s, { last: t, from: ep(e.src_ip, e.src_port), to: ep(e.dest_ip, e.dest_port), proto: e.app_proto && e.app_proto !== 'failed' ? e.app_proto : e.proto, name: site, deviceName: dev.title }); s.count++;
      if (dev.key === 'self') { s.port = dev.port; s.remote = dev.remote; s.fresh = true; }
    } else if (e.event_type === 'flow' && e.flow) this.flow(t, e);
    else if (e.event_type === 'dns' && e.dns) {
      const d = e.dns; const q = d.rrname || (d.queries && d.queries[0] && d.queries[0].rrname);
      if (d.type === 'query' || d.type === 'request') { this.seen.dns++; this.name(t, 'DNS', q, null, e.src_ip); }
      for (const a of d.answers || []) if ((a.rrtype === 'A' || a.rrtype === 'AAAA') && a.rdata && q) this.onName(a.rdata, q);
    } else if (e.event_type === 'tls' && e.tls) { this.seen.tls++; this.name(t, 'TLS', e.tls.sni, e.dest_ip, e.src_ip); if (e.tls.sni) this.onName(e.dest_ip, e.tls.sni); } else if (e.event_type === 'http' && e.http) { this.seen.http++; this.name(t, 'HTTP', e.http.hostname, e.dest_ip, e.src_ip); }
  }
  // Adds a finished connection to the totals of each home device in it. Only traffic with the internet is counted.
  flow(t, e) {
    const src = this.isHome(e.src_ip); const dst = this.isHome(e.dest_ip); if (src === dst) return;
    const ip = src ? e.src_ip : e.dest_ip; const m = e.ether && (src ? e.ether.src_macs : e.ether.dest_macs); const mac = m && m[0] ? String(m[0]).toLowerCase() : null; const key = mac || ip;
    let d = this.devices.get(key); if (!d) { d = { mac, ips: [], down: 0, up: 0, flows: 0 }; this.devices.set(key, d); if (this.devices.size > 1000) this.devices.delete(this.devices.keys().next().value); }
    if (!d.ips.includes(ip)) { d.ips.unshift(ip); d.ips.sort((a, b) => a.includes(':') - b.includes(':')); if (d.ips.length > 6) d.ips.pop(); }
    const a = +e.flow.bytes_toserver || 0; const b = +e.flow.bytes_toclient || 0; d.up += src ? a : b; d.down += src ? b : a; d.flows++; d.last = t;
  }
  list() { const o = { high: 0, medium: 1, low: 2, info: 3 }; return [...this.sigs.values()].sort((x, y) => o[x.severity] - o[y.severity] || y.last - x.last); }
}

// Follows a growing log file.
function follow(file, fromEnd, onLine) {
  let pos = 0; let rest = Buffer.alloc(0); if (fromEnd) try { pos = fs.statSync(file).size; } catch { /* not there yet */ }
  const read = () => {
    let fd; try { fd = fs.openSync(file, 'r'); } catch { return 0; }
    try {
      const size = fs.fstatSync(fd).size; if (size < pos) { pos = 0; rest = Buffer.alloc(0); }
      for (let budget = 64; pos < size && budget; budget--) { const b = Buffer.alloc(Math.min(1 << 20, size - pos)); const n = fs.readSync(fd, b, 0, b.length, pos); if (!n) break; pos += n; rest = Buffer.concat([rest, b.subarray(0, n)]); let i; let s = 0; while ((i = rest.indexOf(10, s)) >= 0) { onLine(rest.toString('utf8', s, i)); s = i + 1; } rest = rest.subarray(s); if (rest.length > 1 << 22) rest = Buffer.alloc(0); }
      return size;
    } finally { fs.closeSync(fd); }
  };
  return read;
}

function createIds({ dataDir, redact = (x) => x, onName, fetch = download, who = () => null, deviceOf, tune = null, device = null, canCapture = WIN || process.getuid() === 0, flows = false, names = true } = {}) {
  const dir = path.join(dataDir, 'ids'); const F = (n) => path.join(dir, n); const LOG = F('eve.json');
  const info = { exe: null, version: null }; const fresh = () => new Events(onName, { names, isHome, deviceOf }); let ev; let state = 'off'; let message = ''; let child = null; let timer = null; let chosen = ''; let note = ''; let started = null; let tail = []; let updating = false; let stopping = null; let run = 0;
  const rulesMeta = () => { try { return JSON.parse(fs.readFileSync(F('rules.json'), 'utf8')); } catch { return null; } };
  const sharedLog = () => (WIN ? null : ['/var/log/suricata/eve.json', '/opt/homebrew/var/log/suricata/eve.json', '/usr/local/var/log/suricata/eve.json'].find((f) => { try { fs.accessSync(f, fs.constants.R_OK); return Date.now() - fs.statSync(f).mtimeMs < 3600000; } catch { return false; } }));
  const detect = async () => { const exe = findSuricata(); if (exe !== info.exe || (exe && !info.version)) { info.exe = exe; info.version = exe && hasNpcap() ? await version(exe) : null; } };
  const clean = () => { for (const f of [LOG, F('pid')]) try { fs.rmSync(f, { force: true }); } catch { /* still closing */ } };
  // This home's own IPv6 network (the first 64 bits of this computer's public addresses).
  const v6 = () => [...new Set(Object.values(os.networkInterfaces()).flat().filter((x) => x.family === 'IPv6' && !x.internal && /^[23]/.test(x.address)).map((x) => { const [a, b = ''] = x.address.split('::'); const l = a.split(':'); const r = b ? b.split(':') : []; return `${(x.address.includes('::') ? [...l, ...Array(8 - l.length - r.length).fill('0'), ...r] : l).slice(0, 4).join(':')}::`; }))];
  const own = new net.BlockList(); for (const p of v6()) own.addSubnet(p, 64, 'ipv6');
  const isHome = (a) => isLan(a) || (net.isIPv6(a || '') && own.check(a, 'ipv6'));
  ev = fresh();
  // Adds the program behind alerts about this computer, and what marking an alert as expected would cover.
  const listed = () => ev.list().map((s) => {
    if (s.fresh) { const p = who(s.port, s.remote); if (p) { s.program = p; if (p.sure) s.fresh = false; } }
    const { rule, site, device, deviceName, port, remote, fresh, program: p, ...a } = s;
    return { ...a, device: deviceName, program: p ? (p.sure ? `${p.name}${p.signer ? `, signed by ${p.signer}` : p.unsigned ? ', unsigned' : ''}` : `probably ${p.name} (it used the same address)`) : '', tune: s.sid === 9000001 ? null : { kind: 'ids', rule, device, deviceName, site } };
  });
  const endTimer = () => { clearInterval(timer); timer = null; };

  // If HomeGuard was killed while detection ran, end the Suricata it left behind (and only that one).
  function endLeftover() {
    let p; try { p = JSON.parse(fs.readFileSync(F('pid'), 'utf8')); } catch { return Promise.resolve(); }
    const check = WIN ? [path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tasklist.exe'), ['/FI', `PID eq ${+p.pid}`, '/FO', 'CSV', '/NH']] : ['/bin/ps', ['-p', String(+p.pid), '-o', 'args=']];
    return new Promise((ok) => execFile(check[0], check[1], { windowsHide: true, timeout: 10000 }, (_e, out) => { if (WIN ? /^"suricata\.exe"/i.test(String(out).trim()) : String(out).includes(F('suricata.yaml'))) try { process.kill(+p.pid); } catch { /* gone */ } setTimeout(ok, 300); }));
  }
  const explain = (code) => {
    const t = tail.join('\n');
    if (WIN && code === 3221225781) return 'Suricata could not load Npcap. Install Npcap, then try again.';
    if (/permission|not permitted|access is denied|CAP_NET/i.test(t)) return 'The system did not allow packet capture. On Windows, reinstall Npcap without the "administrators only" option. On macOS and Linux, run Suricata as a service (steps below).';
    const own = tail.filter((l) => !/signature|detect/i.test(l)); // a few skipped rules are normal
    const e = own.filter((l) => /^E: |error/i.test(l)).slice(-2).join(' ') || own.slice(-1).join('');
    return `Suricata stopped (code ${code}). ${e}`.slice(0, 600);
  };
  async function start() {
    if (state !== 'off') return; const me = ++run; const gone = () => me !== run; // Stop was pressed meanwhile
    state = 'starting'; message = ''; note = ''; tail = []; ev = fresh();
    try {
      if (stopping) await stopping;
      const shared = device ? null : sharedLog();
      if (shared) { const read = follow(shared, true, (l) => ev.line(l)); timer = setInterval(read, 2000); state = 'on'; note = `Reading the Suricata service on this computer (${shared}).`; started = Date.now(); return; }
      await detect();
      if (!info.exe) throw new Error('Suricata is not installed yet.'); if (!hasNpcap()) throw new Error('Npcap is not installed yet.');
      const meta = rulesMeta(); if (!meta || !exists(F('homeguard.rules'))) throw new Error('Get the detection rules first.');
      if (!canCapture) throw new Error('Packet capture needs administrator rights here. Run Suricata as a service instead (steps below); HomeGuard then reads its alerts.');
      const list = interfaces(); const pick = list.find((i) => i.address === chosen); const main = await mainAddress(); const nic = pick || list.find((i) => i.address === main) || list[0];
      if (!nic && !device) throw new Error('No network connection was found.');
      await endLeftover(); if (gone()) return; clean();
      // Suricata's own rule descriptions: next to the program on Windows, in its settings folder elsewhere; else the ones that came with the rules.
      const near = [path.dirname(info.exe), '/etc/suricata', '/opt/homebrew/etc/suricata', '/usr/local/etc/suricata', dir]; const cfg = (n) => (exists(F(n)) ? F(n) : near.map((d) => path.join(d, n)).find(exists)) || F(n);
      const mine = Object.values(os.networkInterfaces()).flat().filter((x) => !x.internal).map((x) => x.address.replace(/%.*$/, ''));
      const home = [...new Set(['192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12', '100.64.0.0/10', 'fe80::/10', 'fc00::/7', ...(device === 'lo' ? ['127.0.0.0/8'] : []), ...v6().map((p) => `${p}/64`), ...mine.filter((a) => require('./rules').isPublicIp(a))])];
      fs.writeFileSync(F('suricata.yaml'), config({ dir, classification: cfg('classification.config'), reference: cfg('reference.config'), home, flows }));
      const where = device || (WIN ? nic.address : nic.name);
      const p = spawn(info.exe, ['-c', F('suricata.yaml'), '-S', F('homeguard.rules'), '-l', dir, ...(WIN ? ['-i', where] : [`--pcap=${where}`])], { cwd: dir, env: env(), windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
      child = p; note = `Watching ${device || `${nic.name} (${nic.address})`}.`;
      const out = (d) => { for (const l of String(d).split(/\r?\n/)) if (l.trim()) { tail.push(l.trim()); if (tail.length > 40) tail.shift(); if (/engine started/i.test(l) && child === p && state === 'starting') { state = 'on'; started = Date.now(); } } };
      p.stdout.on('data', out); p.stderr.on('data', out);
      let over; stopping = new Promise((r) => { over = r; });
      p.on('spawn', () => fs.writeFileSync(F('pid'), JSON.stringify({ pid: p.pid })));
      const ended = (why) => { over(); stopping = null; if (child === p) { child = null; endTimer(); state = 'off'; message = why; } setTimeout(() => { if (!child) clean(); }, 200); };
      p.on('error', (e) => ended(e.message)); p.on('close', (c) => ended(explain(c)));
      const read = follow(LOG, false, (l) => ev.line(l));
      timer = setInterval(() => { if (read() > MAX_LOG) { const keep = ev; stop(); start().then(() => { ev = keep; }); } }, 2000);
    } catch (e) { if (!gone()) { state = 'off'; message = e.message; } }
  }
  function stop() { run++; endTimer(); const p = child; child = null; state = 'off'; note = ''; if (p) p.kill(); }
  async function update() {
    if (updating) return; updating = true; message = '';
    try {
      await detect(); const v = info.version || '7.0.3';
      const files = readTar(zlib.gunzipSync(await fetch(`https://rules.emergingthreats.net/open/suricata-${v}/emerging.rules.tar.gz`), { maxOutputLength: 600 * 1024 * 1024 }));
      const r = joinRules(files); if (r.count < 100) throw new Error('The rules file had far fewer rules than expected, so the old rules were kept.');
      fs.mkdirSync(dir, { recursive: true });
      for (const n of ['classification.config', 'reference.config']) if (files.has(n)) fs.writeFileSync(F(n), files.get(n));
      fs.writeFileSync(F('new.rules'), TEST_RULE + r.text); fs.renameSync(F('new.rules'), F('homeguard.rules')); fs.writeFileSync(F('rules.json'), JSON.stringify({ at: Date.now(), count: r.count }));
      message = `${r.count.toLocaleString('en-US')} rules are ready.${state === 'off' ? '' : ' Stop and start detection to use them.'}`;
    } catch (e) { message = `The rules were not updated. ${e.message}`; } finally { updating = false; }
  }
  endLeftover().then(() => { if (!child) clean(); }); // after a crash or a normal close
  return {
    start() { start(); }, stop, update() { update(); }, startAndWait: start, updateAndWait: update,
    choose(a) { chosen = String((a && a.address) || ''); },
    clear() { ev = fresh(); },
    // One ordinary DNS lookup of a made-up name; a built-in rule looks for it.
    test() { message = 'Test sent. An alert called "HomeGuard test" should appear below within a few seconds.'; const r = new (require('dns').Resolver)({ timeout: 3000, tries: 1 }); r.resolve4(TEST_NAME, () => {}); },
    alerts() { return state === 'on' || ev.total ? listed().map((a) => ({ about: a.about, tune: a.tune, severity: a.severity, title: `IDS: ${a.title}`, detail: `${a.from} to ${a.to}${a.name ? ` (${a.name})` : ''}${a.category ? `. ${a.category}` : ''}.${a.program ? ` Program on that computer: ${a.program}.` : ''}`, first: a.first, last: a.last, count: a.count })) : []; },
    async read() {
      if (state === 'off') await detect(); const list = tune ? tune.split(listed()) : listed(); const rules = rulesMeta();
      return redact({ state, message, note, started, updating, platform: process.platform, installed: !!info.exe, version: info.version, npcap: hasNpcap(), shared: !!sharedLog(), root: !WIN && canCapture, rules, interfaces: interfaces(), chosen, total: ev.total, seen: ev.seen, signatures: list.length, alerts: list.slice(0, 200), names: ev.names.slice(0, 150), devices: [...ev.devices.values()].sort((a, b) => b.down + b.up - a.down - a.up).slice(0, 300) });
    },
  };
}
module.exports = { createIds, Events, readTar, joinRules, config, follow, LINKS, TEST_NAME };
