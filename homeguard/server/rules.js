'use strict';
// Turns a raw snapshot into findings. Labels follow the repository's ground rules:
// [E] = directly observed on this PC, [I] = interpretation that needs a human look.

// FBI-published DNSChanger rogue resolver ranges (see methodology/06-router-dns-method.md).
const ROGUE_DNS = [['85.255.112.0', 20], ['67.210.0.0', 20], ['93.188.160.0', 21], ['77.67.83.0', 24], ['213.109.64.0', 20], ['64.28.176.0', 20]];

const ip4 = (s) => {
  const m = /^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i.exec(s || '');
  if (!m || m.slice(1).some((x) => +x > 255)) return null;
  return m.slice(1).reduce((a, x) => a * 256 + +x, 0);
};
const inNet = (n, [net, bits]) => Math.floor(n / 2 ** (32 - bits)) === Math.floor(ip4(net) / 2 ** (32 - bits));
const PRIVATE = [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16], ['224.0.0.0', 3]];

function isPublicIp(s) {
  const n = ip4(s);
  if (n !== null) return !PRIVATE.some((p) => inNet(n, p));
  return require('net').isIPv6(s || '') && /^[23]/.test(s); // global unicast 2000::/3
}
const isRogueDns = (s) => { const n = ip4(s); return n !== null && ROGUE_DNS.some((r) => inNet(n, r)); };
const loopback = (s) => /^(127\.|0\.0\.0\.0$|::1?$)/.test(s || '');

const RISKY_DIR = /\\(temp|tmp|downloads|public|appdata|programdata|\$recycle\.bin)\\/i;
const RISKY_CMD = /(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|\biex\b|invoke-expression|downloadstring|frombase64string|mshta(\.exe)?"?\s+(http|javascript|vbscript)|regsvr32.*\/i:http|certutil.*-urlcache|bitsadmin.*\/transfer)/i;
const SECURITY_HOST = /(windowsupdate|update\.microsoft|defender|malwarebytes|kaspersky|norton|symantec|mcafee|avast|avg\.|bitdefender|eset|sophos|virustotal)/i;

const order = { high: 0, medium: 1, low: 2, info: 3 };
const bySeverity = (l) => l.sort((a, b) => order[a.severity] - order[b.severity]);
const days = (iso, now) => (iso ? Math.floor((now - Date.parse(iso)) / 864e5) : null);

// Why a program deserves a look, or null.
function suspicion(x) {
  if (RISKY_CMD.test(x.command || '')) return { severity: 'high', why: 'its command hides or downloads code when it runs' };
  if (x.sig === 'HashMismatch') return { severity: 'high', why: 'its file was changed after it was signed' };
  if (x.sig === 'NotSigned' && RISKY_DIR.test(x.exe || '')) return { severity: 'medium', why: 'it is unsigned and runs from a folder any program can write to' };
  if (x.sig === 'NotTrusted') return { severity: 'medium', why: 'its signature is not trusted' };
  if (x.sig === 'UnknownError') return { severity: 'low', why: 'its signature could not be checked (normal for script files)' };
  if (x.sig === 'NotSigned') return { severity: 'low', why: 'it is unsigned (common for small or older tools)' };
  return null;
}

// DNS and hosts-file rules, the same on every system.
function shared(s, add) {
  if (s.dns) {
    const bad = s.dns.servers.filter((d) => isRogueDns(d.server));
    if (bad.length) add('high', 'I', 'DNS points into a known DNSChanger range', bad.map((b) => `${b.adapter}: ${b.server}`).join('; '), 'Check the router\'s DNS settings and admin password. These ranges may since have been reassigned.');
  }
  if (s.hosts) {
    const sec = s.hosts.items.filter((h) => SECURITY_HOST.test(h.host));
    const redir = s.hosts.items.filter((h) => !loopback(h.ip) && !sec.includes(h) && isPublicIp(h.ip));
    if (sec.length) add('high', 'I', 'The hosts file overrides security or update sites', sec.map((h) => `${h.host} -> ${h.ip}`).join('; '), 'Remove these lines unless you added them.');
    if (redir.length) add('medium', 'I', 'The hosts file redirects sites', redir.map((h) => `${h.host} -> ${h.ip}`).join('; '), 'Confirm you added these lines.');
  }
}

function analyse(snap, now = Date.now()) {
  if (snap.platform === 'darwin' || snap.platform === 'linux') {
    const u = require('./rules-unix').analyse(snap, now, { shared, isPublicIp, loopback });
    return { findings: bySeverity(u.out), notChecked: u.notChecked };
  }
  const out = [];
  const s = {};
  const notChecked = [];
  for (const [k, v] of Object.entries(snap.sections)) { if (v.ok) s[k] = v.data; else notChecked.push({ check: k, reason: v.error }); }
  const add = (severity, label, title, evidence, advice, fix, target) => out.push({ severity, label, title, evidence, advice, ...(fix ? { fix, ...(target ? { target } : {}) } : {}) });

  const av = (s.products && s.products.antivirus) || [];
  const otherAv = av.filter((a) => a.enabled && !/defender/i.test(a.name)).map((a) => a.name);
  if (s.defender) {
    const d = s.defender;
    if (!d.realtime && !otherAv.length) {
      if (s.products) add('high', 'E', 'No active antivirus', 'Defender real-time protection is off and no other enabled antivirus is registered.', 'Turn real-time protection back on.', 'enable_defender_realtime');
      else add('high', 'I', 'Defender real-time protection is off', 'Other antivirus products could not be listed.', 'Confirm another antivirus is running, or turn Defender on.', 'enable_defender_realtime');
    }
    const age = days(d.signatureUpdated, now);
    if (d.realtime && age !== null && age > 7) add('medium', 'E', 'Virus definitions are out of date', `Last updated ${age} days ago.`, 'Update them.', 'update_defender');
    if (d.realtime && !d.tamper) add('low', 'E', 'Defender tamper protection is off', 'IsTamperProtected is false.', 'Turn it on in Windows Security > Virus & threat protection settings.');
  }
  if (s.threats) {
    const act = s.threats.items.filter((t) => t.active);
    if (act.length) add('high', 'E', `Defender reports ${act.length} active threat(s)`, act.map((t) => t.name).join('; '), 'Open Windows Security > Protection history and act on them, then scan.', 'quick_scan');
    const past = s.threats.items.length - act.length;
    if (past) add('info', 'E', `${past} past Defender detection(s)`, s.threats.items.filter((t) => !t.active).map((t) => t.name).join('; '), 'Already handled; listed for context.');
  }
  if (s.exclusions && s.exclusions.items.length) add('medium', 'I', 'Defender skips some locations', s.exclusions.items.join('; '), 'Confirm you added each exclusion.');

  if (s.firewall) {
    const fw = ((s.products && s.products.firewall) || []).filter((f) => f.enabled).map((f) => f.name);
    for (const p of s.firewall.profiles.filter((x) => !x.enabled)) {
      add(fw.length ? 'info' : p.name === 'Public' ? 'high' : 'medium', 'E', `Windows Firewall is off (${p.name})`, fw.length ? `Another firewall is registered: ${fw.join(', ')}.` : 'No other firewall is registered.', 'Turn it on unless another firewall is in charge.', 'enable_firewall', p.name);
    }
  }
  if (s.system) {
    if (s.system.uac === 0) add('high', 'E', 'User Account Control is off', 'EnableLUA = 0.', 'Turn UAC back on in Control Panel, then restart.');
    if (s.system.productType === 1 && s.system.build < 22000) add('medium', 'I', 'This Windows version is past normal support', `${s.system.caption}, build ${s.system.build}. Free support for Windows 10 ended 14 Oct 2025; it gets security fixes only with Extended Security Updates.`, 'Confirm ESU enrolment, or plan a move to Windows 11.');
  }
  if (s.updates) {
    const age = days(s.updates.last, now);
    if (age === null) add('low', 'I', 'No dated Windows update found', 'The update list had no dates.', 'Check Settings > Windows Update.');
    else if (age > 45) add('medium', 'E', 'No Windows update recently', `Newest listed update: ${s.updates.lastId}, ${age} days ago.`, 'Run Windows Update.');
    if (s.updates.rebootPending) add('low', 'E', 'A restart is waiting', 'Windows has a pending-restart marker.', 'Restart to finish installing updates.');
  }
  if (s.remote) {
    if (s.remote.smb1 === true) add('high', 'E', 'SMB1 file sharing is on', 'This old protocol was used by WannaCry.', 'Turn it off unless an old device needs it.', 'disable_smb1');
    if (s.remote.smb1 === null) notChecked.push({ check: 'smb1', reason: 'Needs administrator rights' });
    if (s.remote.rdp) add('medium', 'E', 'Remote Desktop is on', 'This PC accepts Remote Desktop connections.', 'Turn it off if you do not use it.', 'disable_rdp');
  }
  if (s.accounts) {
    if (s.accounts.guestEnabled) add('medium', 'E', 'Guest account is on', 'The built-in Guest account is enabled.', 'Turn it off.', 'disable_guest');
    if (s.accounts.autologonPassword) add('high', 'E', 'A sign-in password is stored in plain text', 'Winlogon has a DefaultPassword value (its content was not read out).', 'Turn off automatic sign-in and change that password.');
  }
  shared(s, add);
  for (const x of (s.startup && s.startup.items) || []) {
    const q = x.enabled && suspicion(x);
    if (q) add(q.severity, 'I', `Check startup program: ${x.name}`, `${x.location}: ${x.command}. Listed because ${q.why}.`, 'If you do not recognise it, stop it starting.', /RunOnce/.test(x.location) ? undefined : 'disable_startup', x.id);
  }
  for (const x of (s.tasks && s.tasks.items) || []) {
    const q = x.enabled && suspicion(x);
    if (q) add(q.severity, 'I', `Check scheduled task: ${x.name}`, `${x.path}${x.name}: ${x.command}. Listed because ${q.why}.`, 'If you do not recognise it, turn it off.', x.path.startsWith('\\Microsoft\\') ? undefined : 'disable_task', x.id);
  }
  for (const x of (s.services && s.services.items) || []) {
    const q = suspicion(x);
    if (q) add(q.severity, 'I', `Check service: ${x.display || x.name}`, `${x.command}. Listed because ${q.why}.`, 'Look up the program before changing it.');
  }
  for (const x of (s.newServices && s.newServices.items) || []) {
    if (RISKY_CMD.test(x.command) || (RISKY_DIR.test(x.command) && x.sig !== 'Valid')) add('medium', 'I', `Recently installed service: ${x.name}`, `${x.at}: ${x.command}`, 'Confirm you installed it.');
  }
  if (s.wmi && s.wmi.items.length) add('high', 'I', 'Programs are set to run through WMI events', s.wmi.items.map((w) => `${w.kind} ${w.name}: ${w.command}`).join('; '), 'Rare on home PCs and a known hiding place. Identify each one.');
  if (s.network) {
    const seen = new Set();
    for (const c of s.network.established) {
      if (!isPublicIp(c.remote)) continue;
      const q = suspicion(c);
      const k = `${c.exe}|${c.remote}`;
      if (q && !seen.has(k)) { seen.add(k); add(q.severity, 'I', `Check internet connection: ${c.process}`, `${c.exe} -> ${c.remote}:${c.remotePort}. Listed because ${q.why}.`, 'If you do not recognise the program, block the address and scan.', 'block_ip', c.remote); }
    }
    for (const c of s.network.listening) {
      if (loopback(c.localAddress)) continue;
      const q = suspicion(c);
      const k = `${c.exe}|L${c.localPort}`;
      if (q && !seen.has(k)) { seen.add(k); add(q.severity, 'I', `Program accepting connections: ${c.process}`, `${c.exe} on port ${c.localPort}. Listed because ${q.why}.`, 'Confirm you expect other devices to reach it.'); }
    }
  }
  return { findings: bySeverity(out), notChecked };
}

// Comparable facts, for "what changed since my baseline".
function facts(snap) {
  const g = (k) => (snap.sections[k] && snap.sections[k].ok ? snap.sections[k].data : null);
  const f = {};
  const put = (name, sec, fn) => { const d = g(sec); if (d) f[name] = [...new Set(fn(d))].sort(); };
  put('Startup programs', 'startup', (d) => d.items.map((x) => `${x.id} (${x.enabled ? 'on' : 'off'}): ${x.command}`));
  put('Scheduled tasks', 'tasks', (d) => d.items.map((x) => `${x.id} (${x.enabled ? 'on' : 'off'}): ${x.command}`));
  put('Services', 'services', (d) => d.items.map((x) => `${x.name}: ${x.command}`));
  put('Administrators', 'accounts', (d) => d.admins);
  put('DNS servers', 'dns', (d) => d.servers.map((x) => `${x.adapter}: ${x.server}`));
  put('Hosts file', 'hosts', (d) => d.items.map((x) => `${x.host} -> ${x.ip}`));
  // Ports from 49152 up are handed out at random by Windows, so only lower ones are compared.
  put('Open ports', 'network', (d) => d.listening.filter((x) => !loopback(x.localAddress) && x.localPort < 49152).map((x) => `${x.process} on ${x.localPort}`));
  return f;
}
function diff(before, after) {
  const changes = []; const notCompared = [];
  for (const k of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (!before[k] || !after[k]) { notCompared.push(k); continue; }
    const added = after[k].filter((x) => !before[k].includes(x));
    const removed = before[k].filter((x) => !after[k].includes(x));
    if (added.length || removed.length) changes.push({ area: k, added, removed });
  }
  return { changes, notCompared };
}

// A full list makes room by dropping its least serious entry, the oldest of those, so a flood of small alerts cannot push out a big one.
function leastOf(map) { const o = { high: 0, medium: 1, low: 2, info: 3 }; let least = null; for (const e of map) if (!least || o[e[1].severity] > o[least[1].severity]) least = e; return least; }

module.exports = { leastOf, analyse, facts, diff, isPublicIp, isRogueDns, suspicion };
