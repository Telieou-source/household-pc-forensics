'use strict';
// Live network view of this computer: samples connections and traffic, keeps the last hour in memory, raises alerts.
// It sees which program talks to where, not what is sent. Nothing is saved and nothing leaves the computer.
const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const R = require('./rules');
const V = require('./rules-unix');
const U = require('./collect-unix');

const EVERY = 5;
const KEEP = 3600 / EVERY;
const loop = (a) => /^(127\.|::1$|::ffff:127\.)/i.test(a || '');
const PORTS = { 20: 'FTP', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'Email', 53: 'DNS', 80: 'Web', 110: 'Email', 123: 'Time', 135: 'Windows RPC', 139: 'File sharing', 143: 'Email', 389: 'Directory', 443: 'Secure web', 445: 'File sharing', 465: 'Email', 587: 'Email', 853: 'Secure DNS', 993: 'Email', 995: 'Email', 1433: 'SQL Server', 3306: 'MySQL', 3389: 'Remote Desktop', 5222: 'Chat', 5228: 'Google push', 5353: 'Local discovery', 5432: 'PostgreSQL', 5900: 'VNC', 6667: 'IRC', 8080: 'Web', 8443: 'Secure web', 27015: 'Steam', 27036: 'Steam' };
const ODD = { 23: 'Telnet sends everything unprotected', 139: 'Windows file sharing should stay inside the home network', 445: 'Windows file sharing should stay inside the home network', 3389: 'Remote Desktop to an internet address', 4444: 'this port is a common default of attack tools', 6667: 'IRC is rarely used today and has been used to control infected computers' };

class Monitor {
  constructor(platform = process.platform) {
    this.platform = platform; this.series = []; this.active = new Map(); this.dest = new Map(); this.prog = new Map(); this.ports = new Map();
    this.hosts = new Map(); this.alerts = new Map(); this.listen = null; this.openNow = []; this.recent = []; this.beacon = new Map(); this.prev = null; this.started = null; this.seq = 0; this.owners = new Map();
  }
  suspicion(x) { return this.platform === 'win32' ? R.suspicion(x) : V.suspicion(x, this.platform); }
  alert(key, t, severity, title, detail, group) {
    const a = this.alerts.get(key);
    if (a) { a.count++; a.last = t; return; }
    this.alerts.set(key, { id: ++this.seq, severity, title, detail, first: t, last: t, count: 1, tune: { kind: 'own', rule: key, device: 'self', deviceName: 'this computer', site: null, ...(group || {}) } });
    if (this.alerts.size > 500) this.alerts.delete(this.alerts.keys().next().value);
  }
  bump(map, key, t, make) {
    let e = map.get(key); if (!e) { e = { total: 0, first: t, ...make() }; map.set(key, e); if (map.size > 5000) map.delete(map.keys().next().value); }
    e.total++; e.last = t; return e;
  }
  ingest(s) {
    const t = s.t; this.started ||= t;
    for (const [name, ip] of s.dns || []) { this.hosts.set(ip, name); if (this.hosts.size > 5000) this.hosts.delete(this.hosts.keys().next().value); }
    let down = null; let up = null;
    if (this.prev && t > this.prev.t) { const dt = (t - this.prev.t) / 1000; if (s.rx >= this.prev.rx && s.tx >= this.prev.tx) { down = (s.rx - this.prev.rx) / dt; up = (s.tx - this.prev.tx) / dt; } }
    this.prev = { t, rx: s.rx, tx: s.tx };

    const now = new Map(); const listening = new Map();
    for (const c of s.conns) if (c.listen && !loop(c.localAddress)) listening.set(`${c.process}|${c.localPort}`, c);
    const openPorts = new Set([...listening.values()].map((c) => c.localPort));
    for (const c of s.conns) {
      if (c.listen) continue;
      if (!c.remote || loop(c.remote) || !c.remotePort) continue;
      const key = `${c.process}|${c.localPort}|${c.remote}|${c.remotePort}`; const old = this.active.get(key);
      // A connection on a port this computer has open was started by the other side. The listener may close first, so the answer is kept.
      const incoming = old ? old.incoming : !c.trying && openPorts.has(c.localPort);
      now.set(key, { ...c, incoming, scope: R.isPublicIp(c.remote) ? 'internet' : 'local', first: old ? old.first : t });
      if (c.process && !/^(system )?idle/i.test(c.process)) { const o = `${c.localPort}|${c.remote}`; this.owners.delete(o); this.owners.set(o, { name: c.process, signer: c.sig === 'Valid' ? c.signer : null, unsigned: c.sig === 'NotSigned' }); if (this.owners.size > 5000) this.owners.delete(this.owners.keys().next().value); }
      if (!old) { if (incoming) this.accepted(c, t); else this.opened(c, t); }
    }
    this.active = now;
    if (this.listen) for (const [k, c] of listening) {
      if (this.listen.has(k) || c.localPort >= 49152) continue;
      const q = this.suspicion(c);
      this.alert(`listen|${k}`, t, q && q.severity !== 'low' ? q.severity : 'low', `New open port ${c.localPort}: ${c.process || 'unknown program'}`, `${c.exe || 'Program path not visible'} started accepting connections from other devices.${q ? ` Also, ${q.why}.` : ''}`);
    }
    this.listen = new Set([...(this.listen || []), ...listening.keys()]); this.openNow = [...listening.values()];
    this.scans(t);
    this.series.push({ t, down, up, conns: now.size }); if (this.series.length > KEEP) this.series.shift();
  }
  // Incoming: the remote port is a random number and the program did not choose the address, so neither is counted or checked for scans.
  accepted(c, t) {
    const q = R.isPublicIp(c.remote) && this.suspicion(c); const who = c.process || 'Unknown program';
    if (q) this.alert(`in|${who}|${c.exe}`, t, q.severity, `Check program reached from the internet: ${who}`, `${c.exe} accepted a connection from ${c.remote} on port ${c.localPort}. Listed because ${q.why}.`);
  }
  opened(c, t) {
    const pub = R.isPublicIp(c.remote); const who = c.process || 'Unknown program';
    const d = this.bump(this.dest, c.remote, t, () => ({ remote: c.remote, programs: new Set() })); d.programs.add(who);
    const p = this.bump(this.prog, `${who}|${c.exe}`, t, () => ({ process: who, exe: c.exe, sig: c.sig, signer: c.signer, dests: new Set() })); if (p.dests.size < 5000) p.dests.add(c.remote);
    this.bump(this.ports, c.remotePort, t, () => ({ port: c.remotePort }));
    this.recent.push({ t, who, remote: c.remote, port: c.remotePort });
    const where = this.hosts.get(c.remote) ? `${this.hosts.get(c.remote)} (${c.remote})` : c.remote;
    if (pub) {
      const q = this.suspicion(c);
      if (q) this.alert(`prog|${who}|${c.exe}`, t, q.severity, `Check program online: ${who}`, `${c.exe} connected to ${where}. Listed because ${q.why}.`);
      if (ODD[c.remotePort]) this.alert(`port|${who}|${c.remote}|${c.remotePort}`, t, 'medium', `Unusual connection: ${who} on port ${c.remotePort}`, `To ${where}. Listed because ${ODD[c.remotePort]}.`);
      const k = `${who}|${c.remote}|${c.remotePort}`; const b = this.beacon.get(k) || []; b.push(t); if (b.length > 8) b.shift(); this.beacon.delete(k); this.beacon.set(k, b);
      if (this.beacon.size > 5000) this.beacon.delete(this.beacon.keys().next().value);
      if (b.length >= 6) {
        const g = b.slice(1).map((x, i) => x - b[i]); const mid = [...g].sort((x, y) => x - y)[g.length >> 1];
        if (mid >= 30000 && g.every((x) => Math.abs(x - mid) <= Math.max(mid * 0.15, EVERY * 1000))) this.alert(`beacon|${k}`, t, 'info', `Regular check-ins: ${who}`, `Connects to ${where} about every ${Math.round(mid / 1000)} seconds. Normal for sync and chat apps; worth a look if you do not know the program.`, { group: `beacon|${who}|${c.exe}`, groupName: `All regular check-ins by ${who}` });
      }
    }
  }
  scans(t) { // one program reaching many devices, or many ports on one device, within a minute
    this.recent = this.recent.filter((x) => t - x.t <= 60000);
    const a = new Map(); const b = new Map(); const add = (m, k, v) => { if (!m.has(k)) m.set(k, new Set()); m.get(k).add(v); };
    for (const x of this.recent) { if (!R.isPublicIp(x.remote)) add(a, `${x.who}|${x.port}`, x.remote); add(b, `${x.who}|${x.remote}`, x.port); }
    for (const [k, v] of a) if (v.size >= 15) { const [who, port] = k.split('|'); this.alert(`sweep|${k}`, t, 'high', `Possible network scan by ${who}`, `Reached ${v.size} devices on your network on port ${port} within a minute. Expected only if you are running a scanner.`); }
    for (const [k, v] of b) if (v.size >= 15) { const [who, ip] = k.split('|'); this.alert(`scan|${k}`, t, 'high', `Possible port scan by ${who}`, `Tried ${v.size} different ports on ${ip} within a minute. Expected only if you are running a scanner.`); }
  }
  // Which program here used a connection that Suricata reported. Very short connections can be missed; then the programs seen with the same address.
  who(port, remote) {
    const o = this.owners.get(`${port}|${remote}`); if (o) return { ...o, sure: true }; const d = this.dest.get(remote); const n = d ? [...d.programs].filter((x) => x !== 'Unknown program').slice(0, 3) : []; return n.length ? { name: n.join(', '), sure: false } : null;
  }
  snapshot(most = 100) {
    const live = [...this.active.values()]; const cur = new Map(); const at = (k) => cur.get(k) || 0; const inc = (k) => cur.set(k, at(k) + 1);
    for (const c of live) { if (c.incoming) continue; inc(`d|${c.remote}`); inc(`p|${c.process || 'Unknown program'}|${c.exe}`); inc(`o|${c.remotePort}`); }
    const top = (m, f) => [...m.values()].map(f).sort((x, y) => y.total - x.total).slice(0, 8);
    const order = { high: 0, medium: 1, low: 2, info: 3 }; const last = this.series[this.series.length - 1] || {};
    const alerts = [...this.alerts.values()].sort((x, y) => order[x.severity] - order[y.severity] || y.last - x.last);
    return {
      every: EVERY, started: this.started, at: last.t || null, series: this.series,
      now: { down: last.down ?? null, up: last.up ?? null, conns: live.length, internet: live.filter((c) => c.scope === 'internet').length, programs: new Set(live.map((c) => c.process)).size, open: new Set(this.openNow.map((c) => c.localPort)).size, alerts: alerts.filter((a) => a.severity === 'high' || a.severity === 'medium').length },
      programs: top(this.prog, (e) => ({ name: e.process, exe: e.exe, signer: e.signer, total: e.total, now: at(`p|${e.process}|${e.exe}`), dests: e.dests.size })),
      destinations: top(this.dest, (e) => ({ name: this.hosts.get(e.remote) || e.remote, remote: e.remote, programs: [...e.programs].slice(0, 4).join(', '), total: e.total, now: at(`d|${e.remote}`) })),
      ports: top(this.ports, (e) => ({ name: PORTS[e.port] ? `${e.port} ${PORTS[e.port]}` : String(e.port), total: e.total, now: at(`o|${e.port}`) })),
      live: live.sort((x, y) => y.first - x.first).slice(0, 300).map((c) => ({ process: c.process, exe: c.exe, signer: c.signer, remote: c.remote, host: this.hosts.get(c.remote) || null, port: c.incoming ? c.localPort : c.remotePort, incoming: !!c.incoming, scope: c.scope, first: c.first, trying: !!c.trying })),
      open: this.openNow.map((c) => ({ process: c.process, exe: c.exe, port: c.localPort, address: c.localAddress })).sort((x, y) => x.port - y.port),
      alerts: alerts.slice(0, most), alertTotal: alerts.length,
    };
  }
}

// ---------- where samples come from ----------
function windowsSource(onSample, onError) {
  const ps = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const p = spawn(ps, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(__dirname, 'monitor.ps1'), '-ParentPid', String(process.pid), '-Every', String(EVERY)], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let stopped = false; let err = ''; const feed = windowsReader(onSample, onError);
  require('readline').createInterface({ input: p.stdout }).on('line', feed);
  p.stderr.on('data', (d) => { err = (err + d).slice(-500); });
  p.on('error', (e) => { if (!stopped) onError(e.message, true); });
  p.on('close', (c) => { if (!stopped) onError(err.trim() || `The monitor stopped (code ${c}).`, true); });
  return () => { stopped = true; p.kill(); };
}
function windowsReader(onSample, onError) {
  const procs = new Map();
  return (line) => {
    let s; try { s = JSON.parse(line.replace(/^\uFEFF/, '')); } catch { return; }
    if (s.error) return onError(s.error, false);
    for (const [id, p] of Object.entries(s.procs || {})) procs.set(+id, p);
    onSample({ t: Date.now(), rx: s.rx, tx: s.tx, dns: s.dns, conns: s.conns.map(([pid, st, la, lp, ra, rp]) => { const p = procs.get(pid) || {}; return { listen: st === 'L', trying: st === 'S', process: p.name || null, exe: p.exe || null, sig: p.sig || 'NoPath', signer: p.signer || null, localAddress: la, localPort: lp, remote: ra, remotePort: rp }; }) });
  };
}
async function unixTraffic() {
  if (process.platform === 'darwin') {
    const r = await U.run('route', ['-n', 'get', 'default']); const i = /interface:\s*(\S+)/.exec(r.out); if (!i) return { rx: 0, tx: 0 };
    return U.parseNetstat((await U.run('netstat', ['-ibn'])).out, i[1]);
  }
  const nics = new Set(fs.readFileSync('/proc/net/route', 'utf8').split('\n').slice(1).map((l) => l.split('\t')).filter((f) => f[1] === '00000000').map((f) => f[0]));
  let rx = 0; let tx = 0;
  for (const l of fs.readFileSync('/proc/net/dev', 'utf8').split('\n').slice(2)) { const [n, v] = l.split(':'); if (!v || !nics.has(n.trim())) continue; const f = v.trim().split(/\s+/); rx += +f[0]; tx += +f[8]; }
  return { rx, tx };
}
function unixSource(onSample, onError) {
  let stopped = false; let timer = null;
  const tick = async () => {
    const t = Date.now();
    try { const [b, conns] = await Promise.all([unixTraffic(), U.connections()]); if (!stopped) onSample({ t, ...b, conns }); } catch (e) { if (!stopped) onError(e.message, false); }
    if (!stopped) timer = setTimeout(tick, Math.max(500, EVERY * 1000 - (Date.now() - t)));
  };
  tick();
  return () => { stopped = true; clearTimeout(timer); };
}

// What the app uses: start, stop, read.
function createMonitor({ source = process.platform === 'win32' ? windowsSource : unixSource, redact = (x) => x, extra = () => [], tune = null } = {}) {
  let m = new Monitor(); let stop = null; let error = null;
  return {
    start() { if (stop) return; error = null; m.prev = null; stop = source((s) => { error = null; m.ingest(s); }, (e, dead) => { error = e; if (dead) stop = null; }); },
    stop() { if (stop) { stop(); stop = null; } },
    clear() { m = new Monitor(); },
    learn(ip, name) { m.hosts.set(ip, name); if (m.hosts.size > 5000) m.hosts.delete(m.hosts.keys().next().value); },
    who: (port, remote) => m.who(port, remote),
    own() { return redact(m.snapshot()); }, // without alerts from elsewhere
    read() {
      const s = m.snapshot(Infinity); const o = { high: 0, medium: 1, low: 2, info: 3 }; const all = [...s.alerts, ...extra()];
      const list = (tune ? tune.split(all) : all.map(({ tune: _, ...a }) => a)).sort((x, y) => o[x.severity] - o[y.severity] || y.last - x.last);
      s.alerts = list.slice(0, 100); s.alertTotal = list.length; s.now.alerts = list.filter((a) => a.severity === 'high' || a.severity === 'medium').length; s.expected = tune ? tune.list() : { message: '', items: [] };
      return { running: !!stop, error, ...redact(s) };
    },
  };
}
module.exports = { Monitor, createMonitor, windowsReader, EVERY };
