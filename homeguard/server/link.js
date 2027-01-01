'use strict';
// Read-only link between HomeGuard on different computers. A pairing code holds the address and a random 130-bit key.
// TLS 1.2 with that key on both sides (ECDHE-PSK): each side proves it has the code, and the traffic is encrypted.
// The sharing side sends one summary and closes. It accepts no commands at all.
const tls = require('tls');
const crypto = require('crypto');
const net = require('net');

const PORT = 47800;
const OPT = { ciphers: 'ECDHE-PSK-CHACHA20-POLY1305', minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' };
const MAX = 2 * 1024 * 1024;
const ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // 32 letters, none easily confused
const newKey = () => [...crypto.randomBytes(26)].map((b) => ABC[b & 31]).join('').replace(/(.{5})(?=.)/g, '$1-');
const psk = (key) => crypto.createHash('sha256').update(`homeguard-link-1|${key.toUpperCase().replace(/[^A-Z0-9]/g, '')}`).digest();

// Home addresses only: a link never goes to or comes from the internet.
function isLan(a) {
  const s = String(a || '').replace(/^::ffff:/i, '').replace(/%.*$/, '');
  if (net.isIPv4(s)) { const [x, y] = s.split('.').map(Number); return x === 10 || x === 127 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 169 && y === 254); }
  return net.isIPv6(s) && (s === '::1' || /^f[cd]|^fe[89ab]/i.test(s));
}
const makeCode = (host, port, key) => `${host}:${port}/${key}`;
function parseCode(t) {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\/([A-Za-z0-9-]+)$/.exec(String(t || '').trim());
  if (!m || !net.isIPv4(m[1]) || +m[2] > 65535 || m[3].replace(/-/g, '').length !== 26) throw new Error('That is not a HomeGuard pairing code. It looks like 192.168.1.20:47800/ABCDE-FGHJK-…');
  if (!isLan(m[1])) throw new Error('Pairing codes only work for addresses inside your home network.');
  return { host: m[1], port: +m[2], key: m[3].toUpperCase() };
}
function serve({ key, port = PORT, host, payload }) {
  const k = psk(key);
  const s = tls.createServer({ ...OPT, handshakeTimeout: 5000, pskCallback: (_s, id) => (id === 'homeguard' ? k : null) }, async (c) => {
    c.on('error', () => {}); c.setTimeout(8000, () => c.destroy());
    try { c.end(JSON.stringify(await payload())); } catch { c.destroy(); }
  });
  s.maxConnections = 16; s.on('tlsClientError', (_e, c) => c.destroy());
  s.prependListener('connection', (c) => { if (!isLan(c.remoteAddress)) c.destroy(); });
  return new Promise((ok, bad) => { s.once('error', bad); s.listen(port, host, () => { s.removeListener('error', bad); s.on('error', () => {}); ok(s); }); });
}
function fetchOnce({ host, port, key }) {
  return new Promise((ok, bad) => {
    let over = false; const done = (f, v) => { if (!over) { over = true; clearTimeout(t); c.destroy(); f(v); } };
    const c = tls.connect({ ...OPT, host, port, checkServerIdentity: () => undefined, pskCallback: () => ({ psk: psk(key), identity: 'homeguard' }) });
    const t = setTimeout(() => done(bad, new Error('It did not answer. Is it on, and is HomeGuard allowed through its firewall?')), 8000);
    const b = []; let n = 0; c.on('data', (d) => { n += d.length; if (n > MAX) done(bad, new Error('It sent too much data.')); else b.push(d); });
    c.on('end', () => { try { done(ok, clean(JSON.parse(Buffer.concat(b).toString('utf8')))); } catch { done(bad, new Error('Its answer could not be read.')); } });
    c.on('error', (e) => done(bad, new Error(/ECONNREFUSED/.test(e.code) ? 'HomeGuard is not sharing there right now.' : /EHOST|ENET|ETIMEDOUT/.test(e.code) ? 'It could not be reached. Is it on?' : 'The pairing code was not accepted. Get a new code and link it again.')));
  });
}
// Everything received is reduced to known fields, types and sizes.
const S = (v, n = 300) => (v == null ? null : String(v).slice(0, n)); const N = (v) => (Number.isFinite(v) ? v : null); const L = (v, n) => (Array.isArray(v) ? v.slice(0, n).filter((x) => x && typeof x === 'object') : []);
const sev = (v) => (['high', 'medium', 'low', 'info'].includes(v) ? v : 'info');
const tuned = (t) => (t && typeof t === 'object' && ['own', 'ids'].includes(t.kind) && t.rule && t.device ? { kind: t.kind, rule: S(t.rule, 600), device: S(t.device, 80), deviceName: S(t.deviceName, 60), site: S(t.site, 255), ...(t.group ? { group: S(t.group, 600), groupName: S(t.groupName, 200) } : {}) } : null);
const alert = (a) => ({ about: S(a.about, 300) || '', tune: tuned(a.tune), severity: sev(a.severity), title: S(a.title) || 'Alert', detail: S(a.detail, 1000) || '', first: N(a.first) || 0, last: N(a.last) || 0, count: N(a.count) || 1 });
function clean(p) {
  const now = p.now && typeof p.now === 'object' ? p.now : null;
  return {
    name: S(p.name, 60) || 'Unnamed', kind: p.kind === 'sensor' ? 'sensor' : 'computer', version: S(p.version, 20), at: N(p.at), ids: S(p.ids, 300), idsOn: p.idsOn === true,
    now: now && { down: N(now.down), up: N(now.up), conns: N(now.conns), programs: N(now.programs), open: N(now.open) },
    programs: L(p.programs, 8).map((x) => ({ name: S(x.name, 120), now: N(x.now), total: N(x.total) })),
    alerts: L(p.alerts, 100).map(alert),
    devices: L(p.devices, 300).map((x) => ({ mac: S(x.mac, 17), ips: (Array.isArray(x.ips) ? x.ips : []).slice(0, 6).map((i) => S(i, 45)), down: N(x.down) || 0, up: N(x.up) || 0, flows: N(x.flows) || 0, last: N(x.last) || 0 })),
  };
}
// What is shared: counts, program names, alerts and per-device totals. Not which sites were visited.
function summary({ name, kind, version, monitor, ids, alerts }) {
  const o = { high: 0, medium: 1, low: 2, info: 3 }; const list = [...(alerts || [])].sort((x, y) => o[x.severity] - o[y.severity] || y.last - x.last); // the most serious fit first
  return clean({ name, kind, version, at: Date.now(), ids: ids ? ids.note || ids.message : null, idsOn: !!ids && ids.state === 'on', now: monitor && monitor.now, programs: monitor && monitor.programs, alerts: list, devices: ids && ids.devices });
}
module.exports = { PORT, newKey, makeCode, parseCode, serve, fetchOnce, summary, isLan, clean };
