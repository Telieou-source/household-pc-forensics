'use strict';
// Read-only phone page (iPhone, iPad, Android): HTTPS inside the home, and through the person's own Tailscale network if they allow it.
// Both are off until the person turns them on.
// Each phone is added with a one-time code and then holds its own random key, which can be taken away in the app.
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const net = require('net');
const os = require('os');
const path = require('path');
const { isLan } = require('./link');

const PORT = 47801; const CODE_MS = 10 * 60000; const TRIES = 5; const DAY = 864e5; const KEEP = 180 * DAY;
const PAGE = path.join(__dirname, '..', 'app', 'phone');
const FILES = { '/': ['index.html', 'text/html; charset=utf-8'], '/phone.js': ['phone.js', 'text/javascript; charset=utf-8'], '/phone.css': ['phone.css', 'text/css; charset=utf-8'], '/icon.png': ['../icon.png', 'image/png'], '/icon-180.png': ['icon-180.png', 'image/png'], '/icon-192.png': ['icon-192.png', 'image/png'], '/icon-512.png': ['icon-512.png', 'image/png'] };
const APP = JSON.parse(fs.readFileSync(path.join(PAGE, 'app.webmanifest'), 'utf8'));
const HEAD = { 'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; manifest-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store' };
const hash = (t) => crypto.createHash('sha256').update(t).digest('hex');
// The iPhone icon has its own storage and cannot see the browser's key, so it gets a second one, made from the first.
const iconKey = (key) => crypto.createHmac('sha256', key).update('icon').digest('base64url');
const same = (a, b) => crypto.timingSafeEqual(Buffer.from(hash(a)), Buffer.from(hash(b)));

// This computer's Tailscale address. Internet providers also hand out 100.64-100.127 addresses, so the network card must carry
// Tailscale's own IPv6 prefix or name too; otherwise a provider's network could be taken for the person's own.
const isTail = (a) => { const m = /^(?:::ffff:)?100\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/i.exec(a || ''); return !!m && +m[1] >= 64 && +m[1] <= 127; };
function tailscale(cards = os.networkInterfaces()) {
  for (const [name, list] of Object.entries(cards)) { const a = list.find((x) => x.family === 'IPv4' && isTail(x.address)); if (a && (/^tailscale/i.test(name) || list.some((x) => /^fd7a:115c:a1e0:/i.test(x.address)))) return a.address; }
  return null;
}

// Certificates for this home. Node can make keys but not certificates, so the few ASN.1 parts are written here.
// A phone that trusts "ca" gets no warning and can open the page as an app. Trusting one is serious, so this one is harmless by design:
// it is limited to home addresses (and this computer's one Tailscale address, if used), and the key that could sign more certificates is never saved or returned.
function makeCert(address, now = Date.now(), tail = null) {
  const der = (tag, ...parts) => { const b = Buffer.concat(parts.map((x) => Buffer.from(x))); const n = b.length; return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : n < 256 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 255]), b]); };
  const seq = (...p) => der(0x30, ...p); const oid = (...b) => der(0x06, b); const ip4 = (t) => t.split('.').map(Number); const until = now + 800 * DAY;
  const time = (t) => der(0x17, `${new Date(t).toISOString().slice(2, 19).replace(/[-:T]/g, '')}Z`);
  const pem = (b) => `-----BEGIN CERTIFICATE-----\n${b.toString('base64').replace(/(.{64})(?=.)/g, '$1\n')}\n-----END CERTIFICATE-----\n`;
  const alg = seq(oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02)); // ECDSA with SHA-256
  const name = (t) => seq(der(0x31, seq(oid(0x55, 0x04, 0x03), der(0x0c, t))));
  const ext = (id, v, critical) => seq(oid(0x55, 0x1d, id), ...(critical ? [der(0x01, [0xff])] : []), der(0x04, v));
  const pair = () => { const k = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }); const spki = k.publicKey.export({ type: 'spki', format: 'der' }); return { key: k.privateKey, spki, id: crypto.createHash('sha1').update(spki.subarray(-65)).digest() }; };
  const sign = (issuer, subject, spki, exts, signer) => { const serial = crypto.randomBytes(16); serial[0] = (serial[0] & 0x7f) | 0x40; const body = seq(der(0xa0, der(0x02, [2])), der(0x02, serial), alg, issuer, seq(time(now - DAY), time(until)), subject, spki, der(0xa3, seq(...exts))); return seq(body, alg, der(0x03, [0], crypto.sign('sha256', body, signer))); };
  const top = pair(); const site = pair(); const caName = name(`HomeGuard at home ${crypto.randomBytes(2).toString('hex').toUpperCase()}`);
  const nets = [['10.0.0.0', '255.0.0.0'], ['172.16.0.0', '255.240.0.0'], ['192.168.0.0', '255.255.0.0'], ...(tail ? [[tail, '255.255.255.255']] : [])].map(([a, m]) => seq(der(0x87, ip4(a), ip4(m))));
  const ca = sign(caName, caName, top.spki, [ext(0x13, seq(der(0x01, [0xff]), der(0x02, [0])), true), ext(0x0f, der(0x03, [2, 4]), true), ext(0x0e, der(0x04, top.id)), ext(0x1e, seq(der(0xa0, seq(der(0x82, 'homeguard.local')), ...nets)), true)], top.key);
  // The router may give this computer another address later, so the certificate lists the whole neighbourhood (x.x.x.1 to .254).
  const home = net.isIPv4(address || '') ? address.split('.').slice(0, 3).join('.') : null; const ips = home ? Array.from({ length: 254 }, (_, i) => der(0x87, ip4(`${home}.${i + 1}`))) : []; if (tail) ips.push(der(0x87, ip4(tail)));
  const cert = sign(caName, name('HomeGuard'), site.spki, [ext(0x13, seq(), true), ext(0x0f, der(0x03, [7, 0x80]), true), ext(0x11, seq(der(0x82, 'homeguard.local'), ...ips)), ext(0x25, seq(oid(0x2b, 6, 1, 5, 5, 7, 3, 1))), ext(0x0e, der(0x04, site.id)), ext(0x23, seq(der(0x80, top.id)))], top.key);
  return { key: site.key.export({ type: 'pkcs8', format: 'pem' }), cert: pem(cert), ca: pem(ca), home, tail, until };
}

// Everything a phone may see, field by field. Pairing codes, keys and hardware addresses are not in it.
function view({ home, monitor, ids, name, version }) {
  const pick = (x, keys) => Object.fromEntries(keys.map((k) => [k, x[k] ?? null]));
  return {
    name, version, at: Date.now(), network: home.net ? home.net.cidr : null, watching: !!home.home, message: home.message || '',
    now: pick(monitor.now, ['down', 'up', 'conns', 'internet', 'programs', 'open', 'alerts']), monitoring: !!monitor.running,
    ids: { on: !!ids && ids.state === 'on', alerts: ids ? ids.total || 0 : 0 },
    alerts: monitor.alerts.slice(0, 50).map((a) => pick(a, ['severity', 'title', 'detail', 'first', 'last', 'count'])), alertTotal: monitor.alertTotal,
    devices: home.devices.map((d) => pick(d, ['title', 'ip', 'maker', 'online', 'known', 'self', 'router', 'first', 'last'])),
    links: home.links.map((l) => ({ ...pick(l, ['name', 'kind', 'error', 'ok', 'idsOn', 'alerts']), now: l.now ? pick(l.now, ['down', 'up', 'conns']) : null })),
    traffic: home.traffic.map((t) => ({ sensor: t.sensor, on: !!t.on, devices: t.devices.slice(0, 50).map((d) => ({ ...pick(d, ['title', 'down', 'up', 'flows', 'last']), ip: d.ips[0] || null })) })),
  };
}

function createPhone({ dataDir, data, address = () => null, tail = tailscale, seal = (x) => x, unseal = (x) => x, port = PORT, host = '0.0.0.0', now = Date.now } = {}) {
  const FILE = path.join(dataDir, 'phone.json'); let st = { on: false, key: null, cert: null, ca: null, home: null, away: false, tail: null, until: 0, phones: [] }; let server = null; let message = ''; let code = null; let starting = null;
  try { st = { ...st, ...JSON.parse(fs.readFileSync(FILE, 'utf8')) }; } catch (e) { if (e.code !== 'ENOENT') message = 'The saved phone list could not be read, so phones must be added again.'; }
  const save = () => { fs.mkdirSync(dataDir, { recursive: true }); fs.writeFileSync(`${FILE}.tmp`, JSON.stringify(st), { mode: 0o600 }); fs.renameSync(`${FILE}.tmp`, FILE); };
  const tailNow = () => (st.away ? tail() : null);
  // Home devices always; Tailscale devices only if allowed, and only when they came in through Tailscale itself. The built-in link
  // (away.js) arrives from this computer's own address; it runs only while access from away is on.
  const welcome = (c) => { if (isLan(c.remoteAddress)) return true; const t = tailNow(); return !!t && isTail(c.remoteAddress) && String(c.localAddress).replace(/^::ffff:/i, '') === t; };
  const codeNow = () => { if (code && now() > code.until) code = null; return code; };
  const keyOf = (req) => (/(?:^|;\s*)hg=([A-Za-z0-9_-]{43})(?:;|$)/.exec(req.headers.cookie || '') || [])[1] || null;
  const owner = (key) => { const h = hash(key); return st.phones.find((p) => (p.hash === h || p.icon === h) && now() - p.added < KEEP) || null; };
  const who = (req) => { const k = keyOf(req); return k && owner(k); };
  const cookie = (res, key, p) => res.setHeader('Set-Cookie', `hg=${key}; Path=/; Max-Age=${Math.round((p.added + KEEP - now()) / 1000)}; HttpOnly; Secure; SameSite=Strict`);
  // Android sends the start address to Google when it builds the app, and shares the browser's key anyway, so only Apple devices get one in it.
  const manifest = (req) => { const ua = req.headers['user-agent'] || ''; const k = keyOf(req); const p = k && owner(k); if (!p || p.hash !== hash(k) || !p.icon || /Android|Chrome\//.test(ua) || !/iPhone|iPad|Macintosh/.test(ua)) return APP; return { ...APP, start_url: `/#app=${iconKey(k)}` }; };
  const kind = (ua) => (/iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android device' : 'Browser');

  function pair(req, res, reply) {
    if (req.headers.origin !== `https://${req.headers.host}` || !/^application\/json\b/.test(req.headers['content-type'] || '')) return reply(403, { error: 'Not allowed.' });
    let b = ''; req.on('data', (d) => { b += d; if (b.length > 200) req.destroy(); });
    req.on('end', () => {
      let given; let icon; try { const o = JSON.parse(b); icon = typeof o.app === 'string' ? o.app : null; given = String(o.code).replace(/\D/g, ''); } catch { return reply(400, { error: 'Not understood.' }); }
      if (icon !== null) { const p = /^[A-Za-z0-9_-]{43}$/.test(icon) && owner(icon); if (!p || p.icon !== hash(icon)) return reply(403, { error: 'This icon no longer works. Add the phone again.' }); cookie(res, icon, p); return reply(200, { ok: true }); }
      const c = codeNow(); if (!c) return reply(403, { error: 'That code was used or has run out. In HomeGuard on the computer, press "Add a phone" for a new one.' });
      if (!same(given, c.text)) { if (++c.tries >= TRIES) { code = null; message = 'The phone code was cancelled after too many wrong tries.'; return reply(403, { error: 'Too many wrong tries. Get a new code.' }); } return reply(403, { error: 'That code is not right.' }); }
      code = null; message = ''; const key = crypto.randomBytes(32).toString('base64url'); st.phones = st.phones.filter((p) => now() - p.added < KEEP); if (st.phones.length >= 20) return reply(403, { error: '20 phones is the limit. Remove one first.' });
      const p = { id: crypto.randomUUID(), name: kind(req.headers['user-agent'] || ''), hash: hash(key), icon: hash(iconKey(key)), added: now(), last: now() }; st.phones.push(p); save(); cookie(res, key, p); return reply(200, { ok: true });
    });
  }
  async function handle(req, res) {
    for (const [k, v] of Object.entries(HEAD)) res.setHeader(k, v);
    const reply = (n, o) => { res.writeHead(n, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(o)); };
    if (!welcome(req.socket)) { req.socket.destroy(); return null; } // an open connection ends when access is turned off
    // Only plain home addresses are answered, so a website cannot reach this page through a name it controls.
    const h = /^(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?$/.exec(req.headers.host || ''); if (!h || !(isLan(h[1]) || (isTail(h[1]) && h[1] === tailNow()))) return reply(403, { error: 'Open this page by the address shown in HomeGuard.' });
    const url = String(req.url).split('?')[0];
    if (req.method === 'POST' && url === '/pair') return pair(req, res, reply);
    if (req.method !== 'GET') return reply(405, { error: 'Read only.' });
    if (url === '/data') { const p = who(req); if (!p) return reply(401, { error: 'Add this phone first.' }); p.last = now(); return reply(200, view(await data())); }
    if (url === '/app.webmanifest') { res.writeHead(200, { 'Content-Type': 'application/manifest+json' }); return res.end(JSON.stringify(manifest(req))); }
    if (url === '/homeguard.crt') { res.writeHead(200, { 'Content-Type': 'application/x-x509-ca-cert', 'Content-Disposition': 'attachment; filename="HomeGuard.crt"' }); return res.end(st.ca); }
    if (!Object.hasOwn(FILES, url)) return reply(404, { error: 'Not found.' });
    const [f, type] = FILES[url]; res.writeHead(200, { 'Content-Type': type }); return res.end(fs.readFileSync(path.join(PAGE, f)));
  }
  const fits = () => { const a = address(); const t = tailNow(); return (!a || a.startsWith(`${st.home}.`)) && (!t || t === st.tail); }; // the certificate covers today's addresses
  async function listen() {
    let pem = null; try { if (st.key && st.ca && st.until > now() + 7 * DAY && fits()) pem = { key: unseal(st.key), cert: st.cert }; } catch { /* made again below */ }
    if (!pem) { const c = makeCert(address(), now(), tailNow() || (st.away ? st.tail : null)); pem = c; Object.assign(st, { key: seal(c.key), cert: c.cert, ca: c.ca, home: c.home, tail: c.tail, until: c.until }); }
    const s = https.createServer({ key: pem.key, cert: pem.cert, minVersion: 'TLSv1.2', handshakeTimeout: 8000, requestTimeout: 10000, headersTimeout: 8000, maxHeaderSize: 8192 }, (q, r) => { handle(q, r).catch(() => { if (!r.headersSent) r.writeHead(500); r.end(); }); });
    s.maxConnections = 40; s.on('tlsClientError', (_e, c) => c.destroy()); s.prependListener('connection', (c) => { if (!welcome(c)) c.destroy(); });
    await new Promise((ok, bad) => { s.once('error', bad); s.listen(port, host, () => { s.removeListener('error', bad); s.on('error', () => {}); ok(); }); }); server = s;
  }
  const on = async () => {
    if (server) return; if (starting) { await starting; return; }
    starting = listen(); try { await starting; message = ''; st.on = true; save(); } catch (e) { message = e.code === 'EADDRINUSE' ? `Another program is using port ${port}, so the phone page could not start.` : `The phone page could not start. ${e.message}`; } finally { starting = null; }
  };
  const close = () => { if (server) { server.close(); server.closeAllConnections(); server = null; } code = null; };
  return {
    start() { if (st.on) return on(); return null; }, stop: close, on, off() { close(); st.on = false; save(); },
    async add() { if (server && !fits()) close(); await on(); if (server) { message = ''; code = { text: String(crypto.randomInt(0, 1e8)).padStart(8, '0'), until: now() + CODE_MS, tries: 0 }; } },
    async away(yes) { st.away = !!yes; save(); await this.recheck(); },
    async recheck() { if (server && !fits()) { const c = codeNow(); close(); await on(); code = c; } }, // a new address needs a new certificate
    remove(id) { st.phones = st.phones.filter((p) => p.id !== id); save(); },
    read() { const c = codeNow(); const t = tail(); const a = tailNow() || address(); return { on: !!server, away: { on: st.away, address: t }, message, port: server ? server.address().port : port, address: server && a ? `https://${a}:${server.address().port}` : null, code: c ? { text: `${c.text.slice(0, 4)} ${c.text.slice(4)}`, until: c.until } : null, print: st.ca ? new crypto.X509Certificate(st.ca).fingerprint256 : null, phones: st.phones.filter((p) => now() - p.added < KEEP).map(({ id, name, added, last }) => ({ id, name, added, last })) }; },
  };
}
module.exports = { createPhone, makeCert, tailscale, view, PORT };
