'use strict';
// The built-in private link. Runs the homeguard-link helper (Tailscale's open-source library), which joins the person's own Tailscale
// network and passes connections to the phone page. Nothing runs until the person turns it on, and it stops with HomeGuard.
const { spawn: run } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const IP = /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}$/; const LOGIN = /^https:\/\/login\.tailscale\.com\/[\w/?=&%.-]+$/;
const text = (x, n = 100) => String(x || '').replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, '').slice(0, n);

function createAway({ dir, bin, port, name = 'homeguard', control = '', seal = (x) => x, unseal = (x) => x, spawn = run, onAddress = () => {}, onLogin = () => {}, wait = 5000 }) {
  const FILE = path.join(dir, 'away.json'); const KEYS = path.join(dir, 'link'); let on = false; let key = null; let proc = null; let timer = null; let st = { state: 'Off' }; let asked = false; let ending = null;
  try { const o = JSON.parse(fs.readFileSync(FILE, 'utf8')); on = !!o.on; if (o.key) key = unseal(o.key); } catch { /* never turned on, or the key cannot be opened: a new one means signing in again */ }
  const save = () => { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(FILE, JSON.stringify({ on, key: key && seal(key) }), { mode: 0o600 }); };
  // The helper's saved Tailscale keys are encrypted with this one, which the system's secret store protects like HomeGuard's other keys.
  const keyNow = () => { if (!key) { key = crypto.randomBytes(32).toString('base64'); save(); } return key; };
  const good = (u) => typeof u === 'string' && (LOGIN.test(u) || (!!control && u.startsWith(`${control}/`))) ? u : null; // only Tailscale's own sign-in page is ever opened
  function hear(line) {
    let m; try { m = JSON.parse(line); } catch { return; } const before = st.ip;
    st = { state: text(m.state, 30), url: good(m.url), ip: m.state === 'Running' && IP.test(m.ip || '') ? m.ip : null, user: text(m.user), phones: Array.isArray(m.phones) ? m.phones.slice(0, 20).map((x) => text(x, 60)) : [], error: text(m.error, 200) };
    if (st.url && asked) { asked = false; onLogin(st.url); } if (st.ip && st.ip !== before) onAddress(st.ip);
  }
  function launch() {
    clearTimeout(timer); timer = null; if (proc) return; if (ending) { ending.then(() => { if (on) launch(); }); st = { state: 'Starting' }; return; } if (!fs.existsSync(bin)) { st = { state: 'Missing' }; return; }
    st = { state: 'Starting' }; const k = keyNow(); const p = spawn(bin, ['-dir', KEYS, '-port', String(port), '-name', name, ...(control ? ['-control', control] : [])], { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true }); proc = p; let b = '';
    p.stdin.on('error', () => {}); p.stdin.write(`${k}\n`); p.stdout.setEncoding('utf8'); p.stdout.on('data', (d) => { if (proc !== p) return; b += d; if (b.length > 1e5) b = ''; const l = b.split('\n'); b = l.pop(); l.forEach(hear); });
    const end = (e) => { if (proc !== p) return; proc = null; st = { state: on ? 'Error' : 'Off', error: on ? st.error || (e && e.message) || 'The private link stopped. Trying again.' : '' }; if (on) { timer = setTimeout(launch, wait); timer.unref(); } };
    p.on('error', end); p.on('exit', () => end());
  }
  function halt() { // ends the helper; one that is still closing must be gone before the next starts, since both use the same key
    clearTimeout(timer); timer = null; const p = proc; if (!p) return ending || Promise.resolve(); proc = null; st = { state: 'Off' };
    ending = new Promise((ok) => { const t = setTimeout(() => p.kill(), 9000); t.unref(); p.once('exit', () => { clearTimeout(t); ending = null; ok(); }); p.stdin.end(); }); return ending;
  }
  return {
    start() { if (on) launch(); }, stop: halt,
    connect() { on = true; asked = true; save(); if (proc && st.url) { asked = false; onLogin(st.url); } launch(); },
    login() { if (st.url) onLogin(st.url); },
    async off() { on = false; save(); await halt(); st = { state: 'Off' }; },
    async signout() { on = false; save(); if (proc) { proc.stdin.write('logout\n'); } await halt(); fs.rmSync(KEYS, { recursive: true, force: true }); key = null; save(); st = { state: 'Off' }; },
    get on() { return on; }, address: () => st.ip || null,
    read: () => ({ on, state: st.state, login: !!st.url, user: st.user || '', phones: st.phones || [], error: st.error || '' }),
  };
}
module.exports = { createAway };
