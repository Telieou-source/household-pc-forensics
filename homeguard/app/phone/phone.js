'use strict';
// Phone page. Names come from devices and other programs, so everything is added as text, never as HTML.
(() => {
  const $ = (i) => document.getElementById(i); const el = (p, t, s, c) => { const e = document.createElement(t); if (s != null) e.textContent = s; if (c) e.className = c; p.appendChild(e); return e; };
  const SEV = { high: 'High', medium: 'Medium', low: 'Low', info: 'For information' }; const open = new Set(); let d = null; let busy = false; let gone = 0; const tail = /^100\./.test(location.hostname);
  const rate = (v) => { if (v == null) return '—'; const b = v * 8; return b >= 1e6 ? `${(b / 1e6).toFixed(1)} Mbps` : b >= 1e3 ? `${Math.round(b / 1e3)} kbps` : `${Math.round(b)} bps`; };
  const size = (b) => (b >= 1e9 ? `${(b / 1e9).toFixed(1)} GB` : b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${Math.round(b / 1e3)} kB`);
  const when = (t) => { if (!t) return '—'; const x = new Date(t); const c = x.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }); return x.toDateString() === new Date().toDateString() ? c : `${x.toLocaleDateString([], { month: 'short', day: 'numeric' })}, ${c}`; };
  function list(id, items, none, make) { // the first 8, then the rest on request
    const p = $(id); p.textContent = ''; if (!items.length) { el(p, 'p', none, 'mut'); return; }
    for (const x of open.has(id) ? items : items.slice(0, 8)) make(el(p, 'div', null, 'item'), x);
    if (items.length > 8) el(p, 'button', open.has(id) ? 'Show fewer' : `Show all ${items.length}`, 'more').onclick = () => { if (!open.delete(id)) open.add(id); draw(); };
  }
  function draw() {
    const n = d.now; const on = d.devices.filter((x) => x.online).length; const fresh = d.devices.filter((x) => !x.known).length;
    const t = $('tiles'); t.textContent = ''; for (const [v, l] of [[on, 'Devices connected'], [n.alerts ?? 0, 'High or medium alerts'], [rate(n.down), `Download, ${d.name}`], [rate(n.up), `Upload, ${d.name}`], [n.conns ?? '—', 'Connections now'], [d.ids.on ? 'On' : 'Off', 'Intrusion detection']]) { const x = el(t, 'div'); el(x, 'b', String(v)); el(x, 'span', l); }
    list('alerts', d.alerts, d.monitoring ? 'No alerts.' : 'The monitor is paused on the computer.', (p, a) => { el(p, 'div', `${SEV[a.severity] || SEV.info} · ${when(a.last)}${a.count > 1 ? ` · ${a.count} times` : ''}`, `tag ${SEV[a.severity] ? a.severity : 'info'}`); el(p, 'b', a.title); el(p, 'p', a.detail); });
    $('devHead').textContent = `Devices${fresh ? ` (${fresh} new)` : ''}`;
    list('devices', d.devices, 'No devices listed yet. Press "Find devices" in HomeGuard on the computer.', (p, x) => { if (!x.known) el(p, 'div', `New, first seen ${when(x.first)}`, 'tag medium'); el(p, 'b', x.title); el(p, 'p', [x.self ? 'The HomeGuard computer' : x.router ? 'Your router' : x.online ? 'Connected' : `Last seen ${when(x.last)}`, x.ip, x.maker].filter(Boolean).join(' · ')); });
    const tr = $('traffic'); tr.textContent = ''; d.traffic.forEach((s, i) => { const b = el(tr, 'section'); el(b, 'h2', `Internet use by device (${s.sensor})`); el(b, 'div').id = `tr${i}`; list(`tr${i}`, s.devices, s.on ? 'No traffic seen yet.' : 'Detection on this sensor is not running.', (p, x) => { el(p, 'b', x.title); el(p, 'p', `${size(x.down || 0)} down · ${size(x.up || 0)} up · last ${when(x.last)}`); }); });
    $('linkBox').hidden = !d.links.length; if (d.links.length) list('links', d.links, '', (p, l) => { el(p, 'b', l.name); el(p, 'p', l.error ? `Not connected.${l.ok ? ` Last seen ${when(l.ok)}.` : ''}` : `${l.now ? `${l.now.conns ?? 0} connections, ${rate(l.now.down)} down. ` : ''}Detection is ${l.idsOn ? 'on' : 'off'}. ${l.alerts || 'No'} high or medium alerts.`); });
  }
  function state(t, bad) { $('state').textContent = t; $('state').className = bad ? 'bad' : ''; }
  async function refresh() {
    if (busy || document.hidden) return; busy = true; const stop = new AbortController(); const timer = setTimeout(() => stop.abort(), 8000);
    try {
      const r = await fetch('/data', { cache: 'no-store', signal: stop.signal });
      if (r.status === 401) { d = null; $('view').hidden = true; $('pair').hidden = false; state('This phone is not added yet.'); } else {
        if (!r.ok) throw new Error(); d = await r.json(); gone = 0; $('pair').hidden = true; $('view').hidden = false; draw(); state(`${d.network ? `Network ${d.network}` : 'No home network found'} · updated ${new Date(d.at).toLocaleTimeString()}`);
      }
    } catch { if (++gone > 1 || !d) state(`Cannot reach HomeGuard. Is the computer on, and ${tail ? 'is Tailscale connected on this phone' : 'is this phone on your home Wi-Fi'}?${d ? ` Showing ${when(d.at)}.` : ''}`, true); }
    clearTimeout(timer); busy = false;
  }
  const ua = navigator.userAgent; const android = /Android/.test(ua); const apple = /iPhone|iPad/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
  const isApp = navigator.standalone === true || matchMedia('(display-mode: standalone)').matches; let prompt = null;
  const memo = (v) => { try { if (v) localStorage.setItem('later', v); return localStorage.getItem('later'); } catch { return null; } };
  const steps = (p, items) => { const o = el(p, 'ol'); for (const x of items) { const i = el(o, 'li'); if (typeof x === 'string') i.textContent = x; else { el(i, 'span', x[0]); const a = el(i, 'a', x[1], 'get'); a.href = '/homeguard.crt'; } } };
  const SAFE = 'The certificate can only vouch for home network addresses and, if you use it, this computer\'s Tailscale address, and the key that made it was never saved. Nobody can use it for other sites. Install it only on your own phone, and only from this page.';
  function offer() { // how to keep the page as an app, in the steps of this kind of phone
    if (isApp || memo() || !(android || apple)) return; const p = $('appSteps'); p.textContent = ''; $('app').hidden = false; $('install').hidden = !prompt;
    if (prompt) { el(p, 'p', 'Puts HomeGuard with your other apps and opens it in its own window.'); return; }
    if (apple) {
      steps(p, ['Tap the Share button (a square with an arrow pointing up). On newer iPhones it can be behind the three dots.', 'Scroll down and tap "Add to Home Screen".', 'If you see "Open as Web App", leave it on. Tap "Add".', 'Open HomeGuard from its icon. It adds itself.']);
      const d2 = el(p, 'details'); el(d2, 'summary', 'If the icon shows a warning or an empty page'); el(d2, 'p', 'Let the iPhone or iPad trust this computer\'s certificate:');
      steps(d2, [['In Safari, tap this and choose Allow: ', 'Get the certificate'], 'Open Settings > General > VPN & Device Management, tap HomeGuard, then Install.', 'Open Settings > General > About > Certificate Trust Settings and turn on HomeGuard.', 'Open the HomeGuard icon again.']); el(d2, 'p', SAFE);
    } else {
      el(p, 'p', 'Android only makes a real app of this page after the phone trusts this computer\'s certificate. You do this once:');
      steps(p, [['Tap this and keep the file: ', 'Get the certificate'], 'Open Settings, search for "CA certificate", tap it, choose "Install anyway" and pick HomeGuard.crt. Android may ask you to set a screen lock first.', 'Close this page, open it again in Chrome, and tap "Install HomeGuard" here.']);
      el(p, 'p', `${SAFE} Android may keep a note that the network could be monitored. That is its standard wording for any added certificate.`);
      const d2 = el(p, 'details'); el(d2, 'summary', 'Without the certificate'); el(d2, 'p', 'Chrome menu > "Add to Home screen" gives you an icon. It opens in a Chrome tab and may show the privacy warning again from time to time.');
    }
  }
  addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); prompt = e; if (d) offer(); }); addEventListener('appinstalled', () => { memo('1'); $('app').hidden = true; });
  $('install').onclick = async () => { if (!prompt) return; prompt.prompt(); await prompt.userChoice; prompt = null; $('install').hidden = true; };
  $('later').onclick = () => { memo('1'); $('app').hidden = true; };
  const send = async (body) => { const r = await fetch('/pair', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); const x = await r.json(); if (!r.ok) throw new Error(x.error); };
  async function begin() { // the square code and the iPhone icon carry their key after "#", which browsers never send by themselves
    const m = /^#(?:(\d{8})|app=([\w-]{43}))$/.exec(location.hash); if (m && m[1]) history.replaceState(null, '', '/');
    if (m) {
      const known = await fetch('/data', { cache: 'no-store' }).then((r) => r.ok, () => false);
      if (!known) { state('Adding this phone…'); try { await send(m[1] ? { code: m[1] } : { app: m[2] }); if (m[1] && apple) { location.reload(); return; } } catch (x) { $('pairMsg').textContent = x.message; $('pairMsg').className = 'bad'; } } // reload: Safari then sees the icon's own key
    }
    await refresh(); if (d) offer(); setInterval(refresh, 5000);
  }
  $('pair').onsubmit = async (e) => {
    e.preventDefault(); const b = $('pair').querySelector('button'); b.disabled = true; $('pairMsg').textContent = '';
    try { const c = $('code').value; $('code').value = ''; await send({ code: c }); if (apple) { location.reload(); return; } await refresh(); offer(); } catch (x) { $('pairMsg').textContent = x.message || 'It did not work. Try again.'; $('pairMsg').className = 'bad'; }
    b.disabled = false;
  };
  document.addEventListener('visibilitychange', refresh); begin();
})();
