'use strict';
// Home network page. Device names and everything from other computers are added as text, never as HTML.
(() => {
  const clock = window.hgClock; let d = null; let ph = null; let devKey = '';
  const act = (n, a) => call(n, a).then(refresh, (e) => say(e.message));
  const when = (t) => (t ? (new Date(t).toDateString() === new Date().toDateString() ? clock(t) : new Date(t).toLocaleDateString([], { month: 'short', day: 'numeric' })) : '—');
  const size = (b) => (b >= 1e9 ? `${(b / 1e9).toFixed(1)} GB` : b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : b >= 1e3 ? `${Math.round(b / 1e3)} kB` : `${b} B`);
  function devices() {
    const box = $('homeDevices'); if (box.contains(document.activeElement) && document.activeElement.tagName === 'INPUT') return; // someone is typing a name
    const key = JSON.stringify([d.devices, d.home, new Date().getMinutes()]); if (key === devKey) return; devKey = key;
    window.hgKeep('homeDevices', () => {
      box.textContent = ''; if (!d.devices.length) { el(box, 'p', d.scanning ? 'Looking for devices…' : 'Use "Find devices" to see what is connected.', 'mut'); return; }
      const t = el(box, 'table'); const h = el(el(t, 'thead'), 'tr'); for (const x of ['Name', 'Maker', 'Address', 'Hardware address', 'First seen', 'Status', '']) el(h, 'th', x); const b = el(t, 'tbody');
      for (const x of d.devices) {
        const r = el(b, 'tr', null, x.known ? '' : 'new'); const i = el(el(r, 'td'), 'input'); i.value = x.label; i.placeholder = x.title; i.maxLength = 60; i.setAttribute('aria-label', `Name for ${x.title}`); i.onchange = () => { devKey = ''; act('home_label', { mac: x.mac, label: i.value }); }; i.onkeydown = (e) => { if (e.key === 'Enter') i.blur(); };
        el(r, 'td', x.maker || (x.random ? 'Hidden by the device' : '—')); el(r, 'td', x.ip); el(r, 'td', x.mac); el(r, 'td', when(x.first)); el(r, 'td', `${x.known ? '' : 'New. '}${x.self ? 'This computer' : x.router ? 'Your router' : x.online ? 'Connected' : `Last seen ${when(x.last)}`}`);
        const a = el(r, 'td', null, 'acts'); if (!x.known) el(a, 'button', 'I know this', 'small').onclick = () => act('home_known', x.mac); if (!x.self && !x.router) el(a, 'button', 'Forget', 'small').onclick = () => act('home_forget', x.mac);
      }
    });
  }
  function traffic() {
    const p = $('homeTraffic'); window.hgKeepTraffic = p.querySelector('.scroll') ? p.querySelector('.scroll').scrollTop : 0; p.textContent = '';
    for (const s of d.traffic) {
      const b = el(p, 'div', null, 'panel'); el(b, 'h2', `Internet use by device (${s.sensor})`); const n = s.devices.length;
      el(b, 'p', !s.on ? 'Detection on this sensor is not running.' : n >= 2 ? `The sensor sees traffic from ${n} devices. Totals since it started; each connection is added when it ends.` : 'The sensor sees traffic from only one device or none so far. If this stays so after a few minutes, check the mirror port on your switch.', 'mut');
      if (!n) continue; const c = el(b, 'div', null, 'scroll tall'); c.id = `tr-${d.traffic.indexOf(s)}`;
      window.hgTable(c.id, ['Device', 'Address', 'Download', 'Upload', 'Connections', 'Last active'], s.devices.map((x) => [x.title, x.ips[0], size(x.down), size(x.up), x.flows, when(x.last)])); c.scrollTop = window.hgKeepTraffic;
    }
  }
  function links() {
    const p = $('homeLinks'); p.textContent = ''; if (!d.links.length) el(p, 'p', 'Nothing linked yet. On the other computer, open HomeGuard, choose Share under Home network, and paste its code here.', 'mut');
    for (const l of d.links) {
      const r = el(p, 'div', null, 'src'); const t = el(r, 'div'); el(t, 'b', `${l.name}${l.kind === 'sensor' ? ' (network sensor)' : ''}`);
      el(t, 'p', l.error ? `Not connected. ${l.error}${l.ok ? ` Last seen ${when(l.ok)}.` : ''}` : !l.ok ? 'Connecting…' : l.kind === 'sensor' ? (l.idsOn ? 'Detection is on.' : `Detection is off. ${l.ids || ''}`) : l.now ? `${l.now.conns ?? 0} connections, ${window.hgRate(l.now.down)} down. ${l.idsOn ? 'Intrusion detection is on.' : 'Intrusion detection is off.'}` : 'Connected.', 'mut');
      el(t, 'p', l.alerts ? `${l.alerts} high or medium ${l.alerts === 1 ? 'alert' : 'alerts'}` : 'No high or medium alerts', l.alerts ? 'medium' : 'mut'); el(r, 'button', 'Remove', 'small').onclick = () => act('link_remove', l.id);
    }
  }
  function share() {
    const p = $('homeShare'); const key = String(d.share); if (p.dataset.k === key) return; p.dataset.k = key; p.textContent = '';
    if (d.share) {
      el(p, 'p', 'Sharing is on. Paste this code into HomeGuard on the computer you watch from. Treat it like a password.'); el(p, 'span', d.share, 'code');
      const b = el(p, 'div', null, 'bar'); el(b, 'button', 'Copy code').onclick = () => call('copy_code').then(() => say('Code copied.')); el(b, 'button', 'Stop sharing').onclick = () => act('share_off'); el(p, 'p', 'If you stop sharing, this code stops working.', 'mut');
    } else { el(p, 'p', 'Let HomeGuard on another computer in your home see this one: its alerts, program names and traffic speed. It cannot change anything here, and visited sites are not listed, though an alert can name one.'); el(p, 'button', 'Share').onclick = () => act('share_on'); el(p, 'p', 'Windows may ask whether to allow HomeGuard on private networks. Choose Allow.', 'mut'); }
  }
  let manual = false; let prints = false;
  function qr(p, text, label = 'Square code that adds a phone. The address and number are under "Type it instead".') { // black on white in both themes, with the empty border that cameras need
    const q = window.qrcode(0, 'M'); q.addData(text); q.make(); const n = q.getModuleCount(); const s = 6; const c = el(p, 'canvas', null, 'qr'); c.width = c.height = (n + 8) * s; c.setAttribute('role', 'img'); c.setAttribute('aria-label', label);
    const x = c.getContext('2d'); x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height); x.fillStyle = '#000'; for (let a = 0; a < n; a++) for (let b = 0; b < n; b++) if (q.isDark(a, b)) x.fillRect((b + 4) * s, (a + 4) * s, s, s);
  }
  let far = false;
  function away(p) { // access from outside the home, over a private link that is built into HomeGuard
    const l = ph.link; const on = ph.away.on; const ip = ph.away.address; const m = el(p, 'details', null, 'plain away'); m.open = far; m.ontoggle = () => { far = m.open; };
    const ready = on && ip; el(m, 'summary', `Away from home: ${!on ? 'off' : ready ? 'on' : l.login ? 'sign in to finish' : 'connecting'}`); const button = (t, f) => { el(m, 'button', t).onclick = f; };
    if (!on) {
      el(m, 'p', 'See your home network from anywhere, over a private, encrypted link between your own devices. It is built into HomeGuard and opens nothing on your router. It uses Tailscale, a separate company, and needs an account there, which is free for personal use.');
      button('Turn on access from away', () => { far = true; act('phone_away', true); }); return;
    }
    if (ready) {
      el(m, 'p', `Connected${l.user ? ` as ${l.user}` : ''}. Your phone uses ${ip}, at home and away. Scan the square again with any phone you added before this, because the address is different.`);
      if (l.phones.length) el(m, 'p', `On the private link now: ${l.phones.join(', ')}.`, 'ok');
      else if (ph.code) el(m, 'p', 'The phone needs the free Tailscale app (tailscale.com/download), signed in with the same account and connected.'); // one square at a time, so the camera cannot pick the wrong one
      else { const r = el(m, 'div', null, 'scan'); qr(r, 'https://tailscale.com/download', 'Square code for the Tailscale app, tailscale.com/download'); const o = el(r, 'ol', null, 'steps'); el(o, 'li', 'Scan this square to get the free Tailscale app on the phone. Phones only let a real app make a private link.'); el(o, 'li', `Sign in with the same account${l.user ? ` (${l.user})` : ''} and connect.`); el(o, 'li', 'Then press "Add a phone" or "New code" below and scan the HomeGuard square.'); }
    } else if (l.state === 'Missing') el(m, 'p', 'This copy of HomeGuard was built without the private link. Install HomeGuard from its installer.', 'medium');
    else if (l.login) { el(m, 'p', 'Your browser opens Tailscale\'s sign-in page. Sign in or make a free account there, allow HomeGuard, and come back.'); button('Open the sign-in page', () => act('phone_login')); }
    else el(m, 'p', l.state === 'NeedsMachineAuth' ? 'Your Tailscale network asks for approval. Approve this computer in your Tailscale admin page.' : l.error ? `Not connected. ${l.error}` : 'Connecting…');
    button('Turn off', () => act('phone_away', false)); if (l.on) button('Sign out', () => act('phone_signout'));
  }
  function phone() {
    const p = $('homePhone'); const key = JSON.stringify([ph, Math.floor(Date.now() / 60000)]); if (p.dataset.k === key) return; p.dataset.k = key; p.textContent = '';
    if (ph.message) el(p, 'p', ph.message, 'medium');
    if (!ph.on) el(p, 'p', 'See devices, alerts and traffic on an iPhone, iPad or Android phone on your home Wi-Fi: scan a square code and it is added. The page is read-only and stays in your home unless you allow more. Windows may ask whether to allow HomeGuard on private networks. Choose Allow.');
    else if (!ph.address) el(p, 'p', 'This computer is not connected to a home network right now.');
    else if (ph.code) {
      const r = el(p, 'div', null, 'scan'); qr(r, `${ph.address}/#${ph.code.text.replace(/\D/g, '')}`); const o = el(r, 'ol', null, 'steps');
      el(o, 'li', ph.away.on && ph.away.address ? 'Open Tailscale on the phone, signed in with the same account as this computer, and connect it.' : 'Connect the phone to your home Wi-Fi.'); el(o, 'li', 'Point its camera at this square and tap the link. The phone adds itself.');
      el(o, 'li', `The first time, the browser warns that the connection is not private, because no company has signed this computer's certificate. That is expected for ${ph.address} only. Tap the option for details or advanced, then continue.`);
      el(o, 'li', 'The phone then shows how to keep HomeGuard as an app.');
      el(p, 'p', `The square works once, until ${clock(ph.code.until)}. Anyone who scans it before you can add their phone, so do not share a picture of it.`, 'mut');
      const m = el(p, 'details', null, 'plain'); m.open = manual; m.ontoggle = () => { manual = m.open; }; el(m, 'summary', 'Type it instead'); el(m, 'p', 'Open this address on the phone, then type the code:'); el(m, 'span', ph.address, 'code'); el(m, 'span', ph.code.text, 'code');
    } else el(p, 'p', `The phone page is on at ${ph.address}. It works while this computer is on and HomeGuard is open.`);
    for (const x of ph.phones) { const r = el(p, 'div', null, 'src'); const t = el(r, 'div'); el(t, 'b', x.name); el(t, 'p', `Added ${when(x.added)}. Last used ${when(x.last)}.`, 'mut'); el(r, 'button', 'Remove', 'small').onclick = () => act('phone_remove', x.id); }
    if (ph.on && ph.print && ph.phones.length) { const f = el(p, 'details', null, 'plain'); f.open = prints; f.ontoggle = () => { prints = f.open; }; el(f, 'summary', 'Certificate fingerprint'); el(f, 'p', 'If you install the HomeGuard certificate on a phone, its SHA-256 fingerprint should be this:', 'mut'); el(f, 'span', ph.print, 'code'); }
    away(p);
    const b = el(p, 'div', null, 'bar'); el(b, 'button', ph.code ? 'New code' : 'Add a phone').onclick = () => act('phone_add'); if (ph.on) el(b, 'button', 'Turn off').onclick = () => act('phone_off');
  }
  function draw() {
    $('homeState').textContent = d.scanning ? 'Looking for devices…' : d.net ? `Network ${d.net.cidr}. ${d.home ? 'Watching for new devices.' : 'Not watching for new devices.'}` : 'No home network found.';
    $('homeScan').disabled = d.scanning || !d.net; $('homeSet').hidden = !d.net; $('homeSet').textContent = d.home ? 'Stop watching for new devices' : 'This is my home: watch for new devices';
    const m = d.message || (d.homeElsewhere && d.net ? 'You marked another network as home, so this one is not watched.' : d.net && d.net.big ? 'This is a large network, so only part of it is searched.' : ''); $('homeMsg').textContent = m; $('homeMsg').hidden = !m;
    devices(); traffic(); links(); share(); phone();
  }
  async function refresh() { if ($('home').hidden || document.hidden) return; try { [d, ph] = await Promise.all([call('home_read'), call('phone_read')]); draw(); } catch (e) { say(e.message); } }
  $('homeScan').onclick = () => act('home_scan'); $('homeSet').onclick = async () => { $('homeSet').disabled = true; $('homeState').textContent = 'Looking for devices…'; await act('home_set', !d.home); $('homeSet').disabled = false; };
  $('linkForm').onsubmit = async (e) => { e.preventDefault(); const b = $('linkForm').querySelector('button'); b.disabled = true; say('Connecting…'); try { await call('link_add', $('linkCode').value); $('linkCode').value = ''; say('Linked.'); } catch (x) { say(x.message); } b.disabled = false; refresh(); };
  window.refreshHome = refresh; setInterval(refresh, 2500);
})();
