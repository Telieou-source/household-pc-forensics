'use strict';
// Home network page. Device names and everything from other computers are added as text, never as HTML.
(() => {
  const clock = window.hgClock; let d = null; let devKey = '';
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
  function draw() {
    $('homeState').textContent = d.scanning ? 'Looking for devices…' : d.net ? `Network ${d.net.cidr}. ${d.home ? 'Watching for new devices.' : 'Not watching for new devices.'}` : 'No home network found.';
    $('homeScan').disabled = d.scanning || !d.net; $('homeSet').hidden = !d.net; $('homeSet').textContent = d.home ? 'Stop watching for new devices' : 'This is my home: watch for new devices';
    const m = d.message || (d.homeElsewhere && d.net ? 'You marked another network as home, so this one is not watched.' : d.net && d.net.big ? 'This is a large network, so only part of it is searched.' : ''); $('homeMsg').textContent = m; $('homeMsg').hidden = !m;
    devices(); traffic(); links(); share();
  }
  async function refresh() { if ($('home').hidden || document.hidden) return; try { d = await call('home_read'); draw(); } catch (e) { say(e.message); } }
  $('homeScan').onclick = () => act('home_scan'); $('homeSet').onclick = async () => { $('homeSet').disabled = true; $('homeState').textContent = 'Looking for devices…'; await act('home_set', !d.home); $('homeSet').disabled = false; };
  $('linkForm').onsubmit = async (e) => { e.preventDefault(); const b = $('linkForm').querySelector('button'); b.disabled = true; say('Connecting…'); try { await call('link_add', $('linkCode').value); $('linkCode').value = ''; say('Linked.'); } catch (x) { say(x.message); } b.disabled = false; refresh(); };
  window.refreshHome = refresh; setInterval(refresh, 2500);
})();
