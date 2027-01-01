'use strict';
// Live dashboard. Uses $, el, call and say from renderer.js. All names are added as text, never as HTML.
(() => {
  const NS = 'http://www.w3.org/2000/svg'; const sev = { high: 'High', medium: 'Medium', low: 'Low', info: 'For information' };
  let data = null; let hover = null; let wasError = '';
  const rate = (v) => { if (v == null) return '—'; const b = v * 8; return b >= 1e9 ? `${(b / 1e9).toFixed(1)} Gbps` : b >= 1e6 ? `${(b / 1e6).toFixed(1)} Mbps` : b >= 1e3 ? `${Math.round(b / 1e3)} kbps` : `${Math.round(b)} bps`; };
  const clock = (t, s) => new Date(t).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', ...(s ? { second: '2-digit' } : {}) });
  const ago = (t) => { const m = Math.floor((Date.now() - t) / 60000); return m < 1 ? 'just now' : m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${m % 60} min`; };
  const svg = (p, n, a, t) => { const e = document.createElementNS(NS, n); for (const k in a) e.setAttribute(k, a[k]); if (t != null) e.textContent = t; p.appendChild(e); return e; };
  const empty = (id, t) => { const p = $(id); p.textContent = ''; if (t) el(p, 'p', t, 'mut'); return p; };
  // Keep the reader's place when a scrolling list is redrawn.
  const keep = (id, f) => { const y = $(id).scrollTop; f(); $(id).scrollTop = y; };

  function tiles() {
    const p = $('tiles'); p.textContent = ''; const n = data.now;
    for (const [v, l] of [[rate(n.down), 'Download now'], [rate(n.up), 'Upload now'], [n.conns, `Connections (${n.internet} internet)`], [n.programs, 'Programs online'], [n.open, 'Open ports'], [n.alerts, 'High or medium alerts']]) { const d = el(p, 'div', null, 'tile'); el(d, 'b', String(v)); el(d, 'span', l); }
  }
  const windowed = () => { const from = Date.now() - $('range').value * 60000; return data.series.filter((x) => x.t >= from); };
  function chart() {
    const box = $('chart'); const s = windowed(); const pts = s.filter((x) => x.down != null);
    if (pts.length < 2) { empty('chart', 'Collecting the first readings…'); return; }
    box.textContent = ''; const W = Math.max(320, box.clientWidth); const H = 230; const L = 76; const Rr = 12; const T = 10; const B = 26;
    const g = svg(box, 'svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `Traffic over time. Now ${rate(data.now.down)} down, ${rate(data.now.up)} up.` });
    // Nice axis steps in bits per second.
    const peak = Math.max(8000, ...pts.map((x) => Math.max(x.down, x.up) * 8)); const e = 10 ** Math.floor(Math.log10(peak / 4)); const step = [1, 2, 2.5, 5, 10].map((k) => k * e).find((k) => k * 4 >= peak); const top = step * Math.ceil(peak / step);
    const t1 = s[s.length - 1].t; const t0 = Math.min(s[0].t, t1 - 60000); const X = (t) => L + ((t - t0) / (t1 - t0)) * (W - L - Rr); const Y = (v) => T + (1 - (v * 8) / top) * (H - T - B);
    for (let v = 0; v <= top + 1; v += step) { const y = Y(v / 8); svg(g, 'line', { class: 'g', x1: L, x2: W - Rr, y1: y, y2: y }); svg(g, 'text', { x: L - 8, y: y + 4, 'text-anchor': 'end' }, v ? rate(v / 8) : '0'); }
    const mins = [1, 2, 5, 10, 15].find((m) => (t1 - t0) / (m * 60000) <= 6) * 60000;
    for (let t = Math.ceil(t0 / mins) * mins; t <= t1; t += mins) if (X(t) > L + 20 && X(t) < W - 34) svg(g, 'text', { x: X(t), y: H - 7, 'text-anchor': 'middle' }, clock(t));
    for (const [k, c, dot] of [['down', 'd', 'dd'], ['up', 'u', 'uu']]) {
      let d = ''; let pen = false; let prev = 0; // a pause leaves a gap in the line
      for (const x of s) { if (x[k] == null || x.t - prev > 20000) pen = false; if (x[k] != null) { d += `${pen ? 'L' : 'M'}${X(x.t).toFixed(1)} ${Y(x[k]).toFixed(1)}`; pen = true; } prev = x.t; }
      svg(g, 'path', { class: c, d }); const z = pts[pts.length - 1]; svg(g, 'circle', { class: dot, cx: X(z.t), cy: Y(z[k]), r: 4 });
    }
    const line = svg(g, 'line', { class: 'x', y1: T, y2: H - B, visibility: 'hidden' });
    const point = () => { if (hover == null) { $('tip').hidden = true; line.setAttribute('visibility', 'hidden'); return; } const r = g.getBoundingClientRect(); const t = t0 + (((hover.x - r.left) / r.width) * W - L) / (W - L - Rr) * (t1 - t0); const n = pts.reduce((a, x) => (Math.abs(x.t - t) < Math.abs(a.t - t) ? x : a)); line.setAttribute('x1', X(n.t)); line.setAttribute('x2', X(n.t)); line.setAttribute('visibility', 'visible'); const q = $('tip'); q.textContent = `${clock(n.t, true)}\nDownload ${rate(n.down)}\nUpload ${rate(n.up)}\n${n.conns} connections`; q.hidden = false; q.style.left = `${Math.min(hover.x + 14, innerWidth - q.offsetWidth - 8)}px`; q.style.top = `${hover.y + 14}px`; };
    g.onmousemove = (ev) => { hover = { x: ev.clientX, y: ev.clientY }; point(); }; g.onmouseleave = () => { hover = null; point(); }; point();
    keep('chartTable', () => table('chartTable', ['Time', 'Download', 'Upload', 'Connections'], pts.slice(-120).reverse().map((x) => [clock(x.t, true), rate(x.down), rate(x.up), x.conns])));
  }
  function table(id, heads, rows, none) {
    const p = empty(id, rows.length ? null : none || 'Nothing to show.'); if (!rows.length) return;
    const t = el(p, 'table'); const h = el(el(t, 'thead'), 'tr'); for (const x of heads) el(h, 'th', x); const b = el(t, 'tbody');
    for (const r of rows) { const tr = el(b, 'tr'); for (const x of r) { const td = el(tr, 'td', x == null || x === '' ? '—' : typeof x === 'object' ? x.t : String(x)); if (x && x.title) td.title = x.title; } }
  }
  window.hgTable = table; window.hgClock = clock; window.hgKeep = keep; window.hgRate = rate;
  function bars(id, list, sub) {
    const p = empty(id, list.length ? null : 'No connections seen yet.'); const max = Math.max(1, ...list.map((x) => x.total));
    for (const x of list) { const r = el(p, 'div', null, 'row'); el(r, 'div', x.name, 'n').title = x.exe || x.remote || x.name; el(r, 'div', String(x.total), 'num'); const t = el(r, 'div', null, 't'); el(t, 'i').style.width = `${(x.total / max) * 100}%`; const s = el(r, 'div', sub(x), 's'); s.title = s.textContent; }
  }
  let alertKey = '';
  function alerts() {
    const key = JSON.stringify([data.alerts, data.alertTotal, data.expected]); if (key === alertKey) return; alertKey = key; // leave buttons alone while nothing changed
    const p = empty('alerts', data.alerts.length ? null : data.expected.items.some((x) => x.seen) ? 'Nothing unexpected since monitoring started.' : 'No alerts since monitoring started.');
    for (const a of data.alerts) { const d = el(p, 'div', null, 'al'); el(d, 'div', `${sev[a.severity]} · ${clock(a.last)}${a.count > 1 ? ` · seen ${a.count} times` : ''}`, `sev ${a.severity}`); el(d, 'b', a.title); if (a.about) el(d, 'p', a.about); el(d, 'p', a.detail, 'mut'); window.hgAskButtons(d, a); }
    if (data.alertTotal > data.alerts.length) el(p, 'p', `${data.alertTotal - data.alerts.length} more not shown.`, 'mut');
    window.hgExpected(data.expected);
  }
  function live() {
    const q = $('filter').value.trim().toLowerCase(); const all = data.live.filter((c) => !q || [c.process, c.remote, c.host, c.port, c.exe].some((v) => String(v ?? '').toLowerCase().includes(q)));
    table('live', ['Program', 'Connected to', 'Port', 'Where', 'Open for'], all.map((c) => [{ t: c.process || 'Not visible', title: c.exe || '' }, { t: `${c.incoming ? 'From ' : ''}${c.host ? `${c.host} (${c.remote})` : c.remote}` }, c.port, c.scope === 'internet' ? 'Internet' : 'Home network', c.trying ? 'Trying to connect' : ago(c.first)]), q ? 'No connection matches the filter.' : 'No connections right now.');
    if (data.now.conns > data.live.length) el($('live'), 'p', `Newest ${data.live.length} of ${data.now.conns} connections.`, 'mut');
  }
  function draw() {
    if (!data) return;
    $('state').textContent = data.error ? `The monitor has a problem: ${data.error}` : !data.running ? 'Paused.' : data.at ? `Monitoring since ${clock(data.started)}. Updated ${clock(data.at, true)}.` : 'Starting the monitor…';
    $('pause').textContent = data.running ? 'Pause' : 'Resume';
    tiles(); chart(); keep('alerts', alerts);
    bars('programs', data.programs, (x) => `${x.now} open now · ${x.dests} ${x.dests === 1 ? 'destination' : 'destinations'}${x.signer ? ` · ${x.signer}` : ''}`);
    bars('destinations', data.destinations, (x) => `${x.now} open now · ${x.programs}${x.name !== x.remote ? ` · ${x.remote}` : ''}`);
    bars('ports', data.ports, (x) => `${x.now} open now`);
    keep('live', live); keep('open', () => table('open', ['Port', 'Program', 'Listening on', 'Path'], data.open.map((x) => [x.port, x.process || 'Not visible', /^(0\.0\.0\.0|::|\*)$/.test(x.address) ? 'All networks' : x.address, x.exe]), 'No open ports seen.'));
  }
  async function refresh() { if ($('dashboard').hidden || document.hidden) return; try { data = await call('monitor_read'); draw(); } catch (e) { if (e.message !== wasError) say(e.message); wasError = e.message; } }
  $('pause').onclick = async () => { await call(data && data.running ? 'monitor_stop' : 'monitor_start'); refresh(); };
  $('clear').onclick = async () => { await call('monitor_clear'); refresh(); };
  $('copyAll').onclick = () => window.hgAsk(data ? data.alerts : [], false); $('askAll').onclick = () => window.hgAsk(data ? data.alerts : [], true);
  $('range').onchange = draw; $('filter').oninput = () => data && live(); window.addEventListener('resize', draw);
  document.addEventListener('visibilitychange', refresh); window.refreshDashboard = refresh;
  call('monitor_start').then(refresh, (e) => say(e.message)); setInterval(refresh, 2500);
})();
