'use strict';
// The "Copy" and "Ask AI" window for alerts. The person sees the exact text first; nothing is sent by the app.
(() => {
  const dlg = $('ask'); let list = []; let ai = true; let names = []; let own6 = [];
  const system = { win32: 'Windows', darwin: 'Mac', linux: 'Linux' }[window.homeguard.platform] || '';
  const text = () => window.hgShareText.build(list, { ai, hide: $('askHide').checked, names, own6, system });
  const draw = () => { $('askText').value = text(); };
  async function open(alerts, forAi) {
    if (!alerts.length) return say('There are no alerts to copy.');
    list = alerts.slice(0, 25); ai = forAi; names = []; own6 = [];
    try { const h = await call('home_read'); own6 = h.own6 || []; names = [...h.devices.flatMap((d) => [d.label, d.title]), ...h.links.map((l) => l.name), ...h.traffic.map((t) => t.sensor)].filter((n) => n && !/^(Unknown device|Phone or tablet)/.test(n) && !/ device$/.test(n)); } catch { /* addresses are still hidden */ }
    $('askTitle').textContent = ai ? 'Ask an AI about this' : 'Copy alerts'; $('askWhy').textContent = `${ai ? 'This is the text to paste into Claude or another AI.' : 'This is the text that will be copied.'} Read it first: it can name programs and sites.${alerts.length > 25 ? ` Only the first 25 of ${alerts.length} alerts are included.` : ''}`;
    $('askOpen').hidden = !ai; $('askHide').checked = true; $('askDone').textContent = ''; draw(); dlg.showModal(); $('askText').scrollTop = 0;
  }
  const copy = async () => { await call('copy_text', text()); $('askDone').textContent = 'Copied.'; };
  $('askHide').onchange = () => { $('askDone').textContent = ''; draw(); };
  $('askCopy').onclick = () => copy().catch((e) => { $('askDone').textContent = e.message; });
  $('askOpen').onclick = () => copy().then(() => call('open_link', 'claude')).then(() => { $('askDone').textContent = 'Copied. Paste it into Claude with Ctrl+V (Cmd+V on a Mac).'; }).catch((e) => { $('askDone').textContent = e.message; });
  $('askClose').onclick = () => dlg.close();
  window.hgAsk = open;
  // The small buttons for one alert.
  window.hgAskButtons = (parent, a) => { const d = el(parent, 'div', null, 'acts'); const c = el(d, 'button', 'Copy', 'small'); c.onclick = () => open([a], false); const q = el(d, 'button', 'Ask AI', 'small'); q.onclick = () => open([a], true); const list = [c, q]; if (a.scopes) { const x = el(d, 'button', 'Expected', 'small'); x.onclick = () => window.hgExpect(a); list.push(x); } for (const b of list) b.setAttribute('aria-label', `${b.textContent}: ${a.title}`); };
})();
