'use strict';
// Everything from the computer is added as text, never as HTML: names are chosen by other software.
const $ = (i) => document.getElementById(i);
const el = (p, t, s, c) => { const e = document.createElement(t); if (s != null) e.textContent = s; if (c) e.className = c; p.appendChild(e); return e; };
const win = window.homeguard.platform === 'win32';
const NAME = { system: 'System', defender: 'Microsoft Defender', threats: 'Defender detections', exclusions: 'Defender exclusions', products: 'Security products', firewall: 'Firewall', protection: 'Built-in protection', updates: 'Updates', remote: 'Remote access', smb1: 'SMB1 file sharing', accounts: 'Accounts', dns: 'DNS servers', hosts: 'Hosts file', startup: 'Startup programs', tasks: 'Scheduled tasks', services: 'Services', network: 'Network connections', wmi: 'WMI event programs', newServices: 'Recently installed services' };
const SEV = { high: 'High', medium: 'Medium', low: 'Low', info: 'For information' };
const FIX = { enable_defender_realtime: 'Turn on', update_defender: 'Update', quick_scan: 'Scan now', disable_smb1: 'Turn off', disable_rdp: 'Turn off', disable_guest: 'Turn off', enable_firewall: 'Turn on', disable_startup: 'Stop it starting', disable_task: 'Turn off', block_ip: 'Block address' };
const DONE = { waiting: 'Waiting for your answer', done: 'Done', declined: 'You said no', failed: 'Failed', 'do by hand': 'Needs doing by hand' };
let tab = 'dashboard'; let waiting = false;

async function call(name, args) { const r = await window.homeguard.call(name, args); if (!r.ok) throw new Error(r.error); return r.data; }
const say = (t) => { $('msg').textContent = t || ''; };
function pick(t) { tab = t; for (const b of $('tabs').children) b.setAttribute('aria-selected', String(b.dataset.t === t)); for (const s of ['dashboard', 'home', 'ids', 'findings', 'changes', 'details', 'fixes']) $(s).hidden = s !== t; if (t === 'dashboard' && window.refreshDashboard) window.refreshDashboard(); if (t === 'ids' && window.refreshIds) window.refreshIds(); if (t === 'home' && window.refreshHome) window.refreshHome(); }

async function check() {
  const b = $('check'); b.disabled = true; b.textContent = 'Checking…'; say('Checking this computer. This can take a minute or two.');
  try {
    const r = await call('security_check', { fresh: true });
    if (!r.findings) throw new Error('The check is taking unusually long. Try again.');
    showFindings(r); showDetails((await call('all_details')).sections); await showChanges(); await showFixes();
    pick('findings'); say('');
  } catch (e) { say(`The check could not finish. ${e.message}`); }
  b.disabled = false; b.textContent = 'Check again';
}
function showFindings(r) {
  const n = (r.count.high || 0) + (r.count.medium || 0); const s = $('findings'); s.textContent = '';
  const head = n ? `${n} ${n === 1 ? 'item needs' : 'items need'} your attention` : 'Nothing urgent found';
  $('sub').textContent = `${head}. Security settings checked ${new Date(r.checkedAt).toLocaleString()}.`;
  el(s, 'h2', head, 'big'); el(s, 'p', 'A good result is not proof that this computer is clean.', 'mut');
  if (!r.findings.length) el(s, 'p', 'No findings in the areas that could be checked.');
  for (const f of r.findings) {
    const c = el(s, 'div', null, 'card'); const d = el(c, 'div');
    el(d, 'div', `${SEV[f.severity]} · ${f.label === 'E' ? 'observed' : 'needs your judgement'}`, `sev ${f.severity}`);
    el(d, 'h3', f.title); el(d, 'p', f.evidence, 'mut'); el(d, 'p', f.advice);
    if (win && f.fix) { const b = el(c, 'button', `${FIX[f.fix]}…`); b.setAttribute('aria-label', `${FIX[f.fix]}: ${f.title}`); b.onclick = () => fix(f.fix, f.target); }
  }
  if (r.notChecked.length) { el(s, 'h2', 'Not checked'); const u = el(s, 'ul'); for (const x of r.notChecked) el(u, 'li', `${NAME[x.check] || x.check}: ${x.reason}`); }
}
async function showChanges() {
  const s = $('changes'); const r = await call('whats_changed'); s.textContent = '';
  if (!r.baseline) el(s, 'p', 'Once you are happy with the findings, save this state. Later checks will then show what is new.');
  else {
    el(s, 'p', `Compared with the state you saved on ${new Date(r.baseline).toLocaleString()}.`, 'mut');
    if (!r.changes.length) el(s, 'p', 'No changes in the areas that were compared.');
    for (const c of r.changes) { el(s, 'h2', c.area); const u = el(s, 'ul'); for (const x of c.added) el(u, 'li', `New: ${x}`); for (const x of c.removed) el(u, 'li', `Gone: ${x}`); }
    if (r.notCompared.length) el(s, 'p', `Not compared: ${r.notCompared.join(', ')}.`, 'mut');
  }
  const b = el(s, 'button', r.baseline ? 'Replace saved state with this one' : 'Save this state');
  b.onclick = async () => { try { await call('save_baseline'); await showChanges(); say('Saved. This records what is there now; it does not mean everything in it is safe.'); } catch (e) { say(`Could not save. ${e.message}`); } };
}
const show = (v) => (v === true ? 'Yes' : v === false ? 'No' : v == null || v === '' ? '—' : String(v));
function showDetails(sections) {
  const root = $('details'); root.textContent = '';
  for (const k of Object.keys(NAME).filter((x) => sections[x])) {
    const s = sections[k]; const d = el(root, 'details'); const h = el(d, 'summary', NAME[k]); const b = el(d, 'div', null, 'scroll');
    if (!s.ok) { h.textContent += ' (not checked)'; el(b, 'p', s.error); continue; }
    let n = 0; let facts = null;
    for (const [q, v] of Object.entries(s.data)) {
      if (!Array.isArray(v)) { facts ||= el(b, 'table'); const t = el(facts, 'tr'); el(t, 'th', q); el(t, 'td', show(v)); continue; }
      n += v.length; if (!v.length) { el(b, 'p', `${q}: none`); continue; }
      const obj = typeof v[0] === 'object'; const cols = obj ? [...new Set(v.flatMap(Object.keys))].filter((c) => c !== 'id') : [q];
      const t = el(b, 'table'); const hr = el(t, 'tr'); for (const c of cols) el(hr, 'th', c);
      for (const x of v) { const tr = el(t, 'tr'); for (const c of cols) el(tr, 'td', show(obj ? x[c] : x)); }
    }
    if (n) h.textContent += ` (${n})`;
  }
}
async function showFixes() {
  const s = $('fixes'); const { fixes } = await call('fix_status'); s.textContent = '';
  if (!win) { el(s, 'p', 'On this system HomeGuard only looks. Each finding says how to change the setting yourself.'); return fixes; }
  if (!fixes.length) el(s, 'p', 'No fixes yet. When a finding has a button, using it opens a Windows box that shows the exact change and asks you to confirm.');
  for (const f of [...fixes].reverse()) {
    const c = el(s, 'div', null, 'card'); const d = el(c, 'div');
    el(d, 'h3', f.what); el(d, 'p', `${DONE[f.status] || f.status} · ${new Date(f.at).toLocaleString()}`, 'mut'); if (f.reason) el(d, 'p', f.reason);
    if (f.canUndo) el(c, 'button', 'Undo…').onclick = () => fix('undo', f.id);
  }
  return fixes;
}
async function fix(name, target) {
  if (waiting) return say('Answer the open Windows box first.');
  waiting = true;
  try {
    const q = await call('request_fix', { fix: name, target });
    say('Windows is asking you to confirm. Read the box, then choose Yes or No.');
    let f;
    do { await new Promise((r) => setTimeout(r, 1000)); f = (await showFixes()).find((x) => x.id === q.id); } while (f && f.status === 'waiting');
    say(!f ? 'The result was not recorded. Check again to see the current state.' : f.status === 'done' ? 'Done. Use "Check again" to confirm the result.' : f.status === 'declined' ? 'Nothing was changed.' : `The fix did not finish. ${f.reason || ''}`);
  } catch (e) { say(e.message); }
  waiting = false;
}
$('check').onclick = check;
for (const b of $('tabs').children) b.onclick = () => pick(b.dataset.t);
for (const s of ['findings', 'changes', 'details']) el($(s), 'p', 'Nothing here yet. Use "Check this computer" first.');
showFixes().catch((e) => say(e.message)); pick('dashboard');
