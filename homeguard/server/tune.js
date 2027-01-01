'use strict';
// Alerts the person marked as expected. They are hidden, never dropped: HomeGuard still counts them and lists what is hidden.
// A choice is made only by a click in the window. What it covers is worked out here from the alert itself, not from text in it.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const RANK = { high: 0, medium: 1, low: 2, info: 3 }; const DAY = 864e5; const MAX = 500;
const refOf = (t) => crypto.createHash('sha256').update(JSON.stringify([t.kind, t.rule, t.device, t.site])).digest('hex').slice(0, 20);

// What can be marked, narrowest first. Serious alerts only get the narrowest.
function scopes(t, severity) {
  const who = t.deviceName || 'this device';
  const all = t.kind === 'ids'
    ? [...(t.site ? [{ id: 'site', label: `This rule, on ${who}, for ${t.site}` }] : []), { id: 'device', label: `This rule, on ${who}, for any site` }, { id: 'rule', label: 'This rule, on every device' }]
    : [{ id: 'this', label: `Only this alert, on ${who}` }, ...(t.group ? [{ id: 'group', label: `${t.groupName || 'All alerts of this kind'}, on ${who}` }] : [])];
  return severity === 'high' ? all.slice(0, 1) : all;
}

function createTune({ dataDir, now = Date.now } = {}) {
  const FILE = path.join(dataDir, 'expected.json'); let list = []; let message = ''; const known = new Map();
  try { const x = JSON.parse(fs.readFileSync(FILE, 'utf8')); if (!Array.isArray(x)) throw new Error('not a list'); list = x.filter((m) => m && m.id && m.rule && m.severity in RANK); } catch (e) { if (e.code !== 'ENOENT') message = 'The list of expected alerts could not be read, so every alert is shown again.'; }
  const save = () => { fs.mkdirSync(dataDir, { recursive: true }); fs.writeFileSync(`${FILE}.tmp`, JSON.stringify(list, null, 1), { mode: 0o600 }); fs.renameSync(`${FILE}.tmp`, FILE); };
  const live = (m) => !m.until || m.until > now();
  // A more serious alert than the one that was marked is always shown.
  const fits = (m, t, severity) => live(m) && m.kind === t.kind && (m.rule === t.rule || (!!t.group && m.rule === t.group)) && (m.device === null || m.device === t.device) && (m.site === null || m.site === t.site) && RANK[severity] >= RANK[m.severity];
  const counts = new Map(); // mark -> alert -> { count, last }, for this session
  return {
    split(alerts) {
      const shown = [];
      for (const { tune: t, ...a } of alerts) {
        if (!t) { shown.push(a); continue; }
        const ref = refOf(t); known.delete(ref); known.set(ref, { t, severity: a.severity, title: a.title }); if (known.size > 5000) known.delete(known.keys().next().value);
        const m = list.find((x) => fits(x, t, a.severity));
        if (!m) { shown.push({ ...a, ref, scopes: scopes(t, a.severity) }); continue; }
        if (!counts.has(m.id)) counts.set(m.id, new Map()); counts.get(m.id).set(ref, { count: a.count, last: a.last });
      }
      return shown;
    },
    add({ ref, scope, days, note, sure } = {}) {
      const k = known.get(String(ref)); if (!k) throw new Error('That alert is no longer listed.'); const { t, severity } = k; const s = scopes(t, severity).find((x) => x.id === scope); if (!s) throw new Error('That choice is not available for this alert.');
      if (severity === 'high' && sure !== true) throw new Error('Confirm that you checked this alert first.'); if (list.length >= MAX) throw new Error(`${MAX} expected alerts is the limit. Remove some first.`);
      const d = [7, 30].includes(days) ? days : severity === 'high' ? 30 : null; // serious alerts always come back after a while
      const m = { id: crypto.randomUUID(), kind: t.kind, rule: scope === 'group' ? t.group : t.rule, device: scope === 'rule' ? null : t.device, site: scope === 'site' ? t.site : null, severity, title: String(k.title).slice(0, 300), what: s.label, note: String(note || '').slice(0, 200), added: now(), until: d ? now() + d * DAY : null };
      list = [m, ...list]; save();
    },
    remove(id) { list = list.filter((m) => m.id !== id); counts.delete(id); save(); },
    list() {
      if (list.some((m) => !live(m))) { list = list.filter(live); save(); }
      return { message, items: list.map(({ id, severity, title, what, note, added, until }) => { const c = [...(counts.get(id) || new Map()).values()]; return { id, severity, title, what, note, added, until, seen: c.reduce((n, x) => n + x.count, 0), last: c.reduce((n, x) => Math.max(n, x.last), 0) || null }; }) };
    },
  };
}
module.exports = { createTune, scopes };
