'use strict';
// Marking alerts as expected, and the list of what is hidden. All names are added as text, never as HTML.
(() => {
  const dlg = $('tune'); let alert = null; let open = false; let listKey = '';
  const day = (t) => new Date(t).toLocaleDateString([], { month: 'short', day: 'numeric' });
  const redraw = () => { window.refreshDashboard(); window.refreshIds(); };
  window.hgExpect = (a) => {
    alert = a; const high = a.severity === 'high'; $('tuneWhat').textContent = a.title; $('tuneMsg').textContent = ''; $('tuneNote').value = ''; $('tuneSure').checked = false; $('tuneSureBox').hidden = !high;
    const p = $('tuneScopes'); p.textContent = ''; a.scopes.forEach((s, i) => { const l = el(p, 'label', null, 'chk'); const r = el(l, 'input'); r.type = 'radio'; r.name = 'scope'; r.value = s.id; r.checked = !i; el(l, 'span', s.label); });
    const d = $('tuneDays'); d.textContent = ''; for (const [v, t] of [...(high ? [] : [['', 'Until I undo it']]), ['30', '30 days'], ['7', '7 days']]) el(d, 'option', t).value = v;
    dlg.showModal();
  };
  $('tuneForm').onsubmit = async (e) => {
    e.preventDefault(); const scope = $('tuneScopes').querySelector('input:checked').value;
    try { await call('tune_add', { ref: alert.ref, scope, days: +$('tuneDays').value || null, note: $('tuneNote').value, sure: $('tuneSure').checked }); dlg.close(); say('Marked as expected.'); redraw(); } catch (x) { $('tuneMsg').textContent = x.message; }
  };
  $('tuneClose').onclick = () => dlg.close();
  window.hgExpected = (x) => {
    const key = JSON.stringify(x); if (key === listKey) return; listKey = key; const p = $('expected'); p.textContent = ''; if (x.message) el(p, 'p', x.message, 'medium'); if (!x.items.length) return;
    const n = x.items.reduce((a, m) => a + m.seen, 0); const d = el(p, 'details', null, 'plain'); d.open = open; d.ontoggle = () => { open = d.open; };
    el(d, 'summary', `Expected alerts: ${x.items.length} marked, hidden ${n} ${n === 1 ? 'time' : 'times'} so far`); const box = el(d, 'div', null, 'marks');
    for (const m of x.items) {
      const r = el(box, 'div', null, 'src'); const t = el(r, 'div'); el(t, 'b', m.title); el(t, 'p', `${m.what}.${m.note ? ` ${m.note}` : ''}`);
      el(t, 'p', `Hidden ${m.seen} ${m.seen === 1 ? 'time' : 'times'}${m.last ? `, last ${window.hgClock(m.last)}` : ''}. Marked ${day(m.added)}${m.until ? `, until ${day(m.until)}` : ''}.`, 'mut');
      const b = el(r, 'button', 'Show again', 'small'); b.setAttribute('aria-label', `Show again: ${m.title}`); b.onclick = () => call('tune_remove', m.id).then(redraw, (e) => say(e.message));
    }
  };
})();
