'use strict';
// Intrusion detection page. All names are added as text, never as HTML.
(() => {
  const sev = { high: 'High', medium: 'Medium', low: 'Low', info: 'For information' }; const table = window.hgTable; const clock = window.hgClock;
  let d = null; let setupKey = ''; let alertKey = '';
  const plain = (a) => ({ severity: a.severity, title: a.title, sid: a.sid, ref: a.ref, scopes: a.scopes, first: a.first, last: a.last, count: a.count, detail: `${a.category ? `${a.category}. ` : ''}From ${a.from} to ${a.to}${a.name ? ` (${a.name})` : ''}${a.proto ? `, ${a.proto}` : ''}.${a.program ? ` Program on this computer: ${a.program}.` : ''}` });
  const ready = () => d.shared || (d.installed && d.npcap && d.rules && (d.platform === 'win32' || d.root));
  function setup() {
    const key = JSON.stringify([d.installed, d.version, d.npcap, d.rules, d.shared, d.root, d.updating, d.state]); if (key === setupKey) return; setupKey = key;
    const p = $('idsSetup'); p.textContent = ''; p.hidden = d.state !== 'off' || ready(); if (p.hidden) return;
    el(p, 'h2', 'Set up once'); const l = el(p, 'ol', null, 'steps');
    const step = (ok, t, b) => { const li = el(l, 'li'); if (ok) el(li, 'span', 'Done: ', 'ok'); el(li, 'span', t); if (!ok && b) { const x = el(li, 'button', b[0], 'small'); x.onclick = b[1]; } return li; };
    const open = (k) => () => call('open_link', k).catch((e) => say(e.message));
    if (d.platform === 'win32') {
      step(d.npcap, 'Install Npcap, the free driver that lets Suricata see network traffic. Keep its default options. The free license covers up to 5 computers.', ['Open npcap.com', open('npcap')]);
      step(d.installed, `Install Suricata${d.version ? ` (version ${d.version} found)` : ', the free detection engine. Choose the Windows 64-bit installer'}.`, ['Open suricata.io', open('suricata')]);
      step(!!d.rules, 'Get the detection rules. HomeGuard downloads them from Emerging Threats.', [d.updating ? 'Downloading…' : 'Get rules', update]);
      el(p, 'p', 'This list updates by itself as you finish each step.', 'mut');
    } else {
      const cmd = d.platform === 'darwin' ? ['brew install suricata', 'sudo suricata-update', 'sudo suricata -i en0'] : ['sudo apt install suricata', 'sudo suricata-update', 'sudo systemctl enable --now suricata'];
      el(l, 'li', 'Install and start Suricata by running these in a terminal:'); const li = l.lastChild; for (const c of cmd) { el(li, 'br'); el(li, 'code', c); }
      step(false, 'Come back here and choose Start detection. HomeGuard reads the alerts Suricata writes. If your network card is not the one in Suricata\'s settings file, change it there first.');
    }
  }
  function draw() {
    const on = d.state === 'on'; const busy = d.state === 'starting';
    $('idsState').textContent = on ? `Detection is on since ${clock(d.started)}. ${d.note}` : busy ? 'Starting. Loading the rules can take a minute.' : 'Detection is off.';
    $('idsGo').textContent = on || busy ? 'Stop detection' : 'Start detection'; $('idsGo').disabled = !on && !busy && !ready();
    const own = d.platform === 'win32' || (d.root && !d.shared);
    $('idsRules').hidden = !own; $('idsRules').disabled = d.updating; $('idsRules').textContent = d.updating ? 'Downloading…' : d.rules ? 'Update rules' : 'Get rules'; $('idsRules').title = d.rules ? `${d.rules.count} rules from ${new Date(d.rules.at).toLocaleDateString()}` : '';
    $('idsTest').hidden = !(on && own);
    const net = $('idsNet'); $('idsNetBox').hidden = !own || on || busy || d.interfaces.length < 2; const opts = [['', 'Automatic'], ...d.interfaces.map((i) => [i.address, `${i.name} (${i.address})`])]; if (net.options.length !== opts.length) { net.textContent = ''; for (const [v, t] of opts) el(net, 'option', t).value = v; net.value = d.chosen; }
    const old = d.rules && Date.now() - d.rules.at > 7 * 864e5; const m = d.message || (own && old ? 'The rules are more than a week old. Update them to catch newer threats.' : ''); $('idsMsg').textContent = m; $('idsMsg').hidden = !m;
    setup();
    const key = JSON.stringify([d.alerts, on]); if (key !== alertKey) window.hgKeep('idsAlerts', () => {
      alertKey = key;
      table('idsAlerts', ['Level', 'Alert', 'What it means', 'From', 'To', 'Seen', 'Last', 'Help'], d.alerts.map((a) => [sev[a.severity], { t: a.title, title: `Rule ${a.sid}` }, a.about || a.category, `${a.device ? `${a.device[0].toUpperCase()}${a.device.slice(1)}${a.program ? `, ${a.program}` : ''}. ` : ''}${a.from}`, a.name ? `${a.to} (${a.name})` : a.to, a.count, clock(a.last, true), ' ']), on ? 'No unexpected alerts so far.' : 'Alerts appear here while detection is on.');
      [...$('idsAlerts').querySelectorAll('tbody tr')].forEach((r, i) => { r.firstChild.className = `sev ${d.alerts[i].severity}`; r.lastChild.textContent = ''; window.hgAskButtons(r.lastChild, plain(d.alerts[i])); });
    });
    window.hgKeep('idsNames', () => table('idsNames', ['Last', 'Kind', 'Name', 'Address', 'Seen'], d.names.map((n) => [clock(n.t, true), n.kind, n.name, n.ip, n.count]), on ? 'Nothing seen yet.' : 'Names appear here while detection is on.'));
  }
  async function refresh() { if ($('ids').hidden || document.hidden) return; try { d = await call('ids_read'); draw(); } catch (e) { say(e.message); } }
  const act = (n, a) => call(n, a).then(refresh, (e) => say(e.message));
  const update = () => act('ids_update');
  $('idsGo').onclick = () => act(d && d.state !== 'off' ? 'ids_stop' : 'ids_start'); $('idsRules').onclick = update; $('idsTest').onclick = () => act('ids_test'); $('idsCopy').onclick = () => window.hgAsk(d ? d.alerts.map(plain) : [], false); $('idsAsk').onclick = () => window.hgAsk(d ? d.alerts.map(plain) : [], true); $('idsClear').onclick = () => act('ids_clear'); $('idsNet').onchange = () => act('ids_choose', { address: $('idsNet').value });
  window.refreshIds = refresh; setInterval(refresh, 2500);
})();
