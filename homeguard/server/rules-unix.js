'use strict';
// Findings for macOS and Linux snapshots. Labels as in rules.js: [E] observed, [I] needs a human look.
const RISKY = /((curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|base64\s+(-d|-D|--decode)|\/dev\/tcp\/|\bnc\b.*\s-e\s|(python\d?|perl|ruby|osascript)\s+-(e|c)\s.*(http|socket|base64|exec))/i;
const TEMP = /^\/(private\/)?(tmp|var\/tmp|dev\/shm)\//;
const HIDDEN = /\/\.(?!local\/|config\/|nvm\/|cargo\/|npm|var\/app\/|volta\/|pyenv\/|rbenv\/|deno\/|bun\/|dotnet\/|vscode|cursor|docker\/|orbstack\/)[^/]+\//;

function suspicion(x, platform) {
  if (RISKY.test(x.command || '')) return { severity: 'high', why: 'its command hides or downloads code when it runs' };
  if (TEMP.test(x.exe || '') || /(^|[\s"'=])\/(private\/)?(tmp|var\/tmp|dev\/shm)\/\S+\.(sh|py|pl|rb|js|bin|elf)\b/.test(x.command || '')) return { severity: 'high', why: 'it runs from a temporary folder' };
  if (x.sig === 'HashMismatch') return { severity: 'high', why: 'its signature does not match the file' };
  if (x.sig === 'Deleted') return { severity: 'low', why: 'its program file was replaced or deleted while running (normal after an update)' };
  if (x.sig === 'NotSigned' || x.sig === 'AdHoc') {
    if (HIDDEN.test(x.exe || '')) return { severity: 'medium', why: `it ${platform === 'darwin' ? 'has no developer signature' : 'was not installed by the package manager'} and runs from a hidden folder` };
    return { severity: 'low', why: platform === 'darwin' ? 'it has no developer signature (common for scripts and developer tools)' : 'it was not installed by the package manager (common for apps you added yourself)' };
  }
  return null;
}

function analyse(snap, now, h) {
  const out = []; const notChecked = []; const s = {}; const mac = snap.platform === 'darwin';
  for (const [k, v] of Object.entries(snap.sections)) { if (v.ok) s[k] = v.data; else notChecked.push({ check: k, reason: v.error }); }
  const add = (severity, label, title, evidence, advice) => out.push({ severity, label, title, evidence, advice });
  const skip = (check, reason) => notChecked.push({ check, reason });

  if (s.firewall) {
    for (const p of s.firewall.profiles.filter((x) => !x.enabled)) add('medium', 'E', 'The firewall is off', `${p.name} firewall: off.`, 'Turn it on in System Settings > Network > Firewall.');
    if (!s.firewall.profiles.length) add('low', 'I', 'No firewall service found', s.firewall.unknown, 'If this computer joins public networks, turn one on (on Ubuntu: sudo ufw enable).');
  }
  if (s.protection) {
    const p = s.protection;
    if (mac) {
      for (const [k, sev, name, tip] of [['gatekeeper', 'high', 'Gatekeeper', 'Turn it back on in System Settings > Privacy & Security.'], ['sip', 'high', 'System Integrity Protection', 'Turn it back on from macOS Recovery with: csrutil enable'], ['diskEncryption', 'medium', 'FileVault disk encryption', 'Turn it on in System Settings > Privacy & Security, and keep the recovery key somewhere safe.']]) {
        if (p[k] === false) add(sev, 'E', `${name} is off`, 'Reported by macOS.', tip); else if (p[k] === null) skip(name, 'macOS gave no clear answer');
      }
    } else {
      if (p.accessControl === false) add('low', 'E', 'AppArmor or SELinux is not enforcing', 'Reported by the kernel.', 'Turn it back on unless you disabled it on purpose.');
      if (p.preload.length) add('high', 'I', 'A library is forced into every program', `/etc/ld.so.preload: ${p.preload.join(', ')}`, 'Rare on home computers and a known hiding place. Find out what added it.');
    }
  }
  if (s.updates) {
    const u = s.updates;
    if (mac) {
      if (u.autoCheck === false) add('medium', 'E', 'Automatic update checks are off', 'AutomaticCheckEnabled = 0.', 'Turn them on in System Settings > General > Software Update.');
      if (u.autoSecurity === false) add('medium', 'E', 'Automatic security updates are off', 'CriticalUpdateInstall = 0.', 'Turn them on in System Settings > General > Software Update.');
      skip('pending macOS updates', 'This needs the internet; see System Settings > General > Software Update');
    } else {
      if (u.pendingSecurity) add('medium', 'E', `${u.pendingSecurity} security update(s) waiting`, `${u.pending} updates in total.`, 'Install updates.');
      else if (u.pending) add('low', 'E', `${u.pending} update(s) waiting`, 'None are marked as security updates.', 'Install updates.');
      const age = u.listsAt ? Math.floor((now - Date.parse(u.listsAt)) / 864e5) : null;
      if (age === null || age > 14) add('medium', 'E', 'Update lists are old', age === null ? 'No record of an update check.' : `Last refreshed ${age} days ago, so the update count may be wrong.`, 'Check for updates now.');
      if (u.rebootPending) add('low', 'E', 'A restart is waiting', 'The system has a restart-required marker.', 'Restart to finish installing updates.');
    }
  }
  if (s.system && s.system.supportEnd && Date.parse(s.system.supportEnd) < now) add('high', 'E', 'This system no longer gets security updates', `${s.system.caption}: support ended ${s.system.supportEnd}.`, 'Upgrade to a supported release.');
  if (s.remote) {
    if (s.remote.ssh) add(s.remote.rootLogin === 'yes' ? 'high' : 'medium', 'E', s.remote.rootLogin === 'yes' ? 'SSH is on and lets the root account sign in' : 'Remote login (SSH) is on', s.remote.passwordLogin === 'no' ? 'Password sign-in is off; keys only.' : 'Password sign-in is not turned off in the settings that were read.', mac ? 'Turn it off in System Settings > General > Sharing if you do not use it.' : 'Turn it off if you do not use it (sudo systemctl disable --now ssh).');
    if (s.remote.ssh && s.remote.configRead === false) skip('SSH settings', 'Needs administrator rights');
    if (s.remote.screenSharing) add('medium', 'E', 'Screen Sharing is on', 'This Mac accepts Screen Sharing connections.', 'Turn it off in System Settings > General > Sharing if you do not use it.');
  }
  if (s.accounts) {
    if (s.accounts.guestEnabled) add('low', 'E', 'Guest account is on', 'GuestEnabled = 1.', 'Turn it off in System Settings > Users & Groups.');
    if (s.accounts.autologin) add('medium', 'E', 'This Mac signs in without a password', 'Automatic login is set.', 'Turn it off in System Settings > Users & Groups.');
    if (s.accounts.extraRoot.length) add('high', 'I', 'Extra accounts have full root power', s.accounts.extraRoot.join(', '), 'Only root should have user ID 0. Find out what added these.');
  }
  h.shared(s, add);
  const look = (items, kind, text, advice) => { const seen = new Set(); for (const x of items || []) { const q = x.enabled !== false && suspicion(x, snap.platform); const e = text(x); if (q && !seen.has(e)) { seen.add(e); add(q.severity, 'I', `${kind}: ${x.display || x.name || x.process || 'unknown program'}`, `${e}. Listed because ${q.why}.`, advice); } } };
  look(s.startup && s.startup.items, 'Check startup program', (x) => `${x.location}: ${x.command}`, 'If you do not recognise it, look it up before removing it.');
  look(s.tasks && s.tasks.items, 'Check scheduled task', (x) => `${x.path} ${x.command}`, 'If you do not recognise it, look it up before removing it.');
  look(s.services && s.services.items, 'Check service', (x) => x.command, 'Look up the program before changing it.');
  if (s.network) {
    look(s.network.established.filter((c) => h.isPublicIp(c.remote)), 'Check internet connection', (c) => `${c.exe} -> ${c.remote}:${c.remotePort}`, 'Confirm you recognise the program.');
    const open = s.network.listening.filter((c) => !h.loopback(c.localAddress));
    look(open, 'Program accepting connections', (c) => `${c.exe} on port ${c.localPort}`, 'Confirm you expect other devices to reach it.');
    if (!mac) { const blind = [...new Set(open.filter((c) => !c.process).map((c) => c.localPort))]; if (blind.length) skip('owner of some open ports', `Ports ${blind.join(', ')}: needs administrator rights`); }
    else skip('open ports of system programs', 'Needs administrator rights');
  }
  for (const k of ['startup', 'tasks']) if (s[k] && s[k].unreadable && s[k].unreadable.length) skip(`some ${k} files`, `Could not read ${s[k].unreadable.join(', ')}`);
  return { out, notChecked };
}
module.exports = { analyse, suspicion };
