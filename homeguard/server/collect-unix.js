'use strict';
// HomeGuard collector for macOS and Linux: READ-ONLY, no shell, no admin rights. Same output shape as collect.ps1.
// Anything it cannot read is reported as an error, never as "clean".
const { execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ENV = { ...process.env, LC_ALL: 'C', LANG: 'C', PATH: '/usr/bin:/bin:/usr/sbin:/sbin' };
// Resolves with the output and exit code; rejects only if the program could not run or timed out.
const run = (cmd, args) => new Promise((ok, bad) => execFile(cmd, args, { env: ENV, timeout: 20000, maxBuffer: 32 * 1024 * 1024 }, (e, out, err) => {
  if (e && (typeof e.code !== 'number' || e.killed)) return bad(new Error(e.code === 'ENOENT' ? `${cmd} is not available` : e.killed ? `${cmd} took too long` : e.message));
  ok({ code: e ? e.code : 0, out: String(out), err: String(err) });
}));
const must = async (cmd, args) => { const r = await run(cmd, args); if (r.code !== 0) throw new Error(`${cmd}: ${(r.err || r.out).trim().split('\n')[0] || `code ${r.code}`}`); return r.out; };
const read = (f) => fs.readFileSync(f, 'utf8');
const readIf = (f) => { try { return read(f); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } };
const list = (d) => { try { return fs.readdirSync(d).sort(); } catch (e) { if (e.code === 'ENOENT') return []; throw e; } };
const lines = (s) => s.split('\n').map((l) => l.trim()).filter(Boolean);

function hosts() {
  const items = [];
  for (const l of lines(read('/etc/hosts'))) { const t = l.replace(/#.*$/, '').trim().split(/\s+/); for (const h of t.slice(1)) items.push({ ip: t[0], host: h }); }
  return { items };
}
function cronLines(text, file, hasUser) {
  const out = [];
  for (const l of lines(text)) {
    if (l.startsWith('#') || /^[A-Za-z_]\w*\s*=/.test(l)) continue;
    const m = l.startsWith('@') ? /^(@\S+)\s+(.*)$/.exec(l) : /^((?:\S+\s+){5})(.*)$/.exec(l);
    if (!m) continue;
    const command = hasUser ? m[2].replace(/^\S+\s+/, '') : m[2];
    out.push({ path: `${file}:`, name: command.slice(0, 80), command, schedule: m[1].trim(), enabled: true });
  }
  return out;
}
async function userCron() {
  const r = await run('crontab', ['-l']);
  if (r.code !== 0) { if (/no crontab/i.test(r.err)) return []; throw new Error(`crontab: ${r.err.trim()}`); }
  return cronLines(r.out, 'your crontab', false);
}
// First word of a command line, honouring quotes.
function firstWord(c) {
  const m = /^\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|((?:[^\s"'\\]|\\.)+))/.exec(c || '');
  return m ? (m[1] ?? m[2] ?? m[3]).replace(/\\(.)/g, '$1') : null;
}
function which(x) {
  if (!x || x.startsWith('/')) return x;
  for (const d of [...ENV.PATH.split(':'), '/usr/local/bin']) if (fs.existsSync(path.join(d, x))) return path.join(d, x);
  return x;
}

// ---------- macOS ----------
const unxml = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
function parseLaunchd(xml) {
  const val = (k) => { const m = new RegExp(`<key>${k}</key>\\s*<string>([\\s\\S]*?)</string>`).exec(xml); return m ? unxml(m[1]) : null; };
  const a = /<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(xml);
  const args = a ? [...a[1].matchAll(/<string>([\s\S]*?)<\/string>/g)].map((m) => unxml(m[1])) : [];
  const exe = val('Program') || args[0] || null;
  return { label: val('Label'), exe, command: (args.length ? args : [exe || '']).map((x) => (/\s/.test(x) ? `"${x}"` : x)).join(' '), disabled: /<key>Disabled<\/key>\s*<true\/>/.test(xml) };
}
const macSigs = new Map();
function macSig(p) {
  if (!p || !p.startsWith('/')) return Promise.resolve({ sig: 'NoPath', signer: null });
  if (!macSigs.has(p)) macSigs.set(p, (async () => {
    if (!fs.existsSync(p)) return { sig: 'Missing', signer: null };
    const d = await run('codesign', ['-dv', '--verbose=2', p]);
    if (/not signed at all/.test(d.err)) return { sig: 'NotSigned', signer: null };
    const v = await run('codesign', ['--verify', p]);
    const who = /^Authority=(.+)$/m.exec(d.err);
    if (v.code !== 0) return { sig: 'HashMismatch', signer: who ? who[1] : null };
    return { sig: who ? 'Valid' : 'AdHoc', signer: who ? who[1] : null };
  })().catch(() => ({ sig: 'Unreadable', signer: null })));
  return macSigs.get(p);
}
const macDefault = async (f, k) => { const r = await run('defaults', ['read', f, k]); return r.code === 0 ? r.out.trim() : null; };
const mac = {
  async system() { return { caption: `macOS ${(await must('sw_vers', ['-productVersion'])).trim()}`, kernel: os.release(), ...who() }; },
  async firewall() {
    const t = await must('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']);
    if (!/enabled|disabled|State = \d/i.test(t)) throw new Error('Unexpected answer from the firewall tool');
    return { profiles: [{ name: 'macOS', enabled: !/disabled|State = 0/i.test(t) }] };
  },
  async protection() {
    const q = async (c, a, on, off) => { try { const r = await run(c, a); const t = r.out + r.err; return on.test(t) ? true : off.test(t) ? false : null; } catch { return null; } };
    return { gatekeeper: await q('spctl', ['--status'], /assessments enabled/, /assessments disabled/), sip: await q('csrutil', ['status'], /status: enabled/, /status: disabled/), diskEncryption: await q('fdesetup', ['status'], /FileVault is On/, /FileVault is Off/) };
  },
  async updates() {
    const f = '/Library/Preferences/com.apple.SoftwareUpdate';
    const b = (v) => (v === null ? null : v === '1');
    return { autoCheck: b(await macDefault(f, 'AutomaticCheckEnabled')), autoSecurity: b(await macDefault(f, 'CriticalUpdateInstall')) };
  },
  async remote() {
    const t = await must('launchctl', ['print-disabled', 'system']);
    const on = (n) => new RegExp(`"${n.replace(/\./g, '\\.')}"\\s*=>\\s*(enabled|false)`).test(t);
    return { ssh: on('com.openssh.sshd'), screenSharing: on('com.apple.screensharing') };
  },
  async accounts() {
    const g = await must('dscl', ['.', '-read', '/Groups/admin', 'GroupMembership']);
    const w = '/Library/Preferences/com.apple.loginwindow';
    return { admins: g.replace(/^GroupMembership:/, '').trim().split(/\s+/), guestEnabled: (await macDefault(w, 'GuestEnabled')) === '1', autologin: !!(await macDefault(w, 'autoLoginUser')), extraRoot: [] };
  },
  async dns() { const t = await must('scutil', ['--dns']); return { servers: [...new Set([...t.matchAll(/nameserver\[\d+\]\s*:\s*(\S+)/g)].map((m) => m[1]))].map((server) => ({ adapter: 'DNS', server })) }; },
  hosts,
  async startup() {
    const items = []; const unreadable = [];
    for (const [loc, dir] of [['Your LaunchAgents', path.join(os.homedir(), 'Library/LaunchAgents')], ['LaunchAgents', '/Library/LaunchAgents'], ['LaunchDaemons', '/Library/LaunchDaemons']]) {
      for (const n of list(dir).filter((x) => x.endsWith('.plist'))) {
        const r = await run('plutil', ['-convert', 'xml1', '-o', '-', path.join(dir, n)]);
        if (r.code !== 0) { unreadable.push(path.join(dir, n)); continue; }
        const p = parseLaunchd(r.out); const exe = which(p.exe);
        items.push({ location: loc, name: p.label || n, command: p.command, exe, ...(await macSig(exe)), enabled: !p.disabled });
      }
    }
    return { items, unreadable };
  },
  async tasks() { return { items: await userCron() }; },
  async network() { return network(await mac.rows(), (r) => r.exe, macSig); },
  async rows() {
    const ps = new Map(lines(await must('ps', ['-axo', 'pid=,comm='])).map((l) => { const m = /^(\d+)\s+(.*)$/.exec(l); return [m[1], m[2]]; }));
    const r = await run('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN,ESTABLISHED,SYN_SENT', '-FpcnT']);
    if (r.code !== 0 && !r.out && r.err.trim()) throw new Error(`lsof: ${r.err.trim().split('\n')[0]}`);
    return parseLsof(r.out).map((x) => ({ ...x, exe: ps.get(x.pid) || null }));
  },
};
function parseLsof(text) {
  const out = []; let pid = null; let name = null; let cur = null;
  const flush = () => { if (cur && cur.n) out.push({ pid, process: name, ...cur }); cur = null; };
  for (const l of text.split('\n')) {
    const v = l.slice(1);
    if (l[0] === 'p') { flush(); pid = v; } else if (l[0] === 'c') name = v; else if (l[0] === 'f') { flush(); cur = {}; } else if (l[0] === 'n' && cur) cur.n = v; else if (l.startsWith('TST=') && cur) cur.state = l.slice(4);
  }
  flush();
  return out.map((x) => { const [a, b] = x.n.split('->'); return { pid: x.pid, process: x.process, listen: x.state === 'LISTEN', trying: x.state === 'SYN_SENT', local: addr(a), remote: b ? addr(b) : null }; });
}
function addr(s) { const i = s.lastIndexOf(':'); return { ip: s.slice(0, i).replace(/^\[|\]$/g, '').replace(/%.*$/, ''), port: +s.slice(i + 1) || 0 }; }
async function network(rows, exeOf, sigOf) {
  const established = []; const listening = [];
  for (const x of rows) {
    const exe = exeOf(x);
    const r = { process: x.process || null, exe, ...(await sigOf(exe)), localPort: x.local.port, localAddress: x.local.ip === '*' ? '0.0.0.0' : x.local.ip };
    if (x.trying) r.trying = true;
    if (x.listen) listening.push(r); else if (x.remote) established.push({ ...r, remote: x.remote.ip, remotePort: x.remote.port });
  }
  return { established, listening };
}

// ---------- Linux ----------
const pkgs = new Map();
function pkgSig(p) { // "signed" on Linux means: installed by the system's package manager
  if (!p || !p.startsWith('/')) return Promise.resolve({ sig: 'NoPath', signer: null });
  if (!pkgs.has(p)) pkgs.set(p, (async () => {
    const real = (() => { try { return fs.realpathSync(p); } catch { return null; } })();
    if (!real) return { sig: 'Missing', signer: null };
    let known = false;
    // Merged-/usr systems may register /usr/bin/x as /bin/x, so both spellings are asked for.
    for (const q of new Set([real, p, real.replace(/^\/usr(?=\/(s?bin|lib))/, '')])) {
      for (const [c, a] of [['dpkg-query', ['-S', q]], ['rpm', ['-qf', '--qf', '%{NAME}\n', q]], ['pacman', ['-Qqo', q]]]) {
        try { const r = await run(c, a); known = true; if (r.code === 0) return { sig: 'Valid', signer: `package ${r.out.split(c === 'dpkg-query' ? ':' : '\n')[0]}` }; } catch { /* not this distribution's tool */ }
      }
    }
    if (/^\/(snap|var\/lib\/flatpak|nix\/store)\//.test(real)) return { sig: 'Valid', signer: 'app store package' };
    return { sig: known ? 'NotSigned' : 'Unreadable', signer: null };
  })());
  return pkgs.get(p);
}
const unitOn = async (n) => { const r = await run('systemctl', ['is-active', n]); if (/not been booted|Failed to connect/i.test(r.err)) throw new Error('systemd is not running'); return r.out.trim() === 'active'; };
function parseDesktop(t) { // only the [Desktop Entry] group counts
  const g = (/\[Desktop Entry\]([\s\S]*?)(?=\n\[|$)/.exec(t) || [])[1] || '';
  const v = (k) => { const m = new RegExp(`^${k}\\s*=\\s*(.*)$`, 'm').exec(g); return m ? m[1].trim() : null; };
  return { name: v('Name'), command: v('Exec') || '', enabled: v('Hidden') !== 'true' && v('X-GNOME-Autostart-enabled') !== 'false' };
}
function sshdOptions(files) { // sshd uses the FIRST value it reads; Match blocks are ignored here
  const o = {};
  for (const t of files) for (const l of lines(t)) { if (/^match\s/i.test(l)) break; const m = /^(PermitRootLogin|PasswordAuthentication)[\s=]+"?(\S+?)"?\s*(#.*)?$/i.exec(l); if (m && !(m[1].toLowerCase() in o)) o[m[1].toLowerCase()] = m[2].toLowerCase(); }
  return o;
}
function parseSs(t) {
  return lines(t).filter((l) => /^(ESTAB|LISTEN|SYN-SENT)\s/.test(l)).map((l) => {
    const c = l.split(/\s+/); const listen = c[0] === 'LISTEN'; const p = /users:\(\("((?:[^"\\]|\\.)*)",pid=(\d+)/.exec(l);
    return { state: c[0], listen, trying: c[0] === 'SYN-SENT', local: addr(c[3]), remote: listen ? null : addr(c[4]), process: p ? p[1] : null, pid: p ? p[2] : null };
  });
}
const linux = {
  system() {
    const t = readIf('/etc/os-release') || ''; const v = (k) => { const m = new RegExp(`^${k}="?([^"\\n]*)"?$`, 'm').exec(t); return m ? m[1] : null; };
    return { caption: v('PRETTY_NAME') || 'Linux', supportEnd: v('SUPPORT_END'), kernel: os.release(), ...who() };
  },
  async firewall() {
    const ufw = readIf('/etc/ufw/ufw.conf');
    if (ufw && /^ENABLED=yes/m.test(ufw) && await unitOn('ufw')) return { profiles: [{ name: 'ufw', enabled: true }] };
    for (const u of ['firewalld', 'nftables']) if (await unitOn(u)) return { profiles: [{ name: u, enabled: true }] };
    return { profiles: [], unknown: 'No ufw, firewalld or nftables service is active. Rules added another way need administrator rights to see.' };
  },
  async protection() {
    let mac = null; if (fs.existsSync('/sys/fs/selinux/enforce')) mac = read('/sys/fs/selinux/enforce').trim() === '1'; else { const a = readIf('/sys/module/apparmor/parameters/enabled'); if (a) mac = a.trim() === 'Y'; }
    const p = readIf('/etc/ld.so.preload');
    return { accessControl: mac, preload: p ? lines(p).filter((l) => !l.startsWith('#')) : [] };
  },
  async updates() {
    if (!fs.existsSync('/usr/bin/apt-get')) throw new Error('Only apt-based systems (Ubuntu, Debian, Mint) are supported for this check');
    const inst = lines(await must('apt-get', ['-s', '-o', 'Debug::NoLocking=1', 'upgrade'])).filter((l) => l.startsWith('Inst '));
    const t = ['/var/lib/apt/periodic/update-success-stamp', '/var/cache/apt/pkgcache.bin'].map((f) => { try { return fs.statSync(f).mtimeMs; } catch { return 0; } });
    return { pending: inst.length, pendingSecurity: inst.filter((l) => /-security|Debian-Security/i.test(l)).length, listsAt: Math.max(...t) ? new Date(Math.max(...t)).toISOString() : null, rebootPending: fs.existsSync('/run/reboot-required') || fs.existsSync('/var/run/reboot-required') };
  },
  async remote() {
    const ssh = await unitOn('ssh') || await unitOn('sshd') || await unitOn('ssh.socket');
    let o = {}; let configRead = true;
    if (ssh) try { o = sshdOptions([...list('/etc/ssh/sshd_config.d').filter((f) => f.endsWith('.conf')).map((f) => read(`/etc/ssh/sshd_config.d/${f}`)), readIf('/etc/ssh/sshd_config') || '']); } catch { configRead = false; }
    return { ssh, rootLogin: o.permitrootlogin || null, passwordLogin: o.passwordauthentication || null, configRead };
  },
  async accounts() {
    const admins = new Set();
    for (const g of ['sudo', 'wheel', 'admin']) { const r = await run('getent', ['group', g]); if (r.code === 0) for (const u of (r.out.trim().split(':')[3] || '').split(',')) if (u) admins.add(u); }
    return { admins: [...admins], guestEnabled: false, autologin: false, extraRoot: lines(read('/etc/passwd')).map((l) => l.split(':')).filter((f) => f[2] === '0' && f[0] !== 'root').map((f) => f[0]) };
  },
  dns() { const t = readIf('/run/systemd/resolve/resolv.conf') || read('/etc/resolv.conf'); return { servers: [...t.matchAll(/^nameserver\s+(\S+)/gm)].map((m) => ({ adapter: 'DNS', server: m[1] })) }; },
  hosts,
  async startup() {
    const items = []; const own = path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'autostart'); const mine = list(own);
    for (const [loc, dir] of [['Your autostart', own], ['System autostart', '/etc/xdg/autostart']]) for (const n of list(dir).filter((f) => f.endsWith('.desktop'))) {
      if (dir !== own && mine.includes(n)) continue; // your copy replaces the system one
      const d = parseDesktop(read(path.join(dir, n))); const exe = which(firstWord(d.command));
      items.push({ location: loc, name: d.name || n, file: n, command: d.command, exe, ...(await pkgSig(exe)), enabled: d.enabled });
    }
    return { items };
  },
  async tasks() {
    const items = await userCron(); const unreadable = [];
    for (const f of ['/etc/crontab', ...list('/etc/cron.d').filter((n) => !n.startsWith('.')).map((n) => `/etc/cron.d/${n}`)]) { try { const t = readIf(f); if (t) items.push(...cronLines(t, f, true)); } catch { unreadable.push(f); } }
    return { items, unreadable };
  },
  async services() {
    const items = []; let total = 0;
    for (const scope of [[], ['--user']]) {
      const r = await run('systemctl', [...scope, 'list-unit-files', '--type=service', '--state=enabled', '--no-legend', '--no-pager']);
      if (r.code !== 0) { if (scope.length) continue; throw new Error(r.err.trim().split('\n')[0] || 'systemctl failed'); }
      const names = lines(r.out).map((l) => l.split(/\s+/)[0]).filter((n) => !n.includes('@.')); total += names.length;
      if (!names.length) continue;
      const s = await must('systemctl', [...scope, 'show', '--no-pager', '-p', 'Id,Description,FragmentPath,ExecStart,ActiveState', ...names]);
      for (const b of s.split(/\n\n+/)) {
        const v = (k) => { const m = new RegExp(`^${k}=(.*)$`, 'm').exec(b); return m ? m[1] : ''; };
        const m = /path=(\S+) ; argv\[\]=(.*?) ; ignore_errors/.exec(v('ExecStart')); if (!m) continue;
        const sig = await pkgSig(m[1]); const unit = await pkgSig(v('FragmentPath'));
        if (sig.sig === 'Valid' && unit.sig === 'Valid') continue; // both the program and its service file come from packages
        items.push({ name: v('Id'), display: v('Description') || v('Id'), command: m[2], exe: m[1], ...sig, file: v('FragmentPath'), running: v('ActiveState') === 'active' });
      }
    }
    return { items, total };
  },
  async network() { return network(await linux.rows(), (r) => r.exe, linuxSig); },
  async rows() {
    const t = `${await must('ss', ['-tnpH'])}\n${await must('ss', ['-tlnpH'])}`;
    return parseSs(t).map((x) => { let exe = null; if (x.pid) try { exe = fs.readlinkSync(`/proc/${x.pid}/exe`); } catch { /* not ours to see */ } return { ...x, exe }; });
  },
};
const linuxSig = async (p) => (p && p.endsWith(' (deleted)') ? { sig: 'Deleted', signer: null } : pkgSig(p));
const HELPERS = new Set(['rows']); // not checks of their own
async function connections() { const m = process.platform === 'darwin'; const n = await network(await (m ? mac : linux).rows(), (r) => r.exe, m ? macSig : linuxSig); return [...n.listening.map((x) => ({ ...x, listen: true })), ...n.established]; }
function parseNetstat(t, nic) { // link-level rows only; the address column can be empty, so count from the right
  for (const l of lines(t)) { const f = l.split(/\s+/); if (f[0] === nic && /^<Link/.test(f[2])) { return { rx: +f[f.length - 5], tx: +f[f.length - 2] }; } }
  return { rx: 0, tx: 0 };
}
function who() { const u = os.userInfo(); return { user: u.username, profile: u.homedir, computer: os.hostname(), elevated: u.uid === 0 }; }

async function collect(platform = process.platform) {
  const set = platform === 'darwin' ? mac : linux; const sections = {};
  macSigs.clear(); pkgs.clear();
  await Promise.all(Object.keys(set).filter((k) => !HELPERS.has(k)).map(async (k) => { sections[k] = null; try { sections[k] = { ok: true, data: await set[k]() }; } catch (e) { sections[k] = { ok: false, error: e.message }; } }));
  return { version: 1, platform, at: new Date().toISOString(), sections };
}
module.exports = { collect, connections, parseNetstat, run, parseLaunchd, parseLsof, parseSs, parseDesktop, sshdOptions, cronLines, firstWord, addr };
