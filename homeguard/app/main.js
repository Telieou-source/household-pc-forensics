'use strict';
// HomeGuard desktop window. It shows one local page; the page can only call the few actions listed in ACTIONS.
const { app, BrowserWindow, ipcMain, session, shell, safeStorage, clipboard, Menu } = require('electron');
const path = require('path');
const { pathToFileURL } = require('url');
const { createCore, redactor, DATA } = require('../server/index.js');
const { createMonitor } = require('../server/monitor.js');
const { createIds, LINKS } = require('../server/ids.js');
const { createHome } = require('../server/home.js');
const { createPhone, tailscale, PORT: PHONE_PORT } = require('../server/phone.js');
const { createTune } = require('../server/tune.js');
const { createAway } = require('../server/away.js');

const PAGE = path.join(__dirname, 'index.html');
const PAGE_URL = pathToFileURL(PAGE).href;
const ACTIONS = new Set(['security_check', 'all_details', 'save_baseline', 'whats_changed', 'request_fix', 'fix_status']);
const MONITOR = { monitor_start: 'start', monitor_stop: 'stop', monitor_clear: 'clear', monitor_read: 'read' };
const IDS = { ids_start: 'start', ids_stop: 'stop', ids_update: 'update', ids_choose: 'choose', ids_clear: 'clear', ids_test: 'test', ids_read: 'read' };
const HOME = { home_read: 'read', home_scan: 'scan', home_set: 'setHome', home_label: 'label', home_known: 'known', home_forget: 'forget', link_add: 'add', link_remove: 'remove', share_on: 'shareOn', share_off: 'shareOff' };
const PHONE = { phone_add: 'add', phone_remove: 'remove', phone_off: 'off' };
let win = null;

// The window never needs the network (only the IDS rule download and test, in server/ids.js, do), so the browser engine is cut off (no lookups, proxy, updates or spell-check downloads).
app.commandLine.appendSwitch('host-resolver-rules', 'MAP * ~NOTFOUND');
app.commandLine.appendSwitch('no-proxy-server');
app.commandLine.appendSwitch('disable-component-update');
app.commandLine.appendSwitch('disable-background-networking');

if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
  app.whenReady().then(() => {
    const core = createCore({ source: 'App', waitMs: 300000 });
    let monitor = null; let home = null; const tune = createTune({ dataDir: DATA });
    const ids = createIds({ dataDir: DATA, redact: redactor(null), onName: (ip, name) => monitor.learn(ip, name), tune, who: (port, ip) => monitor.who(port, ip), deviceOf: (ip, mac) => home.who(ip, mac) });
    // Pairing keys are kept with the system's own secret store where there is one.
    const seal = (t) => (safeStorage.isEncryptionAvailable() ? `s:${safeStorage.encryptString(t).toString('base64')}` : t);
    const unseal = (t) => (t.startsWith('s:') ? safeStorage.decryptString(Buffer.from(t.slice(2), 'base64')) : t);
    home = createHome({ dataDir: DATA, seal, unseal, version: app.getVersion(), getMonitor: () => monitor.own(), getIds: () => ids.read(), getAlerts: () => [...monitor.own().alerts, ...ids.alerts()] });
    monitor = createMonitor({ redact: redactor(null), extra: () => [...ids.alerts(), ...home.alerts()], tune });
    home.start();
    // The private link is built in. If the Tailscale app already runs on this computer, that one is used and the built-in one stays off.
    const test = process.env.HOMEGUARD_TEST_CONTROL || ''; const exe = `homeguard-link${process.platform === 'win32' ? '.exe' : ''}`;
    const link = createAway({ dir: DATA, seal, unseal, port: PHONE_PORT, control: test, bin: app.isPackaged ? path.join(process.resourcesPath, 'link', exe) : path.join(__dirname, '..', 'link', 'bin', `${process.platform}-${process.arch}`, exe), name: `homeguard-${require('os').hostname().toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40)}`, onLogin: (u) => { if (!test) shell.openExternal(u); else console.log(`LOGIN ${u}`); }, onAddress: () => phone.recheck() });
    const TUNE = { tune_add: 'add', tune_remove: 'remove' };
    const AWAY = { phone_read: () => null, phone_away: async (yes) => { if (!yes) await link.off(); else if (!tailscale()) link.connect(); await phone.away(yes); }, phone_login: () => link.login(), phone_signout: async () => { await link.signout(); await phone.away(false); } };
    const phone = createPhone({ dataDir: DATA, tail: () => (link.on ? link.address() : tailscale()), seal, unseal, address: () => home.address(), data: async () => ({ home: home.read(), monitor: monitor.read(), ids: await ids.read(), name: require('os').hostname(), version: app.getVersion() }) });
    phone.start(); link.start();
    app.on('will-quit', () => { monitor.stop(); ids.stop(); home.stop(); phone.stop(); link.stop(); });
    session.defaultSession.setSpellCheckerEnabled(false);
    // The app itself never uses the network or any device permission.
    session.defaultSession.webRequest.onBeforeRequest((d, cb) => cb({ cancel: !/^(file|devtools):/.test(d.url) }));
    session.defaultSession.setPermissionRequestHandler((_w, _p, cb) => cb(false));
    ipcMain.handle('homeguard', async (e, name, args) => {
      if (!e.senderFrame || e.senderFrame.url.split('#')[0] !== PAGE_URL || !(ACTIONS.has(name) || Object.hasOwn(MONITOR, name) || Object.hasOwn(IDS, name) || Object.hasOwn(HOME, name) || Object.hasOwn(PHONE, name) || Object.hasOwn(AWAY, name) || Object.hasOwn(TUNE, name) || name === 'copy_code' || name === 'copy_text' || name === 'open_link')) throw new Error('Not allowed.');
      if (name === 'open_link') { const to = { ...LINKS, claude: 'https://claude.ai/new' }; if (Object.hasOwn(to, args)) await shell.openExternal(to[args]); return { ok: true }; }
      if (name === 'copy_text') { clipboard.writeText(String(args || '').slice(0, 200000)); return { ok: true }; }
      if (name === 'copy_code') { const c = home.read().share; if (c) clipboard.writeText(c); return { ok: true }; }
      if (HOME[name]) { try { return { ok: true, data: await home[HOME[name]](args) }; } catch (err) { return { ok: false, error: err.message }; } }
      if (Object.hasOwn(TUNE, name)) { try { tune[TUNE[name]](args); return { ok: true }; } catch (err) { return { ok: false, error: err.message }; } }
      if (Object.hasOwn(AWAY, name)) { try { await AWAY[name](args); return { ok: true, data: { ...phone.read(), link: link.read() } }; } catch (err) { return { ok: false, error: err.message }; } }
      if (PHONE[name]) { try { return { ok: true, data: await phone[PHONE[name]](args) }; } catch (err) { return { ok: false, error: err.message }; } }
      if (IDS[name]) { try { return { ok: true, data: await ids[IDS[name]](args) }; } catch (err) { return { ok: false, error: err.message }; } }
      try { return { ok: true, data: MONITOR[name] ? monitor[MONITOR[name]]() : await core.call(name, args) }; } catch (err) { return { ok: false, error: err.message }; }
    });
    if (process.platform !== 'darwin') Menu.setApplicationMenu(null);
    const open = () => {
      win = new BrowserWindow({ width: 1280, height: 900, minWidth: 480, minHeight: 480, title: 'HomeGuard', show: false, icon: process.platform === 'linux' ? path.join(__dirname, 'icon.png') : undefined,
        webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, nodeIntegration: false, spellcheck: false } });
      win.webContents.on('will-navigate', (e) => e.preventDefault());
      win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
      win.once('ready-to-show', () => win.show());
      win.on('closed', () => { win = null; monitor.stop(); ids.stop(); if (process.platform === 'darwin') app.quit(); });
      win.loadFile(PAGE);
    };
    open();
    app.on('activate', () => { if (!win) open(); });
  });
  app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
}
