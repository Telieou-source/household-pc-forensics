'use strict';
// HomeGuard desktop window. It shows one local page; the page can only call the few actions listed in ACTIONS.
const { app, BrowserWindow, ipcMain, session, shell, safeStorage, clipboard, Menu } = require('electron');
const path = require('path');
const { pathToFileURL } = require('url');
const { createCore, redactor, DATA } = require('../server/index.js');
const { createMonitor } = require('../server/monitor.js');
const { createIds, LINKS } = require('../server/ids.js');
const { createHome } = require('../server/home.js');

const PAGE = path.join(__dirname, 'index.html');
const PAGE_URL = pathToFileURL(PAGE).href;
const ACTIONS = new Set(['security_check', 'all_details', 'save_baseline', 'whats_changed', 'request_fix', 'fix_status']);
const MONITOR = { monitor_start: 'start', monitor_stop: 'stop', monitor_clear: 'clear', monitor_read: 'read' };
const IDS = { ids_start: 'start', ids_stop: 'stop', ids_update: 'update', ids_choose: 'choose', ids_clear: 'clear', ids_test: 'test', ids_read: 'read' };
const HOME = { home_read: 'read', home_scan: 'scan', home_set: 'setHome', home_label: 'label', home_known: 'known', home_forget: 'forget', link_add: 'add', link_remove: 'remove', share_on: 'shareOn', share_off: 'shareOff' };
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
    let monitor = null;
    const ids = createIds({ dataDir: DATA, redact: redactor(null), onName: (ip, name) => monitor.learn(ip, name) });
    // Pairing keys are kept with the system's own secret store where there is one.
    const seal = (t) => (safeStorage.isEncryptionAvailable() ? `s:${safeStorage.encryptString(t).toString('base64')}` : t);
    const unseal = (t) => (t.startsWith('s:') ? safeStorage.decryptString(Buffer.from(t.slice(2), 'base64')) : t);
    const home = createHome({ dataDir: DATA, seal, unseal, version: app.getVersion(), getMonitor: () => monitor.own(), getIds: () => ids.read(), getAlerts: () => [...monitor.own().alerts, ...ids.alerts()] });
    monitor = createMonitor({ redact: redactor(null), extra: () => [...ids.alerts(), ...home.alerts()] });
    home.start();
    app.on('will-quit', () => { monitor.stop(); ids.stop(); home.stop(); });
    session.defaultSession.setSpellCheckerEnabled(false);
    // The app itself never uses the network or any device permission.
    session.defaultSession.webRequest.onBeforeRequest((d, cb) => cb({ cancel: !/^(file|devtools):/.test(d.url) }));
    session.defaultSession.setPermissionRequestHandler((_w, _p, cb) => cb(false));
    ipcMain.handle('homeguard', async (e, name, args) => {
      if (!e.senderFrame || e.senderFrame.url.split('#')[0] !== PAGE_URL || !(ACTIONS.has(name) || Object.hasOwn(MONITOR, name) || Object.hasOwn(IDS, name) || Object.hasOwn(HOME, name) || name === 'copy_code' || name === 'open_link')) throw new Error('Not allowed.');
      if (name === 'open_link') { if (Object.hasOwn(LINKS, args)) await shell.openExternal(LINKS[args]); return { ok: true }; }
      if (name === 'copy_code') { const c = home.read().share; if (c) clipboard.writeText(c); return { ok: true }; }
      if (HOME[name]) { try { return { ok: true, data: await home[HOME[name]](args) }; } catch (err) { return { ok: false, error: err.message }; } }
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
