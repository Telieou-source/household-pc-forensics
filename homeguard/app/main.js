'use strict';
// HomeGuard desktop window. It shows one local page; the page can only call the few actions listed in ACTIONS.
const { app, BrowserWindow, ipcMain, session, Menu } = require('electron');
const path = require('path');
const { pathToFileURL } = require('url');
const { createCore, redactor } = require('../server/index.js');
const { createMonitor } = require('../server/monitor.js');

const PAGE = path.join(__dirname, 'index.html');
const PAGE_URL = pathToFileURL(PAGE).href;
const ACTIONS = new Set(['security_check', 'all_details', 'save_baseline', 'whats_changed', 'request_fix', 'fix_status']);
const MONITOR = { monitor_start: 'start', monitor_stop: 'stop', monitor_clear: 'clear', monitor_read: 'read' };
let win = null;

// The app needs no network at all, so the browser engine underneath is cut off too (no lookups, proxy, updates or spell-check downloads).
app.commandLine.appendSwitch('host-resolver-rules', 'MAP * ~NOTFOUND');
app.commandLine.appendSwitch('no-proxy-server');
app.commandLine.appendSwitch('disable-component-update');
app.commandLine.appendSwitch('disable-background-networking');

if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
  app.whenReady().then(() => {
    const core = createCore({ source: 'App', waitMs: 300000 });
    const monitor = createMonitor({ redact: redactor(null) });
    app.on('will-quit', () => monitor.stop());
    session.defaultSession.setSpellCheckerEnabled(false);
    // The app itself never uses the network or any device permission.
    session.defaultSession.webRequest.onBeforeRequest((d, cb) => cb({ cancel: !/^(file|devtools):/.test(d.url) }));
    session.defaultSession.setPermissionRequestHandler((_w, _p, cb) => cb(false));
    ipcMain.handle('homeguard', async (e, name, args) => {
      if (!e.senderFrame || e.senderFrame.url.split('#')[0] !== PAGE_URL || !(ACTIONS.has(name) || Object.hasOwn(MONITOR, name))) throw new Error('Not allowed.');
      try { return { ok: true, data: MONITOR[name] ? monitor[MONITOR[name]]() : await core.call(name, args) }; } catch (err) { return { ok: false, error: err.message }; }
    });
    if (process.platform !== 'darwin') Menu.setApplicationMenu(null);
    const open = () => {
      win = new BrowserWindow({ width: 1280, height: 900, minWidth: 480, minHeight: 480, title: 'HomeGuard', show: false, icon: process.platform === 'linux' ? path.join(__dirname, 'icon.png') : undefined,
        webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, nodeIntegration: false, spellcheck: false } });
      win.webContents.on('will-navigate', (e) => e.preventDefault());
      win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
      win.once('ready-to-show', () => win.show());
      win.on('closed', () => { win = null; monitor.stop(); });
      win.loadFile(PAGE);
    };
    open();
    app.on('activate', () => { if (!win) open(); });
  });
  app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
}
