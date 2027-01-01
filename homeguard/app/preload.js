'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('homeguard', { platform: process.platform, call: (name, args) => ipcRenderer.invoke('homeguard', name, args) });
