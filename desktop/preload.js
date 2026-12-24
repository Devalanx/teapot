const { contextBridge, ipcRenderer } = require('electron')

// Surface: unlock the vault with a passphrase (unlock screen), and tell the app a
// new request arrived (console) so it can notify while the window isn't focused.
// The main process checks which page sent each message.
contextBridge.exposeInMainWorld('teapot', {
  unlock: (passphrase) => ipcRenderer.invoke('unlock', passphrase),
  notify: (n) => ipcRenderer.send('notify', {
    kind: String((n && n.kind) || ''), service: String((n && n.service) || ''),
    env: String((n && n.env) || ''), detail: String((n && n.detail) || ''),
  }),
  // The corner popup: fit its height, slide away, or open the full window.
  popupSize: (h) => ipcRenderer.send('popup-size', Number(h) || 0),
  popupDone: () => ipcRenderer.send('popup-done'),
  openFull: (url) => ipcRenderer.send('popup-open-full', String(url || '')),
})
