const { contextBridge, ipcRenderer } = require('electron')

// Only surface: unlock the vault with a passphrase. The main process does the rest.
contextBridge.exposeInMainWorld('teapot', {
  unlock: (passphrase) => ipcRenderer.invoke('unlock', passphrase),
})
