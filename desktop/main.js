// Teapot desktop shell. Two modes:
//
//  • standalone — launched on its own: show the unlock screen, spawn the daemon
//    (`teapot ui --no-open`) with the passphrase, load the console it prints.
//  • attached   — launched with `--url <console-url>` (or TEAPOT_URL): a daemon is
//    already running (e.g. `teapot mcp`); just load that URL. The daemon re-launches
//    us with a new --url whenever a call needs the human — single-instance makes that
//    focus this window and jump to the blocked item instead of opening a second one.
const { app, BrowserWindow, ipcMain } = require('electron')
const { spawn } = require('child_process')
const fs = require('fs')
const path = require('path')
const readline = require('readline')

let child = null
let win = null

// --url <value> → the console URL to load (attached mode). Falls back to TEAPOT_URL.
function urlArg(argv) {
  const i = argv.indexOf('--url')
  return i >= 0 && argv[i + 1] ? argv[i + 1] : ''
}

// Single instance: a second launch (the daemon re-opening us for a new need) is
// routed to the running one via 'second-instance' below, not a new window.
// The URL travels as additionalData: Chromium may drop unknown switches such as
// --url from the argv it hands the running instance.
const gotLock = app.requestSingleInstanceLock({ url: urlArg(process.argv) || process.env.TEAPOT_URL || '' })
if (!gotLock) {
  app.quit() // the running window takes over; this copy never draws one (see whenReady)
} else {
  app.on('second-instance', (_e, argv, _cwd, data) => {
    const u = (data && data.url) || urlArg(argv)
    if (!win) return
    if (win.isMinimized()) win.restore()
    win.show()
    win.focus()
    // Same Teapot already on screen: just come to the front — the page refreshes
    // itself, and reloading would wipe a form the user is filling in. Only switch
    // when a different Teapot (another agent session) needs the user.
    if (u && sameConsole(win.webContents.getURL(), u)) return
    if (u) win.loadURL(u) // jump to the blocked item (URL carries &focus=…)
  })
}

// sameConsole: same origin and same session token (the part of the fragment
// before the first '&'), ignoring the "&focus=…" hint.
function sameConsole(a, b) {
  try {
    const x = new URL(a), y = new URL(b)
    return x.origin === y.origin && x.hash.split('&')[0] === y.hash.split('&')[0]
  } catch { return false }
}

// Dev aid: TEAPOT_SHOT=<file> → after the console loads, capture the window to that
// PNG and quit. Lets a headless run produce a real render without the compositor.
function maybeShoot() {
  const out = process.env.TEAPOT_SHOT
  if (!out) return
  setTimeout(async () => {
    try {
      const img = await win.webContents.capturePage()
      fs.writeFileSync(out, img.toPNG())
      process.stderr.write('shot: ' + out + '\n')
    } catch (e) {
      process.stderr.write('shot failed: ' + e.message + '\n')
    }
    app.quit()
  }, 1500)
}

function createWindow() {
  win = new BrowserWindow({
    width: 1100,
    height: 760,
    title: 'Teapot',
    backgroundColor: '#0f1115',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  })
  win.setMenuBarVisibility(false)
  win.loadFile('unlock.html')
}

// startDaemon spawns the Go binary with the passphrase in the env and resolves with
// the first stdout line that looks like the console URL (standalone mode only).
function startDaemon(passphrase) {
  return new Promise((resolve, reject) => {
    const bin = process.env.TEAPOT_BIN || 'teapot'
    child = spawn(bin, ['ui', '--no-open'], {
      env: {
        ...process.env,
        TEAPOT_PASSPHRASE: passphrase,
        // so the daemon can re-open/focus THIS app when a call needs the human
        TEAPOT_ELECTRON: process.execPath,
        TEAPOT_DESKTOP: __dirname,
      },
    })
    let done = false
    readline.createInterface({ input: child.stdout }).on('line', (line) => {
      const u = line.trim()
      if (!done && u.startsWith('http://')) {
        done = true
        resolve(u)
      }
    })
    child.stderr.on('data', (d) => process.stderr.write(d))
    child.on('error', (e) => { if (!done) { done = true; reject(e) } })
    child.on('exit', (code) => { if (!done) { done = true; reject(new Error('teapot exited with code ' + code)) } })
    // ponytail: 10s is plenty for a loopback listen; bump only if a slow cold start proves otherwise.
    setTimeout(() => { if (!done) { done = true; reject(new Error('timed out waiting for the console URL')) } }, 10000)
  })
}

app.whenReady().then(async () => {
  if (!gotLock) return // a second launch only hands its URL to the running window
  createWindow()

  // Attached mode: a daemon is already up, just load its console.
  const attached = urlArg(process.argv) || process.env.TEAPOT_URL
  if (attached) {
    await win.loadURL(attached)
    maybeShoot()
    return
  }

  // Standalone mode: unlock screen drives the daemon.
  ipcMain.handle('unlock', async (_e, passphrase) => {
    if (child) return true
    const url = await startDaemon(passphrase)
    await win.loadURL(url)
    return true
  })
  if (process.env.TEAPOT_PASSPHRASE) {
    try {
      const url = await startDaemon(process.env.TEAPOT_PASSPHRASE)
      await win.loadURL(url)
      maybeShoot()
    } catch (e) {
      process.stderr.write('auto-unlock failed: ' + e.message + '\n')
    }
  }
})

function shutdown() { if (child) { child.kill(); child = null } }
app.on('window-all-closed', () => { shutdown(); app.quit() })
app.on('before-quit', shutdown)
