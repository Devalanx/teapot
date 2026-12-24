// Teapot desktop shell. Two modes:
//
//  • standalone — launched on its own: show the unlock screen, spawn the daemon
//    (`teapot ui --no-open`) with the passphrase, load the console it prints.
//  • attached   — launched with `--url-stdin` and the console URL on stdin: a daemon
//    is already running (e.g. `teapot mcp`); just load that URL. The daemon re-launches
//    us with a new URL whenever a call needs the human — single-instance makes that
//    focus this window and jump to the blocked item instead of opening a second one.
const { app, BrowserWindow, ipcMain } = require('electron')
const { spawn } = require('child_process')
const fs = require('fs')
const os = require('os')
const path = require('path')
const readline = require('readline')

let child = null
let win = null

// --url-stdin → the console URL to load (attached mode) arrives on stdin. It carries
// a one-time console login, so it never travels in argv or the environment, which
// any same-user process can read under /proc.
function stdinURL() {
  if (!process.argv.includes('--url-stdin')) return ''
  try { return fs.readFileSync(0, 'utf8').split('\n')[0].trim() } catch { return '' }
}
const launchURL = stdinURL()

// Single instance: a second launch (the daemon re-opening us for a new need) is
// routed to the running one via 'second-instance' below, not a new window.
// The URL travels as additionalData (Electron's own channel, not argv).
const gotLock = app.requestSingleInstanceLock({ url: launchURL })
if (!gotLock) {
  app.quit() // the running window takes over; this copy never draws one (see whenReady)
} else {
  app.on('second-instance', (_e, _argv, _cwd, data) => {
    const u = (data && data.url) || ''
    if (!win) return
    if (win.isMinimized()) win.restore()
    win.show()
    win.focus()
    // Same Teapot already on screen: just come to the front — the page refreshes
    // itself, and reloading would wipe a form the user is filling in. Only switch
    // when a different Teapot (another agent session) needs the user.
    if (u && sameConsole(win.webContents.getURL(), u)) return
    if (trustedConsole(u)) win.loadURL(u) // jump to the blocked item (URL carries &focus=…)
  })
}

// sameConsole: same Teapot process (each listens on its own port). Launch URLs
// carry a fresh one-time code every time, so the fragment can't be compared.
function sameConsole(a, b) {
  try {
    const x = new URL(a), y = new URL(b)
    return x.origin === y.origin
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

const consoleURL = (u) => typeof u === 'string' && /^http:\/\/127\.0\.0\.1:\d+\//.test(u)

// The window may only show the unlock page or the local console. Anything else
// (a link, a redirect, injected script navigating away to exfiltrate) is refused.
function lockNavigation(w) {
  const ok = (u) => u.startsWith('file://') || trustedConsole(u)
  w.webContents.on('will-navigate', (e, u) => { if (!ok(u)) e.preventDefault() })
  w.webContents.on('will-redirect', (e, u) => { if (!ok(u)) e.preventDefault() })
  w.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
}

function createWindow() {
  win = new BrowserWindow({
    width: 1100,
    height: 760,
    title: 'Teapot',
    icon: path.join(__dirname, 'icon.png'),
    backgroundColor: '#0f1115',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  })
  win.setMenuBarVisibility(false)
  lockNavigation(win)
  win.loadFile('unlock.html')
}

// trustedBin: the one Teapot binary we hand the passphrase to. Never a PATH lookup:
// an absolute path (TEAPOT_BIN, else ~/.local/bin/teapot) to a regular file that we
// own and that nobody else can write — nor its folder — so a planted binary can't
// receive the vault passphrase.
function trustedBin() {
  const bin = process.env.TEAPOT_BIN || path.join(os.homedir(), '.local', 'bin', 'teapot')
  if (!path.isAbsolute(bin)) throw new Error('TEAPOT_BIN must be an absolute path')
  const real = fs.realpathSync(bin)
  for (const p of [real, path.dirname(real)]) {
    const st = fs.statSync(p)
    if (st.uid !== process.getuid() && st.uid !== 0) throw new Error(p + ' is not owned by you or root')
    if (st.mode & 0o022) throw new Error(p + ' is writable by others')
  }
  if (!fs.statSync(real).isFile()) throw new Error(real + ' is not a file')
  return real
}

// teapotPorts: loopback ports where a trusted Teapot binary is listening (Linux:
// /proc maps the listening socket to its process). Lets the window switch to
// another agent session's Teapot but not to any other local web server.
function isTeapotPort(port) {
  try {
    const want = port.toString(16).toUpperCase().padStart(4, '0')
    const inodes = new Set()
    for (const f of ['/proc/net/tcp', '/proc/net/tcp6']) {
      let txt = ''
      try { txt = fs.readFileSync(f, 'utf8') } catch { continue }
      for (const line of txt.split('\n').slice(1)) {
        const c = line.trim().split(/\s+/)
        if (c.length > 9 && c[1].endsWith(':' + want) && c[3] === '0A') inodes.add(c[9])
      }
    }
    if (!inodes.size) return false
    const bin = trustedBin()
    for (const pid of fs.readdirSync('/proc')) {
      if (!/^\d+$/.test(pid)) continue
      let fds
      try { fds = fs.readdirSync('/proc/' + pid + '/fd') } catch { continue }
      for (const fd of fds) {
        let l = ''
        try { l = fs.readlinkSync('/proc/' + pid + '/fd/' + fd) } catch { continue }
        const m = l.match(/^socket:\[(\d+)\]$/)
        if (m && inodes.has(m[1])) {
          try { return fs.readlinkSync('/proc/' + pid + '/exe').replace(/ \(deleted\)$/, '') === bin } catch { return false }
        }
      }
    }
  } catch { /* fall through */ }
  return false
}

// trustedConsole: a console URL from our own daemon, or one served by a trusted
// Teapot process. Anything else (an attacker's loopback page) is refused.
let ownOrigin = ''
function trustedConsole(u) {
  if (!consoleURL(u)) return false
  const x = new URL(u)
  return x.origin === ownOrigin || isTeapotPort(Number(x.port))
}

// startDaemon spawns the trusted Go binary, hands it the passphrase over a pipe (not
// the environment), and resolves with the console URL it prints (standalone mode).
function startDaemon(passphrase) {
  return new Promise((resolve, reject) => {
    let bin
    try { bin = trustedBin() } catch (e) { return reject(e) }
    const env = { ...process.env, TEAPOT_UNLOCK_STDIN: '1',
      // so the daemon can re-open/focus THIS app when a call needs the human
      TEAPOT_ELECTRON: process.execPath, TEAPOT_DESKTOP: __dirname }
    delete env['TEAPOT_' + 'PASSPHRASE']
    child = spawn(bin, ['ui', '--no-open'], { env, stdio: ['pipe', 'pipe', 'pipe'] })
    child.stdin.end(passphrase + '\n')
    let done = false
    readline.createInterface({ input: child.stdout }).on('line', (line) => {
      const u = line.trim()
      if (!done && consoleURL(u)) {
        done = true
        ownOrigin = new URL(u).origin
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

// savedPassphrase: the optional 0600 passphrase file (TEAPOT_DIR or
// ~/.config/teapot). Read here and piped to the daemon, so it never sits in this
// app's environment where other same-user processes could read it.
function savedPassphrase() {
  const dir = process.env.TEAPOT_DIR || path.join(os.homedir(), '.config', 'teapot')
  try {
    const want = 'TEAPOT_' + 'PASSPHRASE='
    for (const line of fs.readFileSync(path.join(dir, 'daemon' + '.env'), 'utf8').split('\n')) {
      const t = line.trim()
      if (t.startsWith(want) && t.length > want.length) return t.slice(want.length)
    }
  } catch { /* no file: the unlock screen asks */ }
  return ''
}

app.whenReady().then(async () => {
  if (!gotLock) return // a second launch only hands its URL to the running window
  createWindow()

  // Attached mode: a daemon is already up, just load its console.
  const attached = launchURL
  if (trustedConsole(attached)) {
    ownOrigin = new URL(attached).origin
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
  const saved = savedPassphrase()
  if (saved) {
    try {
      const url = await startDaemon(saved)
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
