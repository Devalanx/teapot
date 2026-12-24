// Teapot desktop shell. Two modes (plus hardened, below):
//
//  • standalone — launched on its own: show the unlock screen, spawn the daemon
//    (`teapot ui --no-open`) with the passphrase, load the console it prints.
//  • attached   — launched with `--url-stdin` and the console URL on stdin: a daemon
//    is already running (e.g. `teapot mcp`); just load that URL. The daemon re-launches
//    us with a new URL whenever a call needs the human — single-instance makes that
//    focus this window and jump to the blocked item instead of opening a second one.
//  • hardened — /etc/teapot/hardened.json exists: the broker is the `teapot` system
//    user's daemon. Never spawn `teapot ui`; load its console, where the human logs
//    in with the vault passphrase. `teapot mcp` (a proxy) re-launches us on a need.
const { app, BrowserWindow, ipcMain, Notification, screen } = require('electron')
const { spawn } = require('child_process')
const fs = require('fs')
const os = require('os')
const path = require('path')
const readline = require('readline')

let child = null
let win = null
let pop = null // the request popup at the screen corner (see showPopup)

// The popup places itself at the screen corner. Wayland doesn't let apps position
// their windows, so run under XWayland there (Electron 33 does by default; this
// keeps it so if a newer Electron defaults to native Wayland).
if (process.env.XDG_SESSION_TYPE === 'wayland') app.commandLine.appendSwitch('ozone-platform', 'x11')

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
    // A request: show it in the corner popup, unless the main window is already
    // in front of the user (its banner shows the request there).
    if (trustedConsole(u) && fragmentNeed(u).kind && !(win.isVisible() && win.isFocused())) return showPopup(u)
    if (trustedConsole(u)) notifyNeed(fragmentNeed(u)) // before focusing: only when the window wasn't focused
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

// fragmentNeed reads the blocked item from a launch URL's &focus=kind|service|env|detail
// fragment (each part query-escaped by the daemon).
function fragmentNeed(u) {
  const m = /[#&]focus=([^&]*)/.exec(String(u || ''))
  const dec = (s) => { try { return decodeURIComponent(String(s || '').replace(/\+/g, ' ')) } catch { return '' } }
  const [kind, service, env, detail] = (m ? m[1] : '').split('|').map(dec)
  return { kind: kind || '', service: service || '', env: env || '', detail: detail || '' }
}

// needText: a short native-notification line ("approve rm -rf /tmp/x (web) on prod").
// Native notifications don't render HTML, so nothing needs escaping — only collapsing
// whitespace and capping the length.
function needText(n) {
  const s = (x) => String(x || '').replace(/\s+/g, ' ').trim()
  const kind = s(n.kind), svc = s(n.service), env = s(n.env), detail = s(n.detail)
  const where = env ? ' on ' + env : ''
  let t
  switch (kind) {
    case 'approval': t = 'approve ' + (detail || 'a call') + (svc ? ' (' + svc + ')' : '') + where; break
    case 'secret': t = 'enter ' + (detail || 'a secret') + ' for ' + svc + where; break
    case 'host': t = 'allow ' + (detail || 'a host') + ' for ' + svc + where; break
    case 'unlock': t = 'unlock Teapot'; break
    case '': t = 'a request is waiting'; break
    default: t = 'set up ' + (svc || detail || 'a new service') + where
  }
  return t.length > 140 ? t.slice(0, 139) + '…' : t
}

// notifyNeed: a system notification + taskbar flash for a new request, only while
// the window isn't focused. The same request (from the daemon's re-launch and from
// the console's poll) notifies once. Clicking it brings the window up.
const recentNotes = new Map()
const liveNotes = new Set() // keep a reference so the click handler isn't collected
function notifyNeed(n) {
  if (!win || win.isDestroyed() || win.isFocused()) return
  if (pop && !pop.isDestroyed()) return // the popup is the notification
  const key = [n.kind, n.service, n.env, n.detail].join('|')
  const now = Date.now()
  for (const [k, t] of recentNotes) if (t < now - 15000) recentNotes.delete(k)
  if (recentNotes.has(key)) return
  recentNotes.set(key, now)
  win.flashFrame(true)
  if (!Notification.isSupported()) return
  const note = new Notification({ title: 'Teapot needs you', body: needText(n), icon: path.join(__dirname, 'icon.png') })
  liveNotes.add(note)
  const drop = () => liveNotes.delete(note)
  note.on('click', () => {
    drop()
    if (!win || win.isDestroyed()) return
    if (win.isMinimized()) win.restore()
    win.show()
    win.focus()
  })
  note.on('close', drop)
  note.show()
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

// The main window's size, position and maximized state, kept across launches.
const boundsFile = () => path.join(app.getPath('userData'), 'window.json')
function savedBounds() {
  try {
    const b = JSON.parse(fs.readFileSync(boundsFile(), 'utf8'))
    const area = screen.getDisplayMatching(b).workArea // still on a connected screen?
    if (b.width >= 400 && b.height >= 300 && b.x < area.x + area.width && b.y < area.y + area.height) return b
  } catch { /* first run */ }
  return { width: 1100, height: 760 }
}
function keepBounds(w) {
  let t = null
  const save = () => { clearTimeout(t); t = setTimeout(() => {
    if (w.isDestroyed() || w.isMinimized()) return
    const b = { ...(w.isMaximized() ? (savedBounds()) : w.getBounds()), maximized: w.isMaximized() }
    try { fs.writeFileSync(boundsFile(), JSON.stringify(b)) } catch { /* not fatal */ }
  }, 400) }
  for (const ev of ['resize', 'move', 'maximize', 'unmaximize']) w.on(ev, save)
}

function createWindow(show = true) {
  const b = savedBounds()
  win = new BrowserWindow({
    show,
    width: b.width,
    height: b.height,
    ...(b.x !== undefined ? { x: b.x, y: b.y } : {}),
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
  if (b.maximized) win.maximize()
  keepBounds(win)
  win.on('focus', () => win.flashFrame(false))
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

// hardenedConfig: /etc/teapot/hardened.json when hardened mode is installed. Only
// a root-owned file nobody else can write counts (root installed it).
function hardenedConfig() {
  try {
    const f = '/etc/teapot/hardened.json'
    const st = fs.statSync(f)
    if (st.uid !== 0 || (st.mode & 0o022)) return null
    const c = JSON.parse(fs.readFileSync(f, 'utf8'))
    if (typeof c.console !== 'string' || !consoleURL('http://' + c.console + '/')) return null
    return { origin: 'http://' + c.console, port: Number(c.console.split(':').pop()), daemonUID: Number(c.daemon_uid) }
  } catch { return null }
}
const hardened = hardenedConfig()

// servedByDaemon: the hardened console port is listened on by the teapot user
// (/proc/net/tcp shows each socket's owner uid), not by a process that grabbed it
// while the daemon was down — the human types the passphrase into this page.
function servedByDaemon(port) {
  const want = '0100007F:' + port.toString(16).toUpperCase().padStart(4, '0')
  try {
    for (const line of fs.readFileSync('/proc/net/tcp', 'utf8').split('\n').slice(1)) {
      const c = line.trim().split(/\s+/)
      if (c.length > 7 && c[1] === want && c[3] === '0A') return Number(c[7]) === hardened.daemonUID
    }
  } catch { /* fall through */ }
  return false
}

// trustedConsole: a console URL from our own daemon, one served by a trusted
// Teapot process, or the hardened daemon's console. Anything else (an attacker's
// loopback page) is refused.
let ownOrigin = ''
function trustedConsole(u) {
  if (!consoleURL(u)) return false
  const x = new URL(u)
  // Hardened mode: ONLY the daemon's console. The user-owned teapot binary (and so
  // any console it serves) is replaceable by a same-user agent, which could show a
  // look-alike login page and phish the vault passphrase.
  if (hardened) return x.origin === hardened.origin && servedByDaemon(hardened.port)
  return x.origin === ownOrigin || isTeapotPort(Number(x.port))
}

// startDaemon spawns the trusted Go binary and resolves with the console URL it
// prints (standalone mode). With a passphrase (typed on the unlock screen) it goes
// over a pipe, not the environment. With null, the binary unlocks from the OS
// keychain itself (TEAPOT_UNLOCK_KEYCHAIN=1; the deprecated plain-text file is its
// fallback) — this app never reads a stored passphrase.
function startDaemon(passphrase) {
  return new Promise((resolve, reject) => {
    let bin
    try { bin = trustedBin() } catch (e) { return reject(e) }
    const env = { ...process.env,
      // so the daemon can re-open/focus THIS app when a call needs the human
      TEAPOT_ELECTRON: process.execPath, TEAPOT_DESKTOP: __dirname }
    delete env['TEAPOT_' + 'PASSPHRASE']
    delete env.TEAPOT_UNLOCK_STDIN
    delete env.TEAPOT_UNLOCK_KEYCHAIN
    if (passphrase === null) env.TEAPOT_UNLOCK_KEYCHAIN = '1'
    else env.TEAPOT_UNLOCK_STDIN = '1'
    const proc = spawn(bin, ['ui', '--no-open'], { env, stdio: ['pipe', 'pipe', 'pipe'] })
    child = proc
    proc.stdin.end(passphrase === null ? '' : passphrase + '\n')
    let done = false
    const fail = (e) => {
      if (done) return
      done = true
      if (child === proc) child = null // a failed unlock may be retried
      try { proc.kill() } catch { /* already gone */ }
      reject(e)
    }
    readline.createInterface({ input: proc.stdout }).on('line', (line) => {
      const u = line.trim()
      if (!done && consoleURL(u)) {
        done = true
        ownOrigin = new URL(u).origin
        resolve(u)
      }
    })
    proc.stderr.on('data', (d) => process.stderr.write(d))
    proc.on('error', fail)
    proc.on('exit', (code) => fail(new Error('teapot exited with code ' + code)))
    // ponytail: 10s is plenty for a loopback listen; bump only if a slow cold start proves otherwise.
    setTimeout(() => fail(new Error('timed out waiting for the console URL')), 10000)
  })
}

// ---- request popup -----------------------------------------------------------
// A narrow window that slides up at the bottom-right corner with just the request
// and the fields it needs. It fits its height to the page and slides away once
// nothing waits. The full window stays where it was.
const POP_W = 400, POP_GAP = 12
function popArea() { return screen.getDisplayNearestPoint(screen.getCursorScreenPoint()).workArea }
function popSlide(h, show, done) {
  const a = popArea(), x = a.x + a.width - POP_W - POP_GAP
  const up = a.y + a.height - h - POP_GAP, down = a.y + a.height
  const [from, to] = show ? [down, up] : [pop.getBounds().y, down]
  const t0 = Date.now(), ms = 200
  const step = () => {
    if (!pop || pop.isDestroyed()) return
    const k = Math.min(1, (Date.now() - t0) / ms), e = 1 - Math.pow(1 - k, 3)
    pop.setBounds({ x, y: Math.round(from + (to - from) * e), width: POP_W, height: h })
    if (k < 1) setTimeout(step, 16)
    else if (done) done()
  }
  step()
}
function showPopup(u) {
  if (pop && !pop.isDestroyed()) {
    // Already up: the page polls and shows the new request itself. Only another
    // Teapot (another agent session) needs a reload.
    if (!sameConsole(pop.webContents.getURL(), u)) pop.loadURL(u + '&popup=1')
    pop.showInactive()
    return
  }
  pop = new BrowserWindow({
    width: POP_W, height: 200, show: false, frame: false, resizable: false,
    alwaysOnTop: true, skipTaskbar: true, minimizable: false, maximizable: false,
    fullscreenable: false, focusable: true, title: 'Teapot',
    icon: path.join(__dirname, 'icon.png'), backgroundColor: '#0f1115',
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false },
  })
  pop.setAlwaysOnTop(true, 'pop-up-menu')
  lockNavigation(pop)
  pop.on('closed', () => { pop = null; quitIfIdle() })
  pop.loadURL(u + '&popup=1')
  pop.shown = false
}
function popFrom(e) { return pop && !pop.isDestroyed() && e.sender === pop.webContents && trustedConsole(e.senderFrame.url) }
ipcMain.on('popup-size', (e, h) => {
  if (!popFrom(e)) return
  const a = popArea()
  h = Math.max(120, Math.min(Math.round(Number(h) || 0), Math.round(a.height * 0.85)))
  if (!pop.shown) { // first fit: slide up into view
    pop.shown = true
    popSlide(h, true)
    pop.showInactive() // don't steal the keyboard from what the user is typing in
    popShot()
    return
  }
  const b = pop.getBounds()
  if (b.height !== h) pop.setBounds({ x: b.x, y: a.y + a.height - h - POP_GAP, width: POP_W, height: h })
})
ipcMain.on('popup-done', (e) => {
  if (!popFrom(e)) return
  if (!pop.shown) return pop.destroy()
  popSlide(pop.getBounds().height, false, () => { if (pop && !pop.isDestroyed()) pop.destroy() })
})
ipcMain.on('popup-open-full', async (e, u) => {
  if (!popFrom(e) || !trustedConsole(u) || !win || win.isDestroyed()) return
  ownOrigin = ownOrigin || new URL(u).origin
  await win.loadURL(u)
  win.show()
  win.focus()
  pop.destroy()
})
// Dev aid: TEAPOT_SHOT=<file> → capture the popup to that PNG (+ its bounds in
// <file>.txt) once it has slid in.
function popShot() {
  const out = process.env.TEAPOT_SHOT
  if (!out) return
  setTimeout(async () => {
    if (!pop || pop.isDestroyed()) return
    try {
      fs.writeFileSync(out, (await pop.webContents.capturePage()).toPNG())
      fs.writeFileSync(out + '.txt', JSON.stringify({ bounds: pop.getBounds(), area: popArea() }))
    } catch (e) { process.stderr.write('shot failed: ' + e.message + '\n') }
  }, 900)
}
// quitIfIdle: launched only for a request (no full window shown), the app goes
// away with its last popup.
function quitIfIdle() { if (win && !win.isDestroyed() && !win.isVisible() && !child) app.quit() }

// Notifications from the console page: only a trusted Teapot console may ask.
ipcMain.on('notify', (e, n) => {
  const from = (e.senderFrame && e.senderFrame.url) || ''
  if (!trustedConsole(from) || !n || typeof n !== 'object') return
  notifyNeed({ kind: String(n.kind || ''), service: String(n.service || ''), env: String(n.env || ''), detail: String(n.detail || '') })
})

app.whenReady().then(async () => {
  if (!gotLock) return // a second launch only hands its URL to the running window
  createWindow(!(trustedConsole(launchURL) && fragmentNeed(launchURL).kind)) // launched for a request: popup only

  // Attached mode: a daemon is already up, just load its console.
  const attached = launchURL
  if (trustedConsole(attached)) {
    ownOrigin = new URL(attached).origin
    if (fragmentNeed(attached).kind) { // launched for a request: just the popup
      showPopup(attached)
      return
    }
    await win.loadURL(attached)
    maybeShoot()
    return
  }

  // Hardened mode: the daemon is a system service; log in on its console page.
  if (hardened) {
    const u = hardened.origin + '/'
    if (trustedConsole(u)) {
      await win.loadURL(u)
      maybeShoot()
    } else {
      process.stderr.write('hardened mode: ' + u + ' is not served by the teapot daemon — is it running? (teapot hardened status)\n')
    }
    return
  }

  // Standalone mode: unlock screen drives the daemon.
  ipcMain.handle('unlock', async (_e, passphrase) => {
    if (child) return true
    const url = await startDaemon(passphrase)
    await win.loadURL(url)
    return true
  })
  // Keychain first (`teapot unlock --remember`): the trusted binary reads it; if
  // there's no entry, the unlock screen stays up and asks.
  try {
    const url = await startDaemon(null)
    await win.loadURL(url)
    maybeShoot()
  } catch (e) {
    process.stderr.write('keychain unlock: ' + e.message + '\n')
  }
})

function shutdown() { if (child) { child.kill(); child = null } }
app.on('window-all-closed', () => { shutdown(); app.quit() })
app.on('before-quit', shutdown)
