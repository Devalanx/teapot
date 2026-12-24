#!/usr/bin/env bash
# Install Teapot on this machine (Linux): the binary, the desktop app, and the
# Claude Code pieces (MCP server, skill, guard hook, deny rules). Safe to re-run.
#
#   ./install.sh            everything
#   ./install.sh --no-app   skip the Electron desktop app
#
# Needs: Go 1.25+, python3; Node/npm for the desktop app; the `claude` CLI to
# register the MCP server (otherwise the command to run is printed).
set -euo pipefail

REPO="$(cd "$(dirname "$0")" && pwd)"
BIN="$HOME/.local/bin"
CLAUDE="$HOME/.claude"
APP=1
[ "${1:-}" = "--no-app" ] && APP=0

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }

say "Building teapot → $BIN/teapot"
mkdir -p "$BIN"
(cd "$REPO" && go build -o "$BIN/teapot" ./cmd/teapot)

ENV_ARGS=()
if [ "$APP" = 1 ]; then
  say "Desktop app (Electron)"
  if command -v npm >/dev/null; then
    # The app gets the passphrase and console logins, so it runs from its own copy,
    # not the repo checkout an agent works in.
    APPDIR="$HOME/.local/share/teapot/desktop"
    mkdir -p "$APPDIR"
    cp "$REPO/desktop/"{main.js,preload.js,unlock.html,icon.png,package.json,package-lock.json} "$APPDIR/"
    (cd "$APPDIR" && npm ci --no-audit --no-fund --silent)
    sed "s#@DESKTOP@#$APPDIR#" "$REPO/desktop/teapot-app.sh" > "$BIN/teapot-app"
    chmod +x "$BIN/teapot-app"
    mkdir -p "$HOME/.local/share/applications"
    sed "s#@BIN@#$BIN#" "$REPO/desktop/teapot.desktop.in" > "$HOME/.local/share/applications/teapot.desktop"
    for s in 512 256 128 64 32 16; do
      d="$HOME/.local/share/icons/hicolor/${s}x${s}/apps"
      mkdir -p "$d" && cp "$REPO/desktop/icons/teapot-$s.png" "$d/teapot.png"
    done
    command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
    ENV_ARGS=(-e "TEAPOT_ELECTRON=$APPDIR/node_modules/electron/dist/electron" -e "TEAPOT_DESKTOP=$APPDIR")
  else
    echo "   npm not found — skipping the desktop app (Teapot falls back to a browser window)"
  fi
fi

say "Claude Code skill and guard hook"
mkdir -p "$CLAUDE/skills/teapot" "$CLAUDE/hooks"
cp "$REPO/claude/skills/teapot/SKILL.md" "$CLAUDE/skills/teapot/SKILL.md"
cp "$REPO/claude/hooks/teapot-guard.py" "$CLAUDE/hooks/teapot-guard.py"
chmod +x "$CLAUDE/hooks/teapot-guard.py"

say "Claude Code settings: guard hook, deny rules, no Claude co-author lines"
python3 - "$CLAUDE/settings.json" <<'PY'
import json, os, sys
p = sys.argv[1]
s = json.load(open(p)) if os.path.exists(p) else {}
cmd = "python3 ~/.claude/hooks/teapot-guard.py"
pre = s.setdefault("hooks", {}).setdefault("PreToolUse", [])
if not any(h.get("command") == cmd for e in pre for h in e.get("hooks", [])):
    pre.append({"matcher": "Bash", "hooks": [{"type": "command", "command": cmd, "timeout": 10, "statusMessage": "teapot-guard"}]})
deny = s.setdefault("permissions", {}).setdefault("deny", [])
# Keep agents away from the vault and keys, and from what Teapot trusts: its binary,
# its desktop app, the guard hook and the Claude Code settings that load them.
for rule in ["Read(~/.config/teapot/**)", "Edit(~/.config/teapot/**)", "Read(~/.ssh/**)", "Edit(~/.ssh/**)",
             "Read(~/.cache/claude-cli-nodejs/**/mcp-logs-teapot/**)", "Edit(~/.claude/hooks/teapot-guard.py)",
             "Edit(~/.local/bin/teapot)", "Edit(~/.local/bin/teapot-app)", "Edit(~/.local/share/teapot/**)",
             "Edit(~/.claude/settings.json)", "Edit(~/.claude.json)", "Edit(~/.claude/hooks/**)"]:
    if rule not in deny:
        deny.append(rule)
# No "Co-Authored-By: Claude" / "Generated with Claude Code" lines in commits or PRs.
s["includeCoAuthoredBy"] = False
s["attribution"] = {"commit": "", "pr": ""}
os.makedirs(os.path.dirname(p), exist_ok=True)
json.dump(s, open(p, "w"), indent=2)
PY

say "Claude Code MCP server"
if command -v claude >/dev/null; then
  claude mcp remove -s user teapot >/dev/null 2>&1 || true
  claude mcp add -s user teapot "${ENV_ARGS[@]}" -- "$BIN/teapot" mcp
else
  echo "   claude CLI not found — run this once it's installed:"
  echo "   claude mcp add -s user teapot ${ENV_ARGS[*]} -- $BIN/teapot mcp"
fi

say "Done. Restart Claude Code sessions so they load Teapot."
echo "   So Teapot unlocks without you typing the passphrase each time, run once:"
echo "     $BIN/teapot unlock --remember    (stores it in the OS keychain, not a file)"
echo "   Your vault isn't copied: set up servers and secrets again on this machine"
echo "   (agents ask for them as they need them)."
echo "   Optional, Linux: run Teapot as its own system user so agents can't read the vault:"
echo "     sudo $BIN/teapot hardened install --user $USER    (README: Hardened mode)"
