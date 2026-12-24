#!/bin/sh
# Teapot desktop app: opens the Teapot window. Unlocks with
# ~/.config/teapot/daemon.env when present, otherwise asks for the passphrase.
# install.sh copies this to ~/.local/bin/teapot-app with the repo path filled in.
D=@DESKTOP@
if [ -z "$TEAPOT_PASSPHRASE" ] && [ -r "$HOME/.config/teapot/daemon.env" ]; then
  TEAPOT_PASSPHRASE=$(sed -n 's/^TEAPOT_PASSPHRASE=//p' "$HOME/.config/teapot/daemon.env")
  export TEAPOT_PASSPHRASE
fi
export TEAPOT_BIN="$HOME/.local/bin/teapot"
exec "$D/node_modules/electron/dist/electron" "$D" "$@"
