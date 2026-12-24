#!/bin/sh
# Teapot desktop app: opens the Teapot window. The app reads the optional
# passphrase file itself (so the passphrase never sits in any process's
# environment); without it, the window asks.
# install.sh copies this to ~/.local/bin/teapot-app with the app path filled in.
D=@DESKTOP@
export TEAPOT_BIN="$HOME/.local/bin/teapot"
exec "$D/node_modules/electron/dist/electron" "$D" "$@"
