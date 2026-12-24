package hardened

import "strings"

// Unit renders the systemd unit. The daemon runs as `teapot`, starts locked (no
// passphrase source at all), and may write only its data dir. The home directories
// are hidden from it, so in hardened mode SSH keys must be pasted into the vault
// rather than referenced by path, and ssh_copy can't reach the human's files.
func Unit() string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Teapot credential broker (hardened mode)",
		"After=network-online.target",
		"Wants=network-online.target",
		"",
		"[Service]",
		"Type=simple",
		"User=" + User,
		"Group=" + User,
		"ExecStart=" + BinPath + " daemon",
		"Environment=TEAPOT_DIR=" + DataDir,
		"Restart=on-failure",
		"UMask=0077",
		// 0755: the human must reach the sockets; who may connect is decided by
		// SO_PEERCRED, not by file modes (see Listen).
		"RuntimeDirectory=teapot",
		"RuntimeDirectoryMode=0755",
		"ReadWritePaths=" + DataDir,
		// Only to bind the privileged console port.
		"AmbientCapabilities=CAP_NET_BIND_SERVICE",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"PrivateDevices=yes",
		"ProtectKernelTunables=yes",
		"ProtectKernelModules=yes",
		"ProtectKernelLogs=yes",
		"ProtectControlGroups=yes",
		"ProtectClock=yes",
		"ProtectHostname=yes",
		"RestrictSUIDSGID=yes",
		"RestrictRealtime=yes",
		"RestrictNamespaces=yes",
		"LockPersonality=yes",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	}, "\n")
}
