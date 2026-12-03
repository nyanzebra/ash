#!/bin/bash
# Healthy once the entrypoint has started every daemon and each one listens.
set -e
[ -e /run/ash-server-ready ]
# `ss` reads the socket table: connecting would make the daemon log a failed
# TLS handshake each time.
listening() { [ -n "$(ss -Hltn "sport = :$1")" ]; }
listening "${ASH_AUTHD_PORT:-2223}"
[ -S /run/ash-notify/notify.sock ]
if [ "${ASH_PRIV:-1}" = 1 ]; then
	listening "${ASH_ASHD_PORT:-2222}"
	[ -S /run/ash-priv/priv.sock ]
fi
