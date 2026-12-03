#!/bin/bash
# The admin machine: imports the administrator's credentials into a profile,
# then runs what it was asked to (a shell, usually `ash admin ...`).
#
# The server writes them to /shared/admin on its first start. On a real
# deployment you copy admin.crt, admin.key and root.crt to the admin's machine
# by hand and delete them from the server: here a volume does the copying.
set -euo pipefail

AUTHD=${ASH_AUTHD:-server:2223}
CREDS=${ASH_ADMIN_DIR:-/shared/admin}
PROFILE_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/ash

say() { printf 'admin: %s\n' "$*" >&2; }

if [ -z "$(ls -A "$PROFILE_DIR" 2>/dev/null)" ]; then
	say "waiting for the admin credentials in $CREDS (the server makes them on its first start)"
	for _ in $(seq 1 120); do
		[ -e "$CREDS/admin.crt" ] && [ -e "$CREDS/root.crt" ] && [ -e "$CREDS/admin.key" ] && break
		sleep 1
	done
	[ -e "$CREDS/admin.key" ] || {
		say "no credentials appeared in $CREDS: is the server up, and is the volume shared?"
		exit 1
	}
	# The profile pins the root CA from root.crt: whatever sits in the volume is
	# trusted from now on, which is why it is a volume only this pair shares.
	ash admin import --authd "$AUTHD" --dir "$CREDS"
fi

exec "$@"
