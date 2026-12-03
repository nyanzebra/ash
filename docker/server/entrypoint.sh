#!/bin/bash
# The ASH server in one container: what `<daemon> install` and the systemd
# units do on a host, for a place that has no systemd.
#
#   - users, groups and directories, as the daemon.toml files declare them
#   - audit keys, handed to each daemon like LoadCredential= does
#   - on the first start: the CAs, the TLS certificate, the first admin
#   - cgroups made usable (the container's cgroup is the parent of `ash`)
#   - authd, ash-notify, ash-priv, ashd, each with the privileges its unit has
#
# Settings (environment):
#   ASH_SERVER_NAMES   names the TLS certificate is valid for, and the first one
#                      is what the invites say          [server,localhost]
#   ASH_AUTHD_PORT / ASH_ASHD_PORT                      [2223 / 2222]
#   ASH_PRIV           0: only authd (and ash-notify): enrolment and admin work,
#                      shells do not (no privileges needed)         [1]
#   ASH_NTFY_URL       enables the ntfy provider of ash-notify      []
#   ASH_LOG_LEVEL      error, warn, info, debug, trace              [info]
#   ASH_ADMIN_UID      owner of the admin credentials in /shared/admin, the uid
#                      of `admin` in the admin image                [1001]
set -euo pipefail

NAMES=${ASH_SERVER_NAMES:-server,localhost}
FIRST_NAME=${NAMES%%,*}
AUTHD_PORT=${ASH_AUTHD_PORT:-2223}
ASHD_PORT=${ASH_ASHD_PORT:-2222}
WITH_PRIV=${ASH_PRIV:-1}
LOG_LEVEL=${ASH_LOG_LEVEL:-info}
ADMIN_UID=${ASH_ADMIN_UID:-1001}
ADMIN_DIR=${ASH_ADMIN_DIR:-/shared/admin}

log() { printf 'ash-server: %s\n' "$*" >&2; }
die() { log "$*"; exit 1; }

[ "$(id -u)" = 0 ] || die "must start as root, the daemons drop privileges themselves"

# ---- users, groups, directories ----------------------------------------------

ensure_user() { # name [supplementary group]
	local name=$1 extra=${2:-}
	getent passwd "$name" >/dev/null && return 0
	groupadd --system "$name"
	useradd --system --no-create-home --shell /usr/sbin/nologin -g "$name" \
		${extra:+-G "$extra"} "$name"
}

ensure_user ash-auth
ensure_user ash ash-auth     # may reach authd's socket
ensure_user ash-notify ash-auth # owns a socket that authd's group may use

dir() { # path owner mode
	mkdir -p "$1"
	chown "$2" "$1"
	chmod "$3" "$1"
}

dir "/run/ash-auth" ash-auth:ash-auth 0750
dir "/var/lib/ash-auth" ash-auth:ash-auth 0700
dir "/etc/ash-auth" ash-auth:ash-auth 0755
dir "/var/log/ash-auth" ash-auth:ash-auth 0750
# traversable: the socket is 0660 in authd's group, see notify/daemon.toml
dir "/run/ash-notify" ash-notify:ash-notify 0755
dir "/etc/ash-notify" root:root 0755
dir "/var/log/ash-notify" ash-notify:ash-notify 0750
dir "/etc/ash" root:root 0755
dir "/etc/ash/roles" root:root 0755
dir "/var/lib/ash/home" root:root 0755
dir "/var/log/ash" ash:ash 0750
dir "/var/log/ash-priv" root:root 0750
dir "/etc/credstore" root:root 0700
dir "/run/credentials" root:root 0755

# ---- audit keys ----------------------------------------------------------------
# One key per daemon, kept on a volume (losing it means losing the ability to
# verify and resume the chain), delivered at each start as a credential: a
# copy in a directory only the daemon's user can read, like systemd does.

credentials() { # unit user  ->  prints the credentials directory
	local unit=$1 user=$2 key="/etc/credstore/$1.audit-key"
	local out="/run/credentials/$unit"
	if [ ! -e "$key" ]; then
		(umask 0377 && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$key")
		log "wrote the audit key $key, back it up"
	fi
	dir "$out" "$user:$user" 0700
	install -m 0400 -o "$user" -g "$user" "$key" "$out/audit-key"
	printf '%s\n' "$out"
}

CRED_AUTHD=$(credentials ash-authd ash-auth)
CRED_NOTIFY=$(credentials ash-notify ash-notify)
CRED_ASHD=$(credentials ashd ash)
CRED_PRIV=$(credentials ash-priv root)

# ---- first start: CAs, TLS certificate, first admin -----------------------------

DB="/var/lib/ash-auth/.fjall_data"
SERVER_NAME_ARGS=()
IFS=, read -ra SPLIT <<<"$NAMES"
for name in "${SPLIT[@]}"; do SERVER_NAME_ARGS+=(--server-name "$name"); done

if [ ! -d "$DB" ]; then
	log "first start: creating the CAs, the TLS certificate and the first admin"
	dir "$ADMIN_DIR" root:root 0700
	ash-authd --root / bootstrap "${SERVER_NAME_ARGS[@]}" --admin-dir "$ADMIN_DIR"
	ash-authd --root / issue-server-cert "${SERVER_NAME_ARGS[@]}" \
		--out-dir "/etc/ash" --owner ash
	chown -R ash-auth:ash-auth "/var/lib/ash-auth" "/etc/ash-auth"
	# the admin machine reads these, they are secrets: its user only
	chown -R "$ADMIN_UID:$ADMIN_UID" "$ADMIN_DIR"
	log "the admin credentials are in $ADMIN_DIR"
fi

# ---- config ------------------------------------------------------------------------

for role in /usr/share/ash/roles/*.toml; do
	[ -e "$role" ] || continue
	target="/etc/ash/roles/$(basename "$role")"
	# never over an edit
	[ -e "$target" ] || install -m 0644 -o root -g root "$role" "$target"
done

if [ ! -e "/etc/ash/config.toml" ]; then
	cat >"/etc/ash/config.toml" <<TOML
[session_server]
bind_address = "0.0.0.0"
port = $ASHD_PORT
max_connections = 100
tls_cert_path = "/etc/ash/server.crt"
tls_key_path = "/etc/ash/server.key"
ca_cert_path = "/etc/ash/root.crt"

[logging]
level = "$LOG_LEVEL"
TOML
fi

# ash-notify: which providers are enabled is decided by this file. If it is the
# one this script writes (it carries the marker) it follows ASH_NTFY_URL and is
# rewritten at each start. Once you edit it, enabling Slack, Discord or email
# (see /etc/ash-notify/config.toml and the README), it is yours and left alone:
# delete it to get the managed one back.
NOTIFY_CONFIG="/etc/ash-notify/config.toml"
NOTIFY_MARKER="# written by the server entrypoint from ASH_NTFY_URL"
if [ ! -e "$NOTIFY_CONFIG" ] || grep -qxF "$NOTIFY_MARKER" "$NOTIFY_CONFIG"; then
	{
		echo "$NOTIFY_MARKER"
		if [ -n "${ASH_NTFY_URL:-}" ]; then
			printf '[ntfy]\nserver = "%s"\n' "$ASH_NTFY_URL"
		fi
	} >"$NOTIFY_CONFIG"
	chmod 0644 "$NOTIFY_CONFIG"
fi

# The secrets of the providers (a bot token, the mail password) are files in
# /etc/ash-notify/credentials, root-only. Each is handed to ash-notify as a
# credential under its own name, the way systemd's LoadCredential= does.
dir "/etc/ash-notify/credentials" root:root 0700
for secret in /etc/ash-notify/credentials/*; do
	[ -f "$secret" ] || continue
	install -m 0400 -o ash-notify -g ash-notify "$secret" "$CRED_NOTIFY/$(basename "$secret")"
done

# What the read-only role's ACL points at: closed to everybody, the ACL of the
# role opens it.
if [ ! -e "/srv/data/hello.txt" ]; then
	mkdir -p "/srv/data"
	echo "hello from /srv/data, you are allowed to read this" >"/srv/data/hello.txt"
	chmod 0644 "/srv/data/hello.txt"
	chmod 0700 "/srv/data"
fi

# ---- cgroups -----------------------------------------------------------------------

prepare_cgroups() {
	local root=/sys/fs/cgroup
	[ -e "$root/cgroup.controllers" ] ||
		die "cgroup v2 is not mounted at $root (run with --privileged on a cgroup v2 host)"
	# cgroup v2 refuses to enable controllers for children while processes sit
	# in the cgroup itself: everything moves to a leaf first.
	if [ -n "$(cat "$root/cgroup.procs")" ]; then
		mkdir -p "$root/init"
		local pid
		for pid in $(cat "$root/cgroup.procs"); do
			echo "$pid" >"$root/init/cgroup.procs" 2>/dev/null || true
		done
	fi
	local controller
	for controller in $(cat "$root/cgroup.controllers"); do
		echo "+$controller" >"$root/cgroup.subtree_control" 2>/dev/null || true
	done
}

# ---- daemons -----------------------------------------------------------------------

PIDS=()
NAMES_STARTED=()

# run <name> <credentials dir> <user|root> [--keep-caps] -- command...
run() {
	local name=$1 cred=$2 user=$3
	shift 3
	[ "${1:-}" = -- ] && shift
	local drop=()
	if [ "$user" != root ]; then
		# the units: User=, no capabilities, NoNewPrivileges=
		drop=(setpriv --reuid "$user" --regid "$user" --init-groups
			--bounding-set=-all --inh-caps=-all --no-new-privs)
	fi
	log "starting $name"
	env CREDENTIALS_DIRECTORY="$cred" RUST_LOG="$LOG_LEVEL" \
		"${drop[@]}" "$@" &
	PIDS+=($!)
	NAMES_STARTED+=("$name")
}

stop_all() {
	trap - TERM INT
	local i
	for ((i = ${#PIDS[@]} - 1; i >= 0; i--)); do
		kill -TERM "${PIDS[$i]}" 2>/dev/null || true
	done
	for pid in "${PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
}

wait_for() { # description test...
	local what=$1 i
	shift
	for i in $(seq 1 120); do
		"$@" 2>/dev/null && return 0
		sleep 0.5
	done
	stop_all
	die "$what did not come up"
}

# `ss` reads the socket table: connecting would make the daemon log a failed
# TLS handshake each time.
listening() { [ -n "$(ss -Hltn "sport = :$1")" ]; }

trap 'log "shutting down"; stop_all; exit 0' TERM INT

run ash-notify "$CRED_NOTIFY" ash-notify -- ash-notify start
wait_for "ash-notify" test -S "/run/ash-notify/notify.sock"

run ash-authd "$CRED_AUTHD" ash-auth -- ash-authd --root / start \
	--listen "0.0.0.0:$AUTHD_PORT" \
	--public-authd "$FIRST_NAME:$AUTHD_PORT" \
	--public-ashd "$FIRST_NAME:$ASHD_PORT"
wait_for "authd" listening "$AUTHD_PORT"

if [ "$WITH_PRIV" = 1 ]; then
	prepare_cgroups
	run ash-priv "$CRED_PRIV" root -- ash-priv start
	wait_for "ash-priv" test -S "/run/ash-priv/priv.sock"
	run ashd "$CRED_ASHD" ash -- ashd start --config /etc/ash/config.toml
	wait_for "ashd" listening "$ASHD_PORT"
else
	log "ASH_PRIV=0: not starting ash-priv and ashd, there are no shells to connect to"
fi

if [ "$WITH_PRIV" = 1 ]; then
	log "ready: authd on $AUTHD_PORT, ashd on $ASHD_PORT"
else
	log "ready: authd on $AUTHD_PORT"
fi
touch /run/ash-server-ready

# One daemon going away takes the container with it, the restart policy
# decides what happens next.
wait -n "${PIDS[@]}" || true
for i in "${!PIDS[@]}"; do
	kill -0 "${PIDS[$i]}" 2>/dev/null || log "${NAMES_STARTED[$i]} exited"
done
stop_all
exit 1
