#!/bin/sh
# Installs ASH from a checkout, without Nix (on NixOS use the flake's module).
#
#   ./install.sh client                         # `ash`, for people who connect
#   ./install.sh admin                          # `ash`, for administrators (same binary)
#   sudo ./install.sh server --server-name shell.example.com [--server-name ...] \
#        [--admin-handle admin] [--notify]
#   sudo ./install.sh uninstall-server
#
# Environment: PREFIX (client/admin binary, default /usr/local), NO_BUILD=1 to
# use an existing target/release.
set -eu

die() { echo "install.sh: $*" >&2; exit 1; }

cd "$(dirname "$0")"

usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

[ $# -ge 1 ] || usage 1
mode=$1; shift

build() {
    [ "${NO_BUILD:-}" = 1 ] && return 0
    command -v cargo >/dev/null 2>&1 || die "cargo not found (https://rustup.rs), or build elsewhere and set NO_BUILD=1"
    cargo build --release --locked "$@"
}

case "$mode" in
client | admin)
    build -p ash
    prefix=${PREFIX:-/usr/local}
    install -d "$prefix/bin"
    install -m 0755 target/release/ash "$prefix/bin/ash"
    echo "Installed $prefix/bin/ash"
    if [ "$mode" = admin ]; then
        echo "Next: ash admin import --authd <host>:2223 --dir <dir with admin.crt, admin.key, root.crt>"
    else
        echo "Next: ash enrol --invite-file invite.txt, then ash connect --role <role>"
    fi
    ;;
server)
    [ "$(id -u)" -eq 0 ] || die "the server installs system units: run as root"
    [ "$(uname -s)" = Linux ] || die "the server runs on Linux only"
    command -v systemctl >/dev/null 2>&1 || die "systemd is required"
    names=""
    handle=admin
    notify=0
    while [ $# -gt 0 ]; do
        case "$1" in
        --server-name) [ $# -ge 2 ] || usage 1; names="$names --server-name $2"; shift 2 ;;
        --admin-handle) [ $# -ge 2 ] || usage 1; handle=$2; shift 2 ;;
        --notify) notify=1; shift ;;
        -h | --help) usage 0 ;;
        *) die "unknown option: $1" ;;
        esac
    done
    [ -n "$names" ] || die "at least one --server-name <dns name or ip> is required"

    packages="-p authd -p ashd -p ash-priv"
    [ "$notify" -eq 1 ] && packages="$packages -p ash-notify"
    # shellcheck disable=SC2086
    build $packages

    bins="authd ashd ash-priv"
    [ "$notify" -eq 1 ] && bins="$bins ash-notify"
    for bin in $bins; do
        [ -x "target/release/$bin" ] || die "target/release/$bin is missing: build first (cargo build --release --locked), or drop NO_BUILD=1"
    done

    # Each `install` copies target/release/<bin> (we are in the repo root),
    # writes the unit, the users and the audit key.
    # shellcheck disable=SC2086
    target/release/authd install $names --admin-handle "$handle"
    target/release/ash-priv install
    target/release/ashd install
    [ "$notify" -eq 1 ] && target/release/ash-notify install
    # ashd's TLS certificate, signed by the root the clients trust.
    # shellcheck disable=SC2086
    /usr/local/bin/ash-authd issue-server-cert $names

    systemctl daemon-reload
    units="ash-authd ash-priv ashd"
    [ "$notify" -eq 1 ] && units="$units ash-notify"
    # shellcheck disable=SC2086
    systemctl enable --now $units
    echo
    echo "Server running. Copy /etc/ash-auth/admin/{admin.crt,admin.key,root.crt} to the admin machine,"
    echo "then delete them here. Add roles in /etc/ash/roles/<role>.toml (see docs/role.example.toml)."
    ;;
uninstall-server)
    [ "$(id -u)" -eq 0 ] || die "run as root"
    systemctl disable --now ashd ash-notify ash-priv ash-authd 2>/dev/null || true
    for bin in ashd ash-priv ash-notify authd; do
        [ -x "target/release/$bin" ] && "target/release/$bin" uninstall || true
    done
    echo "Units removed. State in /var/lib/ash-auth and /etc/credstore (audit keys) is left on purpose."
    ;;
-h | --help | help) usage 0 ;;
*) usage 1 ;;
esac
