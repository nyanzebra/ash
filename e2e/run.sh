#!/bin/sh
# Runs the end-to-end suite.
#
#   e2e/run.sh              build the image and run everything in Docker (default)
#   e2e/run.sh full -k net  the same, only tests whose id contains "net"
#   e2e/run.sh cli          no Docker, no root: authd + client only, binaries
#                           from target/debug (cargo build -p authd -p ash-notify -p ash, and
#                           cargo build -p ash-log --bin ash-log-verify)
#
# Environment: E2E_SKIP_NETWORK=1 skips the eBPF network tests, RUST_LOG sets
# the daemons' log level, E2E_KEEP=1 keeps the cli mode's temporary directory.
set -eu
cd "$(dirname "$0")/.."

mode=full
case "${1:-}" in
cli | full)
	mode=$1
	shift
	;;
esac

if [ "$mode" = cli ]; then
	: "${ASH_BIN_DIR:=$PWD/target/debug}"
	export ASH_BIN_DIR
	exec python3 e2e/run_tests.py --mode cli "$@"
fi

docker build -f e2e/Dockerfile -t ash-e2e .

# --privileged: ash-priv creates users, cgroups, eBPF programs and ACLs.
# -v /srv: a volume, so /srv is on a disk file system with POSIX ACL support
# for the ACL tests (Docker Desktop's tmpfs has none: EOPNOTSUPP).
exec docker run --rm --init --privileged -v /srv \
	-e E2E_SKIP_NETWORK -e E2E_STRACE -e RUST_LOG \
	ash-e2e --mode full "$@"
