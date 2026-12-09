# End-to-end tests

Runs the real binaries against each other: `authd`, `ash-priv`, `ashd` and the
`ash` client, with real TLS, a real pty, real users, cgroups, eBPF and ACLs.
Standard-library Python only (3.11+).

> **Status:** `full` passes on Docker Desktop (aarch64, kernel 6.18): 62 tests, 48 run and 14 skipped.
> The skips are what that kernel cannot show: **Landlock** (the VM kernel has none, so `ash-priv` runs
> with `--allow-missing-landlock` and the roles opt out), **disk quotas** (no ext4 with `usrquota`), and
> the delivery tests (`ash-notify` runs only in `cli` mode, where they pass). `cli` passes (22 tests).
> Not covered: the systemd units and `install`/`uninstall`, other kernels, GitHub's runners.

## Run

```sh
e2e/run.sh            # full: builds the image, runs it --privileged   (needs Docker)
e2e/run.sh full -k acl   # only tests whose id contains "acl"
e2e/run.sh cli        # no Docker, no root: authd + client only
```

`full` needs a Linux kernel with cgroup v2, `CONFIG_CGROUP_BPF` and a
file system with POSIX ACLs (the script mounts an anonymous volume on `/srv`; a tmpfs has no ACLs on Docker Desktop). On Docker
Desktop that is the Linux VM's kernel. The first image build compiles the whole
workspace plus `bpf-linker`; later builds use cache mounts.

Environment: `E2E_SKIP_NETWORK=1` skips the eBPF tests, `RUST_LOG=debug` for the
daemons, `E2E_KEEP=1` keeps `cli` mode's temporary directory, `E2E_STRACE=1` runs
`ash-priv` under `strace` and prints its failed cgroup syscalls in the
diagnostics (the clean-exit test then fails: the SIGTERM goes to strace). To poke around:

```sh
docker run --rm -it --privileged -v /srv ash-e2e --mode full --shell
docker exec -it <container> sh      # in another terminal; the stack is up
```

## Sandbox tests

`test_hardening.py` shows, from inside real sessions, what the sandbox does:
seccomp, Landlock, the private `/tmp` and `/proc`, opt-outs and their audit
trail, and quotas. The container runs on the **host's kernel**, so what can be
shown depends on it, and a test that needs a layer the host lacks is skipped
with the reason (`ash-priv` itself refuses to start without Landlock ABI 3,
seccomp and namespaces: `ash-priv` has to be able to start for any of this to
run). A container runtime's default seccomp profile may also block `unshare`,
`mount` and `landlock_*`: `--privileged` (what `run.sh` uses) lifts it.

Quotas (`QuotaTests`) need `/var/lib/ash/home` on an ext4 with `usrquota`.
Without it the first test is skipped and the second (a quota the file system
cannot give is refused) runs. To get one:

```sh
truncate -s 256M /tmp/homes.img && mkfs.ext4 -q -O quota -E quotatype=usrquota /tmp/homes.img
mkdir -p /var/lib/ash/home && mount -o loop,usrquota /tmp/homes.img /var/lib/ash/home
quotaon /var/lib/ash/home
```

## What it does

`harness.py` sets the machine up the way an install would, but without
systemd: users `ash-auth` and `ash`, directories, the cgroup tree (it moves the
container's processes to a leaf so controllers can be enabled), `authd bootstrap`
and `issue-server-cert`, the roles from `roles/`, then starts `authd`
(as `ash-auth`), `ash-priv` (root) and `ashd` (as `ash`) with the default paths
and sockets. The client side is user `tester`, one `XDG_CONFIG_HOME` per
"machine". `ash connect` is driven on a pty (`harness.Shell`).

| File                          | Covers                                                                                                                                                                                                                                                                                                                                                                  | Mode        |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| `test_cli.py`                 | bootstrap output, admin listing, enrol, single-use and garbage invites, re-enrol supersedes, `--additional-device`, `session-revoke`, role changes, tampered audit log is detected                                                                                                                                                                                       | cli, full   |
| `test_web.py`                 | `ash admin web` against a real authd: the page and its headers, the secret, `Host`/`Origin` checks, every account, role, invite, administrator and session call, an invite that is shown once, works once and is in no log, the language server through the page and over stdio, `role-check`/`role-show` (judged by `ash-priv` only in the full stack) | cli, full   |
| `test_session.py` `SessionTests` | managed user (uid range, name, group, home 0700), `NoNewPrivs` / no capabilities / `sudo` and `su` fail, cgroup membership and `pids.max` really enforced, exit status and cgroup cleanup, resize, home persistence and isolation, ACL on `/srv/data`, socket permissions, admin and anonymous certs refused by `ashd`, missing or group-writable role file refused | full        |
| `NetworkTests`                | blacklist egress (port, range), blacklist ingress (by the peer's port), whitelist, deny wins over allow                                                                                                                                                                                                                                                                | full        |
| `RevocationTests`             | live session ends after `session-revoke`, superseded certificate cannot connect, additional devices both work, removed role of an account                                                                                                                                                                                                                              | full        |
| `RemovalTests`                | `account-remove` and `role-remove`: shell ends, user locked, `.removed` marker, processes gone, `privilege.deprovision` in authd's audit log                                                                                                                                                                                                                            | full        |
| `AuditTests`                  | daemons exit 0 on SIGTERM, the three audit chains verify, expected events are present                                                                                                                                                                                                                                                                                   | full        |

`roles/*.toml` are the role files the suite installs. `probe.py` runs inside
sessions to test the network rules.

## Not covered

- `authd install` / `ashd install` / `ash-priv install` and the systemd units
  (and so the unit hardening and capability sets). A variant of the image with
  systemd would be needed; see `docs/FIRST_RUN.md` section 4 for what to look at.
- authd outage handling (`outage_grace_secs`), certificate expiry, server
  certificate renewal, audit log rotation under load.
- Anything with more than one host or a real network (only loopback is used).
- The XDP global rules.

## When a test fails

The runner prints, after the results: the last lines of each daemon log, managed
users and groups, socket and role file permissions, the cgroup tree and controller
files, `getfacl`, mounts, and `bpftool prog show` / `cgroup tree`. The full logs
are in `/var/log/e2e/` inside the container (`/tmp/ash-e2e-*/logs` in cli mode).
`docs/FIRST_RUN.md` section 4 lists the places most likely to be wrong.
