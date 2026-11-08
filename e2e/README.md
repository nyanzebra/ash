# End-to-end tests

Runs the real binaries against each other: `authd`, `ash-priv`, `ashd` and the
`ash` client, with real TLS, a real pty, real users, cgroups, eBPF and ACLs.
Standard-library Python only (3.11+).

> **Status: written without being able to run Docker or root.** Only the
> `cli` mode and the pty helper have been run (they pass). The `full` mode has
> never run: expect failures on the first go, they are the point. Run it, then
> paste the output (it ends with diagnostics) to get them fixed.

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
