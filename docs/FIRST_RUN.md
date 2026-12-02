# First run on a real host

`ash-priv` (users, cgroups, eBPF, ACLs, `setuid`) and the whole path
`ashd` → `ash-priv` pass the Docker suite in `e2e/` (a privileged container).
This is the list for running them on a real host, which the container does not
replace (no systemd units, no `install`). Use a **throw-away VM** (not a shared machine and not a container):
`ash-priv` creates users and changes ACLs. Cgroup v2 and a kernel with
`CONFIG_CGROUP_BPF` are needed.

The table in section 3 is automated by the Docker suite in `e2e/` (`e2e/run.sh`,
see `e2e/README.md`); use this file when that fails and you need to look by hand,
or to try it on a real VM, which the container does not replace (no systemd units,
no `install`).

Everything below is expected to work, but only the container run has been seen working. When a
step fails, the failing command and the `ash-priv` log are what is needed.

## 0. Build and unit-level checks as root

```sh
sudo apt-get install -y libacl1-dev
cargo build --release
sudo -E env "PATH=$PATH" cargo test -p access-control   # needs a file system with ACLs
sudo -E env "PATH=$PATH" cargo test -p ebpf --lib        # loads the programs into the kernel
```

Look for: the eBPF programs passing the verifier (`ebpf` tests print the kernel's
verifier log on failure), and `test_whitelist_rules_are_stored_and_cleared`.

## 1. Install

```sh
sudo ./target/release/authd install --server-name <host>   # installs /usr/local/bin/ash-authd
sudo ./target/release/ash-priv install
sudo ./target/release/ashd install
sudo ash-authd issue-server-cert --server-name <host>
sudo install -m 0644 docs/role.example.toml /etc/ash/roles/read-only.toml   # root owned
```

Check: `ls -l /etc/ash /etc/ash/roles` (role file owned by root, not writable by
others), `getent passwd ash ash-auth`.

## 2. Start in this order, watch the logs

```sh
sudo systemctl start ash-authd ash-priv ashd
journalctl -u ash-priv -u ashd -u ash-authd -f
```

Look for: `ash-priv` creating `/sys/fs/cgroup/ash` and enabling controllers
(`cgroup_bootstrap` only logs warnings), both sockets (`/run/ash-priv/priv.sock`
for `ashd`, `/run/ash-priv/authd.sock` for `authd`) with the right group, and
the three audit logs verifying. `install` created one key per daemon in
`/etc/credstore/<daemon>.audit-key` (root only, handed to the unit with
`LoadCredential=`). The daemons are multi-threaded, so entries can reach a file
out of chain order: verify with `--unordered`.

```sh
ash-log-verify --key-file /etc/credstore/ash-priv.audit-key --unordered < /var/log/ash-priv/audit.jsonl
```

A hash chain cannot show that the *end* of a log was cut off. Note the last
`chain_index` that `ash-log-verify` prints (or ship the logs off the host) and
pass `--expect-count` later.

## 3. Enrol and connect (the flow from the README)

Then, in order, and what each one exercises in `ash-priv`:

| Do                                         | Exercises                                              | Check afterwards |
| ------------------------------------------ | ------------------------------------------------------ | ---------------- |
| `ash connect --role read-only`             | `groupadd`, `useradd` (uid in 500000..599999), home 0700, ACLs, cgroup build and limits, eBPF attach, `setuid`, PTY hand-over | `getent passwd`, `ls -ld /var/lib/ash/home/*`, `getfacl` on the ACL paths, `/sys/fs/cgroup/ash/ash-*/cgroup.procs`, `id` and `cat /proc/self/cgroup` in the shell |
| type `exit 3`                              | exit status, cgroup removal, filter detach             | `echo $?` is 3, cgroup directory gone, `bpftool prog show` and `bpftool map` have no leftovers |
| resize the terminal, run `stty size`       | `TIOCSWINSZ`                                           | the size follows |
| in the shell: `sudo -n true`, `su`, `id`   | no way back to root                                    | fails, uid is the managed one, `NoNewPrivs: 1` in `/proc/self/status` |
| in the shell: reach a denied address       | cgroup-skb filters (deny list)                         | dropped, in both directions |
| a role with `mode = "whitelist"`           | `NET_MODE`, allow maps                                 | only listed addresses work; DNS and loopback are *not* implied |
| `ash admin session-revoke ...` while connected | revocation reaching the live session               | the session ends within ~30 s with "certificate revoked" |
| `ash admin account-remove` / `role-remove` | `authd` to `ash-priv` removal                          | users locked (`passwd -S`), processes gone, `/var/lib/ash/home/.removed/<user>` written, `privilege.deprovision` in authd's audit log |

## 4. Things to look at because they are likely to be wrong

- **Cgroup join before exec** (writing `0` to `cgroup.procs` in the child): if the
  session starts outside its cgroup, the limits and filters do nothing.
- **Controllers in the parent** (`cgroup.subtree_control` of `/sys/fs/cgroup` and
  `/sys/fs/cgroup/ash`): limit files do not exist without them.
- **eBPF**: verifier acceptance of the rewritten programs (tracker X-14), and that
  `bpf_skb_cgroup_id` matches the inode used as the map key.
- **ACL file system**: `set_perms` on a path whose file system has no ACL support
  fails the session, by design.
- **systemd hardening** in the three unit files may be stricter than what
  `ash-priv` needs (it must write cgroups, `/etc/passwd`, `/etc/group`, homes).
  `ProtectSystem=strict` without `ReadWritePaths` for those is the first suspect.
- **Capability sets** of `ash-priv`: the unit lists a bounding set that has not
  been checked against what `useradd`, `setuid` and BPF really need.

## 5. After it works

Update `docs/TRACKER.md` (P-12, X-14, P-04, P-06) and the status table in
`docs/design.md` section 10, and turn what was learned into tests where it can be
done without root.
