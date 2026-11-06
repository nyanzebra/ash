# A(uthorized) SH(ell) or ASH
An ssh replacement built on mTLS, with role-based access control over system resources. Today it gives you an interactive shell with window resizing and the shell's exit status; remote commands and port forwarding are not there yet (see `docs/TRACKER.md`, D-04 and D-05).

## The ASH API

##

```toml
[cgroups]

[network]

[system_calls]  
```


## Getting started

ASH is four programs:

| Program     | Runs as          | Does                                                                      |
| ----------- | ---------------- | ------------------------------------------------------------------------- |
| `authd`     | `ash-auth`       | Accounts, roles, one-time tokens and the certificate authority.           |
| `ashd`      | `ash`            | Terminates mTLS and relays the terminal. No privileges.                   |
| `ash-priv`  | `root`           | Creates users, cgroups and filters, and starts the shells.                |
| `ash`       | the user         | `ash enrol`, `ash connect`, and `ash admin ...`.                          |

```sh
# On the server (as root): installs the units, creates the CAs and the first admin.
authd install --server-name auth.example.com
ash-priv install
ashd install
# ashd's TLS certificate, signed by the same root the clients trust.
ash-authd issue-server-cert --server-name shell.example.com
# Copy /etc/ash-auth/admin/{admin.crt,admin.key,root.crt} to the admin machine.

# On the admin machine:
ash admin import --authd auth.example.com:2223 --dir ./admin
ash admin role-add --role read-only
ash admin account-add --email bob@example.com --role read-only
ash admin token --account <id> --role read-only --ashd shell.example.com:2222 > invite.txt

# On bob's machine (the invite is a secret and single use, 10 minutes):
ash enrol --invite-file invite.txt
ash connect --role read-only
```

Role definitions go in `/etc/ash/roles/<role>.toml`, see `docs/role.example.toml`.
Certificates are renewed with `ash-authd renew-server-cert` (authd) and `ash-authd issue-server-cert --force` (ashd), then restart the service.
The parts that need root have not been run yet, `docs/FIRST_RUN.md` is the checklist for doing that.
The design is in `docs/design.md` and the work log in `docs/TRACKER.md`.

Building `ashd`/`ash-priv` needs `libacl` development files (`libacl1-dev`).
