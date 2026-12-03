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
| `ash-notify` | `ash-notify`    | Delivers invites through ntfy (more providers to come). Optional.         |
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
ash admin role-add --role read-only --file read-only.toml   # see docs/role.example.toml
ash admin account-add --role read-only
ash admin accounts   # id, roles and provider kinds of every account
ash admin roles      # the roles that exist
ash admin tokens     # invites that were not used yet (by id, never the secret)
ash admin token-revoke --id <id>   # cancel one, e.g. it went to the wrong place
ash admin sessions [--account <id>] [--role <role>]   # issued certificates
ash admin token --account <id> --role read-only --ashd shell.example.com:2222 > invite.txt
# ...or have it delivered, so the token never passes through you (see below):
ash admin token --account <id> --role read-only --deliver ntfy

# On bob's machine (the invite is a secret and single use, 10 minutes):
ash enrol --invite-file invite.txt
ash connect --role read-only
```

**Delivering invites.** `ash-notify install` creates a unit that sends invites for `authd`, which never goes online itself. Enable a provider in `/etc/ash-notify/config.toml` (a provider with no table is refused):

```toml
[ntfy]
server = "https://ntfy.example.org"   # https; http only for the local host
token_credential = "ntfy-token"       # a systemd credential, if the server needs a login
```

Give an account a provider (`ash admin account-add --role r --provider ntfy=<topic>`, or `account-providers-add`), start `authd` with `--public-authd auth.example.com:2223` (and `--public-ashd`), and use `ash admin token ... --deliver ntfy`. The invite goes to that one topic, you only see that it was sent, and if it could not be sent the token is revoked. The invite is a bearer secret: use a long random topic, or a server with access control, and tell the person the root CA fingerprint another way, the message repeats it so they can compare. Only the CAs in the bundled public roots are trusted for `https` (a private CA is not supported yet).

Role definitions go in `/etc/ash/roles/<role>.toml`, see `docs/role.example.toml`.
Certificates are renewed with `ash-authd renew-server-cert` (authd) and `ash-authd issue-server-cert --force` (ashd), then restart the service.
The parts that need root have not been run yet, `docs/FIRST_RUN.md` is the checklist for doing that.
The design is in `docs/design.md` and the work log in `docs/TRACKER.md`.

Building `ashd`/`ash-priv` needs `libacl` development files (`libacl1-dev`).
