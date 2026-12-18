# A(uthorized) SH(ell) or ASH

An ssh replacement built on mTLS, with role-based access control over system resources. Today it gives you an interactive shell with window resizing and the shell's exit status; remote commands and port forwarding are not there yet (see `docs/TRACKER.md`, D-04 and D-05).

## The ASH API

##

```toml
[cgroups]

[network]

[system_calls]
```

## Install

With Nix (flakes):

```sh
nix run github:nyanzebra/ash -- --help          # the client / admin tool, no install
nix profile install github:nyanzebra/ash        # `ash` on your PATH (client and admin)
nix build github:nyanzebra/ash#ash-server       # authd, ashd, ash-priv, ash-notify (Linux)
```

On NixOS, add the flake's module. It declares the units (the `install` subcommands write to `/etc/systemd`, which NixOS owns), makes the users, creates the audit keys, and on first start the CAs, the TLS certificate and the first admin:

```nix
# flake.nix: inputs.ash.url = "github:nyanzebra/ash"; modules = [ ash.nixosModules.default ];
{
  # client and admin machine
  programs.ash.enable = true;

  # server
  services.ash.server = {
    enable = true;
    serverNames = [ "shell.example.com" ];
    openFirewall = true;
    roles.read-only = ./read-only.toml;   # see docs/role.example.toml
    # notify.enable = true; notify.settings.ntfy.server = "https://ntfy.example.org";
  };
}
```

The admin credentials land in `/etc/ash-auth/admin` on the first start; copy them to the admin machine (`ash admin import`). `ash.overlays.default` adds `pkgs.ash` and `pkgs.ash-server` if you only want the packages. The module is not tested on a NixOS machine yet.

Without Nix, build with `cargo build --release` and use the `install` subcommands below.

## Getting started

ASH is four programs:

| Program      | Runs as      | Does                                                              |
| ------------ | ------------ | ----------------------------------------------------------------- |
| `authd`      | `ash-auth`   | Accounts, roles, one-time tokens and the certificate authority.   |
| `ashd`       | `ash`        | Terminates mTLS and relays the terminal. No privileges.           |
| `ash-priv`   | `root`       | Creates users, cgroups and filters, and starts the shells.        |
| `ash-notify` | `ash-notify` | Delivers invites through ntfy (more providers to come). Optional. |
| `ash`        | the user     | `ash enrol`, `ash connect`, and `ash admin ...`.                  |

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
ash admin role-show --role read-only             # the definition the server has
ash admin role-check --role read-only --file read-only.toml   # what the server would say, changing nothing

# On bob's machine (the invite is a secret and single use, 10 minutes):
ash enrol --invite-file invite.txt
ash connect --role read-only
```

**From a browser, or an editor.** `ash admin web` opens a page for every task above, on `127.0.0.1` of the machine you run it on, with your admin certificate (nothing new reaches the server, and no server holds an admin key for it). It prints an address with a secret after the `#`; the page needs it for every call, and `Host` and `Origin` must be the page's own, so another page in your browser cannot use it. Role definitions open in an editor (Monaco, served from the binary: nothing is loaded from the internet) that shows what the server would say about the file as you type, with completion and hover for every key. An invite you ask for is shown once, in the page, and is not kept or logged. The same checks are available to any editor: `ash admin lsp` is a language server on stdin and stdout (name the file `<role>.toml`), and the judgement is always `ash-priv`'s own, the code that reads the file when a session opens. Point an editor that can run a language server command at `ash admin lsp` for the TOML files of your roles (not tried with a particular editor yet, only with the protocol and the page).

**Delivering invites.** `ash-notify install` creates a unit that sends invites for `authd`, which never goes online itself. Enable the providers you want in `/etc/ash-notify/config.toml` (a provider with no table is refused, so an admin sets up only what is needed):

```toml
[ntfy]                                  # ntfy.sh or your own server
server = "https://ntfy.example.org"     # https; http only for the local host
token_credential = "ntfy-token"         # if the server needs a login

[slack]                                 # a bot token (xoxb-...), scopes im:write and chat:write
token_credential = "slack-token"

[discord]                               # a bot that shares a server with the person
token_credential = "discord-token"

[email]                                 # starttls (587, the default) or implicit (465)
host = "smtp.example.org"
from = "ash@example.org"
username = "ash"
password_credential = "smtp-password"
```

Secrets are names of systemd credentials (`LoadCredential=` in a drop-in, `systemctl cat ash-notify` shows how), never values in the config. Give an account a provider (`ash admin account-add --role r --provider ntfy=<topic>`, `slack=<member id>`, `discord=<user id>`, `email=<address>`, or `account-providers-add`), start `authd` with `--public-authd auth.example.com:2223` (and `--public-ashd`), and use `ash admin token ... --deliver ntfy`. A new administrator has no account to take a provider from, so you say where the invite goes: `ash admin invite --handle carol --deliver email=carol@example.org`. In both cases the invite goes to that one person, you only see that it was sent, and if it could not be sent the token is revoked.

The invite is a bearer secret, so every provider delivers to one reader: a mailbox, a DM, or a topic only they know (use a long random one, or a server with access control). Nothing is ever sent to a shared channel. The message repeats the root CA fingerprint so the person can compare it with what you told them another way. Connections are protected or not made: `https` only (plain `http` for the local host), mail needs STARTTLS or implicit TLS (`tls = "none"` is refused for any other host), certificates are checked against the bundled public roots (a private CA is not supported yet), redirects are not followed, and nothing is retried (a second try could put the token in front of its reader twice). A message that does not fit a service's limit is not truncated, it is not sent. The email provider is a Cargo feature (`email`, on by default): build with `--no-default-features` to leave out the SMTP stack.

Role definitions go in `/etc/ash/roles/<role>.toml` (or are sent with `ash admin role-add --file`), see `docs/role.example.toml` for every key and `templates/` for ready-made starting points: read-only, developer, on-call, auditor, contractor, ci-runner, db-admin and locked-down.
Certificates are renewed with `ash-authd renew-server-cert` (authd) and `ash-authd issue-server-cert --force` (ashd), then restart the service.
The parts that need root have not been run yet, `docs/FIRST_RUN.md` is the checklist for doing that.
The design is in `docs/design.md` and the work log in `docs/TRACKER.md`.

Building `ashd`/`ash-priv` needs `libacl` development files (`libacl1-dev`).
