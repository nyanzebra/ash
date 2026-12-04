# ASH in Docker

Three containers to try ASH: `server` (authd, ash-notify, ash-priv, ashd), `admin` (runs admin commands) and `client`.

**Caveat:** these images have not been built yet (written without a Docker daemon available); expect small fixes.

## Requirements

- Linux host with cgroup v2. The server runs `privileged` with a private cgroup namespace.
- Set `ASH_PRIV=0` on `server` to run only authd and ash-notify (no sessions, no cgroups/eBPF).

## Run

```sh
docker compose -f docker/compose.yaml up -d --build
docker compose -f docker/compose.yaml exec admin bash
```

In the admin container:

```sh
# read-only is installed with the server; to define another role from here:
ash admin role-add --role ops --file ops.toml   # start from templates/roles/, see docs/role.example.toml
ash admin account-add --role read-only
ash admin token ...                         # prints an invite
```

In the client container:

```sh
docker compose -f docker/compose.yaml exec client bash
ash enrol --invite-file -        # paste the invite, then Ctrl-D
ash connect --role read-only
```

## Delivering invites through ntfy

```sh
docker compose -f docker/compose.yaml --profile ntfy up -d
# admin: add an account with --provider ntfy=<topic>, then
ash admin token --deliver ntfy ...
# read it back
curl -s "server:8081/<topic>/raw?poll=1"
```

ash-notify reaches ntfy over loopback (shared network namespace). Real HTTPS targets must use publicly trusted certificates.

## Other providers (Slack, Discord, email)

`ash-notify` reads `/etc/ash-notify/config.toml` (the `ash-notify-etc` volume). The entrypoint writes it from `ASH_NTFY_URL` until you edit it; after that it is yours and is left alone (delete it to get the managed one back). Put each secret in `/etc/ash-notify/credentials/<name>` (root-only, the same volume) and name it in the config:

```sh
docker compose -f docker/compose.yaml exec server sh -c '
  printf %s "xoxb-..." > /etc/ash-notify/credentials/slack-token
  cat >> /etc/ash-notify/config.toml <<EOF
[slack]
token_credential = "slack-token"
EOF'
docker compose -f docker/compose.yaml restart server
```

Then `ash admin account-add --role read-only --provider slack=<member id>` and `ash admin token ... --deliver slack`. For a new administrator, `ash admin invite --handle carol --deliver email=carol@example.org`. Slack and Discord need a real bot; for email you need an SMTP server the container can reach (STARTTLS is required, `tls = "none"` only works for a server on the same host).

## Notes

- State lives in named volumes. `docker compose down -v` wipes it.
- The admin credentials are shared with the `admin` container through a volume. That is a demo shortcut, not how you'd deploy.
- Server environment variables are documented at the top of `docker/server/entrypoint.sh`.
