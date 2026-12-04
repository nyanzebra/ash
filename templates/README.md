# Templates

Starting points, not policy. Copy one, edit the parts it tells you to, and
install it.

## Roles (`roles/`)

| Template | For | Files | Network |
| --- | --- | --- | --- |
| `read-only` | looking around, changing nothing | read `/srv/data` | open, except the cloud metadata service |
| `developer` | build and run things on a shared host | read/write `/srv/projects` | open, except the metadata service |
| `on-call` | diagnosing a running system | read `/var/log` and `/etc`, write `/srv/scratch` | open, except the metadata service |
| `auditor` | reading evidence | read `/var/log` | **none** |
| `contractor` | one outside party, one project | read/write one directory | allow-list: DNS, git, registry |
| `ci-runner` | unattended builds | read/write `/srv/build`, 4 cores, 8 GiB | allow-list: DNS, source, registry |
| `db-admin` | hand-run queries and migrations | none | allow-list: DNS and one database |
| `locked-down` | the tightest shell that is still a shell | none | **none** |

Every template has a limit on processes and on memory, and says at the top who
it is for and what to edit.

### Using one

```sh
cp templates/roles/developer.toml my-developer.toml
$EDITOR my-developer.toml                       # the paths, and any address
ash admin role-add --role developer --file my-developer.toml
```

`ash-priv` checks the file exactly as it does when a session opens and refuses
it if it does not hold. The `role = "..."` line must equal the name you pass,
and the group in an ACL rule is `ashr-<role>`: rename one, rename the other.
Sending the same role again replaces its definition for the next session.

### Things to know

- **The paths must exist** when a session opens, or that session fails.
- **Addresses are exact IPs.** There is no CIDR yet. The allow-list templates
  use `192.0.2.x` (the documentation range, RFC 5737) on purpose: a template
  installed without editing cannot reach a real host. Replace them.
- **An allow-list implies nothing.** DNS, and loopback if the role needs it,
  have to be listed. The port is the remote end's.
- **Network rules are not a data-loss control.** `auditor` cannot send a log
  anywhere from the host, but whoever reads it on a screen can copy it from
  their terminal. The role limits the host, not the person.
- **Roles do not give root.** Nothing here is `sudo`. A role that needs it is a
  different design on purpose.
- **Admins can grant anything.** An admin who can define roles can grant any
  path and shell on the host. Treat that as root-equivalent access.

The tests in `ash-priv` (`rolefile::template_tests`) load every template with
the real loader and check what the table above says, so they cannot drift from
the schema. Add a file here and the test tells you to list it.
