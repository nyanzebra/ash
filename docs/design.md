# ASH: High-Level Design

ASH is an SSH alternative that offers mTLS and mechanisms for limited-access terminals. In addition to limited-access terminals through authorization rules, ASH provides monitoring of networking and syscalls to ensure bad actions are caught.

> **Status: v3, implemented except where §10 says otherwise.**
> Decisions from review are incorporated. Items marked ✅ were explicitly confirmed. Items marked 🔶 are recommendations accepted as the "most robust and secure" option but not individually confirmed, so object if you disagree.
> Deviations between this design and the current code are tracked in `docs/TRACKER.md`.

---

## 1. Goals and non-goals

**Goals**

- Replace SSH with mutual-TLS-authenticated shell sessions.
- Each connection is bound to a **role**. The role decides what the shell may do (RBAC over system resources).
- Enforce roles with kernel mechanisms:
    - **cgroups v2**: CPU, memory, IO, PIDs and similar limits.
    - **eBPF**: network allow/deny policy now, syscall **logging** initially (enforcement later).
    - **Filesystem ACLs**: path access, expressed per role.
    - **Landlock**: a file system ceiling that holds even if an ACL or a file mode is wrong.
    - **seccomp**: a syscall deny-list (a shell needs most syscalls, so it is not an allow-list).
    - **Mount and PID namespaces**: a private `/tmp` and a private `/proc`, no view of other sessions.
    - **Disk quotas** (opt-in), per Unix user.
    - **Unix identity**: each (account, role) maps to its own Unix user.
- One-time enrolment tokens, short-lived certificates, real revocation.
- **Multiple admins**, bootstrapped at install time like SSH.
- A tamper-evident **audit log** of every security-relevant action.
- Privilege separation: the network-facing process holds no privileges.

**Non-goals (for now)**

- Full SSH parity (port forwarding, sftp, agent forwarding). Scope is an interactive PTY shell. A framing protocol (resize, exit status, later exec) is deferred until after cleanup.
- Syscall **allow-listing**. A seccomp **deny-list** is in (it removes the kernel attack surface a shell has no use for); eBPF syscall events stay log-only.
- Multi-host or HA deployment.

---

## 2. Components

```mermaid
flowchart TD
    User["User"] --> Client["ash client"]
    Admin["Admin"] --> AdminCli["admin CLI"]

    subgraph Host["Server host"]
        subgraph Authd["authd"]
            AuthTls["TLS listener: enrol and admin"]
            AuthSock["Unix socket: ashd and local root"]
            Logic["accounts, admins, roles, tokens, certs, revocations"]
        end

        Store[("redb store")]
        CAFiles[("CA keys and certs")]

        subgraph Ashd["ashd, unprivileged, no capabilities"]
            SessionPort["mTLS session listener"]
            Sessions["session manager"]
        end

        subgraph Priv["ash-priv, root helper"]
            PrivApi["narrow API: ids only"]
            Provision["users, groups, ACLs"]
            Spawn["cgroup, eBPF, setuid, exec"]
        end

        subgraph Notify["ash-notify, unprivileged, network, no CA keys"]
            NotifyApi["deliver an invite through a provider"]
        end

        RoleFiles[("/etc/ash/roles, root-owned")]
        Audit[("audit log, append-only")]

        subgraph Kernel["Kernel"]
            Cg["cgroup v2"]
            Bpf["eBPF filters and syscall logging"]
            Acl["filesystem ACLs"]
            Users["Unix users and groups"]
        end
    end

    Client -->|"TLS, token and CSR"| AuthTls
    Logic -->|"invite, unix socket"| NotifyApi
    NotifyApi -->|"HTTPS"| ProviderSvc["ntfy, email, Slack, Discord"]
    AdminCli -->|"mTLS with admin cert"| AuthTls
    AdminCli -.->|"local root, SO_PEERCRED"| AuthSock
    Client -->|"mTLS with session cert"| SessionPort

    AuthTls --> Logic
    AuthSock --> Logic
    Logic --> Store
    Logic --> CAFiles

    SessionPort --> Sessions
    Sessions -->|"validity check and revocation stream"| AuthSock
    Sessions -->|"SO_PEERCRED, unix socket"| PrivApi
    PrivApi --> RoleFiles
    PrivApi --> Provision
    PrivApi --> Spawn
    Provision --> Acl
    Provision --> Users
    Spawn --> Cg
    Spawn --> Bpf

    Logic -.-> Audit
    Sessions -.-> Audit
    PrivApi -.-> Audit
    Bpf -.->|"syscall events"| Audit
```

| Component         | Crate / binary                      | Responsibility                                                                                                                                                                  |
| ----------------- | ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Client            | `client` → `ash`                    | Enrols (invite → cert), stores the cert, connects, raw-mode terminal streaming.                                                                                                 |
| Admin CLI         | `ash admin ...` 🔶                  | Account/role/token/admin management using an admin cert, or local root over authd's Unix socket.                                                                                |
| Session server    | `server` → `ashd`                   | **One** mTLS session listener. Validates certs against authd, tracks live sessions, enforces revocation and cert expiry. **Unprivileged**, no capabilities.                     |
| Privileged helper | new → `ash-priv` 🔶                 | Root. Narrow API over a Unix socket, identified by `SO_PEERCRED`. Creates users and groups, applies ACLs, creates cgroups, attaches eBPF, drops privileges and execs the shell. |
| Auth daemon       | `auth` → `authd`                    | Accounts, admins, roles, one-time tokens, certificate authority, revocations. **Two** listeners: TLS (enrolment and admin) and a Unix socket (`ashd` and local root).           |
| Wire types        | `types`, `role`, `term`, `api`, `api-priv`, `api-notify` | The domain types are the `broto` messages, written as specs and generated: `ash-types` (ids, `Role`, `Token`, providers), `ash-role` (a role definition and the problems found in it), `ash-term` (terminal frames), `api` (clients, authd, ashd), `api-priv` (ashd and authd to ash-priv), `api-notify` (authd to ash-notify). `ash-identity` and `ash-invite` are the certificate claims and the invite format. |
| Sandbox pieces    | `cgroups`, `ebpf`, `access-control` | Used by `ash-priv`. `cgroups` is consumed as a **git dependency** ✅.                                                                                                           |

---

## 3. PKI and identity

```mermaid
flowchart TD
    Root["Root CA"]
    AdminCa["Admin CA"]
    ServerCert["authd TLS server cert"]
    IntA["Role CA: admin-role"]
    IntB["Role CA: read-only"]
    IntC["Role CA: developer"]
    AdminCertA["Admin cert: alice, created at install"]
    AdminCertB["Admin cert: carol, added later"]
    LeafA["Account-role cert"]
    LeafB["Account-role cert"]
    LeafC["Account-role cert"]

    Root --> AdminCa
    Root --> ServerCert
    Root --> IntA
    Root --> IntB
    Root --> IntC
    AdminCa --> AdminCertA
    AdminCa --> AdminCertB
    IntA --> LeafA
    IntB --> LeafB
    IntC --> LeafC
```

**Trust anchors**

- Clients pin the **root CA**, carried in the invite (§4). The root key is only used to sign intermediates and the server cert. 🔶
- `ashd` trusts the root for session certs. Admin certs are signed by the separate **Admin CA**, so a session cert can never act as an admin.

**Account-role (session) certificate** ✅

- **SAN URIs** carry the machine-readable identity: `urn:ash:role:<role>`, `urn:ash:account:<account-id>`, optional `urn:ash:session:<id>`.
- `CN` is a human-readable label. EKU is `clientAuth`.
- `ashd` requires the role in the leaf SAN to equal the role of the **issuing intermediate**.
- authd returns the **chain** (leaf + issuing intermediate), because `ashd` trusts only the root.

**Admin certificates** ✅ (multiple admins supported)

- SAN `urn:ash:admin:<admin-id>`, issued by the Admin CA, one per admin, validity about **90 days**, renewable and revocable. 🔶
- The **first** admin cert is generated by `authd install` into a root-only directory.
- Later admins are added by an existing admin (see below). Admin management requests: `Admin.Invite`, `Admin.List`, `Admin.Revoke`.
- **Safeguards** 🔶: authd refuses to revoke the **last** remaining admin. A locked-out host is recovered by root over the local Unix socket (break-glass), which is audited.

**Algorithm**: ECDSA P-256 ✅ (ML-DSA not required).

**Lifetimes** 🔶

- One-time token: **10 minutes**, single use. authd stores only the SHA-256 of the token. `Session.Auth` is rate-limited.
- Account-role cert: **8 hours by default**, set **per role**, capped at 24 hours. Admin-level roles should be shorter (1–4 hours).
- `ashd` **enforces** cert expiry: it ends the session at `not_after`.

**Re-enrolment** 🔶

- Default: **one active cert per (account, role)**. A new enrolment issues a new cert and **revokes the previous one** (live sessions on the old cert are killed).
- To allow several devices, the admin sets a flag on `Token.Generate` (`additional_device`).

---

## 4. Bootstrap and enrolment

### 4.1 Install-time admin bootstrap

```mermaid
sequenceDiagram
    autonumber
    actor Root as Root on host
    participant I as authd install
    participant FS as Filesystem
    actor Admin

    Root->>I: authd install
    I->>FS: generate root CA and admin CA
    I->>FS: generate authd TLS server cert
    I->>FS: write first admin cert and key, root-only
    I-->>Root: print admin cert location and root CA fingerprint
    Root-->>Admin: copy admin cert, key and root CA to admin machine
```

### 4.2 Adding another admin

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Existing admin
    actor New as New admin
    participant A as authd TLS listener

    Admin->>A: mTLS with admin cert: Admin.Invite (handle)
    A->>A: validate admin cert, mint single-use admin token
    A->>A: write audit event
    A-->>Admin: invite
    Admin-->>New: invite (out of band)
    New->>A: TLS, no client cert: Session.Auth (token, CSR)
    A->>A: verify and consume token
    A->>A: sign CSR with Admin CA, SAN urn:ash:admin
    A->>A: write audit event
    A-->>New: admin cert chain
```

### 4.3 Adding a user and enrolling a client

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    actor User
    participant C as ash client
    participant A as authd TLS listener

    Admin->>A: mTLS with admin cert: Account.Add (roles, providers)
    A->>A: validate admin cert, create account, create role CA if missing
    A-->>Admin: account id

    Admin->>A: mTLS with admin cert: Token.Generate (account id, role)
    A->>A: check account has role, mint single-use token
    A-->>Admin: invite
    Admin-->>User: invite (out of band)

    User->>C: ash enrol, invite read from file, stdin or prompt
    C->>C: pin root CA from invite
    C->>C: generate keypair and CSR
    C->>A: TLS, no client cert: Session.Auth (token, CSR)
    A->>A: verify and consume token, rate limit
    A->>A: revoke previous cert for account and role unless additional_device
    A->>A: sign CSR with role intermediate, set SAN URIs, set TTL per role
    A->>A: persist cert record and write audit event
    A-->>C: cert chain (leaf and intermediate)
    C->>C: store cert chain and key for reuse until expiry
```

**Invite format** 🔶: one string `ash-invite:v1:<base64url(json)>` containing host, port, token, token expiry and the **full root CA certificate**. The client reads it from a file, stdin or a prompt, **never from argv** (the token is a bearer secret and would show in `ps`).

- `Session.Auth` is the only request accepted without an admin cert on the TLS listener. ✅
- A **bring-your-own token generator** can replace the out-of-band delivery step later without changing `Session.Auth`. ✅
- TOTP is removed. ✅

---

## 5. Opening a session

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant C as ash client
    participant S as ashd
    participant A as authd socket
    participant P as ash-priv
    participant K as Kernel
    participant Sh as user shell

    User->>C: ash connect
    C->>S: mTLS handshake with stored cert chain
    S->>S: verify chain against root, check clientAuth
    S->>S: parse SAN, compare role with issuing intermediate
    S->>A: is serial valid?
    alt invalid, revoked, unknown role, or authd unreachable
        S->>S: write audit event
        S-->>C: close
    else valid
        S->>P: open session (account id, role, serial), ids only
        P->>P: check caller uid, read role file from root-owned dir
        P->>K: ensure account-role user, role group, role ACLs
        P->>K: create session cgroup, apply role limits
        P->>K: attach eBPF network filters and syscall logging
        P->>K: start sandbox-init (re-exec): setsid, PTY, join cgroup
        K->>K: mount + PID namespaces, private /tmp and /proc
        K->>K: drop bounding set, setuid, no_new_privs, Landlock, seccomp last
        K->>Sh: exec shell on PTY
        P-->>S: PTY fd via SCM_RIGHTS and session handle
        S->>S: write audit event, session started
        loop until exit
            C->>S: stdin bytes
            S->>Sh: write to PTY
            Sh->>S: output bytes
            S->>C: stdout bytes
        end
        Sh-->>S: shell exits, client disconnects, revoked, or cert expired
        S->>P: close session
        P->>K: kill and remove cgroup, detach filters
        S->>S: write audit event, session ended
        S-->>C: close
    end
```

Requirements

- The shell starts **inside** the cgroup and **as** the mapped user, never before. ✅
- `ashd` never chooses a uid, path or command. It passes IDs; `ash-priv` resolves them from root-owned state. 🔶
- Per-session resources are owned by one session object whose teardown runs on every exit path.

### 5.1 Terminal protocol (`ash-term`)

After the TLS handshake the stream carries `broto` frames, like every other message: a `u8` tag (pinned with `#[tag(..)]`), then the fields. Terminal bytes are a `Bytes`: `u16` length (max 32 KiB, checked before anything is allocated), then the bytes.

```mermaid
sequenceDiagram
    participant C as ash
    participant S as ashd
    C->>S: Hello (version, rows, cols)
    Note over S: audit, authd check, ash-priv open
    alt refused
        S-->>C: Error (reason shown to the user)
    else opened
        S-->>C: Ready
        loop session
            C->>S: Data (keys) or Resize (rows, cols)
            S-->>C: Data (terminal output)
        end
        S-->>C: Exit (status, 128+n for a signal) or Error (revoked, expired, ...)
    end
```

- `Hello` is required first and only once. An unknown version is refused with an `Error`.
- `ash` takes the terminal (raw mode) only after `Ready`, so refusals print normally.
- `Resize` goes to `TIOCSWINSZ` on the PTY master (the kernel sends `SIGWINCH`). Sizes are clamped to 1..=1000.
- When the shell exits `ashd` forwards the remaining output (up to 1 s) before `Exit`.
- `ash connect` exits with the shell's status, or 255 if the session did not end with an `Exit` (like `ssh`).
- A client that stops reading is cut off after 10 s, so it can not hold a session past revocation or expiry.

---

## 6. Roles: provisioning versus per-session

```mermaid
flowchart TD
    subgraph RoleLevel["Role level: applied when role is added or changed"]
        R1["create Unix group for role"]
        R2["set ACLs for that group, replacing not appending"]
        R3["optional host-wide XDP rules"]
    end

    subgraph AccountRole["Account-role level: first connect or account change"]
        U1["create user for account and role"]
        U2["add user to role group"]
    end

    subgraph SessionLevel["Session level: every connection"]
        S1["create cgroup, apply limits"]
        S2["attach cgroup-skb network filters"]
        S3["attach syscall logging"]
        S4["spawn shell as the user inside the cgroup"]
    end

    RoleLevel --> AccountRole --> SessionLevel
```

**Role file** (`/etc/ash/roles/<role>.toml`, root-owned), an `ash_priv::rolefile::RoleConfig`:

```toml
role = "read-only"
shell = "/bin/bash"        # optional, role-specific
cert_ttl = "8h"            # optional, capped at 24h

[cgroup]           # cgroups::Config: cpu, cpuset, memory, io, pids, hugetlb, rdma
[ebpf.network]     # policy = "allow" | "deny"  (default action)
                   # allow and deny lists of { ip, port } ("80", "1000-2000", "*")
[ebpf.syscalls]    # log-only to start
[acl]              # rules = [{ path, permissions }] applied to the role group
```

**Defining a role.** An admin sends the file with `ash admin role-add --role <role> --file role.toml`. `authd` is unprivileged and the directory is root-owned, so it forwards the text to `ash-priv` (`privileged::DefineRole`, accepted on authd's socket only). `ash-priv` checks it with the same code that checks a file when a session opens, writes it atomically and audits `role.define`; only then does `authd` register the role. A definition that does not hold changes nothing, sending it again replaces it for the next session, and `role-remove` deletes the file. Without `--file` the role is only registered and its file must already be on the server. An admin can therefore grant any ACL and shell: admins are trusted with the host.

**Sandbox** (`ash-priv/src/sandbox`). Every layer but the quota is **on for every role**, and `ash-priv` **refuses to start** on a host that lacks one (Landlock ABI 3, kernel 6.2+; seccomp; mount and PID namespaces): a sandbox that is on some hosts is not one, and there is no degraded mode. A role may opt out of a layer with an explicit key, and the opt-out is in the audit record of every session of that role. The shell is not forked by the async `ash-priv` (a multi-threaded process may only do async-signal-safe things between `fork` and `exec`): `ash-priv` starts itself again as `sandbox-init` (as `runc init` does), which is single-threaded and may do anything.

```toml
[sandbox.landlock]       # the file system ceiling, independent of [acl]
read  = ["/srv/data"]    # + a baseline: /usr /bin /lib* (exec), /etc (read), /dev, the home, /tmp
write = ["/srv/projects"]
exec  = ["/opt/tool"]
[sandbox.seccomp]
deny  = ["chroot"]       # + the baseline deny-list, by name
allow = ["perf_event_open"]   # relaxes the baseline, audited
[sandbox.isolation]
tmp_size = "64M"         # the private /tmp, a tmpfs (counts against the memory limit)
[sandbox.disk]
quota = "5G"             # per Unix user on the homes, off unless set
```

Order inside the helper: namespaces and mounts (as root); the **bounding set** emptied and the Landlock paths opened and the seccomp programs compiled (as root, they need to reach what they name); `setgroups`/`setgid`/`setuid`, root cannot come back, every capability set empty; `no_new_privs`; Landlock; **seccomp last**; `exec`. With a PID namespace there are three processes (the outer helper, PID 1 which reaps orphans and runs no user code, and the shell as PID 2), and each ends the way the one below did, a signal included. The helper reports failure through a pipe **before** `ash-priv` hands the terminal over: a session whose sandbox could not be made has an error and no shell.

seccomp is three stacked filters (the kernel takes the strictest): the hostile ones (module loading, `kexec`, `bpf`) **kill** the process with `SIGSYS`, the rest (`mount`, `ptrace`, `process_vm_*`, `unshare`, `setns`, `userfaultfd`, `perf_event_open`, `io_uring_*`, `keyctl`, the new mount API ...) return `EPERM`, and `clone3` returns `ENOSYS` (its flags are in a struct a filter cannot read, so the C library falls back to `clone`, whose `CLONE_NEW*` flags are refused). A shell killed by `SIGSYS` is recorded as `sandbox.violation` (the session, the layer, **not** the syscall: naming it needs the kernel audit log or a user-space supervisor). Quotas are ext4's per-user quotas (`usrquota`), set through `quotactl` at every session open and read back; XFS is not supported yet.

**Network policy** ✅

- **Blacklist** mode (default allow, listed addresses denied) and **whitelist** mode (default deny, listed addresses allowed). **Deny rules win** if both are present. 🔶
- Per-session filters attach to the session cgroup (cgroup-skb ingress and egress).
- Whitelist is exact, with nothing implied: DNS resolvers and loopback have to be listed. Role file keys: `mode`, `allowed_addresses`, `denied_addresses`; `allowed_addresses` without `mode = "whitelist"` is rejected.
- **XDP** is for optional **global** (host-wide) rules, keyed with global cgroup id 0.

**Unix identity** ✅ (one user per account and role)

- **Account identity** 🔶: the `AccountId` that `authd` generates is the only identity of an account; there is no handle or email key (A-27, dropped). An account has **providers** (email, ntfy, Slack, Discord, at most one per kind) that say how a token reaches the person (T-05).
- **Username** 🔶: opaque, `ash-<12 hex of account-role id>`, with `handle / role` in the GECOS field. The mapping lives in the database and is never parsed from the name.
- Each user gets a private primary group plus the role group. Password locked, no SSH access.
- **UID range** 🔶: a dedicated configurable range (for example 500000–599999) that does not overlap `UID_MIN/UID_MAX` or subuid ranges, checked at install. `ash-priv` **refuses to create or modify any user outside this range** or without its marker.
- **Homes** 🔶: persistent at `/var/lib/ash/home/<user>`, mode 0700.
- **Removal** 🔶: kill processes, lock the user, retain the home for a configurable window (default 30 days), then purge. An admin can purge immediately.
- **Disk**: cgroups do not limit disk, so a session has a private `/tmp` (a size-limited tmpfs, `[sandbox.isolation] tmp_size`) and a role may set a per-user quota on the homes (`[sandbox.disk] quota`, ext4 with `usrquota`; enforced or the session is refused).

---

## 7. Revocation

authd is the source of truth. Revocation events: `Session.Revoke`, a role removed from an account, an account removed, a role removed, re-enrolment (supersede), admin revoke.

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant A as authd
    participant S as ashd
    participant X as live session

    Note over S,A: ashd keeps a long-lived subscription on the unix socket
    Admin->>A: Revoke (account, role) or session
    A->>A: mark cert serials revoked, persist, write audit event
    A-->>S: push: serials revoked
    S->>X: kill matching live sessions
    S->>S: remember revoked serials until cert expiry

    Note over S,A: safety nets
    S->>A: periodic re-check of live serials every 30 to 60 seconds
    S->>A: on reconnect: full resync of revocation state
    S->>A: on every new connection: is serial valid?
```

- **Check on connect** (authoritative), **push** for immediate kill, **periodic re-check** in case the stream drops. ✅
- **New connections fail closed** if authd is unreachable. **Existing sessions** get a configurable grace period (default 5 minutes) and then end; admin-level roles can be set to strict (no grace). 🔶
- authd **persists** issued certs (serial, account, role, expiry, revoked flag), so revocation survives restarts.
- CRL/OCSP are not used for now.

### Cert state (authd view)

```mermaid
stateDiagram-v2
    [*] --> TokenIssued: Token.Generate
    TokenIssued --> TokenExpired: expiry elapsed
    TokenIssued --> CertActive: Session.Auth, token consumed
    CertActive --> CertExpired: ttl elapsed
    CertActive --> CertRevoked: revoke, supersede, role or account removed
    TokenExpired --> [*]
    CertExpired --> [*]
    CertRevoked --> [*]
```

A **session** (a live connection in `ashd`) ends when its shell exits, the client disconnects, its cert is revoked, or its cert expires.

---

## 8. Audit log ✅

**What is logged** (security-relevant events only, never secrets):

| Source   | Events                                                                                                                                                                                                            |
| -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| authd    | Admin and account created/removed, role added/removed/changed, token generated/redeemed/failed/expired, cert issued/revoked/superseded, admin invited/enrolled/revoked, local-root break-glass use, authz denials |
| ashd     | Connection accepted/denied (with reason), session started/ended (with reason: exit, disconnect, revoked, expired), revocation kills, authd outages and grace expiry                                               |
| ash-priv | Session open (attempt and result) and close, account/role/account-role removal (attempt and result), user purge. Planned: user/group create, ACLs applied, cgroup and filter attach |
| eBPF     | Syscall events (log-only, separate high-volume stream) and network policy blocks                                                                                                                                  |

**Never logged**: tokens, private keys, PTY contents. 🔶

**Record format** 🔶: one JSON object per line (JSONL), written by the `ash-log` crate through the `log/` crate (`audit-log`): `timestamp`, `event_type` (`authentication_attempt`, `authorization_check`, `configuration_change`, `admin_action`, `connection_established`, `connection_closed`, `method_invocation`), `principal` (admin id, `account:<id>`, `local` or `anonymous@<ip>`), `method` (the event name), `result` (`success`, `failure`, `denied`, `not_applicable` for an attempt that has no result yet), `params` (identifiers only), `metadata` (`writer`, `chain_index`, `mac`), `provenance`.

**Integrity** 🔶

- Each record carries `mac = HMAC-SHA256(key, prev_mac || record)` and a `chain_index`, so editing, deleting or reordering is detectable with `ash-log-verify` (the key is per daemon, in `/etc/credstore/`, loaded with `LoadCredential=`). Several threads write one chain, so records can reach the file out of order: verify with `--unordered`.
- A truncated tail is not detectable from the file alone: keep the last `chain_index` elsewhere (`--expect-count`) or ship the logs off the host.
- Files are opened append-only (`O_APPEND`) in a directory only the daemon can write. `chattr +a` is not done (L-01).
- The daemons' stderr (the same events) goes to the journal as a convenience copy; off-host shipping of the files is open (D-11).
- Layout: one file per daemon, `/var/log/ash-auth/audit.jsonl`, `/var/log/ash/audit.jsonl` and `/var/log/ash-priv/audit.jsonl`; `syscalls.jsonl` is planned (L-04).

```mermaid
flowchart LR
    Authd["authd"] --> AuthLog["ash-auth/audit.jsonl"]
    Ashd["ashd"] --> AshdLog["ash/audit.jsonl"]
    Priv["ash-priv"] --> PrivLog["ash-priv/audit.jsonl"]
    Ebpf["eBPF syscall events"] --> SysLog["syscalls.jsonl"]
    AuthLog --> Fwd["optional forwarder: journald or syslog"]
    AshdLog --> Fwd
    PrivLog --> Fwd
    SysLog --> Fwd
```

---

## 9. Deployment

```mermaid
flowchart LR
    subgraph Systemd["systemd"]
        AshdUnit["ashd.service: unprivileged, no capabilities"]
        PrivUnit["ash-priv.service: root, bounded capabilities"]
        AuthdUnit["ash-authd.service"]
        NotifyUnit["ash-notify.service: unprivileged, network, no CA keys"]
    end

    AshdUnit -->|"authd.sock"| AuthdUnit
    AshdUnit -->|"priv.sock"| PrivUnit
    AuthdUnit -->|"notify.sock"| NotifyUnit
    NotifyUnit --> Providers["HTTPS: ntfy (email, Slack, Discord to come)"]
    AuthdUnit --> State["/var/lib/ash-auth: redb database (`state.redb`), CA keys"]
    AuthdUnit --> Certs["/etc/ash-auth: public certs, admin bootstrap"]
    PrivUnit --> Roles["/etc/ash/roles"]
    PrivUnit --> CgFs["/sys/fs/cgroup/ash"]
    PrivUnit --> Homes["/var/lib/ash/home"]
    AshdUnit --> Net["TCP: session port"]
    AuthdUnit --> Net2["TCP: enrol and admin port"]
    AshdUnit --> Log["/var/log/ash/audit"]
    PrivUnit --> Log
    AuthdUnit --> Log
```

- Installed via the `daemon` crate from each `daemon.toml`.
- authd holds CA private keys. `ashd` never sees them.
- **`ash-notify`** delivers invites. It has the network access and the provider secrets and **no CA keys**; `authd` has the CA keys and never goes online, it hands an invite to `ash-notify` over a Unix socket (peer uid checked) and revokes the token if it could not be delivered. Only the providers in `/etc/ash-notify/config.toml` are enabled (ntfy, Slack, Discord, email), each delivers to one reader and never to a shared channel; admins are invited through the same path (`Admin.Deliver`). The invite is a bearer secret: it is held for one request, never logged, and never part of an error; the audit logs hold the provider kind and a hash of the recipient.
- `ash-priv` capability bounding set: only what is needed (`CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP` for emptying a shell's bounding set, `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_SYS_ADMIN` for the namespaces and mounts, `CAP_BPF`, `CAP_PERFMON`, to be minimised during implementation). Landlock and seccomp need none. The unit sets no `SystemCallFilter=`, `RestrictAddressFamilies=` or `RestrictNamespaces=`: systemd implements them with a seccomp filter, which every shell would inherit.
- **One shape for every call** (`broto_buff::Call`). Each protocol is a specification in the `spec/` of its crate (YAML: `api/spec/v1/` is a folder with one file per group, `api-notify` and `api-priv` are protocols of their own), and `build.rs` has `broto-buff` generate the types, the struct of each call, the request and response enums, an impl of `broto_buff::Call` per call and `Request::dispatch` into `OUT_DIR` (nothing generated is in the source tree). What a call answers with is in the spec; how it is audited (`Authentication`, `Change`, `Admin`, `Read`) and who may make it (`Anyone`, `Server`, `Admin`) is `authd`'s own business and is declared by its `Handle` impls, not by the protocol. `authd` has one `Handle` impl per call (`calls.rs`) and one runner (`service::run`) that does what every call needs: permission (checked again on every request, so a revoked admin loses access at once), the audit record **before** anything that changes something (refused if it cannot be written), the work, the record of the result, and the answer.
- **A request id.** The server that answers a request makes up its `RequestId`; a client cannot choose it. It goes back in the wire envelope, so an administrator can quote it ("authd refused ... (request 1234)"), and it is the `correlation_id` of every audit record of the request in `authd`, and, because `authd` passes it on in each call to `ash-priv` and `ash-notify`, in theirs. What was asked, what happened and what was answered can be put together across the three chains. `ashd` does the same for a session it opens.
- **`ash admin web` and `ash admin lsp`** run on the administrator's machine, as the administrator, over the same mTLS connection and requests as the other `ash admin` commands (`ops.rs` has them once, the command line and the page both call it): no daemon holds an admin certificate for a web page. The page's server listens on `127.0.0.1` only; every call to `/api` must carry a random per-launch secret (handed over in the URL fragment, which is never sent), `Host` must be the loopback name and port (DNS rebinding) and `Origin`, when there is one, must be the server (cross-site requests); bodies are JSON with fields denied if unknown, size- and time-bound, and every connection closes after its answer. The log has the method and path, no query, no body. An invite is in the answer to the call that made it and nowhere else. Editing a role definition goes through `Role.Get` and `Role.Validate`: authd asks `ash-priv` (`ReadRole`, `CheckRole`), which reads and judges the file with the code that reads it when a session opens (`diagnose.rs`: TOML syntax, shape, unknown keys, semantic errors, with byte ranges), so the editor cannot disagree with the server. Neither changes anything. The language server (`lsp.rs`) turns those ranges into LSP positions, and offers completion and hover from `ash_role::schema`, which a test keeps equal to what the server reads.
- The current unit file's `IPAddressDeny`, `NoNewPrivileges` and `User=ash` settings must be redesigned per component.

---

## 10. Implementation status

| Design element                               | Where it lives                              | State                                                                                                                                                                  |
| -------------------------------------------- | ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| authd TLS listener + Unix socket             | `auth/src/{tls,service}.rs`                 | Done and tested with real handshakes. Unix socket admits root and the daemon user as `Local`, and the `ash` user as `Server` (may only call `Session.Get`).             |
| Multiple admins, Admin CA, bootstrap         | `auth/src/{admins,bootstrap,ca}`            | Done. `authd bootstrap` (no root needed, `--root DIR`) and `authd install` (root, also installs the unit and chowns state). Last-admin guard, root break-glass.       |
| Role identity in cert                        | `ash-identity`                               | Done. One definition of the cert format, used by authd, ashd and the client.                                                                                           |
| Chain delivery, persisted cert records       | `auth/src/{store,sessionlog}.rs`            | Done. Certs and admins survive a restart. Tokens are in memory only, so a restart invalidates unredeemed invites.                                                      |
| Tokens                                       | `auth/src/tokens.rs`, `ratelimit.rs`        | Done: SHA-256 only, 10 min, single use, burned after issue, rate limit per source IP. Role certs capped at 24 h, admin certs 90 days.                                  |
| `ashd` as an unprivileged relay              | `server/`                                   | Done: one mTLS listener, claims from the cert, authd check on connect and every 30 s, 5 min outage grace, expiry timer, audit log, async PTY relay.                    |
| `ash-priv` helper                            | `ash-priv/`, messages in `api-priv`, frames and fd passing in `ipc/` | Runs as root in the e2e suite. One connection per session, the connection is the lease. Frames are `broto` messages with a `u16` length, the PTY master travels as `SCM_RIGHTS` (`rustix`, no `unsafe`). |
| Per-account-role Unix users                  | `ash-priv/src/{names,users}.rs`             | Done. `ash-<12 hex>`, uid range enforced, existing users only touched if the GECOS label matches. Removal: authd tells `ash-priv` (own socket, own peer uid) after an account/role/account-role removal; users are locked and killed, the home is kept 30 days and purged by an hourly task. Run as root in the e2e suite (P-04, P-06).                     |
| Role-level ACL provisioning                  | `access-control`, `ash-priv`                | Idempotent (replace per user/group). Applied on every open, not once per role (S-08). `Deny` grants an empty set because POSIX ACLs have no deny entries.              |
| Network policy                               | `ebpf`, `ash-priv/src/filters.rs`           | Blacklist (default) and whitelist modes, deny wins, exact IPs only (no CIDR). Run in a kernel by the e2e suite (X-14); CIDR is open. Packets with no ports are matched as port 0.                                                                                                                |
| Syscall logging                              | none                                        | Open (X-10, S-33).                                                                                                                                                     |
| Audit log                                    | `log/` (`audit-log`, on `ash-log`)          | Done for authd, ashd and ash-priv: HMAC chained, resumed at start, fails closed (`audit!(..)?`). `log` output of every dependency goes through the same logger. In-process size rotation, `ash-log-verify --unordered` checks it. `chattr +a` is open (L-05, L-06).                                      |
| Revocation + expiry enforcement              | `server/src/{authd,watch,session}.rs`       | Polling (30 s) instead of a push stream. A revocation ends the session at the next check.                                                                              |
| Terminal protocol                            | `term/src/lib.rs`, `server/src/session.rs`, `client/src/connect.rs` | Done and tested with in-memory streams: Hello/Ready, Data, Resize, Exit/Error, exit status propagated, clean refusals. Not yet run over a real TLS connection with a real `ash-priv`. |
| Client enrolment and cert storage            | `client/`                                   | Done: `ash enrol`, `ash connect`, `ash admin ...`; profiles under `~/.config/ash/`.                                                                                    |
| TOTP                                         | removed                                     | Done.                                                                                                                                                                  |
| End-to-end tests                             | `e2e/`                                      | Docker suite (privileged container, real users/cgroups/eBPF/ACLs, pty-driven client). Both modes pass: `cli` (no root) and `full` (34 tests, Docker Desktop on aarch64, kernel 7.0), see `e2e/README.md`. No systemd units covered. |

**Where the implementation differs from the text above**

- Role names are limited to **24** characters (`[a-z][a-z0-9_-]{0,23}`) so that the Unix group `ashr-<role>` fits in 32.
- Audit logs live **per daemon** so each daemon owns its file: `/var/log/ash-auth/audit.jsonl`, `/var/log/ash/audit.jsonl`, `/var/log/ash-priv/audit.jsonl`, not one shared directory.
- The role file is `/etc/ash/roles/<role>.toml` and is only trusted when owned by root and not writable by group or others. See `docs/role.example.toml`.
- `Session.Get` returns an empty list (not an error) for an account without certificates.
- Mutating requests are written to the audit log **before** they run (result `not_applicable`) and again with the result.
- authd to `ash-priv` removals are best effort: certificates are revoked first, so a failed notification leaves an unreachable user, and is audited (`privilege.deprovision`). There is no retry yet.
- Terminal framing (D-01..D-03) is done, see 5.1. Remote commands without a PTY (`ash host -- cmd`) and port forwarding are still open (D-04, D-05).

---

## Open questions

Everything else is decided (✅ or 🔶 above). Remaining:

1. **Object to any 🔶 item?** _Silence = accepted._
2. ✅ `ash-priv` is a separate crate (implemented that way).
3. **Audit rotation** is done in-process, size based, and the chain continues across files and restarts (L-05).
4. **First run on a real host.** `ash-priv` (users, cgroups, eBPF, ACLs) runs as root in the e2e suite on one kernel (P-12); a run on a real host is still pending (`docs/FIRST_RUN.md`).
5. 🔶 Framing protocol: resize and exit status are done (5.1); exec and forwarding are tracked as D-04, D-05.
