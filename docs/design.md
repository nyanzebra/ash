# ASH: High-Level Design

ASH is an SSH alternative that offers mTLS and mechanisms for limited-access terminals. In addition to limited-access terminals through authorization rules, ASH provides monitoring of networking and syscalls to ensure bad actions are caught.

> **Status: DRAFT v3.**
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
    - **Unix identity**: each (account, role) maps to its own Unix user.
- One-time enrolment tokens, short-lived certificates, real revocation.
- **Multiple admins**, bootstrapped at install time like SSH.
- A tamper-evident **audit log** of every security-relevant action.
- Privilege separation: the network-facing process holds no privileges.

**Non-goals (for now)**

- Full SSH parity (port forwarding, sftp, agent forwarding). Scope is an interactive PTY shell. A framing protocol (resize, exit status, later exec) is deferred until after cleanup.
- Syscall **enforcement**. Start with logging.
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

        Store[("fjall store")]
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
| Wire types        | `proto` (generated), `api`          | Versioned request/response messages from `api/spec/v1.yaml`.                                                                                                                    |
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

    Admin->>A: mTLS with admin cert: Account.Add (handle, email, roles)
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
        P->>K: fork, setuid, join cgroup, no_new_privs, drop caps, clean env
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

**Role file** (`/etc/ash/roles/<role>`, root-owned), a `server::config::Role`:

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

**Network policy** ✅

- **Blacklist** mode (default allow, listed addresses denied) and **whitelist** mode (default deny, listed addresses allowed). **Deny rules win** if both are present. 🔶
- Per-session filters attach to the session cgroup (cgroup-skb ingress and egress).
- **XDP** is for optional **global** (host-wide) rules, keyed with global cgroup id 0.

**Unix identity** ✅ (one user per account and role)

- **Account handle** 🔶: supplied by the admin, lowercase `[a-z][a-z0-9_]{0,15}`, unique, **immutable**, reserved names rejected. Email is contact info only.
- **Username** 🔶: opaque, `ash-<12 hex of account-role id>`, with `handle / role` in the GECOS field. The mapping lives in the database and is never parsed from the name.
- Each user gets a private primary group plus the role group. Password locked, no SSH access.
- **UID range** 🔶: a dedicated configurable range (for example 500000–599999) that does not overlap `UID_MIN/UID_MAX` or subuid ranges, checked at install. `ash-priv` **refuses to create or modify any user outside this range** or without its marker.
- **Homes** 🔶: persistent at `/var/lib/ash/home/<user>`, mode 0700.
- **Removal** 🔶: kill processes, lock the user, retain the home for a configurable window (default 30 days), then purge. An admin can purge immediately.
- Known gap: cgroups do not limit disk. Filesystem quotas or per-session private `/tmp` come later.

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
| ash-priv | User/group created/locked/purged, ACLs applied, cgroup and filter attach, spawn requests (and rejections)                                                                                                         |
| eBPF     | Syscall events (log-only, separate high-volume stream) and network policy blocks                                                                                                                                  |

**Never logged**: tokens, private keys, PTY contents. 🔶

**Record format** 🔶: one JSON object per line (JSONL), with:
`ts`, `seq`, `source`, `event`, `outcome`, `actor` (admin id, account id, or `root`), `role`, `cert_serial`, `session_id`, `peer_addr`, `reason`, `correlation_id`, `prev_hash`.

**Integrity** 🔶

- Each record includes a hash of the previous record, so deletion or editing is detectable.
- Files are append-only (`O_APPEND`, `chattr +a`) in a directory the daemons can write but not truncate.
- Optional forwarding to journald/syslog for off-host copies.
- Layout: `/var/log/ash/audit/{authd,ashd,priv}.jsonl` and `syscalls.jsonl`.

```mermaid
flowchart LR
    Authd["authd"] --> AuthLog["authd.jsonl"]
    Ashd["ashd"] --> AshdLog["ashd.jsonl"]
    Priv["ash-priv"] --> PrivLog["priv.jsonl"]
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
    end

    AshdUnit -->|"authd.sock"| AuthdUnit
    AshdUnit -->|"priv.sock"| PrivUnit
    AuthdUnit --> State["/var/lib/ash-auth: fjall db, CA keys"]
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
- `ash-priv` capability bounding set: only what is needed (`CAP_SETUID`, `CAP_SETGID`, `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_SYS_ADMIN`, `CAP_BPF`, `CAP_PERFMON`, to be minimised during implementation).
- The current unit file's `IPAddressDeny`, `NoNewPrivileges` and `User=ash` settings must be redesigned per component.

---

## 10. Mapping to current code and known gaps

| Design element                               | Where it lives                         | State                                                                              |
| -------------------------------------------- | -------------------------------------- | ---------------------------------------------------------------------------------- |
| authd TLS listener + unix socket             | `auth/src/main.rs`                     | Only a Unix socket today. TLS listener, admin authz and revocation stream are new. |
| Multiple admins, Admin CA, install bootstrap | none                                   | New.                                                                               |
| `ashd` auth proxy                            | `server/src/auth.rs`                   | **To be removed.**                                                                 |
| Role identity in cert                        | `auth/src/ca`, `server/src/session.rs` | Mismatch today (CN vs O). Moves to SAN URIs.                                       |
| Chain delivery, persisted cert records       | `auth/src/store.rs`                    | Leaf only, in memory only.                                                         |
| `ash-priv` helper                            | none                                   | New. Absorbs `server/src/sandbox.rs` and `cgroup.rs` logic.                        |
| Per-account-role Unix users                  | none                                   | New.                                                                               |
| Role-level ACL provisioning                  | `access-control`                       | Wrong deny semantics and append-only. To be redone.                                |
| Network policy                               | `ebpf`                                 | Deny-list only. Allow-list/default mode is new.                                    |
| Syscall logging                              | none                                   | New.                                                                               |
| Audit log                                    | `audit_log` config field (unused)      | New.                                                                               |
| Revocation + expiry enforcement              | none                                   | New.                                                                               |
| Client enrolment and cert storage            | none                                   | New.                                                                               |
| TOTP                                         | `auth` deps and error variants         | **Remove.**                                                                        |

---

## Open questions

Everything else is decided (✅ or 🔶 above). Remaining, with my recommendation for each:

1. **Object to any 🔶 item?** In particular: opaque usernames, one active cert per (account, role) with `additional_device` opt-in, 8-hour default cert TTL, 90-day admin certs, 5-minute outage grace. _Silence = accepted._
2. **`ash-priv` as a new workspace crate?** Recommend **yes**. Small, no tokio, no TLS, minimal deps, so the root attack surface is auditable.
3. **Audit rotation.** Recommend **in-process size-based rotation** with hash-chain continuity (first record of the new file carries the previous file's last hash), plus `ash audit verify`. Logrotate's `copytruncate` would break append-only and the chain. Retention and off-host shipping are the operator's job; the daemons never delete audit files.
4. **`cgroups` repo.** `nyanzebra/cgroups` has only `LICENSE` and `.gitignore`. The code exists only in the local `cgroups/` directory and must be pushed before the git dependency works. I can do this if you tell me to, but it is a push to your remote, so I won't without a go-ahead.
5. **`furl`.** It was a local crate (`furl/`) deleted in commit `ad00f0d`; the `#[derive(Furl)]` uses remain in `api`. Options: (a) restore it from `ad00f0d^`, (b) publish it as its own repo and use a git dep (matches how you handled `cgroups`), (c) drop the derive if it is no longer needed. Which?
6. ✅ **Framing protocol** (resize, exit status, exec): deferred until after cleanup. Tracked as D-01..D-05 in `TRACKER.md`.
