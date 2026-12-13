//! `ash admin`: administration of authd with the admin certificate.

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    str::FromStr,
    time::SystemTime,
};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use api::{account, admin, role, session, token};
use ash_identity::{x509, x509::Subject};
use ash_types::{Role, RoleList, Ttl, provider, provider::Kind, provider::Provider};
use clap::{Args as ClapArgs, Subcommand};

use crate::{
    authd::Connection,
    invite::Invite,
    lsp,
    ops::Remote,
    profile::{self, ADMIN_STEM, Info, Profile, ROOT_FILE},
    timefmt, tls, web,
};

/// How long an invite made by `token` and `invite` stays redeemable.
pub(crate) const INVITE_TTL_SECS: u64 = 600;
pub(crate) const DEFAULT_CERT_TTL_SECS: u64 = 8 * 3600;

#[derive(ClapArgs)]
pub struct Args {
    /// Profile to use (default: the only one there is).
    #[arg(long, global = true)]
    profile: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Take the admin credentials made by `authd install` into a profile.
    Import {
        /// authd address as HOST:PORT.
        #[arg(long)]
        authd: String,
        /// Directory holding admin.crt, admin.key and root.crt.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Create an account.
    AccountAdd {
        /// Role of the account, repeat or separate with commas.
        #[arg(long = "role", required = true, value_delimiter = ',')]
        roles: Vec<String>,
        /// How a token reaches the person, `<kind>=<value>` (`email=`, `ntfy=`,
        /// `slack=`, `discord=`), at most one per kind.
        #[arg(long = "provider")]
        providers: Vec<Provider>,
    },
    /// Remove an account and revoke its sessions.
    AccountRemove {
        #[arg(long)]
        id: String,
    },
    /// Give an account more roles.
    AccountRolesAdd {
        #[arg(long)]
        id: String,
        #[arg(long = "role", required = true, value_delimiter = ',')]
        roles: Vec<String>,
    },
    /// Take roles away from an account.
    AccountRolesRemove {
        #[arg(long)]
        id: String,
        #[arg(long = "role", required = true, value_delimiter = ',')]
        roles: Vec<String>,
    },
    /// Set providers of an account, one of the same kind is replaced.
    AccountProvidersAdd {
        #[arg(long)]
        id: String,
        /// `<kind>=<value>`, for example `email=bob@example.com`.
        #[arg(long = "provider", required = true)]
        providers: Vec<Provider>,
    },
    /// Take providers away from an account.
    AccountProvidersRemove {
        #[arg(long)]
        id: String,
        /// `email`, `ntfy`, `slack` or `discord`, repeat or separate with commas.
        #[arg(long = "kind", required = true, value_delimiter = ',')]
        kinds: Vec<Kind>,
    },
    /// Create a role, or replace what a role may do.
    RoleAdd {
        #[arg(long)]
        role: String,
        /// The role's definition (ACLs, limits, network policy: see
        /// docs/role.example.toml), checked by ash-priv before anything
        /// changes. Without it, the server must already have the role's file.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Print the definition the server has for a role.
    RoleShow {
        #[arg(long)]
        role: String,
    },
    /// Check a definition the way the server will, changing nothing: every
    /// problem with where it is, and a non-zero exit if there is an error.
    RoleCheck {
        #[arg(long)]
        role: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Serve role definitions to an editor over LSP on stdin and stdout:
    /// problems as you type (judged by the server itself), completion and
    /// hover for every key. Name the file `<role>.toml`.
    Lsp,
    /// Open a page in your browser with every one of these tasks, and an
    /// editor for role definitions that checks them as you type. It runs on
    /// this machine, on 127.0.0.1, with your admin certificate; the address
    /// it prints holds a secret that the page needs.
    Web(web::Args),
    /// Remove a role and revoke its sessions.
    RoleRemove {
        #[arg(long)]
        role: String,
    },
    /// List the roles that exist.
    Roles,
    /// List the invites that have not been used or expired. Their ids name
    /// them, the secrets are never shown.
    Tokens,
    /// Cancel an invite that has not been used (see `tokens` for the id).
    TokenRevoke {
        #[arg(long)]
        id: String,
    },
    /// Make an invite for an account to enrol a role certificate.
    Token {
        #[arg(long)]
        account: String,
        #[arg(long)]
        role: String,
        /// Lifetime of the issued certificate in seconds.
        #[arg(long, default_value_t = DEFAULT_CERT_TTL_SECS)]
        ttl: u64,
        /// Keep the account's other certificates for this role valid.
        #[arg(long)]
        additional_device: bool,
        /// ashd address to put in the invite (default: the profile's).
        #[arg(long, conflicts_with = "deliver")]
        ashd: Option<String>,
        /// Send the invite to the person through one of the account's
        /// providers (`email`, `ntfy`, `slack`, `discord`) instead of printing
        /// it. You never see the token, and if it cannot be delivered it is
        /// revoked. The invite carries the addresses `authd` is set up with.
        #[arg(long)]
        deliver: Option<Kind>,
    },
    /// Make an invite for a new administrator.
    Invite {
        #[arg(long)]
        handle: String,
        #[arg(long, conflicts_with = "deliver")]
        ashd: Option<String>,
        /// Send the invite instead of printing it, to `<kind>=<where>` (for
        /// example `email=carol@example.org`, `ntfy=carol-topic`): a new
        /// administrator has no account to take a provider from, so you say
        /// where it goes. You never see the token, and if it cannot be
        /// delivered it is revoked. The invite carries the addresses `authd`
        /// is set up with.
        #[arg(long)]
        deliver: Option<Provider>,
    },
    /// List the accounts: id, roles, and which providers each has (not where
    /// they lead).
    Accounts,
    /// List the administrators.
    Admins,
    /// Revoke an administrator.
    AdminRevoke {
        #[arg(long)]
        id: String,
    },
    /// List the sessions (issued certificates) of every account, or of one
    /// account or role.
    Sessions {
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        role: Option<String>,
    },
    /// Revoke a session.
    SessionRevoke {
        #[arg(long)]
        id: String,
    },
}

pub async fn run(args: Args) -> Result<()> {
    let root = profile::config_root()?;
    if let Command::Import { authd, dir } = &args.command {
        return import(&root, args.profile.as_deref(), authd, dir);
    }
    let remote = remote(&root, args.profile.as_deref())?;
    match args.command {
        Command::Lsp => lsp::serve(remote).await,
        Command::Web(web) => web::run(remote, web).await,
        command => execute(&remote, command).await,
    }
}

/// The authd of the profile (the only one, unless `name` says which).
pub(crate) fn remote(root: &Path, name: Option<&str>) -> Result<Remote> {
    let profile = Profile::select(root, name)?;
    let info = profile.info()?;
    Ok(Remote::new(profile, info))
}

/// The admin certificate of `profile`, which must be a valid admin one.
fn load_admin(profile: &Profile, now: SystemTime) -> Result<tls::Identity> {
    let identity = profile.identity(ADMIN_STEM).with_context(|| {
        format!(
            "profile `{}` has no admin certificate, use `ash admin import` or enrol with an admin invite",
            profile.name()
        )
    })?;
    let claims =
        x509::claims(&identity.chain).context("the stored admin certificate is invalid")?;
    if !matches!(claims.subject, Subject::Admin { .. }) {
        bail!("the stored admin.crt is not an administrator certificate");
    }
    profile::ensure_fresh(claims.not_after, now).map_err(|_| {
        anyhow!(
            "the admin certificate expired at {}, ask another administrator for an invite",
            timefmt::utc(timefmt::unix(claims.not_after))
        )
    })?;
    Ok(identity)
}

pub(crate) async fn connect(profile: &Profile, info: &Info) -> Result<Connection> {
    let identity = load_admin(profile, SystemTime::now())?;
    let connector = tls::connector(profile.roots()?, Some(identity))?;
    Connection::open(&info.authd, &connector).await
}

/// Any of the ids: the decimal number that `Display` writes.
pub(crate) fn parse_id<T: FromStr>(text: &str) -> Result<T> {
    text.parse()
        .map_err(|_| anyhow!("`{text}` is not an id (a decimal number)"))
}

pub(crate) fn parse_roles(roles: Vec<String>) -> Result<RoleList> {
    Ok(roles
        .into_iter()
        .map(parse_role)
        .collect::<Result<Vec<_>>>()?
        .try_into()?)
}

/// Reads a role definition. It has to fit what authd accepts, and an empty
/// one would be taken for "no definition".
fn read_template(path: &Path) -> Result<Vec<u8>> {
    let template = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    ensure!(!template.is_empty(), "{} is empty", path.display());
    ensure!(
        template.len() <= ash_role::MAX_TEMPLATE_LEN,
        "{} is {} bytes, a role definition is at most {} bytes",
        path.display(),
        template.len(),
        ash_role::MAX_TEMPLATE_LEN
    );
    Ok(template)
}

pub(crate) fn parse_role(role: String) -> Result<Role> {
    let role = Role::from(role);
    if !role.is_valid() {
        bail!(
            "`{role}` is not a valid role name (lower case letters, digits, `-` and `_`, starting with a letter, at most {} characters)",
            ash_types::MAX_ROLE_LEN
        );
    }
    Ok(role)
}

fn sessions_list(ids: &[ash_types::SessionId]) -> String {
    if ids.is_empty() {
        "none".to_owned()
    } else {
        ids.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

async fn execute(remote: &Remote, command: Command) -> Result<()> {
    match command {
        Command::Import { .. } | Command::Lsp | Command::Web(_) => unreachable!("handled before"),
        Command::AccountAdd { roles, providers } => {
            let account = account::Account {
                roles: parse_roles(roles)?,
                providers: providers.try_into()?,
            };
            account.validate()?;
            println!("account {}", remote.call(account::Add { account }).await?);
        }
        Command::AccountRemove { id } => {
            let id = parse_id(&id)?;
            let revoked = remote.call(account::Remove { id }).await?;
            println!("removed; revoked sessions: {}", sessions_list(&revoked));
        }
        Command::AccountRolesAdd { id, roles } => {
            let (account_id, roles) = (parse_id(&id)?, parse_roles(roles)?);
            remote.call(account::AddRoles { account_id, roles }).await?;
            println!("roles added");
        }
        Command::AccountRolesRemove { id, roles } => {
            let (account_id, roles) = (parse_id(&id)?, parse_roles(roles)?);
            let revoked = remote
                .call(account::RemoveRoles { account_id, roles })
                .await?;
            println!(
                "roles removed; revoked sessions: {}",
                sessions_list(&revoked)
            );
        }
        Command::AccountProvidersAdd { id, providers } => {
            provider::check(&providers)?;
            let (account_id, providers) = (parse_id(&id)?, providers.try_into()?);
            remote
                .call(account::AddProviders {
                    account_id,
                    providers,
                })
                .await?;
            println!("providers set");
        }
        Command::AccountProvidersRemove { id, kinds } => {
            let (account_id, kinds) = (parse_id(&id)?, kinds.try_into()?);
            remote
                .call(account::RemoveProviders { account_id, kinds })
                .await?;
            println!("providers removed");
        }
        Command::RoleAdd { role, file } => {
            let template = file.as_deref().map(read_template).transpose()?;
            let template = template.unwrap_or_default().try_into()?;
            let role = parse_role(role)?;
            remote.call(role::Add { role, template }).await?;
            println!("role added");
        }
        Command::RoleRemove { role } => {
            let revoked = remote
                .call(role::Remove {
                    role: parse_role(role)?,
                })
                .await?;
            println!(
                "role removed; revoked sessions: {}",
                sessions_list(&revoked)
            );
        }
        Command::RoleShow { role } => {
            let text = remote
                .call(role::Get {
                    role: parse_role(role)?,
                })
                .await?;
            std::io::stdout().write_all(&text)?;
        }
        Command::RoleCheck { role, file } => {
            let template = read_template(&file)?;
            let found = remote
                .call(role::Validate {
                    role: parse_role(role)?,
                    template: template.clone().try_into()?,
                })
                .await?;
            let text = String::from_utf8_lossy(&template);
            let name = file.display().to_string();
            let errors = lsp::report(&name, &text, &found.items);
            ensure!(errors == 0, "{name} has {errors} error(s)");
            println!("{name} is fine");
        }
        Command::Token {
            account,
            role,
            ttl,
            additional_device,
            deliver: Some(kind),
            ashd: _,
        } => {
            remote
                .call(token::Deliver {
                    account_id: parse_id(&account)?,
                    role: parse_role(role)?,
                    ttl: Ttl::from(ttl),
                    additional_device,
                    kind,
                })
                .await?;
            // On stdout like the invite would be, the secret is not in it.
            println!(
                "invite sent through {kind}, it works once and for {} minutes",
                INVITE_TTL_SECS / 60
            );
        }
        Command::Token {
            account,
            role,
            ttl,
            additional_device,
            deliver: None,
            ashd,
        } => {
            let token = remote
                .call(token::Generate {
                    account_id: parse_id(&account)?,
                    role: parse_role(role)?,
                    ttl: Ttl::from(ttl),
                    additional_device,
                })
                .await?;
            print_invite(&remote.profile, &remote.info, ashd, token)?;
        }
        Command::Invite {
            handle,
            deliver: Some(provider),
            ashd: _,
        } => {
            let kind = provider.kind();
            remote.call(admin::Deliver { handle, provider }).await?;
            // On stdout like the invite would be, the secret is not in it.
            println!(
                "invite sent through {kind}, it works once and for {} minutes",
                INVITE_TTL_SECS / 60
            );
        }
        Command::Invite {
            handle,
            ashd,
            deliver: None,
        } => {
            let token = remote.call(admin::Invite { handle }).await?;
            print_invite(&remote.profile, &remote.info, ashd, token)?;
        }
        Command::Tokens => {
            println!("{:<16} {:<80} {:<24} EXPIRES", "ID", "FOR", "");
            for t in &remote.tokens().await? {
                let (target, extra) = match &t.target {
                    token::Target::Account { account_id, role } => {
                        (format!("{account_id} as {role}"), t.additional_device)
                    }
                    token::Target::Admin { handle } => (format!("admin {handle}"), false),
                };
                let note = if extra { "additional device" } else { "" };
                println!(
                    "{:<16} {:<80} {:<24} {}",
                    t.id,
                    target,
                    note,
                    timefmt::utc(t.expires_at)
                );
            }
        }
        Command::TokenRevoke { id } => {
            let id = id.parse::<token::TokenId>()?;
            remote.call(token::Revoke { id }).await?;
            println!("token {id} revoked");
        }
        Command::Roles => {
            for role in remote.call(role::List {}).await?.iter() {
                println!("{role}");
            }
        }
        Command::Accounts => print!("{}", accounts_table(&remote.accounts().await?)),
        Command::Admins => print!("{}", admins_table(&remote.call(admin::List {}).await?)),
        Command::AdminRevoke { id } => {
            remote.call(admin::Revoke { id: parse_id(&id)? }).await?;
            println!("admin revoked");
        }
        Command::Sessions { account, role } => {
            let account = account.as_deref().map(parse_id).transpose()?;
            let role = role.map(parse_role).transpose()?;
            println!("{:<40} {:<40} {:<24} EXPIRES", "SESSION", "ACCOUNT", "ROLE");
            for s in &remote.sessions(account, role).await? {
                println!(
                    "{:<40} {:<40} {:<24} {}",
                    s.id,
                    s.account_id,
                    s.role,
                    timefmt::utc(s.expires_at)
                );
            }
        }
        Command::SessionRevoke { id } => {
            remote
                .call(session::Revoke {
                    session_id: parse_id(&id)?,
                })
                .await?;
            println!("session revoked");
        }
    }
    Ok(())
}

pub(crate) fn accounts_table(accounts: &[account::Summary]) -> String {
    fn list<T: ToString>(items: &[T]) -> String {
        match items {
            [] => "-".to_owned(),
            items => items.iter().map(T::to_string).collect::<Vec<_>>().join(","),
        }
    }

    let mut out = format!("{:<40} {:<32} {}\n", "ID", "ROLES", "PROVIDERS");
    for a in accounts {
        out.push_str(&format!(
            "{:<40} {:<32} {}\n",
            a.id,
            list(&a.roles),
            list(&a.providers)
        ));
    }
    out
}

fn admins_table(admins: &[admin::AdminInfo]) -> String {
    let mut out = format!(
        "{:<40} {:<24} {:<22} {}\n",
        "ID", "HANDLE", "EXPIRES", "REVOKED"
    );
    for a in admins {
        out.push_str(&format!(
            "{:<40} {:<24} {:<22} {}\n",
            a.id,
            a.handle,
            timefmt::utc(a.not_after),
            if a.revoked { "yes" } else { "no" }
        ));
    }
    out
}

/// Writes the invite on stdout (it is a secret, notes go to stderr).
fn print_invite(
    profile: &Profile,
    info: &Info,
    ashd: Option<String>,
    token: ash_types::Token,
) -> Result<()> {
    let invite = make_invite(profile, info, ashd, token, timefmt::now_unix())?;
    eprintln!(
        "Invite below: single use, valid for {} minutes. Hand it over out of band; it is a secret.",
        INVITE_TTL_SECS / 60
    );
    println!("{}", invite.format());
    Ok(())
}

pub(crate) fn make_invite(
    profile: &Profile,
    info: &Info,
    ashd: Option<String>,
    token: ash_types::Token,
    now: u64,
) -> Result<Invite> {
    let ashd = ashd.or_else(|| info.ashd.clone());
    if let Some(ashd) = &ashd {
        tls::split_host_port(ashd).context("bad ashd address")?;
    }
    Ok(Invite {
        authd: info.authd.clone(),
        ashd,
        token: String::from(token),
        expires_at: now + INVITE_TTL_SECS,
        root_ca: profile.root_pem()?,
    })
}

/// Copies the credentials `authd install` made into the profile for `authd`.
fn import(root: &Path, name: Option<&str>, authd: &str, dir: &Path) -> Result<()> {
    tls::split_host_port(authd).context("bad --authd address")?;
    let name = match name {
        Some(name) => name.to_owned(),
        None => profile::default_name(authd)?,
    };
    let profile = Profile::at(root, &name)?;

    let read = |file: &str| {
        let path = dir.join(file);
        fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))
    };
    let (crt, key, root_pem) = (read("admin.crt")?, read("admin.key")?, read(ROOT_FILE)?);

    // Refuse anything that is not usable before touching the profile.
    let chain = tls::certs_from_pem(crt.as_bytes()).context("bad admin.crt")?;
    let claims = x509::claims(&chain).context("admin.crt is not a valid admin certificate")?;
    if !matches!(claims.subject, Subject::Admin { .. }) {
        bail!("admin.crt is not an administrator certificate");
    }
    tls::key_from_pem(key.as_bytes()).context("bad admin.key")?;
    tls::roots_from_pem(root_pem.as_bytes()).context("bad root.crt")?;
    profile::ensure_fresh(claims.not_after, SystemTime::now())?;

    let ashd = profile.info().ok().and_then(|info| info.ashd);
    profile.create()?;
    profile.store_identity(ADMIN_STEM, &crt, &key)?;
    profile.write(ROOT_FILE, root_pem.as_bytes(), 0o644)?;
    profile.write_info(&Info {
        authd: authd.to_owned(),
        ashd,
    })?;

    println!(
        "Imported the admin credentials into profile `{}`.",
        profile.name()
    );
    println!(
        "Expires:     {}",
        timefmt::expiry(claims.not_after, SystemTime::now())
    );
    println!("Private key: {}", profile.path("admin.key").display());
    println!(
        "The originals in {} still hold the key, remove them once you have verified the import.",
        dir.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use ash_types::{AccountId, AdminId};
    use clap::Parser as _;

    use super::*;
    use crate::invite::tests::root_pem;

    mod role_definitions {
        use super::*;

        fn file(content: &[u8]) -> (tempfile::TempDir, PathBuf) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ro.toml");
            fs::write(&path, content).unwrap();
            (dir, path)
        }

        #[test]
        fn a_definition_is_sent_as_it_is() {
            let (_dir, path) = file(b"role = \"ro\"\n");
            assert_eq!(read_template(&path).unwrap(), b"role = \"ro\"\n");
        }

        #[test]
        fn empty_and_oversized_definitions_are_refused_here() {
            let (_dir, path) = file(b"");
            assert!(
                read_template(&path)
                    .unwrap_err()
                    .to_string()
                    .contains("empty")
            );
            let (_dir, path) = file(&vec![b'#'; ash_role::MAX_TEMPLATE_LEN + 1]);
            assert!(
                read_template(&path)
                    .unwrap_err()
                    .to_string()
                    .contains("at most")
            );
            let (_dir, path) = file(&vec![b'#'; ash_role::MAX_TEMPLATE_LEN]);
            assert!(read_template(&path).is_ok());
        }

        #[test]
        fn a_missing_file_says_which() {
            let err = read_template(Path::new("/nonexistent/ro.toml")).unwrap_err();
            assert!(err.to_string().contains("/nonexistent/ro.toml"), "{err}");
        }

        #[test]
        fn the_file_is_optional_on_the_command_line() {
            let with = Cli::try_parse_from(["x", "role-add", "--role", "ro", "--file", "ro.toml"]);
            let without = Cli::try_parse_from(["x", "role-add", "--role", "ro"]);
            assert!(with.is_ok() && without.is_ok());
        }
    }

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        admin: Args,
    }

    fn parse(args: &[&str]) -> Result<Command, clap::Error> {
        Cli::try_parse_from(std::iter::once("admin").chain(args.iter().copied()))
            .map(|cli| cli.admin.command)
    }

    #[test]
    fn ids_and_roles_are_validated() {
        assert_eq!(
            parse_id::<ash_types::Id>("42").unwrap(),
            ash_types::Id::from(42u128)
        );
        assert!(parse_id::<ash_types::Id>("x").is_err());
        assert!(parse_id::<ash_types::Id>("-1").is_err());
        assert!(parse_id::<AccountId>("7").is_ok());
        assert!(parse_role("ro".to_owned()).is_ok());
        assert!(parse_role("../etc".to_owned()).is_err());
        assert!(parse_role("RO".to_owned()).is_err());
    }

    #[test]
    fn the_accounts_table_has_roles_and_kinds_and_dashes_for_nothing() {
        let accounts = [
            account::Summary {
                id: AccountId::from(7u128),
                roles: vec![Role::from("ro"), Role::from("dev")]
                    .try_into()
                    .unwrap(),
                providers: vec![Kind::Email, Kind::Slack].try_into().unwrap(),
            },
            account::Summary {
                id: AccountId::from(8u128),
                roles: Default::default(),
                providers: Default::default(),
            },
        ];
        let table = accounts_table(&accounts);
        let lines: Vec<_> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("ID") && lines[0].ends_with("PROVIDERS"));
        assert!(lines[1].starts_with('7') && lines[1].contains("ro,dev"));
        assert!(lines[1].ends_with("email,slack"));
        assert!(lines[2].starts_with('8') && lines[2].ends_with(" -"));
        assert_eq!(accounts_table(&[]).lines().count(), 1, "just the header");
    }

    #[test]
    fn command_line_shapes() {
        let Command::AccountAdd { roles, providers } = parse(&[
            "account-add",
            "--role",
            "ro",
            "--role",
            "dev,ops",
            "--provider",
            "email=bob@example.com",
            "--provider",
            "ntfy=bob-topic-1",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!(roles, ["ro", "dev", "ops"]);
        assert_eq!(
            providers.iter().map(Provider::kind).collect::<Vec<_>>(),
            [Kind::Email, Kind::Ntfy]
        );
        assert!(
            parse(&["account-add", "--provider", "email=a@b.c"]).is_err(),
            "role is required"
        );
        assert!(
            parse(&["account-add", "--email", "a@b", "--role", "ro"]).is_err(),
            "the email is a provider now"
        );
        assert!(
            parse(&["account-add", "--role", "ro", "--provider", "sms=555"]).is_err(),
            "unknown kinds are refused before anything is sent"
        );
        assert!(matches!(parse(&["accounts"]).unwrap(), Command::Accounts));
        assert!(matches!(parse(&["roles"]).unwrap(), Command::Roles));
        assert!(matches!(parse(&["tokens"]).unwrap(), Command::Tokens));
        let Command::TokenRevoke { id } =
            parse(&["token-revoke", "--id", "000000000000abcd"]).unwrap()
        else {
            panic!("not token-revoke")
        };
        assert_eq!(id, "000000000000abcd");
        let Command::Sessions { account, role } =
            parse(&["sessions", "--account", "7", "--role", "ops"]).unwrap()
        else {
            panic!("not sessions")
        };
        assert_eq!(
            (account.as_deref(), role.as_deref()),
            (Some("7"), Some("ops"))
        );
        // every filter is optional
        assert!(matches!(
            parse(&["sessions"]).unwrap(),
            Command::Sessions {
                account: None,
                role: None
            }
        ));
        let Command::AccountProvidersRemove { kinds, .. } = parse(&[
            "account-providers-remove",
            "--id",
            "7",
            "--kind",
            "email,ntfy",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!(kinds, [Kind::Email, Kind::Ntfy]);
        let Command::Token {
            ttl,
            additional_device,
            ..
        } = parse(&["token", "--account", "7", "--role", "ro"]).unwrap()
        else {
            panic!()
        };
        assert_eq!((ttl, additional_device), (28800, false));

        let Command::Token { deliver, .. } = parse(&[
            "token",
            "--account",
            "7",
            "--role",
            "ro",
            "--deliver",
            "ntfy",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!(deliver, Some(Kind::Ntfy));
        assert!(
            parse(&[
                "token",
                "--account",
                "7",
                "--role",
                "ro",
                "--deliver",
                "sms"
            ])
            .is_err(),
            "an unknown provider is refused before anything is sent"
        );
        assert!(
            parse(&[
                "token",
                "--account",
                "7",
                "--role",
                "ro",
                "--deliver",
                "ntfy",
                "--ashd",
                "h:1"
            ])
            .is_err(),
            "the invite's addresses are authd's when it delivers"
        );
        // an administrator's invite is addressed on the command line, and
        // checked like an account's provider
        let Command::Invite { deliver, .. } = parse(&[
            "invite",
            "--handle",
            "carol",
            "--deliver",
            "ntfy=carol-topic",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!(
            deliver,
            Some(Provider::new(Kind::Ntfy, "carol-topic").unwrap())
        );
        for bad in [
            "sms=1",
            "ntfy",
            "email=not-an-address",
            "ntfy=a/b",
            "email=a@b.org\r\nBcc: x@y.org",
        ] {
            assert!(
                parse(&["invite", "--handle", "carol", "--deliver", bad]).is_err(),
                "{bad:?}"
            );
        }
        assert!(
            parse(&[
                "invite",
                "--handle",
                "carol",
                "--deliver",
                "ntfy=carol-topic",
                "--ashd",
                "h:1"
            ])
            .is_err()
        );
        // and still printable, as before
        assert!(matches!(
            parse(&["invite", "--handle", "carol"]).unwrap(),
            Command::Invite { deliver: None, .. }
        ));
        // there is no way to pass a token or invite on the command line
        assert!(parse(&["token", "--account", "7", "--role", "ro", "--token", "x"]).is_err());
    }

    fn profile_with_root(dir: &Path, ashd: Option<&str>) -> (Profile, Info, String) {
        let profile = Profile::at(dir, "p").unwrap();
        profile.create().unwrap();
        let pem = root_pem();
        profile.write(ROOT_FILE, pem.as_bytes(), 0o644).unwrap();
        let info = Info {
            authd: "authd.example.com:7000".to_owned(),
            ashd: ashd.map(str::to_owned),
        };
        profile.write_info(&info).unwrap();
        (profile, info, pem)
    }

    #[test]
    fn invites_carry_the_profile_data() {
        let tmp = tempfile::tempdir().unwrap();
        let (profile, info, pem) = profile_with_root(tmp.path(), Some("ashd.example.com:2222"));
        let token = || ash_types::Token::from("tok");

        let invite = make_invite(&profile, &info, None, token(), 1000).unwrap();
        assert_eq!(invite.authd, "authd.example.com:7000");
        assert_eq!(invite.ashd.as_deref(), Some("ashd.example.com:2222"));
        assert_eq!(invite.token, "tok");
        assert_eq!(invite.expires_at, 1600);
        assert_eq!(invite.root_ca, pem);
        // it round-trips through the string form the client reads
        assert_eq!(
            crate::invite::parse(&invite.format(), 1000).unwrap(),
            invite
        );

        let other = make_invite(
            &profile,
            &info,
            Some("[::1]:2222".to_owned()),
            token(),
            1000,
        );
        assert_eq!(other.unwrap().ashd.as_deref(), Some("[::1]:2222"));
        assert!(make_invite(&profile, &info, Some("nope".to_owned()), token(), 1000).is_err());
    }

    #[test]
    fn import_rejects_bad_input_and_changes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("src");
        fs::create_dir(&source).unwrap();
        let root = tmp.path().join("cfg");

        // missing files
        assert!(import(&root, None, "authd:7000", &source).is_err());
        // present but garbage
        for f in ["admin.crt", "admin.key", "root.crt"] {
            fs::write(source.join(f), "garbage").unwrap();
        }
        assert!(import(&root, None, "authd:7000", &source).is_err());
        // bad address, bad profile name
        assert!(import(&root, None, "authd", &source).is_err());
        assert!(import(&root, Some("../x"), "authd:7000", &source).is_err());
        assert!(!root.exists());
    }

    #[test]
    fn import_stores_the_admin_identity() {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
        };

        let ca_params = |cn: &str| {
            let mut params = CertificateParams::new(vec![]).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
            params
        };
        let root_params = ca_params("ASH Root CA");
        let root_key = KeyPair::generate().unwrap();
        let root_cert = root_params.clone().self_signed(&root_key).unwrap();
        let root = Issuer::new(root_params, root_key);

        let admin_params = ca_params(ash_identity::ADMIN_CA_COMMON_NAME);
        let admin_key = KeyPair::generate().unwrap();
        let admin_cert = admin_params.clone().signed_by(&admin_key, &root).unwrap();
        let admin_ca = Issuer::new(admin_params, admin_key);

        let mut leaf = CertificateParams::new(vec![]).unwrap();
        leaf.subject_alt_names = vec![SanType::URI(
            ash_identity::admin_uri(AdminId::from(42u128))
                .try_into()
                .unwrap(),
        )];
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf.signed_by(&leaf_key, &admin_ca).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("src");
        fs::create_dir(&source).unwrap();
        fs::write(
            source.join("admin.crt"),
            format!("{}{}", leaf_cert.pem(), admin_cert.pem()),
        )
        .unwrap();
        fs::write(source.join("admin.key"), leaf_key.serialize_pem()).unwrap();
        fs::write(source.join("root.crt"), root_cert.pem()).unwrap();

        let config = tmp.path().join("cfg");
        import(&config, None, "authd.example.com:7000", &source).unwrap();
        // importing again replaces the files
        import(&config, None, "authd.example.com:7000", &source).unwrap();

        let profile = Profile::select(&config, None).unwrap();
        assert_eq!(profile.name(), "authd.example.com_7000");
        assert_eq!(profile.info().unwrap().authd, "authd.example.com:7000");
        assert_eq!(
            fs::metadata(profile.path("admin.key")).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(profile.root_pem().unwrap(), root_cert.pem());
        assert!(profile.roles().is_empty(), "an admin cert is not a role");
        let identity = load_admin(&profile, SystemTime::now()).unwrap();
        assert_eq!(identity.chain.len(), 2);
        tls::connector(profile.roots().unwrap(), Some(identity)).unwrap();
        // an admin certificate is not a session certificate
        assert!(crate::connect::load_session(&profile, "admin", SystemTime::now()).is_err());
    }

    #[test]
    fn admins_table_lists_each_admin() {
        let table = admins_table(&[admin::AdminInfo {
            id: AdminId::from(5u128),
            handle: "alice".to_owned(),
            not_after: 1_000_000_000,
            revoked: true,
        }]);
        let lines: Vec<_> = table.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("ID"));
        assert!(
            lines[1].contains("alice")
                && lines[1].contains("2001-09-09")
                && lines[1].ends_with("yes")
        );
    }

    #[test]
    fn missing_admin_cert_is_explained() {
        let tmp = tempfile::tempdir().unwrap();
        let (profile, _, _) = profile_with_root(tmp.path(), None);
        let err = load_admin(&profile, SystemTime::now()).err().unwrap();
        assert!(err.to_string().contains("no admin certificate"), "{err}");
        // keep the mode helper honest for the dir we made
        assert_eq!(fs::metadata(profile.dir()).unwrap().mode() & 0o777, 0o700);
    }
}
