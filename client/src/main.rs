//! `ash`: the ASH client. Enrol for a certificate, open shells, administer
//! authd.

use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod admin;
mod authd;
mod connect;
mod enrol;
mod error;
mod invite;
mod lsp;
mod ops;
mod profile;
mod timefmt;
mod tls;
mod web;

#[derive(Parser)]
#[command(name = "ash", version)]
#[command(about = "ASH secure shell client with mTLS role-based authentication")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Redeem an invite for a certificate (the invite is read from a file,
    /// stdin or a prompt, never from an argument).
    Enrol(enrol::Args),
    /// Open a shell on ashd with an enrolled role.
    Connect(connect::Args),
    /// Administer authd (accounts, roles, tokens, admins, sessions).
    Admin(admin::Args),
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let cli = Cli::parse();

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("error: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        match cli.command {
            Command::Enrol(args) => enrol::run(args).await.map(|()| 0),
            Command::Connect(args) => connect::run(args).await,
            Command::Admin(args) => admin::run(args).await.map(|()| 0),
        }
    });
    // A read of stdin cannot be cancelled, do not wait for it.
    runtime.shutdown_background();

    match result {
        Ok(status) => ExitCode::from(status),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
