//! Starting a shell on a PTY, as another user, inside a cgroup and a sandbox.
//!
//! `ash-priv` is multi-threaded, and between `fork` and `exec` such a process
//! can only do what needs no allocation. Putting a shell in a sandbox needs
//! more than that, so the shell is not forked here: `ash-priv` starts itself
//! again as `sandbox-init` (see [`crate::sandbox::init`]) and hands it what to
//! do. What is cheap stays in the fork, in this order, before `exec`:
//!
//! 1. `setsid`, and make the PTY the controlling terminal (with a PID
//!    namespace the shell does that itself, in the namespace)
//! 2. write `0` to the cgroup's `cgroup.procs`, which moves the writer itself
//!    into the cgroup (the file is opened before the fork), so the helper and
//!    everything it starts are in the cgroup from the first instruction
//! 3. let the helper inherit its two descriptors: the [`Spec`] and the status
//!    pipe
//!
//! The helper does the rest and starts the shell. It fails closed, and it says
//! so **before** this function returns: if any layer of the sandbox could not be
//! made, there is an error here, no shell, and no terminal handed to anyone.

use std::{
    fs::OpenOptions,
    io::Write as _,
    os::fd::{AsRawFd as _, OwnedFd},
    path::PathBuf,
    process::Stdio,
    time::Duration,
};

use api::{privileged::Pid, term::Size};
use nix::{
    fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
    pty::{Winsize, openpty},
    sys::memfd::{MFdFlags, memfd_create},
    unistd::{Gid, Uid, fchown, lseek, pipe2},
};
use tokio::{
    io::AsyncReadExt as _,
    net::unix::pipe::Receiver,
    process::{Child, Command},
};

use crate::{
    Error, Result,
    sandbox::{Layers, Spec, init},
};

const PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const TERM: &str = "xterm-256color";

/// How long the helper has to make the sandbox and start the shell.
const START_TIMEOUT: Duration = Duration::from_secs(15);

pub struct Plan {
    pub user: String,
    pub shell: PathBuf,
    pub home: PathBuf,
    /// The ids to become. `None` only in tests, it keeps the shell as the
    /// current user.
    pub switch: Option<(Uid, Gid)>,
    pub size: Size,
    /// The `cgroup.procs` file of the session's cgroup. The shell is moved
    /// into it before it does anything else. `None` only in tests.
    pub cgroup_procs: Option<PathBuf>,
    /// The sandbox, as the role asks for it.
    pub layers: Layers,
    /// The `ash-priv` binary to start as the helper: this very program.
    pub helper: PathBuf,
}

pub struct Spawned {
    pub child: Child,
    /// The terminal, to be handed to `ashd`.
    pub master: OwnedFd,
    pub pid: Pid,
}

/// The environment of a shell, nothing is inherited from `ash-priv`.
pub fn environment(plan: &Plan) -> Vec<(&'static str, String)> {
    vec![
        ("HOME", plan.home.display().to_string()),
        ("USER", plan.user.clone()),
        ("LOGNAME", plan.user.clone()),
        ("SHELL", plan.shell.display().to_string()),
        ("PATH", PATH.to_owned()),
        ("TERM", TERM.to_owned()),
    ]
}

fn cloexec(fd: &impl std::os::fd::AsFd) -> Result<()> {
    fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    Ok(())
}

/// What the helper is told: a memfd with the [`Spec`] in it, read from the start.
fn spec_file(plan: &Plan) -> Result<OwnedFd> {
    let spec = Spec {
        shell: plan.shell.clone(),
        home: plan.home.clone(),
        env: environment(plan)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
        switch: plan.switch.map(|(u, g)| (u.as_raw(), g.as_raw())),
        layers: plan.layers.clone(),
    };
    let fd = memfd_create(c"ash-sandbox-spec", MFdFlags::MFD_CLOEXEC)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(&serde_json::to_vec(&spec).map_err(|e| Error::Sandbox(e.to_string()))?)?;
    lseek(&file, 0, nix::unistd::Whence::SeekSet)?;
    Ok(file.into())
}

/// Starts the shell, in its sandbox. Only returns once the shell is running or
/// the reason it is not is known.
pub async fn spawn(plan: &Plan) -> Result<Spawned> {
    let size = plan.size.clamped();
    let winsize = Winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pty = openpty(Some(&winsize), None)?;
    // Neither end may leak into the shell through exec; stdio is dup'd.
    cloexec(&pty.master)?;
    cloexec(&pty.slave)?;
    if let Some((uid, gid)) = plan.switch {
        // The user must be able to use its terminal.
        fchown(&pty.slave, Some(uid), Some(gid))?;
        nix::sys::stat::fchmod(&pty.slave, nix::sys::stat::Mode::from_bits_truncate(0o620))?;
    }

    // Opened here, a failure must stop everything before a child exists.
    let procs = plan
        .cgroup_procs
        .as_ref()
        .map(|path| OpenOptions::new().write(true).open(path))
        .transpose()
        .map_err(Error::CgroupProcs)?;
    let procs_fd = procs.as_ref().map(|f| f.as_raw_fd());

    let spec = spec_file(plan)?;
    let (status_read, status_write) = pipe2(OFlag::O_CLOEXEC)?;
    // only the read end is polled by the runtime
    fcntl(&status_read, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    let (spec_fd, status_fd) = (spec.as_raw_fd(), status_write.as_raw_fd());
    // With a PID namespace the shell takes the terminal itself, as the leader
    // of a session of its own *inside* it (see `sandbox::init`): a shell in the
    // namespace whose process group has its leader outside it has no process
    // group number (`getpgrp()` is 0), and an interactive shell then cannot give
    // the terminal back when it exits ("Cannot set tty process group", status 2).
    let terminal_is_the_shells = plan.layers.namespaces.pid;

    let mut command = Command::new(&plan.helper);
    command
        .arg(init::SUBCOMMAND)
        .arg(spec_fd.to_string())
        .arg(status_fd.to_string())
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(pty.slave.try_clone()?))
        .stdout(Stdio::from(pty.slave.try_clone()?))
        .stderr(Stdio::from(pty.slave))
        .kill_on_drop(true);

    // SAFETY: the closure only calls async-signal-safe functions (raw
    // syscalls) and does not allocate, it runs between fork and exec.
    unsafe {
        command.pre_exec(move || {
            use std::io::Error as E;

            if libc::setsid() < 0 {
                return Err(E::last_os_error());
            }
            if !terminal_is_the_shells && libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(E::last_os_error());
            }
            if let Some(fd) = procs_fd {
                // "0" means the calling process.
                if libc::write(fd, b"0".as_ptr().cast(), 1) != 1 {
                    return Err(E::last_os_error());
                }
            }
            // the helper's, and nobody else's: they are `CLOEXEC` in `ash-priv`
            // so that no other session's fork can inherit them
            for fd in [spec_fd, status_fd] {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(E::last_os_error());
                }
            }
            Ok(())
        });
    }

    let mut child = command.spawn().map_err(Error::Spawn)?;
    drop(command);
    drop(procs);
    drop(spec);
    // the helper's copies are the only ones that count: end-of-file on the
    // status pipe is the shell having started
    drop(status_write);

    let pid = Pid::new(child.id().ok_or(Error::ShellExited)? as i32);
    if let Err(err) = started(status_read).await {
        let _ = child.start_kill();
        let _ = child.wait().await;
        return Err(err);
    }
    Ok(Spawned {
        child,
        master: pty.master,
        pid,
    })
}

/// Waits for the helper to say that the shell runs (end of the status pipe) or
/// why it does not (whatever is written to it).
async fn started(status: OwnedFd) -> Result<()> {
    let mut status = Receiver::from_owned_fd(status).map_err(Error::Io)?;
    let mut said = vec![];
    let read = tokio::time::timeout(START_TIMEOUT, async {
        // bounded: a helper that babbles is not trusted with memory
        (&mut status).take(4096).read_to_end(&mut said).await
    })
    .await;
    match read {
        Ok(Ok(_)) if said.is_empty() => Ok(()),
        Ok(Ok(_)) => Err(Error::Sandbox(
            String::from_utf8_lossy(&said).trim().to_owned(),
        )),
        Ok(Err(err)) => Err(Error::Io(err)),
        Err(_) => Err(Error::Sandbox(format!(
            "the sandbox was not ready after {START_TIMEOUT:?}"
        ))),
    }
}
