//! `ash-priv sandbox-init`: the process that puts a shell in its box.
//!
//! `ash-priv` is a multi-threaded async program, and between `fork` and `exec`
//! such a process may do only what is async-signal-safe: no allocation. That is
//! enough for a few syscalls and not for Landlock, seccomp and mounts. So the
//! shell is not forked by `ash-priv` itself: it re-executes the binary (as
//! `runc init` does), and this is what runs, in a fresh single-threaded
//! process where anything may be done. `ash-priv` does the cheap steps in
//! the fork (`setsid`, the terminal, joining the cgroup) and passes the rest as
//! a [`Spec`] through a file descriptor.
//!
//! In the helper, in this order:
//!
//! 1. a mount namespace and a PID namespace (`unshare`), the new PID namespace
//!    is entered by a child
//! 2. in it, as PID 1: make `/` private (or mounts would leak to the host),
//!    a private `/tmp` and `/proc`
//! 3. a child, the shell's process, still root: drop the **bounding** set of
//!    capabilities, open the Landlock paths and compile the seccomp programs
//!    (both need privileges to reach what they name or are easier with them)
//! 4. `setgroups`/`setgid`/`setuid`, check root cannot come back, clear every
//!    capability set
//! 5. `no_new_privs`, then Landlock, then **seccomp last** (it would refuse the
//!    calls above), then `exec`
//!
//! `no_new_privs` has to come before Landlock and seccomp, and they have to
//! come last, so steps 4 and 5 keep this order.
//!
//! With a PID namespace three processes stand: the outer helper, which waits;
//! PID 1 of the namespace, which reaps what the shell leaves behind and runs
//! no user code; and the shell. Each ends the way the one below it did, a
//! signal included, so `ash-priv` sees what the shell's fate really was. (PID 1
//! cannot raise a signal on itself, the kernel drops it: it tells the outer
//! process which signal killed the shell through a pipe, and that one, in the
//! host's namespace, raises it.)
//!
//! **Failing is closed.** The helper has a status pipe. Its write end is
//! `CLOEXEC` in the shell's process only: when the shell `exec`s it closes, and
//! `ash-priv` reading end-of-file knows the shell is running. If any step
//! fails, the reason is written to it, the shell never runs and `ash-priv`
//! gets the reason before it hands out a terminal.

use std::{
    ffi::OsString,
    fs::File,
    io::{Read as _, Write as _},
    os::{
        fd::{AsRawFd, FromRawFd as _, OwnedFd, RawFd},
        unix::process::CommandExt as _,
    },
    process::Command,
};

use nix::{
    fcntl::OFlag,
    mount::{MsFlags, mount},
    sched::{CloneFlags, unshare},
    sys::wait::{WaitStatus, waitpid},
    unistd::{ForkResult, Pid, fork, getppid, pipe2},
};

use super::{Namespaces, Spec, landlock, seccomp};
use crate::{Error, Result};

/// What the helper exits with when it could not even start the shell.
pub const EXIT_FAILED: i32 = 125;

/// The name `ash-priv` is invoked under to be this.
pub const SUBCOMMAND: &str = "sandbox-init";

/// `ash-priv sandbox-init <spec fd> <status fd>`. Never returns.
pub fn main(mut args: impl Iterator<Item = OsString>) -> ! {
    let fds = (|| -> Option<(RawFd, RawFd)> {
        let spec = args.next()?.to_str()?.parse().ok()?;
        let status = args.next()?.to_str()?.parse().ok()?;
        Some((spec, status))
    })();
    let Some((spec_fd, status_fd)) = fds else {
        eprintln!("usage: ash-priv {SUBCOMMAND} <spec fd> <status fd>");
        std::process::exit(EXIT_FAILED);
    };
    // The fds are ours: `ash-priv` made them for this process.
    let spec = read_spec(spec_fd);
    let mut status = Status::new(status_fd);
    let spec = match spec {
        Ok(spec) => spec,
        Err(err) => fail(&mut status, "reading the spec", &err),
    };
    // A hostile signal from the shell is the point of the record: no cores.
    unsafe {
        libc::setrlimit(
            libc::RLIMIT_CORE,
            &libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            },
        );
    }
    match outer(&spec, &mut status) {
        Ok(never) => match never {},
        Err(err) => fail(&mut status, "starting", &err),
    }
}

fn read_spec(fd: RawFd) -> Result<Spec> {
    let mut text = vec![];
    // SAFETY: see `main`.
    unsafe { File::from_raw_fd(fd) }
        .read_to_end(&mut text)
        .map_err(|e| Error::Sandbox(format!("spec: {e}")))?;
    serde_json::from_slice(&text).map_err(|e| Error::Sandbox(format!("spec: {e}")))
}

/// The write end of the status pipe. Anything written is a failure.
///
/// It is one value with one owner: giving it up is [`Status::close`], which
/// drops the file. (Closing the raw descriptor behind its back is a double close
/// that Rust's I/O safety check aborts the process for, silently.)
struct Status(Option<File>);

impl Status {
    fn new(fd: RawFd) -> Self {
        // SAFETY: the descriptor is ours, `ash-priv` made it for this process.
        Self(Some(unsafe { File::from_raw_fd(fd) }))
    }

    /// One short line: a write this small is atomic.
    fn report(&mut self, text: &str) {
        let mut line: String = text.chars().take(480).collect();
        line.push('\n');
        if let Some(file) = &mut self.0 {
            let _ = file.write_all(line.as_bytes());
        }
    }

    /// Gives up this process's copy, so that only the shell's own process
    /// keeps the pipe open and its closing means the shell started.
    fn close(&mut self) {
        self.0 = None;
    }

    fn fd(&self) -> Option<RawFd> {
        self.0.as_ref().map(AsRawFd::as_raw_fd)
    }
}

fn fail(status: &mut Status, stage: &str, err: &Error) -> ! {
    status.report(&format!("{SUBCOMMAND}: {stage}: {err}"));
    std::process::exit(EXIT_FAILED)
}

/// Where a process goes when it has nothing more to do: it ends the way
/// `status` says, a signal included.
fn end_like(status: WaitStatus) -> ! {
    match status {
        WaitStatus::Exited(_, code) => std::process::exit(code),
        WaitStatus::Signaled(_, signal, _) => die_of(signal as i32),
        _ => std::process::exit(EXIT_FAILED),
    }
}

/// Ends the process by `signal`, as the shell was ended.
fn die_of(signal: i32) -> ! {
    // SAFETY: restoring the default action and raising are plain syscalls.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
    std::process::exit(128 + signal)
}

/// The outer process: the namespaces, and the child that enters the PID one.
fn outer(spec: &Spec, status: &mut Status) -> Result<std::convert::Infallible> {
    let ns = spec.layers.namespaces;
    // If `ash-priv` dies, the helper dies with it, and its children after it.
    // (Its signal is sent when the *thread* that forked it ends, and the
    // runtime's worker threads live as long as the runtime.)
    die_with_parent(None)?;
    let mut flags = CloneFlags::empty();
    if ns.mount {
        flags |= CloneFlags::CLONE_NEWNS;
    }
    if ns.pid {
        flags |= CloneFlags::CLONE_NEWPID;
    }
    if !flags.is_empty() && !ns.shape_only {
        unshare(flags).map_err(|e| Error::Sandbox(format!("unshare: {e}")))?;
    }
    if !ns.pid {
        return init(spec, status, None);
    }
    let (fate_read, fate_write) =
        pipe2(OFlag::O_CLOEXEC).map_err(|e| Error::Sandbox(format!("pipe: {e}")))?;
    // `unshare(CLONE_NEWPID)` is for the children: the first is PID 1.
    // SAFETY: single-threaded.
    match unsafe { fork() }.map_err(|e| Error::Sandbox(format!("fork: {e}")))? {
        ForkResult::Child => {
            drop(fate_read);
            init(spec, status, Some(fate_write))
        }
        ForkResult::Parent { child } => {
            drop(fate_write);
            // Only the shell's own process keeps the write end: when it
            // `exec`s, `ash-priv` reads end-of-file.
            status.close();
            let status = wait_for(child);
            match signal_from(fate_read) {
                Some(signal) => die_of(signal),
                None => end_like(status),
            }
        }
    }
}

/// The signal PID 1 reported the shell died of, if it did.
fn signal_from(fate: OwnedFd) -> Option<i32> {
    let mut byte = [0u8; 1];
    // PID 1 has exited, so this does not wait: there is a byte or end-of-file.
    match File::from(fate).read(&mut byte) {
        Ok(1) if byte[0] > 0 => Some(i32::from(byte[0])),
        _ => None,
    }
}

fn wait_for(child: Pid) -> WaitStatus {
    loop {
        match waitpid(child, None) {
            Err(nix::errno::Errno::EINTR) => continue,
            Ok(status @ (WaitStatus::Exited(..) | WaitStatus::Signaled(..))) => return status,
            Ok(_) => continue,
            Err(_) => return WaitStatus::Exited(child, EXIT_FAILED),
        }
    }
}

/// PID 1 of the namespace (or the only process, without one): the mounts, then
/// the shell's process. With a PID namespace this one stays, root and with its
/// capabilities, to reap orphans, and never runs anything of the user's.
fn init(
    spec: &Spec,
    status: &mut Status,
    fate: Option<OwnedFd>,
) -> Result<std::convert::Infallible> {
    let ns = spec.layers.namespaces;
    // (`getppid` is 0 here: the parent is outside the new PID namespace)
    die_with_parent(None)?;
    if ns.mount && !ns.shape_only {
        mounts(&ns)?;
    }
    if !ns.pid {
        return shell(spec, status, fate);
    }
    // SAFETY: single-threaded.
    match unsafe { fork() }.map_err(|e| Error::Sandbox(format!("fork: {e}")))? {
        ForkResult::Child => shell(spec, status, fate),
        ForkResult::Parent { child } => {
            status.close();
            reap_until(child, fate)
        }
    }
}

/// Waits for everything that exits, until the shell does: the processes it
/// left behind are this one's children now, and a zombie is not an option.
fn reap_until(shell: Pid, fate: Option<OwnedFd>) -> ! {
    loop {
        match waitpid(None, None) {
            Ok(WaitStatus::Exited(pid, code)) if pid == shell => std::process::exit(code),
            Ok(WaitStatus::Signaled(pid, signal, _)) if pid == shell => {
                // we cannot raise it on ourselves: say it to the outer process
                if let Some(fate) = fate {
                    let _ = File::from(fate).write_all(&[signal as i32 as u8]);
                }
                std::process::exit(128 + signal as i32)
            }
            Ok(_) | Err(nix::errno::Errno::EINTR) => continue,
            // nothing left to wait for, and the shell was not seen: gone
            Err(_) => std::process::exit(EXIT_FAILED),
        }
    }
}

/// If the process above dies, so does this one: nothing outlives `ash-priv`'s
/// view of the session. (The cgroup is the backstop.) The kernel clears this on
/// a change of uid, so the shell sets it again after it has become its user.
fn die_with_parent(expected: Option<Pid>) -> Result<()> {
    // SAFETY: plain prctl.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } < 0 {
        return Err(Error::Sandbox("pdeathsig".to_owned()));
    }
    // It could have died before the call.
    if let Some(parent) = expected
        && getppid() != parent
    {
        return Err(Error::Sandbox("the parent process is gone".to_owned()));
    }
    Ok(())
}

/// The private `/tmp` and `/proc`. `/` is made private first: a mount that
/// propagated would appear on the host.
fn mounts(ns: &Namespaces) -> Result<()> {
    let step = |what: &str, result: nix::Result<()>| {
        result.map_err(|e| Error::Sandbox(format!("{what}: {e}")))
    };
    step(
        "making / private",
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        ),
    )?;
    step(
        "mounting /tmp",
        mount(
            Some("tmpfs"),
            "/tmp",
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some(format!("size={},mode=1777", ns.tmp_bytes).as_str()),
        ),
    )?;
    if ns.pid {
        // mounted by a process *in* the PID namespace: it shows that one
        step(
            "mounting /proc",
            mount(
                Some("proc"),
                "/proc",
                Some("proc"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
                None::<&str>,
            ),
        )?;
    }
    Ok(())
}

/// The shell's process: what it is allowed to be, then the shell.
fn shell(
    spec: &Spec,
    status: &mut Status,
    fate: Option<OwnedFd>,
) -> Result<std::convert::Infallible> {
    // only this process keeps the pipe across `exec`'s closing of it
    let status_fd = status
        .fd()
        .ok_or_else(|| Error::Sandbox("no status pipe".to_owned()))?;
    set_cloexec(status_fd)?;
    let parent = getppid();

    // In a PID namespace the shell is the leader of a session of its own, with
    // the terminal as its controlling one. The process group it was born into
    // has its leader outside the namespace and no number in it: `getpgrp()` is 0
    // and an interactive shell cannot give the terminal back when it exits.
    if spec.layers.namespaces.pid {
        take_the_terminal()?;
    }

    // Nothing of `ash-priv`'s may reach the shell: every descriptor but the
    // terminal and the status pipe goes, **first**, before anything else here
    // opens one that must stay (Landlock's ruleset and paths). What this process
    // still owns as a value is dropped before the raw sweep, not after: closing
    // a descriptor behind an owner's back is a double close that Rust's I/O
    // safety check aborts the process for.
    drop(fate);
    close_other_fds(status_fd);

    // as root: what needs the privilege to reach what it names
    drop_bounding_set()?;
    let landlock = spec
        .layers
        .landlock
        .as_ref()
        .map(landlock::prepare)
        .transpose()?;

    if let Some((uid, gid)) = spec.switch {
        become_user(uid, gid)?;
    }
    // the uid change cleared it: if whatever started the shell is gone, so is
    // the shell
    die_with_parent(Some(parent))?;

    // SAFETY: plain prctl.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        return Err(Error::Sandbox("no_new_privs".to_owned()));
    }
    if let Some(landlock) = landlock {
        landlock.enforce()?;
    }
    // last: it would refuse some of what the steps above did
    if let Some(policy) = &spec.layers.seccomp {
        seccomp::apply(policy)?;
    }

    let name = spec
        .shell
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sh".to_owned());
    // `exec` only returns when it failed
    let error = Command::new(&spec.shell)
        .arg0(format!("-{name}"))
        .env_clear()
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&spec.home)
        .exec();
    Err(Error::Sandbox(format!(
        "exec {}: {error}",
        spec.shell.display()
    )))
}

/// `setsid`, then the terminal on descriptor 0 as the controlling one. Nothing
/// holds it (`ash-priv` left that to this process) so no privilege is needed.
fn take_the_terminal() -> Result<()> {
    let os = |what: &str| Error::Sandbox(format!("{what}: {}", std::io::Error::last_os_error()));
    // SAFETY: plain syscalls on descriptor 0.
    unsafe {
        if libc::setsid() < 0 {
            return Err(os("setsid"));
        }
        if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
            return Err(os("taking the terminal"));
        }
    }
    Ok(())
}

fn set_cloexec(fd: RawFd) -> Result<()> {
    // SAFETY: plain fcntl on an fd this process has.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(Error::Sandbox("cloexec".to_owned()));
    }
    Ok(())
}

/// Everything but the terminal (0, 1, 2) and the status pipe: nothing of
/// `ash-priv`'s may leak into a shell.
fn close_other_fds(keep: RawFd) {
    let Ok(dir) = std::fs::read_dir("/proc/self/fd") else {
        // no /proc: close what could plausibly be open
        for fd in 3..1024 {
            if fd != keep {
                // SAFETY: closing fds this process may or may not have.
                unsafe { libc::close(fd) };
            }
        }
        return;
    };
    let open: Vec<RawFd> = dir
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    for fd in open {
        if fd > 2 && fd != keep {
            // SAFETY: as above (this includes the directory's own, which is gone).
            unsafe { libc::close(fd) };
        }
    }
}

/// Takes every capability out of the bounding set, so no `exec` can ever put
/// one back. Needs `CAP_SETPCAP`, which `ash-priv`'s unit grants for this.
fn drop_bounding_set() -> Result<()> {
    for cap in 0.. {
        // SAFETY: plain prctl, EINVAL says the capability does not exist.
        let known = unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) };
        if known < 0 {
            break;
        }
        if known == 1 && unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } < 0 {
            return Err(Error::Sandbox(format!(
                "dropping capability {cap}: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

/// Becomes `uid`/`gid` and proves root cannot come back, then holds no
/// capability at all.
fn become_user(uid: u32, gid: u32) -> Result<()> {
    let os = |what: &str| Error::Sandbox(format!("{what}: {}", std::io::Error::last_os_error()));
    let groups = [gid];
    // SAFETY: plain syscalls.
    unsafe {
        if libc::setgroups(1, groups.as_ptr()) < 0 {
            return Err(os("setgroups"));
        }
        if libc::setgid(gid) < 0 {
            return Err(os("setgid"));
        }
        if libc::setuid(uid) < 0 {
            return Err(os("setuid"));
        }
        // It must be impossible to get root back (not when that is who we are).
        if uid != 0 && (libc::setuid(0) == 0 || libc::setgid(0) == 0) {
            return Err(Error::Sandbox("privileges could be regained".to_owned()));
        }
    }
    clear_capabilities()
}

/// Empties the effective, permitted, inheritable and ambient sets, then checks.
fn clear_capabilities() -> Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;

    let header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let mut data = [Data::default(); 2];
    // SAFETY: the structures are what `capset` and `capget` take.
    unsafe {
        if libc::syscall(libc::SYS_capset, &header, data.as_ptr()) < 0 {
            return Err(Error::Sandbox(format!(
                "capset: {}",
                std::io::Error::last_os_error()
            )));
        }
        // fails with EINVAL when the kernel has no ambient set: nothing to clear
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        );
        data = [Data {
            effective: 1,
            permitted: 1,
            inheritable: 1,
        }; 2];
        if libc::syscall(libc::SYS_capget, &header, data.as_mut_ptr()) < 0 {
            return Err(Error::Sandbox("capget".to_owned()));
        }
    }
    if data
        .iter()
        .any(|d| d.effective | d.permitted | d.inheritable != 0)
    {
        return Err(Error::Sandbox("a capability is left".to_owned()));
    }
    Ok(())
}
