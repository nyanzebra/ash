//! Starting a shell on a PTY, as another user, inside a cgroup.
//!
//! Order matters: the shell must be in its cgroup and have dropped root
//! before it runs anything. Everything happens in the forked child, in this
//! order, before `exec`:
//!
//! 1. `setsid`, and make the PTY the controlling terminal
//! 2. write `0` to the cgroup's `cgroup.procs`, which moves the writer itself
//!    into the cgroup (the file is opened before the fork)
//! 3. `setgroups`/`setgid`/`setuid`, then check that root can not come back
//! 4. `no_new_privs`, `exec`
//!
//! If any step fails the child exits and the shell never runs.

use std::{
    fs::OpenOptions,
    os::fd::{AsRawFd as _, OwnedFd},
    path::PathBuf,
    process::Stdio,
};

use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    pty::{Winsize, openpty},
    unistd::{Gid, Uid, fchown},
};
use tokio::process::{Child, Command};

use crate::{Error, Result};

const PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const TERM: &str = "xterm-256color";

pub struct Plan {
    pub user: String,
    pub shell: PathBuf,
    pub home: PathBuf,
    /// The ids to become. `None` only in tests, it keeps the shell as the
    /// current user.
    pub switch: Option<(Uid, Gid)>,
    pub rows: u16,
    pub cols: u16,
    /// The `cgroup.procs` file of the session's cgroup. The shell is moved
    /// into it before it does anything else. `None` only in tests.
    pub cgroup_procs: Option<PathBuf>,
}

pub struct Spawned {
    pub child: Child,
    /// The terminal, to be handed to `ashd`.
    pub master: OwnedFd,
    pub pid: i32,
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

/// Starts the shell.
pub fn spawn(plan: &Plan) -> Result<Spawned> {
    let winsize = Winsize {
        ws_row: plan.rows.max(1),
        ws_col: plan.cols.max(1),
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
        .map_err(|e| Error::Other(format!("cgroup: {e}")))?;
    let procs_fd = procs.as_ref().map(|f| f.as_raw_fd());
    let switch = plan.switch.map(|(u, g)| (u.as_raw(), g.as_raw()));

    let mut command = Command::new(&plan.shell);
    command
        .arg0(format!(
            "-{}",
            plan.shell
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "sh".to_owned())
        ))
        .env_clear()
        .envs(environment(plan))
        .current_dir(&plan.home)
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
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(E::last_os_error());
            }

            if let Some(fd) = procs_fd {
                // "0" means the calling process.
                if libc::write(fd, b"0".as_ptr().cast(), 1) != 1 {
                    return Err(E::last_os_error());
                }
            }

            if let Some((uid, gid)) = switch {
                let groups = [gid];
                if libc::setgroups(1, groups.as_ptr()) < 0
                    || libc::setgid(gid) < 0
                    || libc::setuid(uid) < 0
                {
                    return Err(E::last_os_error());
                }
                // It must be impossible to get root back.
                if libc::setuid(0) == 0 || libc::setgid(0) == 0 {
                    return Err(E::other("privileges could be regained"));
                }
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                return Err(E::last_os_error());
            }
            Ok(())
        });
    }

    let child = command
        .spawn()
        .map_err(|e| Error::Other(format!("unable to start the shell: {e}")))?;
    drop(command);
    drop(procs);

    let pid = child
        .id()
        .ok_or_else(|| Error::Other("the shell exited immediately".to_owned()))?
        as i32;

    Ok(Spawned {
        child,
        master: pty.master,
        pid,
    })
}

#[cfg(test)]
mod tests {
    use std::{io::Read as _, os::fd::AsFd as _, time::Duration};

    use super::*;

    fn plan(shell: &str) -> Plan {
        Plan {
            user: "tester".into(),
            shell: shell.into(),
            home: std::env::temp_dir(),
            switch: None,
            rows: 24,
            cols: 80,
            cgroup_procs: None,
        }
    }

    fn read_all(master: OwnedFd) -> String {
        // the pty reports EIO once the shell is gone
        let mut file = std::fs::File::from(master);
        let mut out = vec![];
        let mut buf = [0u8; 256];
        loop {
            match file.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn environment_is_minimal_and_clean() {
        let env = environment(&plan("/bin/sh"));
        let keys: Vec<_> = env.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, ["HOME", "USER", "LOGNAME", "SHELL", "PATH", "TERM"]);
    }

    #[tokio::test]
    async fn the_shell_runs_on_a_pty_and_reports_its_status() {
        let spawned = spawn(&plan("/bin/sh")).unwrap();
        let Spawned {
            mut child, master, ..
        } = spawned;

        // talk to it through the terminal
        {
            let mut w = std::fs::File::from(master.as_fd().try_clone_to_owned().unwrap());
            use std::io::Write as _;
            w.write_all(
                b"test -t 0 && echo TTY; echo \"$USER|$HOME|${TERM}\"; env | wc -l; exit 7\n",
            )
            .unwrap();
        }
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("shell exits")
            .unwrap();
        assert_eq!(status.code(), Some(7));

        let output = read_all(master);
        assert!(output.contains("TTY"), "{output}");
        assert!(
            output.contains(&format!(
                "tester|{}|xterm-256color",
                std::env::temp_dir().display()
            )),
            "{output}"
        );
        // HOME USER LOGNAME SHELL PATH TERM, plus PWD/_/SHLVL some shells add
        let count: usize = output
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .next()
            .expect("env count");
        assert!(count <= 10, "environment leaked: {output}");
    }

    #[tokio::test]
    async fn the_shell_joins_the_cgroup_before_it_runs() {
        // A plain file stands in for cgroup.procs: the child writes "0" to it
        // before exec, so it is there before the shell can do anything.
        let procs = tempfile::NamedTempFile::new().unwrap();
        let mut plan = plan("/bin/sh");
        plan.cgroup_procs = Some(procs.path().to_owned());
        let mut spawned = spawn(&plan).unwrap();
        spawned.child.start_kill().unwrap();
        let _ = spawned.child.wait().await;
        assert_eq!(std::fs::read_to_string(procs.path()).unwrap(), "0");
    }

    #[tokio::test]
    async fn no_shell_without_a_usable_cgroup() {
        let marker = tempfile::NamedTempFile::new().unwrap();
        let path = marker.path().display().to_string();
        std::fs::remove_file(&path).unwrap();
        // a "shell" that would create the marker if it ever ran
        let script = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(script.path(), format!("#!/bin/sh\ntouch {path}\n")).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(script.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let script_path = script.into_temp_path();

        let mut plan = plan(script_path.to_str().unwrap());
        plan.cgroup_procs = Some("/nonexistent/cgroup.procs".into());
        assert!(spawn(&plan).is_err());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !std::path::Path::new(&path).exists(),
            "the shell ran unconfined"
        );
    }
}
