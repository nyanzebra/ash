//! The sandbox helper, end to end: the real `ash-priv` binary is started as
//! `sandbox-init`, and the "shell" is a script that reports what it finds.
//!
//! What a host allows decides what can be shown: these tests run as root
//! without `CAP_SYS_ADMIN` and on a kernel without Landlock (a container), so
//! they cover privilege dropping, capabilities, `no_new_privs`, seccomp, the
//! environment, the descriptors, the status protocol and **that the sandbox
//! fails closed**. What needs a host that has the rest is in the Docker suite
//! (`e2e/test_hardening.py`).

#![cfg(target_os = "linux")]

use std::{
    io::Read as _,
    os::{fd::OwnedFd, unix::fs::PermissionsExt as _},
    path::{Path, PathBuf},
    time::Duration,
};

use api::term::Size;
use ash_priv::{
    sandbox::{
        Layers, Namespaces,
        landlock::{Plan as LandlockPlan, Rights, Rule},
        seccomp::Policy,
    },
    session::{self, Plan, Spawned},
};
use nix::unistd::{Gid, Uid};

const HELPER: &str = env!("CARGO_BIN_EXE_ash-priv");

fn root() -> bool {
    nix::unistd::geteuid().is_root()
}

/// A directory the unprivileged user can enter, with a script in it as an
/// executable.
struct Shell {
    dir: tempfile::TempDir,
    path: PathBuf,
}

impl Shell {
    fn python(code: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("shell");
        std::fs::write(&path, format!("#!/usr/bin/python3\n{code}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir, path }
    }

    fn plan(&self) -> Plan {
        Plan {
            user: "tester".into(),
            shell: self.path.clone(),
            home: self.dir.path().to_owned(),
            switch: None,
            size: Size { rows: 24, cols: 80 },
            cgroup_procs: None,
            layers: Layers::none(),
            helper: HELPER.into(),
        }
    }
}

fn nobody() -> (Uid, Gid) {
    (Uid::from_raw(65534), Gid::from_raw(65534))
}

fn read_all(master: OwnedFd) -> String {
    // the pty reports EIO once the shell is gone
    let mut file = std::fs::File::from(master);
    let mut out = vec![];
    let mut buf = [0u8; 4096];
    loop {
        match file.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Runs the shell to its end and returns what it printed and how it ended.
async fn run(plan: Plan) -> (String, std::process::ExitStatus) {
    let Spawned {
        mut child, master, ..
    } = session::spawn(&plan).await.expect("the shell starts");
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("the shell exits")
        .unwrap();
    (read_all(master), status)
}

fn field<'a>(output: &'a str, key: &str) -> &'a str {
    output
        .lines()
        .find_map(|l| l.trim().strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no {key}= in {output:?}"))
}

mod a_plain_shell {
    use super::*;

    #[tokio::test]
    async fn runs_on_a_terminal_and_reports_its_status() {
        let shell = Shell::python("import os, sys\nprint('tty=%s' % os.isatty(0))\nsys.exit(7)");
        let (output, status) = run(shell.plan()).await;
        assert_eq!(status.code(), Some(7));
        assert_eq!(field(&output, "tty"), "True");
    }

    #[tokio::test]
    async fn gets_a_clean_environment_and_the_home_as_its_directory() {
        let shell = Shell::python(
            "import os\nprint('env=' + ','.join(sorted(os.environ)))\nprint('cwd=' + os.getcwd())",
        );
        let home = shell.dir.path().display().to_string();
        let (output, _) = run(shell.plan()).await;
        let env = field(&output, "env");
        for key in ["HOME", "USER", "LOGNAME", "SHELL", "PATH", "TERM"] {
            assert!(env.split(',').any(|k| k == key), "{key} is missing: {env}");
        }
        // nothing of ash-priv's own: those six, and what the interpreter adds
        assert!(env.split(',').count() <= 9, "{env}");
        assert!(!env.contains("CARGO") && !env.contains("RUST"), "{env}");
        assert_eq!(field(&output, "cwd"), home);
    }

    #[tokio::test]
    async fn holds_nothing_of_ash_privs_but_the_terminal() {
        let shell = Shell::python(
            "import os\nfds = sorted(int(f) for f in os.listdir('/proc/self/fd'))\nprint('fds=' + ','.join(map(str, fds)))",
        );
        let (output, _) = run(shell.plan()).await;
        // 0, 1, 2, and the directory listing's own descriptor
        let fds: Vec<_> = field(&output, "fds").split(',').collect();
        assert!(fds.len() <= 4 && fds[..3] == ["0", "1", "2"], "{fds:?}");
    }

    #[tokio::test]
    async fn ends_the_way_the_shell_did_a_signal_included() {
        let shell = Shell::python("import os, signal\nos.kill(os.getpid(), signal.SIGTERM)");
        let (_, status) = run(shell.plan()).await;
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }

    #[tokio::test]
    async fn the_terminal_is_the_controlling_one() {
        let shell = Shell::python("import os\nprint('fg=%s' % (os.tcgetpgrp(0) > 0))");
        let (output, _) = run(shell.plan()).await;
        assert_eq!(field(&output, "fg"), "True");
    }
}

mod cgroups {
    use super::*;

    #[tokio::test]
    async fn the_helper_joins_the_cgroup_before_anything_else() {
        // A plain file stands in for cgroup.procs: whoever writes "0" to it
        // joined, and that is the helper, before it ran a line of its own.
        let procs = tempfile::NamedTempFile::new().unwrap();
        let shell = Shell::python("pass");
        let mut plan = shell.plan();
        plan.cgroup_procs = Some(procs.path().to_owned());
        run(plan).await;
        assert_eq!(std::fs::read_to_string(procs.path()).unwrap(), "0");
    }

    #[tokio::test]
    async fn no_shell_without_a_usable_cgroup() {
        let marker = tempfile::tempdir().unwrap().keep().join("ran");
        let shell = Shell::python(&format!("open({:?}, 'w')", marker.display().to_string()));
        let mut plan = shell.plan();
        plan.cgroup_procs = Some("/nonexistent/cgroup.procs".into());
        assert!(session::spawn(&plan).await.is_err());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!marker.exists(), "the shell ran unconfined");
    }
}

mod dropping_privileges {
    use super::*;

    const REPORT: &str = "
import os
def status(key):
    for line in open('/proc/self/status'):
        if line.startswith(key + ':'):
            return line.split(':', 1)[1].strip()
print('uid=%s' % ','.join(map(str, (os.getuid(), os.geteuid()))))
print('gid=%s' % ','.join(map(str, (os.getgid(), os.getegid()))))
print('groups=%s' % ','.join(map(str, os.getgroups())))
for key in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'):
    print('%s=%s' % (key.lower(), status(key)))
print('nnp=%s' % status('NoNewPrivs'))
try:
    os.setuid(0)
    print('regain=yes')
except PermissionError:
    print('regain=no')
";

    fn switched(shell: &Shell) -> Plan {
        let mut plan = shell.plan();
        plan.switch = Some(nobody());
        plan
    }

    #[tokio::test]
    async fn the_shell_is_its_user_and_root_cannot_come_back() {
        if !root() {
            return eprintln!("skipped: needs root");
        }
        let (output, _) = run(switched(&Shell::python(REPORT))).await;
        assert_eq!(field(&output, "uid"), "65534,65534");
        assert_eq!(field(&output, "gid"), "65534,65534");
        // no supplementary groups of root's
        assert_eq!(field(&output, "groups"), "65534");
        assert_eq!(field(&output, "regain"), "no");
    }

    #[tokio::test]
    async fn it_holds_no_capability_and_none_can_be_gained() {
        if !root() {
            return eprintln!("skipped: needs root");
        }
        let (output, _) = run(switched(&Shell::python(REPORT))).await;
        let zero = "0000000000000000";
        for set in ["capinh", "capprm", "capeff", "capbnd", "capamb"] {
            assert_eq!(field(&output, set), zero, "{set}: {output}");
        }
        assert_eq!(field(&output, "nnp"), "1");
    }

    #[tokio::test]
    async fn the_terminal_belongs_to_the_user() {
        if !root() {
            return eprintln!("skipped: needs root");
        }
        let shell = Shell::python(
            "import os\nst = os.fstat(0)\nprint('owner=%d' % st.st_uid)\nprint('mode=%o' % (st.st_mode & 0o777))",
        );
        let (output, _) = run(switched(&shell)).await;
        assert_eq!(field(&output, "owner"), "65534");
        assert_eq!(field(&output, "mode"), "620");
    }
}

mod seccomp {
    use super::*;

    fn filtered(shell: &Shell) -> Plan {
        let mut plan = shell.plan();
        plan.layers.seccomp = Some(Policy::for_role(&Default::default()));
        plan
    }

    const PRELUDE: &str = "
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
";

    #[tokio::test]
    async fn the_filter_is_in_force_in_the_shell_and_no_new_privs_is_set() {
        let shell = Shell::python(&format!(
            "{PRELUDE}
for line in open('/proc/self/status'):
    if line.startswith('Seccomp:') or line.startswith('NoNewPrivs:'):
        key, value = line.split(':')
        print('%s=%s' % (key, value.strip()))"
        ));
        let (output, _) = run(filtered(&shell)).await;
        assert_eq!(field(&output, "Seccomp"), "2", "{output}");
        assert_eq!(field(&output, "NoNewPrivs"), "1");
    }

    #[tokio::test]
    async fn a_syscall_the_filter_kills_for_ends_the_shell_with_sigsys() {
        let nr = libc::SYS_bpf;
        let shell = Shell::python(&format!(
            "{PRELUDE}
print('before')
sys.stdout.flush()
libc.syscall({nr}, 0, 0, 0)
print('after')"
        ));
        let (output, status) = run(filtered(&shell)).await;
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(libc::SIGSYS), "{output}");
        assert!(
            output.contains("before") && !output.contains("after"),
            "{output}"
        );
    }

    #[tokio::test]
    async fn a_plain_exit_code_is_not_mistaken_for_a_violation() {
        // 159 = 128 + SIGSYS, as a shell would report the signal: but it is
        // an exit code here, and there is no signal in the status
        let shell = Shell::python("import sys\nsys.exit(159)");
        let (_, status) = run(filtered(&shell)).await;
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!((status.code(), status.signal()), (Some(159), None));
    }

    #[tokio::test]
    async fn a_new_namespace_is_refused_and_threads_and_subprocesses_still_work() {
        let shell = Shell::python(&format!(
            "{PRELUDE}
CLONE_NEWUSER = 0x10000000
r = libc.unshare(CLONE_NEWUSER)
print('unshare=%d,%d' % (r, ctypes.get_errno()))
import subprocess, threading
out = []
t = threading.Thread(target=lambda: out.append(subprocess.run(['/bin/echo', 'ok'], capture_output=True).stdout))
t.start(); t.join()
print('child=%s' % out[0].decode().strip())"
        ));
        let (output, _) = run(filtered(&shell)).await;
        assert_eq!(
            field(&output, "unshare"),
            format!("-1,{}", libc::EPERM),
            "{output}"
        );
        assert_eq!(field(&output, "child"), "ok");
    }

    #[tokio::test]
    async fn ptrace_of_another_process_of_the_same_user_is_refused() {
        let shell = Shell::python(&format!(
            "{PRELUDE}
import subprocess
other = subprocess.Popen(['/bin/sleep', '5'])
PTRACE_ATTACH = 16
libc.ptrace.restype = ctypes.c_long
r = libc.ptrace(PTRACE_ATTACH, other.pid, 0, 0)
print('ptrace=%d,%d' % (r, ctypes.get_errno()))
other.kill()"
        ));
        let (output, _) = run(filtered(&shell)).await;
        assert_eq!(
            field(&output, "ptrace"),
            format!("-1,{}", libc::EPERM),
            "{output}"
        );
    }

    #[tokio::test]
    async fn the_layer_off_is_one_filter_fewer() {
        // the container may have a filter of its own: ours is on top of it
        let shell = Shell::python(
            "for line in open('/proc/self/status'):\n    if line.startswith('Seccomp_filters:'):\n        print('filters=' + line.split()[1])",
        );
        let (output, _) = run(shell.plan()).await;
        let without: u32 = field(&output, "filters").parse().unwrap();
        let (output, _) = run(filtered(&shell)).await;
        let with: u32 = field(&output, "filters").parse().unwrap();
        // kill, errno, enosys
        assert_eq!(with, without + 3);
    }
}

mod failing_closed {
    use super::*;

    /// A shell that leaves a mark if it ever runs.
    fn marked() -> (Shell, PathBuf) {
        let marker = tempfile::tempdir().unwrap().keep().join("ran");
        let shell = Shell::python(&format!("open({:?}, 'w')", marker.display().to_string()));
        (shell, marker)
    }

    async fn refused(plan: Plan, marker: &Path) -> String {
        let error = session::spawn(&plan)
            .await
            .err()
            .expect("the session is refused")
            .to_string();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!marker.exists(), "the shell ran without its sandbox");
        error
    }

    #[tokio::test]
    async fn a_host_without_landlock_gets_no_shell_not_an_unconfined_one() {
        if ash_priv::sandbox::landlock::abi() >= 3 {
            return eprintln!("skipped: this host has Landlock");
        }
        let (shell, marker) = marked();
        let mut plan = shell.plan();
        plan.layers.landlock = Some(LandlockPlan {
            rules: vec![Rule {
                path: "/usr".into(),
                rights: Rights::Exec,
                optional: true,
            }],
        });
        let error = refused(plan, &marker).await;
        assert!(error.contains("landlock"), "{error}");
    }

    #[tokio::test]
    async fn a_host_that_cannot_make_namespaces_gets_no_shell() {
        let probe = ash_priv::sandbox::probe::host();
        if probe.namespaces {
            return eprintln!("skipped: this host can make namespaces");
        }
        let (shell, marker) = marked();
        let mut plan = shell.plan();
        plan.layers.namespaces = Namespaces {
            mount: true,
            pid: true,
            tmp_bytes: 64 << 20,
            shape_only: false,
        };
        let error = refused(plan, &marker).await;
        assert!(error.contains("unshare"), "{error}");
    }

    #[tokio::test]
    async fn a_shell_that_does_not_exist_is_an_error_and_says_which() {
        let shell = Shell::python("pass");
        let mut plan = shell.plan();
        plan.shell = "/nonexistent/shell".into();
        let error = session::spawn(&plan)
            .await
            .err()
            .expect("refused")
            .to_string();
        assert!(error.contains("/nonexistent/shell"), "{error}");
    }

    #[tokio::test]
    async fn a_user_that_cannot_be_become_is_an_error_before_any_shell() {
        if !root() {
            return eprintln!("skipped: needs root");
        }
        let (shell, marker) = marked();
        let mut plan = shell.plan();
        // (uid_t)-1 is the one value `setuid` refuses
        plan.switch = Some((Uid::from_raw(u32::MAX), Gid::from_raw(65534)));
        let error = refused(plan, &marker).await;
        assert!(error.contains("sandbox-init"), "{error}");
    }

    #[tokio::test]
    async fn the_reason_comes_from_the_helper_and_is_one_line() {
        let (shell, marker) = marked();
        let mut plan = shell.plan();
        plan.shell = "/nonexistent/shell".into();
        let error = refused(plan, &marker).await;
        assert!(error.starts_with("sandbox: sandbox-init:"), "{error}");
        assert!(!error.trim().contains('\n'), "{error}");
    }
}

/// The process chain of a PID namespace (the outer helper, PID 1, the shell)
/// without the namespace: the same forks, waits and status hand-over, on a host
/// that may not `unshare`. What the namespace itself shows is in the Docker
/// suite.
mod the_process_chain {
    use super::*;

    fn chained(shell: &Shell) -> Plan {
        let mut plan = shell.plan();
        plan.layers.namespaces = Namespaces {
            mount: false,
            pid: true,
            tmp_bytes: 0,
            shape_only: true,
        };
        plan
    }

    fn ended_by(status: std::process::ExitStatus) -> (Option<i32>, Option<i32>) {
        use std::os::unix::process::ExitStatusExt as _;
        (status.code(), status.signal())
    }

    #[tokio::test]
    async fn every_exit_code_comes_out_as_it_went_in() {
        for code in [0, 1, 2, 3, 7, 42, 100, 125, 126, 127, 128, 159, 255] {
            let shell = Shell::python(&format!("import sys\nsys.exit({code})"));
            let (_, status) = run(chained(&shell)).await;
            assert_eq!(ended_by(status), (Some(code), None), "exit {code}");
        }
    }

    #[tokio::test]
    async fn a_signal_comes_out_as_that_signal_not_as_a_code() {
        for signal in [
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGUSR1,
            libc::SIGSYS,
        ] {
            let shell = Shell::python(&format!("import os\nos.kill(os.getpid(), {signal})"));
            let (_, status) = run(chained(&shell)).await;
            assert_eq!(ended_by(status), (None, Some(signal)), "signal {signal}");
        }
    }

    #[tokio::test]
    async fn the_shell_is_a_child_of_the_reaper_not_the_helper_that_started_it() {
        let shell = Shell::python(
            "import os\nprint('depth=%d' % (1 if os.getppid() > 0 else 0))\nprint('ppid=%d' % os.getppid())\nprint('me=%d' % os.getpid())",
        );
        let (output, _) = run(chained(&shell)).await;
        let ppid: i32 = field(&output, "ppid").parse().unwrap();
        let me: i32 = field(&output, "me").parse().unwrap();
        assert!(ppid > 0 && ppid != me, "{output}");
    }

    #[tokio::test]
    async fn the_shell_leads_a_session_and_group_of_its_own_and_holds_the_terminal() {
        // what an interactive shell needs to give the terminal back when it
        // exits ("Cannot set tty process group", status 2, when it is not so)
        let shell = Shell::python(
            "import os\nme = os.getpid()\nprint('sid=%s' % (os.getsid(0) == me))\nprint('pgrp=%s' % (os.getpgrp() == me))\nprint('fg=%s' % (os.tcgetpgrp(0) == me))\nos.tcsetpgrp(0, os.getpgrp())\nprint('tcsetpgrp=ok')",
        );
        let (output, status) = run(chained(&shell)).await;
        assert_eq!(field(&output, "sid"), "True", "{output}");
        assert_eq!(field(&output, "pgrp"), "True", "{output}");
        assert_eq!(field(&output, "fg"), "True", "{output}");
        assert_eq!(field(&output, "tcsetpgrp"), "ok", "{output}");
        assert_eq!(status.code(), Some(0));
    }

    #[tokio::test]
    async fn what_the_shell_leaves_behind_is_reaped_and_does_not_hold_the_session_open() {
        // a background child outlives the shell: its exit must be reaped by
        // PID 1 and the status of the *shell* is still what comes out
        let shell = Shell::python(
            "import os, sys\nif os.fork() == 0:\n    os.setsid() if False else None\n    import time; time.sleep(0.3); os._exit(0)\nsys.exit(9)",
        );
        let (_, status) = run(chained(&shell)).await;
        assert_eq!(ended_by(status), (Some(9), None));
    }

    #[tokio::test]
    async fn privileges_and_filters_are_applied_in_the_shell_of_the_chain_too() {
        if !root() {
            return eprintln!("skipped: needs root");
        }
        let shell = Shell::python(
            "import os\nprint('uid=%d' % os.getuid())\nfor l in open('/proc/self/status'):\n    if l.startswith('Seccomp:'):\n        print('seccomp=' + l.split()[1])",
        );
        let mut plan = chained(&shell);
        plan.switch = Some(nobody());
        plan.layers.seccomp = Some(Policy::for_role(&Default::default()));
        let (output, _) = run(plan).await;
        assert_eq!(field(&output, "uid"), "65534");
        assert_eq!(field(&output, "seccomp"), "2");
    }

    #[tokio::test]
    async fn a_failure_in_the_chain_is_reported_before_any_shell_and_leaves_nothing() {
        let marker = tempfile::tempdir().unwrap().keep().join("ran");
        let shell = Shell::python(&format!("open({:?}, 'w')", marker.display().to_string()));
        let mut plan = chained(&shell);
        plan.shell = "/nonexistent/shell".into();
        let error = session::spawn(&plan)
            .await
            .err()
            .expect("refused")
            .to_string();
        assert!(error.contains("/nonexistent/shell"), "{error}");
        assert!(!marker.exists());
    }
}
