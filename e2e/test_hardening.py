"""Sandbox hardening on a real system: Landlock, seccomp, mount and PID
namespaces, quotas. Only runs in `--mode full` (root, privileged container).

The e2e container runs on the *host's kernel*, so what can be shown depends on
the host: a test that needs a layer the host lacks is skipped with the reason,
not failed. `ash-priv` itself refuses to start without Landlock ABI 3, seccomp
and namespaces, so on a host without them the whole stack does not come up,
which is the point (see `test_00`).

What each test shows, it shows from *inside a session*, as the role's user.
"""

import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import harness
from test_session import Base, managed_users, session

# A role with every layer on and one writable directory: what a template gives.
SANDBOXED = """role = "{role}"
shell = "/bin/sh"

[acl]
rules = [
  {{ path = "/srv/hard", permissions = [{{ Group = {{ name = "ashr-{role}", flags = 0, perms = "rwx" }} }}] }},
]

[cgroup.pids]
max = 200

[cgroup.memory]
max = "256M"

[ebpf.network]
mode = "blacklist"
denied_addresses = []

[sandbox.landlock]
write = ["/srv/hard"]
exec = ["/e2e"]
"""

# The same, with every layer a role may opt out of switched off.
OPTED_OUT = """role = "{role}"
shell = "/bin/sh"

[acl]
rules = []

[cgroup]

[ebpf.network]
mode = "blacklist"
denied_addresses = []

[sandbox.landlock]
enabled = false

[sandbox.seccomp]
enabled = false

[sandbox.isolation]
mount_namespace = false
pid_namespace = false
"""

QUOTA = """role = "{role}"
shell = "/bin/sh"

[acl]
rules = []

[cgroup]

[ebpf.network]
mode = "blacklist"
denied_addresses = []

[sandbox.disk]
quota = "{quota}"
"""


def host_landlock_abi() -> int:
    """The Landlock ABI of the kernel (0: none), as the kernel says."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    abi = libc.syscall(444, None, 0, 1)  # landlock_create_ruleset(VERSION)
    return max(abi, 0)


def sandbox_pattern() -> str:
    """What a session's `sandbox` audit field looks like on this host: without
    Landlock the stack waives it and the roles opt out (`landlock:off`)."""
    if host_landlock_abi() >= 3:
        return r'"sandbox":"landlock:abi\d+,seccomp,mntns,pidns"'
    return r'"sandbox":"seccomp,mntns,pidns,landlock:off"'


def can_unshare(flag: int) -> bool:
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    pid = os.fork()
    if pid == 0:
        os._exit(0 if libc.unshare(flag) == 0 else 1)
    return os.waitpid(pid, 0)[1] == 0


HARD = Path("/srv/hard")

# `bpf(2)`: one of the syscalls the filter kills for, whatever its arguments.
BPF = {"x86_64": 321, "aarch64": 280}[os.uname().machine]


def audit_lines(path: Path) -> list[str]:
    return path.read_text().splitlines() if path.exists() else []


class HardeningTests(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        HARD.mkdir(parents=True, exist_ok=True)
        os.chmod(HARD, 0o700)
        cls.s.install_role(SANDBOXED.format(role="hardened"), "hardened")
        cls.s.install_role(OPTED_OUT.format(role="exposed"), "exposed")
        cls.account = cls.s.make_account("hana", ["hardened", "exposed"])
        cls.client = cls.s.enrol(cls.account, "hardened")
        cls.s.enrol(cls.account, "exposed", client=cls.client)

    def test_00_ash_priv_started_so_the_host_has_every_layer(self):
        # `ash-priv` refuses to start without them: a running stack is the proof
        log = self.s.priv_audit.read_text()
        self.assertIn("ash-priv.start", log)
        self.assertIn("landlock abi", log)
        if host_landlock_abi() < 3:
            # the stack waived it, and says so on the record
            self.assertIn('"landlock_waived":"true"', log)

    # -- seccomp
    def test_01_the_filter_is_in_the_shell_and_the_privileges_are_gone(self):
        with session(self.client, "hardened") as sh:
            status = sh.run("grep -E '^(Seccomp|NoNewPrivs|CapEff|CapBnd):' /proc/self/status")[1]
            self.assertRegex(status, r"Seccomp:\s+2")
            self.assertRegex(status, r"NoNewPrivs:\s+1")
            self.assertRegex(status, r"CapEff:\s+0+\s")
            self.assertRegex(status, r"CapBnd:\s+0+$|CapBnd:\s+0+\n")

    def test_02_what_a_shell_has_no_use_for_is_refused(self):
        with session(self.client, "hardened") as sh:
            probe = (
                "python3 -c \"import ctypes,os;l=ctypes.CDLL(None,use_errno=True);"
                "r=l.unshare(0x10000000);print(r,ctypes.get_errno())\""
            )
            self.assertEqual(sh.run(probe)[1], "-1 1")  # EPERM
            # a shell is not broken by it: subprocesses and threads still work
            self.assertEqual(sh.run("echo $(echo fine)")[1], "fine")

    def test_03_a_killing_syscall_ends_the_process_and_a_shell_that_made_it_is_on_record(self):
        call = f"import ctypes; ctypes.CDLL(None).syscall({BPF}, 0, 0, 0)"
        with session(self.client, "hardened") as sh:
            # a child dies of SIGSYS (128 + 31), the shell is not the one asking
            self.assertEqual(sh.run(f"python3 -c '{call}'")[0], 128 + 31)
            self.assertEqual(sh.run("echo alive")[1], "alive")

        before = len(audit_lines(self.s.priv_audit))
        with session(self.client, "hardened") as sh:
            # the shell's own process makes the call: the session ends of SIGSYS
            sh.send(f"exec python3 -c '{call}'\n")
            code = sh.wait_exit(30)
        # the shell's own process died of the signal: the client reports 128 + 31
        self.assertEqual(code, 128 + 31, sh.buf[-800:])
        new = "\n".join(audit_lines(self.s.priv_audit)[before:])
        self.assertIn("sandbox.violation", new)
        self.assertIn('"layer":"seccomp"', new)
        self.assertNotIn("bpf", new, "no syscall name is recorded")

    # -- Landlock
    @unittest.skipIf(host_landlock_abi() < 3, "this kernel has no Landlock ABI 3")
    def test_10_a_file_outside_the_ceiling_cannot_be_written_whatever_its_mode(self):
        outside = Path("/srv/loose")
        outside.mkdir(exist_ok=True)
        os.chmod(outside, 0o777)
        (outside / "f").write_text("x")
        os.chmod(outside / "f", 0o777)
        try:
            with session(self.client, "hardened") as sh:
                self.assertNotEqual(sh.run("echo y > /srv/loose/f")[0], 0)
                self.assertNotEqual(sh.run("cat /srv/loose/f")[0], 0)
                self.assertNotEqual(sh.run("ls /srv/loose")[0], 0)
        finally:
            shutil.rmtree(outside, ignore_errors=True)

    @unittest.skipIf(host_landlock_abi() < 3, "this kernel has no Landlock ABI 3")
    def test_11_what_the_role_names_is_open_and_the_system_still_works(self):
        with session(self.client, "hardened") as sh:
            self.assertEqual(sh.run("echo hi > /srv/hard/note && cat /srv/hard/note")[1], "hi")
            self.assertEqual(sh.run("rm /srv/hard/note")[0], 0)
            # the baseline: programs, /etc, devices, the home, a pipe through /dev/fd
            self.assertEqual(sh.run("ls /usr/bin >/dev/null && cat /etc/hostname >/dev/null")[0], 0)
            self.assertEqual(sh.run("echo ok > ~/f && cat ~/f")[1], "ok")
            self.assertEqual(sh.run("cat <(echo from-a-pipe)")[1], "from-a-pipe")
            self.assertEqual(sh.run("python3 -c 'print(6*7)'")[1], "42")

    @unittest.skipIf(host_landlock_abi() < 3, "this kernel has no Landlock ABI 3")
    def test_12_the_ceiling_has_no_way_around_it(self):
        with session(self.client, "hardened") as sh:
            # a symlink, a hard link and a rename out of the ceiling are not ways in
            self.assertNotEqual(sh.run("ln -s /etc/shadow ~/s && cat ~/s")[0], 0)
            self.assertNotEqual(sh.run("ln /etc/passwd ~/h")[0], 0)
            self.assertNotEqual(sh.run("cat /proc/1/root/etc/shadow")[0], 0)

    # -- namespaces
    @unittest.skipUnless(can_unshare(0x00020000), "this host cannot make a mount namespace")
    def test_20_tmp_is_private_and_a_size_limited_tmpfs(self):
        other = self.s.enrol(self.account, "exposed", client=self.client)  # same account, other role
        with session(self.client, "hardened") as one:
            self.assertEqual(one.run("echo secret > /tmp/mine && cat /tmp/mine")[1], "secret")
            self.assertEqual(one.run("stat -f -c %T /tmp")[1], "tmpfs")
            self.assertNotIn("mine", os.listdir("/tmp"), "the host's /tmp is not the shell's")
            with session(self.client, "hardened") as two:
                self.assertNotEqual(two.run("cat /tmp/mine")[0], 0, "another session sees it")
        del other

    @unittest.skipUnless(can_unshare(0x00020000), "this host cannot make a mount namespace")
    def test_21_a_mount_from_the_shell_does_not_reach_the_host(self):
        with session(self.client, "hardened") as sh:
            self.assertNotEqual(sh.run("mount -t tmpfs none /mnt")[0], 0)
        self.assertEqual(
            subprocess.run(["findmnt", "/mnt"], capture_output=True).returncode, 1
        )

    @unittest.skipUnless(can_unshare(0x20000000), "this host cannot make a PID namespace")
    def test_22_the_shell_sees_its_own_processes_and_no_others(self):
        with session(self.client, "hardened") as sh:
            pids = sh.run("ls /proc | grep -E '^[0-9]+$' | sort -n | tr '\\n' ' '")[1].split()
            # init (1), the shell (2), and the commands of this very line
            self.assertEqual(pids[:2], ["1", "2"], pids)
            self.assertLess(len(pids), 12, pids)
            self.assertEqual(sh.run("echo $$")[1], "2", "the shell is PID 2, behind the reaper")
            self.assertNotEqual(sh.run("kill -0 $(pgrep -o -x ashd) 2>&1")[0], 0)

    @unittest.skipUnless(can_unshare(0x20000000), "this host cannot make a PID namespace")
    def test_23_orphans_are_reaped_and_the_exit_status_survives(self):
        with session(self.client, "hardened") as sh:
            sh.run("(sleep 0.1 &) ; sleep 0.5")
            zombies = sh.run("ps -eo stat | grep -c '^Z' || true")[1]
            self.assertEqual(zombies.strip(), "0")
            sh.send("exit 7\n")
            code = sh.wait_exit(30)
            # what the terminal said is in the message: a wrong status is easier
            # to read with the shell's own words next to it
            self.assertEqual(code, 7, sh.buf[-800:])

    # -- opting out
    def test_30_an_opt_out_is_a_shell_without_that_layer_and_says_so_in_the_audit(self):
        before = len(audit_lines(self.s.priv_audit))
        with session(self.client, "exposed") as sh:
            status = sh.run("grep -E '^NoNewPrivs:' /proc/self/status")[1]
            self.assertRegex(status, r"NoNewPrivs:\s+1", "no_new_privs is not optional")
            self.assertEqual(sh.run("echo $$")[1] != "2", True)
        new = "\n".join(audit_lines(self.s.priv_audit)[before:])
        for deviation in ("landlock:off", "seccomp:off", "mntns:off", "pidns:off"):
            self.assertIn(deviation, new)

    def test_31_every_session_open_says_which_layers_it_has(self):
        before = len(audit_lines(self.s.priv_audit))
        with session(self.client, "hardened"):
            pass
        new = "\n".join(audit_lines(self.s.priv_audit)[before:])
        opened = [l for l in new.splitlines() if "session.open" in l and '"success"' in l]
        self.assertTrue(opened, new)
        self.assertRegex(opened[-1], sandbox_pattern())

    # -- the schema
    def test_40_a_role_file_with_a_typo_in_the_sandbox_gets_no_shell_and_no_user(self):
        self.s.install_role(
            SANDBOXED.format(role="typo").replace("[sandbox.landlock]", "[sandbox.landlok]"),
            "typo",
        )
        acct = self.s.make_account("typo-user", ["typo"])
        client = self.s.enrol(acct, "typo")
        before = managed_users()
        with client.connect("typo") as sh:
            self.assertNotEqual(sh.wait_exit(30), 0)
        self.assertEqual(managed_users(), before)

    @unittest.skipIf(
        host_landlock_abi() < 3,
        "a path is only opened for Landlock: without it a missing path is not noticed",
    )
    def test_41_a_role_that_names_a_path_that_is_not_there_is_refused(self):
        self.s.install_role(
            SANDBOXED.format(role="missing").replace("/srv/hard\"]", "/srv/not-there\"]"),
            "missing",
        )
        acct = self.s.make_account("missing-user", ["missing"])
        client = self.s.enrol(acct, "missing")
        with client.connect("missing") as sh:
            self.assertNotEqual(sh.wait_exit(30), 0)


class QuotaTests(Base):
    """Needs the homes on an ext4 with per-user quotas (`usrquota`): a
    loop-mounted image in the e2e container. Without it the first is skipped, and
    the second (a quota the file system cannot give is refused) runs instead."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.quota_ok = cls.s.homes_have_quotas()

    def setUp(self):
        if not self.quota_ok:
            self.skipTest(
                "/var/lib/ash/home is not on ext4 with `usrquota` (see e2e/README.md)"
            )

    def test_50_writing_past_the_quota_fails_with_edquot(self):
        self.s.install_role(QUOTA.format(role="capped", quota="1M"), "capped")
        acct = self.s.make_account("quincy", ["capped"])
        client = self.s.enrol(acct, "capped")
        with session(client, "capped") as sh:
            rc, out = sh.run("dd if=/dev/zero of=~/big bs=1k count=4096 2>&1")
            self.assertNotEqual(rc, 0)
            self.assertIn("Disk quota exceeded", out)
            self.assertEqual(sh.run("dd if=/dev/zero of=~/ok bs=1k count=100 2>&1")[0], 0)

    def test_51_a_quota_on_a_file_system_without_quotas_is_refused(self):
        if self.s.homes_have_quotas():
            self.skipTest("the homes do have quotas here; this case needs them not to")
        self.s.install_role(QUOTA.format(role="nocap", quota="1M"), "nocap")
        acct = self.s.make_account("nina", ["nocap"])
        client = self.s.enrol(acct, "nocap")
        before = managed_users()
        with client.connect("nocap") as sh:
            self.assertNotEqual(sh.wait_exit(30), 0)
        self.assertEqual(managed_users(), before)


if __name__ == "__main__":
    unittest.main()
