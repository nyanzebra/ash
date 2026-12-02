"""Sessions on a real system: users, cgroups, eBPF, ACLs and revocation.

Only runs in `--mode full` (root, privileged container). Every test opens its
own shell(s); the accounts are shared per class.
"""

import contextlib
import os
import pwd
import re
import socket
import subprocess
import threading
import time
import unittest
from pathlib import Path

import harness
from harness import audit_events, tls_probe, verify_audit, wait_for
from harness import sh as run_cmd

HOME_BASE = Path("/var/lib/ash/home")
CGROUP = Path("/sys/fs/cgroup")
PROBE = "python3 /e2e/probe.py"

SKIP_NET = unittest.skipIf(
    os.environ.get("E2E_SKIP_NETWORK"), "E2E_SKIP_NETWORK is set"
)

MINIMAL_ROLE = """role = "{role}"
shell = "/bin/sh"

[acl]
rules = []

[cgroup]

[ebpf.network]
mode = "blacklist"
denied_addresses = []
"""


@contextlib.contextmanager
def session(client, role, ready_timeout=60.0):
    """An open shell on ashd; the terminal's own words are in the error when
    it does not come up."""
    shell = client.connect(role)
    try:
        shell.wait_ready(ready_timeout)
        yield shell
    finally:
        shell.close()


def unix_user(shell) -> str:
    return shell.run("id -un")[1]


def cgroup_path(shell) -> str:
    return shell.run("cut -d: -f3 /proc/self/cgroup")[1]


def managed_users() -> set[str]:
    return {
        p.pw_name
        for p in pwd.getpwall()
        if p.pw_name.startswith("ash-") and 500000 <= p.pw_uid < 600000
    }


def passwd_state(user: str) -> str:
    out = run_cmd("passwd", "-S", user).stdout.split()
    return out[1]  # P usable, L locked, NP no password


class Listener(threading.Thread):
    """Accepts and drops connections on 127.0.0.1:port, for the probes to reach."""

    def __init__(self, port: int):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.stopped = False
        self.start()

    def run(self):
        while not self.stopped:
            try:
                conn, _ = self.sock.accept()
                conn.close()
            except OSError:
                pass

    def stop(self):
        self.stopped = True
        self.join(2)
        self.sock.close()


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = harness.stack()


class SessionTests(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.bob = cls.s.make_account("bob", ["read-only"])
        cls.bob_c = cls.s.enrol(cls.bob, "read-only")
        cls.carol = cls.s.make_account("carol", ["locked-down"])
        cls.carol_c = cls.s.enrol(cls.carol, "locked-down")

    def test_01_the_shell_runs_as_a_managed_user(self):
        with session(self.bob_c, "read-only") as sh:
            uid = int(sh.run("id -u")[1])
            name = unix_user(sh)
            self.assertTrue(500000 <= uid < 600000, uid)
            self.assertRegex(name, r"^ash-[0-9a-f]{12}$")
            self.assertEqual(sh.run("id -gn")[1], "ashr-read-only")
            self.assertEqual(sh.run("echo $HOME")[1], f"/var/lib/ash/home/{name}")
        home = HOME_BASE / name
        self.assertEqual(home.stat().st_uid, uid)
        self.assertEqual(home.stat().st_mode & 0o777, 0o700)
        self.assertEqual(pwd.getpwnam(name).pw_shell, "/bin/sh")

    def test_02_there_is_no_way_back_to_root(self):
        with session(self.bob_c, "read-only") as sh:
            status = sh.run("grep NoNewPrivs /proc/self/status")[1]
            self.assertTrue(status.split()[-1] == "1", status)
            caps = sh.run("grep CapEff /proc/self/status")[1]
            self.assertEqual(caps.split()[-1], "0" * 16, caps)
            # The image lets every user sudo without a password, so only
            # NoNewPrivs stands in the way.
            self.assertNotEqual(sh.run("sudo -n true")[0], 0)
            self.assertNotEqual(sh.run("sudo -n id -u")[1], "0")
            self.assertNotEqual(sh.run("su -c true root </dev/null")[0], 0)

    def test_03_the_shell_is_inside_its_cgroup_and_limited(self):
        with session(self.bob_c, "read-only") as sh:
            path = cgroup_path(sh)
            self.assertRegex(path, r"^/ash/ash-")
            cg = CGROUP / path.lstrip("/")
            self.assertEqual((cg / "pids.max").read_text().strip(), "50")
            # the cgroups crate reads "256M" as decimal megabytes
            self.assertEqual(
                (cg / "memory.max").read_text().strip(), str(256 * 1000 * 1000)
            )
            # ...and the limit is enforced, which proves the shell joined the
            # cgroup before it ran.
            out = sh.run(
                "for i in $(seq 1 80); do sleep 60 & done 2>&1; "
                "kill $(jobs -p) 2>/dev/null; true",
                timeout=60,
            )[1]
            events = (cg / "pids.events").read_text()
            match = re.search(r"max (\d+)", events)
            if match is None:
                self.fail(f"no pids.max event in {events!r}")
            blocked = int(match.group(1))
            self.assertTrue(
                blocked > 0 or "fork" in out.lower(),
                f"80 processes were allowed with pids.max=50: {out!r} {events!r}",
            )

    def test_04_exit_status_is_passed_on_and_the_cgroup_goes_away(self):
        with session(self.bob_c, "read-only") as sh:
            cg = CGROUP / cgroup_path(sh).lstrip("/")
            uid = int(sh.run("id -u")[1])
            self.assertTrue(cg.exists())
            sh.send("exit 3\n")
            self.assertEqual(sh.wait_exit(30), 3)
        wait_for(lambda: not cg.exists(), 20, f"{cg} to be removed")
        self.assertNotEqual(run_cmd("pgrep", "-u", str(uid), check=False).returncode, 0)

    def test_05_resize_reaches_the_shell(self):
        with session(self.bob_c, "read-only") as sh:
            self.assertEqual(sh.run("stty size")[1], "24 80")
            sh.resize(40, 100)
            time.sleep(0.5)
            self.assertEqual(sh.run("stty size")[1], "40 100")

    def test_06_home_persists_and_is_private(self):
        with session(self.bob_c, "read-only") as sh:
            name = unix_user(sh)
            self.assertEqual(sh.run("echo data > $HOME/note")[0], 0)
        with session(self.bob_c, "read-only") as sh:
            self.assertEqual(unix_user(sh), name, "same account and role, same user")
            self.assertEqual(sh.run("cat $HOME/note")[1], "data")
        with session(self.carol_c, "locked-down") as sh:
            self.assertNotEqual(unix_user(sh), name)
            self.assertNotEqual(sh.run(f"ls /var/lib/ash/home/{name}")[0], 0)
            self.assertNotEqual(sh.run(f"cat /var/lib/ash/home/{name}/note")[0], 0)

    def test_07_acl_opens_the_path_for_the_role_only(self):
        with session(self.bob_c, "read-only") as sh:
            self.assertEqual(sh.run("ls /srv/data")[1], "hello.txt")
            self.assertEqual(sh.run("cat /srv/data/hello.txt")[1], "hello")
            self.assertNotEqual(sh.run("touch /srv/data/new")[0], 0, "read only")
        acl = run_cmd("getfacl", "-p", "/srv/data").stdout
        self.assertIn("group:ashr-read-only:r-x", acl)
        with session(self.carol_c, "locked-down") as sh:
            self.assertNotEqual(sh.run("ls /srv/data")[0], 0, "no ACL for this role")

    def test_08_helper_sockets_are_not_for_everyone(self):
        priv = Path("/run/ash-priv/priv.sock").stat()
        authd = Path("/run/ash-priv/authd.sock").stat()
        self.assertEqual(priv.st_mode & 0o777, 0o660)
        self.assertEqual(authd.st_mode & 0o777, 0o660)
        self.assertEqual(priv.st_gid, pwd.getpwnam("ash").pw_gid)
        self.assertEqual(authd.st_gid, pwd.getpwnam("ash-auth").pw_gid)
        for sock in ("/run/ash-priv/priv.sock", "/run/ash-auth/authd.sock"):
            r = subprocess.run(
                [
                    "python3",
                    "-c",
                    f"import socket; s=socket.socket(socket.AF_UNIX); s.connect({sock!r})",
                ],
                user="tester",
                group="tester",
                extra_groups=[],
                capture_output=True,
                check=False,
                text=True,
            )
            self.assertNotEqual(r.returncode, 0, f"{sock} is open to other users")

    def test_09_ashd_refuses_admin_and_anonymous_certificates(self):
        ca = str(self.s.ca_file)
        admin = tls_probe(
            "localhost",
            self.s.ashd_port,
            ca,
            self.s.creds / "admin.crt",
            self.s.creds / "admin.key",
        )
        self.assertIn(admin[0], ("closed", "tls-error", "reset"), admin)
        anon = tls_probe("localhost", self.s.ashd_port, ca)
        self.assertIn(anon[0], ("closed", "tls-error", "reset"), anon)

    def test_10_a_role_without_a_file_gets_no_shell_and_no_user(self):
        self.s.ensure_role("ghost")
        acct = self.s.make_account("ghost-user", ["ghost"])
        client = self.s.enrol(acct, "ghost")
        before = managed_users()
        with client.connect("ghost") as sh:
            self.assertNotEqual(sh.wait_exit(30), 0)
        self.assertEqual(managed_users(), before)

    def test_11_a_role_file_others_can_write_is_refused(self):
        self.s.install_role(MINIMAL_ROLE.format(role="loose"), "loose")
        os.chmod("/etc/ash/roles/loose.toml", 0o666)
        acct = self.s.make_account("loose-user", ["loose"])
        client = self.s.enrol(acct, "loose")
        before = managed_users()
        with client.connect("loose") as sh:
            self.assertNotEqual(sh.wait_exit(30), 0)
        self.assertEqual(managed_users(), before)
        os.chmod("/etc/ash/roles/loose.toml", 0o644)
        with session(client, "loose") as sh:  # and fixing the file is enough
            self.assertEqual(sh.run("true")[0], 0)


@SKIP_NET
class NetworkTests(Base):
    """cgroup-skb filters. Loopback is used because it needs no setup; the
    rules in e2e/roles/*.toml name 127.0.0.1."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.listeners = [
            Listener(p) for p in (9999, 7005, 7011, 9996, 9990, 9992, 9993)
        ]
        cls.bob = cls.s.make_account("net-bob", ["read-only"])
        cls.bob_c = cls.s.enrol(cls.bob, "read-only")
        cls.carol = cls.s.make_account("net-carol", ["locked-down"])
        cls.carol_c = cls.s.enrol(cls.carol, "locked-down")

    @classmethod
    def tearDownClass(cls):
        for listener in cls.listeners:
            listener.stop()

    def probe(self, sh, port) -> bool:
        rc, out = sh.run(f"{PROBE} connect 127.0.0.1 {port} 3", timeout=30)
        self.assertIn(out.split(":")[0], ("open", "blocked"), out)
        return rc == 0

    def test_01_blacklist_drops_listed_addresses_only(self):
        with session(self.bob_c, "read-only") as sh:
            self.assertFalse(self.probe(sh, 9999), "denied port")
            self.assertFalse(self.probe(sh, 7005), "inside the denied range")
            self.assertTrue(self.probe(sh, 7011), "just outside the range")
            self.assertTrue(self.probe(sh, 9996), "not listed")

    def test_02_blacklist_applies_to_incoming_packets_too(self):
        with session(self.bob_c, "read-only") as sh:
            sh.run(f"{PROBE} listen 9981 60 > $HOME/listen.out 2>&1 &")
            wait_for(
                lambda: "listening" in sh.run("cat $HOME/listen.out")[1],
                10,
                "the listener",
                step=0.5,
            )

            def reach(source_port) -> bool:
                s = socket.socket()
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.settimeout(3)
                s.bind(("127.0.0.1", source_port))
                try:
                    s.connect(("127.0.0.1", 9981))
                    return True
                except OSError:
                    return False
                finally:
                    s.close()

            self.assertFalse(reach(9998), "the peer's port is on the deny list")
            self.assertTrue(reach(9997), "another source port is fine")
            seen = sh.run("cat $HOME/listen.out")[1]
            self.assertIn(":9997", seen)
            self.assertNotIn(":9998", seen)
            sh.run("kill $(jobs -p) 2>/dev/null; true")

    def test_03_whitelist_allows_only_what_is_listed(self):
        with session(self.carol_c, "locked-down") as sh:
            self.assertTrue(self.probe(sh, 9990), "listed")
            self.assertTrue(self.probe(sh, 9993), "inside the allowed range")
            self.assertFalse(self.probe(sh, 9992), "denied wins over allowed")
            self.assertFalse(self.probe(sh, 9996), "not listed, nothing is implied")


class RevocationTests(Base):
    def test_01_revoking_a_session_ends_the_live_shell(self):
        acct = self.s.make_account("erin", ["read-only"])
        client = self.s.enrol(acct, "read-only")
        with session(client, "read-only") as sh:
            ((sid, _),) = self.s.sessions(acct)
            self.s.admin.admin("session-revoke", "--id", sid)
            start = time.monotonic()
            code = sh.wait_exit(60)
            self.assertNotEqual(code, 0)
            self.assertIn("revoke", sh.buf.lower())
            self.assertLess(time.monotonic() - start, 45, "recheck_secs is 5")

    def test_02_a_superseded_certificate_cannot_connect(self):
        acct = self.s.make_account("fay", ["read-only"])
        old = self.s.enrol(acct, "read-only")
        new = self.s.enrol(acct, "read-only")
        with old.connect("read-only") as sh:
            self.assertNotEqual(sh.wait_exit(40), 0)
        with session(new, "read-only") as sh:
            self.assertEqual(sh.run("true")[0], 0)

    def test_03_additional_devices_both_work(self):
        acct = self.s.make_account("gus", ["read-only"])
        first = self.s.enrol(acct, "read-only")
        second = self.s.enrol(acct, "read-only", None, "--additional-device")
        for client in (first, second):
            with session(client, "read-only") as sh:
                self.assertEqual(sh.run("true")[0], 0)

    def test_04_revoked_account_roles_cannot_connect(self):
        acct = self.s.make_account("hugo", ["read-only", "locked-down"])
        client = self.s.enrol(acct, "locked-down")
        self.s.admin.admin(
            "account-roles-remove", "--id", acct.id, "--role", "locked-down"
        )
        with client.connect("locked-down") as sh:
            self.assertNotEqual(sh.wait_exit(40), 0)


class RemovalTests(Base):
    def assert_removed(self, user: str, uid: int):
        wait_for(lambda: passwd_state(user) == "L", 30, f"{user} to be locked")
        marker = HOME_BASE / ".removed" / user
        wait_for(marker.exists, 10, "the .removed marker")
        self.assertNotEqual(run_cmd("pgrep", "-u", str(uid), check=False).returncode, 0)
        self.assertTrue((HOME_BASE / user).exists(), "the home is kept for a while")
        wait_for(
            lambda: any(
                e["method"] == "privilege.deprovision"
                for e in audit_events(self.s.authd_audit)
            ),
            20,
            "privilege.deprovision in authd's audit log",
        )

    def test_01_removing_an_account_locks_its_users_and_ends_its_shells(self):
        acct = self.s.make_account("frank", ["read-only"])
        client = self.s.enrol(acct, "read-only")
        with session(client, "read-only") as sh:
            user, uid = unix_user(sh), int(sh.run("id -u")[1])
            sh.run("sleep 600 &")
            out = self.s.admin.admin("account-remove", "--id", acct.id).stdout
            self.assertIn("removed", out)
            self.assertNotEqual(sh.wait_exit(60), 0)
        self.assert_removed(user, uid)
        with client.connect("read-only") as sh:  # and the old certificate is dead
            self.assertNotEqual(sh.wait_exit(40), 0)

    def test_02_removing_a_role_locks_the_users_of_that_role(self):
        self.s.install_role(MINIMAL_ROLE.format(role="temp"), "temp")
        acct = self.s.make_account("heidi", ["temp"])
        client = self.s.enrol(acct, "temp")
        with session(client, "temp") as sh:
            user, uid = unix_user(sh), int(sh.run("id -u")[1])
            out = self.s.admin.admin("role-remove", "--role", "temp").stdout
            self.assertIn("removed", out)
            self.assertNotEqual(sh.wait_exit(60), 0)
        self.assert_removed(user, uid)


class AuditTests(Base):
    """Last: stops the daemons (which is itself checked) and reads their logs."""

    def test_01_daemons_stop_cleanly_on_sigterm(self):
        for name in ("ashd", "ash-priv", "authd"):
            self.assertEqual(self.s.stop_daemon(name), 0, f"{name} did not exit 0")

    def test_02_all_three_chains_verify(self):
        for log in (self.s.authd_audit, self.s.ashd_audit, self.s.priv_audit):
            r = verify_audit(log)
            self.assertEqual(r.returncode, 0, f"{log}: {r.stdout}{r.stderr}")

    def test_03_the_events_that_should_be_there_are(self):
        ashd = {e["method"] for e in audit_events(self.s.ashd_audit)}
        self.assertTrue({"ashd.start", "session.open", "session.end"} <= ashd, ashd)
        priv = {e["method"] for e in audit_events(self.s.priv_audit)}
        self.assertIn("ash-priv.start", priv)
        authd = {e["method"] for e in audit_events(self.s.authd_audit)}
        self.assertTrue({"authd.start", "privilege.deprovision"} <= authd, authd)


if __name__ == "__main__":
    unittest.main()
