"""Enrolment, administration and audit: needs no privileges, runs in both modes."""

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import harness
from harness import find_bin


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = harness.STACK

    def test_01_bootstrap_made_the_admin_credentials(self):
        self.assertIn("fingerprint", self.s.bootstrap_output)
        for f in ("admin.crt", "admin.key", "root.crt"):
            self.assertTrue((self.s.creds / f).exists(), f)

    def test_02_the_admin_is_listed(self):
        out = self.s.admin.admin("admins").stdout
        self.assertIn("admin", out)
        self.assertEqual(out.splitlines()[1].split()[-1], "no")  # not revoked

    def test_03_enrol_stores_a_certificate_and_an_invite_is_single_use(self):
        acct = self.s.make_account("alice", ["read-only"])
        invite = self.s.invite(acct, "read-only")

        laptop = self.s.client("alice-laptop")
        out = laptop.run("enrol", "--invite-file", "-", input=invite).stdout
        self.assertIn("Enrolled", out)
        m = re.search(r"Certificate:\s+(\S+)", out)
        self.assertTrue(m and Path(m.group(1)).exists(), out)

        other = self.s.client("alice-other")
        again = other.run("enrol", "--invite-file", "-", input=invite, check=False)
        self.assertNotEqual(again.returncode, 0, "a used invite must not work twice")

    def test_04_garbage_is_not_an_invite(self):
        c = self.s.client("garbage")
        for text in ("", "not-an-invite", "ash-invite-v1:AAAA"):
            r = c.run("enrol", "--invite-file", "-", input=text, check=False)
            self.assertNotEqual(r.returncode, 0, repr(text))

    def test_05_connect_without_enrolment_fails_cleanly(self):
        c = self.s.client("nobody")
        with c.connect("read-only") as sh:
            code = sh.wait_exit(20)
        self.assertNotEqual(code, 0)

    def test_06_reenrolling_replaces_the_certificate(self):
        acct = self.s.make_account("gina", ["read-only"])
        self.s.enrol(acct, "read-only")
        self.assertEqual(len(self.s.sessions(acct)), 1)
        first = self.s.sessions(acct)[0][0]
        self.s.enrol(acct, "read-only")
        after = self.s.sessions(acct)
        self.assertEqual(len(after), 1, "the old certificate is superseded")
        self.assertNotEqual(after[0][0], first)

    def test_07_additional_device_keeps_the_other_certificate(self):
        acct = self.s.make_account("hana", ["read-only"])
        self.s.enrol(acct, "read-only")
        self.s.enrol(acct, "read-only", None, "--additional-device")
        self.assertEqual(len(self.s.sessions(acct)), 2)

    def test_08_session_revoke_removes_it_from_the_list(self):
        acct = self.s.make_account("ivan", ["read-only"])
        self.s.enrol(acct, "read-only")
        ((sid, _),) = self.s.sessions(acct)
        self.s.admin.admin("session-revoke", "--id", sid)
        self.assertEqual(self.s.sessions(acct), [])

    def test_09_roles_of_an_account_can_change(self):
        acct = self.s.make_account("june", ["read-only"])
        self.s.ensure_role("locked-down")
        self.s.admin.admin(
            "account-roles-add", "--id", acct.id, "--role", "locked-down"
        )
        self.s.enrol(acct, "locked-down")
        self.assertEqual([r for _, r in self.s.sessions(acct)], ["locked-down"])
        out = self.s.admin.admin(
            "account-roles-remove", "--id", acct.id, "--role", "locked-down"
        ).stdout
        self.assertIn("revoked sessions", out)
        self.assertEqual(
            self.s.sessions(acct), [], "removing a role revokes its sessions"
        )

    def test_10_a_token_for_a_role_the_account_lacks_is_refused(self):
        acct = self.s.make_account("kim", ["read-only"])
        self.s.ensure_role("locked-down")
        r = self.s.admin.admin(
            "token", "--account", acct.id, "--role", "locked-down", check=False
        )
        self.assertNotEqual(r.returncode, 0)

    def test_11_the_audit_log_verifies_and_detects_tampering(self):
        log = self.s.authd_audit
        self.assertTrue(log.exists(), log)
        ok = subprocess.run(
            [find_bin("ash-audit"), "verify", str(log)], text=True, capture_output=True
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        events = [
            json.loads(line) for line in log.read_text().splitlines() if line.strip()
        ]
        self.assertTrue(events)

        with tempfile.TemporaryDirectory() as d:
            copy = Path(d) / "audit.jsonl"
            shutil.copy(log, copy)
            text = copy.read_text()
            self.assertIn("authd.start", text)
            copy.write_text(text.replace("authd.start", "authd.stopp", 1))
            bad = subprocess.run(
                [find_bin("ash-audit"), "verify", str(copy)],
                text=True,
                capture_output=True,
            )
        self.assertNotEqual(bad.returncode, 0, "an edited record must be detected")


if __name__ == "__main__":
    unittest.main()
