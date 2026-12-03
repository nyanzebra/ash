"""Enrolment, administration and audit: needs no privileges, runs in both modes."""

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import harness
from harness import verify_audit


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = harness.stack()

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

    def test_11_providers_are_validated_stored_and_kept_out_of_the_log(self):
        self.s.ensure_role("read-only")
        admin = self.s.admin.admin
        out = admin(
            "account-add",
            "--role", "read-only",
            "--provider", "email=lena-canary-3b7f@example.com",
        ).stdout
        match = re.search(r"account (\d+)", out)
        if match is None:
            self.fail(f"no account id in {out!r}")
        account = match.group(1)

        # one of the same kind replaces, a new kind is added
        admin("account-providers-add", "--id", account,
              "--provider", "ntfy=lena-topic-canary-3b7f")
        admin("account-providers-add", "--id", account,
              "--provider", "email=lena2-canary-3b7f@example.com")
        admin("account-providers-remove", "--id", account, "--kind", "ntfy")

        # refused by the client before anything is sent, and the value is not
        # echoed back
        for bad in ("sms=555", "email=not-an-address", "ntfy=../x", "plain"):
            r = admin("account-providers-add", "--id", account, "--provider", bad, check=False)
            self.assertNotEqual(r.returncode, 0, bad)
        r = admin("account-add", "--role", "read-only", "--provider", "email=nope", check=False)
        self.assertNotEqual(r.returncode, 0)

        # the audit log says which kinds, never where they lead
        log = self.s.authd_audit.read_text()
        self.assertIn("Account.AddProviders", log)
        self.assertIn("Account.RemoveProviders", log)
        self.assertNotIn("canary-3b7f", log)

    def test_12_accounts_can_be_listed_without_remembering_their_ids(self):
        self.s.ensure_role("read-only")
        out = self.s.admin.admin(
            "account-add",
            "--role", "read-only",
            "--provider", "email=lister-canary-9c2e@example.com",
            "--provider", "ntfy=lister-topic-canary-9c2e",
        ).stdout
        match = re.search(r"account (\d+)", out)
        if match is None:
            self.fail(f"no account id in {out!r}")
        account = match.group(1)

        listing = self.s.admin.admin("accounts").stdout
        header, *rows = listing.splitlines()
        self.assertEqual(header.split(), ["ID", "ROLES", "PROVIDERS"])
        mine = [row.split() for row in rows if row.split()[0] == account]
        self.assertEqual(mine, [[account, "read-only", "email,ntfy"]], listing)
        # every account made so far is there, once
        ids = [row.split()[0] for row in rows]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreater(len(ids), 1)
        # kinds, never where they lead
        self.assertNotIn("canary", listing)

    def _account_with(self, *providers: str) -> str:
        self.s.ensure_role("read-only")
        args = [x for p in providers for x in ("--provider", p)]
        out = self.s.admin.admin("account-add", "--role", "read-only", *args).stdout
        match = re.search(r"account (\d+)", out)
        if match is None:
            self.fail(f"no account id in {out!r}")
        return match.group(1)

    @staticmethod
    def _invite_in(message: dict) -> str:
        match = re.search(r"ash-invite:\S+", message["body"])
        if match is None:
            raise AssertionError(f"no invite in {message['body']!r}")
        return match.group(0)

    def test_13_an_invite_is_delivered_and_the_admin_never_sees_the_token(self):
        topic = "e2e-topic-d4f1"
        account = self._account_with(f"ntfy={topic}")
        sent = self.s.admin.admin(
            "token", "--account", account, "--role", "read-only", "--deliver", "ntfy"
        )
        self.assertIn("invite sent through ntfy", sent.stdout)
        self.assertNotIn("ash-invite", sent.stdout + sent.stderr)

        message = self.s.fake_ntfy().wait_for(topic)
        self.assertIn("Root CA fingerprint", message["body"])
        invite = self._invite_in(message)

        laptop = self.s.client("delivered")
        enrolled = laptop.run("enrol", "--invite-file", "-", input=invite).stdout
        self.assertIn("Enrolled", enrolled)
        # single use, like any invite
        other = self.s.client("delivered-again")
        again = other.run("enrol", "--invite-file", "-", input=invite, check=False)
        self.assertNotEqual(again.returncode, 0, "a used invite must not work twice")

    def test_14_an_invite_that_could_not_be_delivered_is_revoked(self):
        topic = "fail-topic-77aa"
        account = self._account_with(f"ntfy={topic}")
        failed = self.s.admin.admin(
            "token", "--account", account, "--role", "read-only",
            "--deliver", "ntfy", check=False,
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("did not accept", failed.stderr)
        self.assertNotIn("ash-invite", failed.stdout + failed.stderr)

        # the server did get the message (and answered 500), it must be dead
        invite = self._invite_in(self.s.fake_ntfy().wait_for(topic))
        laptop = self.s.client("undelivered")
        r = laptop.run("enrol", "--invite-file", "-", input=invite, check=False)
        self.assertNotEqual(r.returncode, 0, "an undelivered invite must not enrol")

    def test_15_the_unhappy_cases_say_what_is_wrong(self):
        account = self._account_with("ntfy=e2e-topic-9b2c", "email=e2e@example.com")

        def deliver(kind: str):
            return self.s.admin.admin(
                "token", "--account", account, "--role", "read-only",
                "--deliver", kind, check=False,
            )

        # the account has none
        r = deliver("slack")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("has no slack provider", r.stderr)
        # it has one, but ash-notify has no courier for it (not enabled)
        r = deliver("email")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not enabled", r.stderr)
        # not a provider at all: refused by the client
        r = deliver("sms")
        self.assertNotEqual(r.returncode, 0)

    def test_16_roles_invites_and_sessions_can_be_listed_and_invites_cancelled(self):
        admin = self.s.admin.admin
        self.s.ensure_role("read-only")
        roles = admin("roles").stdout.split()
        self.assertEqual(roles, sorted(roles))
        self.assertIn("read-only", roles)

        acct = self.s.make_account("nora", ["read-only"])
        invite = self.s.invite(acct, "read-only")
        secret = invite.split(":")[-1]

        # an unredeemed invite is listed by an id, never by what it holds
        out = admin("tokens").stdout
        self.assertIn(f"{acct.id} as read-only", out)
        self.assertNotIn(secret, out)
        self.assertNotIn("ash-invite", out)
        line = next(l for l in out.splitlines() if f"{acct.id} as read-only" in l)
        token_id = line.split()[0]
        self.assertRegex(token_id, r"^[0-9a-f]{16}$")

        # cancelled, it is gone from the list and can not be redeemed
        admin("token-revoke", "--id", token_id)
        self.assertNotIn(f"{acct.id} as", admin("tokens").stdout)
        late = self.s.client("nora-late")
        r = late.run("enrol", "--invite-file", "-", input=invite, check=False)
        self.assertNotEqual(r.returncode, 0, "a cancelled invite must not enrol")
        again = admin("token-revoke", "--id", token_id, check=False)
        self.assertNotEqual(again.returncode, 0)
        bad = admin("token-revoke", "--id", "not-an-id", check=False)
        self.assertNotEqual(bad.returncode, 0)

        # a redeemed one becomes a session, listed with whose it is and until when
        self.s.enrol(acct, "read-only")
        everything = admin("sessions").stdout
        mine = admin("sessions", "--account", acct.id).stdout
        by_role = admin("sessions", "--role", "read-only").stdout
        for out in (everything, mine, by_role):
            self.assertIn(acct.id, out)
        self.assertEqual(len(mine.splitlines()), 2)  # the header and one session
        self.assertEqual(admin("sessions", "--role", "no-such-role").stdout.count("\n"), 1)
        self.assertNotIn("BEGIN CERTIFICATE", everything)
        self.assertEqual(self.s.sessions(acct)[0][1], "read-only")

    def test_17_the_audit_logs_verify_and_detects_tampering(self):
        log = self.s.authd_audit
        self.assertTrue(log.exists(), log)
        ok = verify_audit(log)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        # the notifier has a chain of its own, and keeps the secrets out of it
        notify = self.s.notify_audit
        ok = verify_audit(notify)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        text = notify.read_text()
        self.assertIn("notify.send", text)
        for secret in ("ash-invite", "e2e-topic-d4f1", "fail-topic-77aa", "e2e@example.com"):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, log.read_text())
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
            bad = verify_audit(copy)
        self.assertNotEqual(bad.returncode, 0, "an edited record must be detected")


if __name__ == "__main__":
    unittest.main()
