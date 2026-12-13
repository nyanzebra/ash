"""Enrolment, administration and audit: needs no privileges, runs in both modes."""

import email
import functools
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import harness
from harness import DISCORD_TOKEN, SLACK_TOKEN, verify_audit


def needs_notify(test):
    """Delivery needs `ash-notify` and `--public-authd`: only the `cli` stack
    runs them (the `full` stack is about sessions)."""

    @functools.wraps(test)
    def wrapper(self):
        if self.s.full:
            self.skipTest("the full stack does not run ash-notify, see the cli mode")
        return test(self)

    return wrapper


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

    @needs_notify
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

    @needs_notify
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

    @needs_notify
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
        # (a provider ash-notify has not enabled is refused too: covered by the
        # unit tests of ash-notify and authd, all four are enabled in this stack)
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

    # -- the other providers: Slack, Discord, email, and new administrators

    SLACK_USER = "U0123456789"
    DISCORD_USER = "80351110224678912"

    @staticmethod
    def _invite_in_text(text: str) -> str:
        match = re.search(r"ash-invite:\S+", text)
        if match is None:
            raise AssertionError(f"no invite in {text!r}")
        return match.group(0)

    def _enrols(self, name: str, invite: str) -> None:
        out = self.s.client(name).run("enrol", "--invite-file", "-", input=invite).stdout
        self.assertIn("Enrolled", out)
        again = self.s.client(name + "-again")
        r = again.run("enrol", "--invite-file", "-", input=invite, check=False)
        self.assertNotEqual(r.returncode, 0, "a used invite must not work twice")

    def _assert_no_secrets(self, *outputs: str) -> None:
        for text in outputs:
            self.assertNotIn("ash-invite", text)
            for secret in (SLACK_TOKEN, DISCORD_TOKEN):
                self.assertNotIn(secret, text)

    @needs_notify
    def test_17_an_invite_is_delivered_as_a_slack_dm(self):
        account = self._account_with(f"slack={self.SLACK_USER}")
        sent = self.s.admin.admin(
            "token", "--account", account, "--role", "read-only", "--deliver", "slack"
        )
        self.assertIn("invite sent through slack", sent.stdout)
        self._assert_no_secrets(sent.stdout, sent.stderr)

        message = self.s.fake_chat().wait_for("slack", self.SLACK_USER)
        # the bot's own token, and the invite alone in a code block that is not unfurled
        self.assertEqual(message["authorization"], f"Bearer {SLACK_TOKEN}")
        self.assertFalse(message["body"]["unfurl_links"])
        self.assertIn("```\nash-invite:", message["text"])
        self.assertIn("Root CA fingerprint", message["text"])
        self._enrols("slack-user", self._invite_in_text(message["text"]))

    @needs_notify
    def test_18_an_invite_is_delivered_as_a_discord_dm(self):
        account = self._account_with(f"discord={self.DISCORD_USER}")
        sent = self.s.admin.admin(
            "token", "--account", account, "--role", "read-only", "--deliver", "discord"
        )
        self.assertIn("invite sent through discord", sent.stdout)
        self._assert_no_secrets(sent.stdout, sent.stderr)

        # an invite is more than one message's worth, so it may come in two:
        # the invite is in whichever one has it, alone in a code block
        chat = self.s.fake_chat()
        chat.wait_for("discord", self.DISCORD_USER)
        texts = [
            m["text"]
            for m in chat.messages
            if m["service"] == "discord" and m["user"] == self.DISCORD_USER
        ]
        for m in chat.messages:
            if m["service"] == "discord":
                self.assertEqual(m["authorization"], f"Bot {DISCORD_TOKEN}")
                self.assertEqual(m["body"]["allowed_mentions"], {"parse": []})
                self.assertLessEqual(len(m["text"]), 2000)
        everything = "\n".join(texts)
        self.assertIn("Root CA fingerprint", everything)
        self._enrols("discord-user", self._invite_in_text(everything))

    @needs_notify
    def test_19_an_invite_is_delivered_by_email(self):
        address = "carol@example.org"
        account = self._account_with(f"email={address}")
        sent = self.s.admin.admin(
            "token", "--account", account, "--role", "read-only", "--deliver", "email"
        )
        self.assertIn("invite sent through email", sent.stdout)
        self._assert_no_secrets(sent.stdout, sent.stderr)

        raw = self.s.fake_smtp().wait_for(address)["data"]
        mail = email.message_from_string(raw)
        self.assertEqual(mail["To"], address)
        self.assertEqual(mail["Subject"], "Your ASH invite")
        self.assertNotIn("ash-invite", mail["Subject"])
        self.assertEqual(mail.get_content_type(), "text/plain")
        body = mail.get_payload(decode=True).decode()
        self.assertIn("Root CA fingerprint", body)
        self._enrols("email-user", self._invite_in_text(body))

    @needs_notify
    def test_20_an_invite_that_could_not_be_delivered_is_revoked_for_every_provider(self):
        cases = [
            ("slack", "UFAIL0000"),
            ("discord", "66600000000000000"),
            ("email", "fail-bob@example.org"),
        ]
        for kind, where in cases:
            with self.subTest(kind):
                account = self._account_with(f"{kind}={where}")
                failed = self.s.admin.admin(
                    "token", "--account", account, "--role", "read-only",
                    "--deliver", kind, check=False,
                )
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn("did not accept", failed.stderr)
                self._assert_no_secrets(failed.stdout, failed.stderr)
                # nothing is left waiting for anyone
                self.assertNotIn(f"{account} as", self.s.admin.admin("tokens").stdout)

    @needs_notify
    def test_21_a_new_administrator_is_invited_through_a_provider(self):
        admin = self.s.admin.admin
        topic = "e2e-admin-topic-3c7a"
        sent = admin("invite", "--handle", "dora", "--deliver", f"ntfy={topic}")
        self.assertIn("invite sent through ntfy", sent.stdout)
        self._assert_no_secrets(sent.stdout, sent.stderr)
        # it waits as an administrator's token
        self.assertIn("admin dora", admin("tokens").stdout)

        invite = self._invite_in(self.s.fake_ntfy().wait_for(topic))
        dora = self.s.client("dora")
        out = dora.run("enrol", "--invite-file", "-", input=invite).stdout
        self.assertIn("Enrolled", out)
        # and what she got really is an administrator's certificate
        self.assertIn("dora", dora.admin("admins").stdout)
        self.assertNotIn("admin dora", admin("tokens").stdout)
        again = self.s.client("dora-again")
        r = again.run("enrol", "--invite-file", "-", input=invite, check=False)
        self.assertNotEqual(r.returncode, 0, "a used invite must not work twice")

        # a failed delivery leaves no token, an invalid one is refused up front
        failed = admin(
            "invite", "--handle", "erin", "--deliver", "slack=UFAIL0000", check=False
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotIn("admin erin", admin("tokens").stdout)
        for bad in ("sms=1", "ntfy=a/b", "email=nope"):
            r = admin("invite", "--handle", "erin", "--deliver", bad, check=False)
            self.assertNotEqual(r.returncode, 0, bad)
        r = admin("invite", "--handle", "Not A Handle", "--deliver", f"ntfy={topic}", check=False)
        self.assertNotEqual(r.returncode, 0)

    def test_21b_a_refusal_names_its_request_and_the_audit_log_has_it(self):
        out = self.s.admin.admin("account-remove", "--id", "1", check=False)
        self.assertNotEqual(out.returncode, 0)
        m = re.search(r"\(request (\d+)\)", out.stderr)
        self.assertTrue(m, out.stderr)
        request = m.group(1)

        # what was asked, and what came of it: both on the record, under the
        # id the administrator was given
        records = [
            r
            for r in harness.audit_events(self.s.authd_audit)
            if r.get("correlation_id") == request
        ]
        self.assertEqual({r["method"] for r in records}, {"Account.Remove"})
        self.assertEqual(
            [r["result"] for r in records if r["event_type"] == "configuration_change"],
            ["not_applicable", "failure"],
        )
        # two requests are two ids
        again = self.s.admin.admin("account-remove", "--id", "1", check=False)
        self.assertNotIn(request, re.findall(r"\(request (\d+)\)", again.stderr))

    def test_22_the_audit_logs_verify_and_detects_tampering(self):
        log = self.s.authd_audit
        self.assertTrue(log.exists(), log)
        ok = verify_audit(log)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        if not self.s.full:
            # the notifier has a chain of its own, and keeps the secrets out of it
            notify = self.s.notify_audit
            ok = verify_audit(notify)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            text = notify.read_text()
            self.assertIn("notify.send", text)
            for secret in (
                "ash-invite", "e2e-topic-d4f1", "fail-topic-77aa", "e2e@example.com",
                "e2e-admin-topic-3c7a", "carol@example.org", "fail-bob@example.org",
                self.SLACK_USER, self.DISCORD_USER, "UFAIL0000", SLACK_TOKEN, DISCORD_TOKEN,
            ):
                self.assertNotIn(secret, text)
                self.assertNotIn(secret, log.read_text())
            # what the notifier says of itself has no bot token either
            notify_log = (self.s.logs / "ash-notify.log").read_text()
            for secret in (SLACK_TOKEN, DISCORD_TOKEN, "ash-invite"):
                self.assertNotIn(secret, notify_log)
            for kind in ("slack", "discord", "email"):
                self.assertIn(f'"kind":"{kind}"', text, kind)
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
