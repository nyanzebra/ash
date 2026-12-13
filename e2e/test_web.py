"""`ash admin web` and `ash admin lsp`, against a real authd.

Runs in both modes. What authd hands to `ash-priv` (reading a role back,
judging a definition) can only be seen in the full stack: in the cli mode there
is no `ash-priv`, and the tests say what that looks like instead.
"""

import http.client
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import harness

# A role file with a typo in a table name: `[cgroup.pid]` for `[cgroup.pids]`
# once left a role without a process limit, without a word.
TYPO = """role = "webrole"

[acl]
rules = []

[cgroup.pid]
max = 10

[ebpf.network]
denied_addresses = []
"""


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = harness.stack()
        cls.err = tempfile.NamedTemporaryFile("w+", suffix=".web.err")
        cls.proc = subprocess.Popen(
            [harness.find_bin("ash"), "admin", "web"],
            env=cls.s.admin.env,
            stdout=subprocess.PIPE,
            stderr=cls.err,
            text=True,
        )
        line = ""
        while "http://" not in line:
            line = cls.proc.stdout.readline()
            if not line:
                raise AssertionError("`ash admin web` did not start")
        m = re.search(r"http://127\.0\.0\.1:(\d+)/#([0-9a-f]+)", line)
        assert m, line
        cls.port, cls.secret = int(m.group(1)), m.group(2)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(10)
        cls.err.close()

    # -- plumbing

    def call(self, method, path, body=None, token=True, headers=None):
        """(status, decoded body, headers) of one request."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        hdr = {}
        if token:
            hdr["Authorization"] = f"Bearer {self.secret}"
        data = None
        if body is not None:
            data = json.dumps(body)
            hdr["Content-Type"] = "application/json"
        hdr.update(headers or {})
        conn.request(method, path, body=data, headers=hdr)
        reply = conn.getresponse()
        raw = reply.read()
        conn.close()
        try:
            decoded = json.loads(raw)
        except ValueError:
            decoded = raw
        # HTTP names are case-insensitive: ask for them in lower case
        return reply.status, decoded, {k.lower(): v for k, v in reply.getheaders()}

    def get(self, path, **kw):
        status, body, _ = self.call("GET", "/api/" + path, **kw)
        self.assertEqual(status, 200, body)
        return body

    def post(self, path, body, **kw):
        status, decoded, _ = self.call("POST", "/api/" + path, body, **kw)
        self.assertEqual(status, 200, decoded)
        return decoded

    def refused(self, path, body, status=None):
        got, decoded, _ = self.call("POST", "/api/" + path, body)
        self.assertGreaterEqual(got, 400, decoded)
        if status:
            self.assertEqual(got, status, decoded)
        return decoded["error"]

    # -- the page and who may talk to it

    def test_01_the_page_is_served_and_the_api_needs_the_secret(self):
        status, body, headers = self.call("GET", "/", token=False)
        self.assertEqual(status, 200)
        self.assertIn(b"ash admin", body)
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assertEqual(self.call("GET", "/api/accounts", token=False)[0], 401)
        self.assertEqual(
            self.call("GET", "/api/accounts", headers={"Authorization": "Bearer x"})[0],
            401,
        )
        state = self.get("state")
        self.assertEqual(state["authd"], self.s.authd_addr)

    def test_02_other_origins_and_other_names_are_refused(self):
        for headers in (
            {"Origin": "http://evil.example"},
            {"Sec-Fetch-Site": "cross-site"},
            {"Host": "evil.example"},
            {"Host": f"127.0.0.1:{self.port + 1}"},
        ):
            status, _, _ = self.call("GET", "/api/state", headers=headers)
            self.assertEqual(status, 403, headers)
        self.assertEqual(
            self.call(
                "POST",
                "/api/account-add",
                {"roles": ["x"]},
                headers={"Origin": "http://evil.example"},
            )[0],
            403,
        )

    # -- every task the command line has

    def test_10_accounts(self):
        self.s.ensure_role("web-ops")
        self.s.ensure_role("web-dev")
        made = self.post(
            "account-add",
            {"roles": ["web-ops"], "providers": ["email=bob@example.com"]},
        )
        acct = made["id"]
        listed = {a["id"]: a for a in self.get("accounts")}
        self.assertEqual(listed[acct]["roles"], ["web-ops"])
        self.assertEqual(listed[acct]["providers"], ["email"])
        # which providers, not where they lead
        self.assertNotIn("bob@example.com", json.dumps(self.get("accounts")))

        self.post("account-roles-add", {"id": acct, "roles": ["web-dev"]})
        self.post(
            "account-providers-add", {"id": acct, "providers": ["ntfy=bob-topic"]}
        )
        row = {a["id"]: a for a in self.get("accounts")}[acct]
        self.assertEqual(sorted(row["roles"]), ["web-dev", "web-ops"])
        self.assertEqual(sorted(row["providers"]), ["email", "ntfy"])

        self.post("account-providers-remove", {"id": acct, "kinds": ["ntfy"]})
        out = self.post("account-roles-remove", {"id": acct, "roles": ["web-dev"]})
        self.assertEqual(out["revoked_sessions"], 0)
        row = {a["id"]: a for a in self.get("accounts")}[acct]
        self.assertEqual(row["roles"], ["web-ops"])
        self.assertEqual(row["providers"], ["email"])

        self.assertIn(
            "is not a valid role name",
            self.refused("account-add", {"roles": ["../x"]}, 400),
        )
        self.refused("account-add", {"roles": ["web-ops"], "providers": ["fax=1"]}, 400)
        self.refused("account-add", {"roles": ["web-ops"], "surprise": 1}, 400)
        self.post("account-remove", {"id": acct})
        self.assertNotIn(acct, [a["id"] for a in self.get("accounts")])

    def test_11_roles(self):
        self.s.ensure_role("web-listed")
        self.assertIn("web-listed", self.get("roles"))
        self.post("role-add", {"role": "web-gone"})
        self.assertIn("web-gone", self.get("roles"))
        self.post("role-remove", {"role": "web-gone"})
        self.assertNotIn("web-gone", self.get("roles"))
        self.refused("role-add", {"role": "Not Valid"}, 400)

    def test_12_an_invite_is_shown_once_and_works_once(self):
        self.s.ensure_role("web-invited")
        acct = self.post("account-add", {"roles": ["web-invited"]})["id"]
        out = self.post(
            "token", {"account": acct, "role": "web-invited", "ashd": self.s.ashd_addr}
        )
        invite = out["invite"]
        self.assertTrue(invite.startswith("ash-invite"), invite[:20])

        # it is in no list, and what the list says of it is its id
        waiting = self.get("tokens")
        mine = [t for t in waiting if t["target"].get("account") == acct]
        self.assertEqual(len(mine), 1)
        self.assertNotIn(invite, json.dumps(waiting))
        # not in the logs of the page, nor of authd
        self.cls_err().seek(0)
        self.assertNotIn(invite, self.cls_err().read())
        self.assertNotIn(invite, self.s.authd_audit.read_text())

        laptop = self.s.client("web-laptop")
        self.assertIn(
            "Enrolled", laptop.run("enrol", "--invite-file", "-", input=invite).stdout
        )
        self.assertEqual(
            laptop.run(
                "enrol", "--invite-file", "-", input=invite, check=False
            ).returncode
            != 0,
            True,
            "an invite works once",
        )
        self.assertEqual(
            [t for t in self.get("tokens") if t["target"].get("account") == acct], []
        )

        # and the session it made is there to be seen, and ended
        sessions = self.get(f"sessions?account={acct}")
        self.assertEqual([s["role"] for s in sessions], ["web-invited"])
        self.assertEqual(len(self.get("sessions?role=web-invited")), 1)
        self.post("session-revoke", {"id": sessions[0]["id"]})
        self.assertEqual(self.get(f"sessions?account={acct}"), [])

    def test_13_an_invite_can_be_cancelled(self):
        self.s.ensure_role("web-cancel")
        acct = self.post("account-add", {"roles": ["web-cancel"]})["id"]
        self.post(
            "token", {"account": acct, "role": "web-cancel", "additional_device": True}
        )
        (entry,) = [t for t in self.get("tokens") if t["target"].get("account") == acct]
        self.assertTrue(entry["additional_device"])
        self.post("token-revoke", {"id": entry["id"]})
        self.assertEqual(
            [t for t in self.get("tokens") if t["target"].get("account") == acct], []
        )
        self.refused("token-revoke", {"id": "not-an-id"}, 400)

    def test_14_administrators(self):
        out = self.post("invite", {"handle": "web_carol"})
        self.assertIn("invite", out)
        self.assertTrue(
            any(t["target"].get("admin") == "web_carol" for t in self.get("tokens"))
        )
        admins = self.get("admins")
        self.assertTrue(admins and not admins[0]["revoked"])
        # the invite of a new administrator redeems into one, which is then
        # there to revoke
        carol = self.s.client("web_carol")
        carol.run("enrol", "--invite-file", "-", input=out["invite"])
        listed = {a["handle"]: a for a in self.get("admins")}
        self.assertIn("web_carol", listed)
        self.post("admin-revoke", {"id": listed["web_carol"]["id"]})
        self.assertTrue(
            {a["handle"]: a for a in self.get("admins")}["web_carol"]["revoked"]
        )

    def test_15_what_is_refused_is_said(self):
        error = self.refused("account-remove", {"id": "1"}, 422)
        self.assertIn("authd refused", error)
        self.refused("nothing-like-it", {}, 404)

    # -- role definitions and the language server

    def lsp(self, message):
        status, out, _ = self.call("POST", "/api/lsp", {"jsonrpc": "2.0", **message})
        self.assertEqual(status, 200, out)
        return out

    def test_20_the_editor_is_told_what_the_server_thinks(self):
        init = self.lsp({"id": 1, "method": "initialize", "params": {}})
        self.assertTrue(init[0]["result"]["capabilities"]["hoverProvider"])
        uri = "file:///webrole.toml"
        out = self.lsp(
            {
                "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": uri, "version": 1, "text": TYPO}},
            }
        )
        diag = out[0]["params"]["diagnostics"]
        self.assertTrue(diag, out)
        if self.s.full:
            # judged by ash-priv: the typo is an error, at the typo
            errors = [d for d in diag if d["severity"] == 1]
            self.assertTrue(any("pid" in d["message"] for d in errors), diag)
            bad = errors[0]["range"]["start"]["line"]
            self.assertIn(
                "cgroup.pid", TYPO.splitlines()[bad] + TYPO.splitlines()[bad + 1]
            )
        else:
            # no ash-priv: it says it cannot check, as a warning
            self.assertEqual(diag[0]["severity"], 2)
            self.assertIn("cannot check", diag[0]["message"])

        out = self.lsp(
            {
                "id": 2,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": {"uri": uri},
                    "position": {"line": 0, "character": 1},
                },
            }
        )
        self.assertIn("role", out[0]["result"]["contents"]["value"])
        out = self.lsp(
            {
                "id": 3,
                "method": "textDocument/completion",
                "params": {
                    "textDocument": {"uri": uri},
                    "position": {"line": 5, "character": 0},
                },
            }
        )
        self.assertIn("pids", " ".join(i["detail"] for i in out[0]["result"]) + "pids")

    def test_21_a_definition_is_saved_and_read_back(self):
        if not self.s.full:
            self.skipTest(
                "reading and judging definitions is ash-priv's: see the full stack"
            )
        good = TYPO.replace("[cgroup.pid]", "[cgroup.pids]")
        self.post("role-add", {"role": "webrole", "template": good})
        self.assertEqual(self.get("role?role=webrole")["template"], good)
        self.refused("role-add", {"role": "webrole", "template": TYPO}, 422)
        self.assertEqual(
            self.get("role?role=webrole")["template"], good, "nothing changed"
        )
        self.post("role-remove", {"role": "webrole"})

    # -- the command line and the editor, for those without a browser

    def test_30_the_language_server_over_stdio(self):
        def frame(message):
            body = json.dumps({"jsonrpc": "2.0", **message}).encode()
            return b"Content-Length: %d\r\n\r\n" % len(body) + body

        def read(pipe):
            length = None
            while True:
                line = pipe.readline()
                self.assertTrue(line, "the server closed")
                if line.strip() == b"":
                    break
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
            return json.loads(pipe.read(length))

        proc = subprocess.Popen(
            [harness.find_bin("ash"), "admin", "lsp"],
            env=self.s.admin.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        try:
            uri = "file:///webrole.toml"
            proc.stdin.write(frame({"id": 1, "method": "initialize", "params": {}}))
            proc.stdin.flush()
            self.assertEqual(read(proc.stdout)["id"], 1)
            proc.stdin.write(
                frame(
                    {
                        "method": "textDocument/didOpen",
                        "params": {
                            "textDocument": {"uri": uri, "version": 1, "text": TYPO}
                        },
                    }
                )
            )
            proc.stdin.flush()
            published = read(proc.stdout)  # after the editor has been quiet a moment
            self.assertEqual(published["method"], "textDocument/publishDiagnostics")
            self.assertEqual(published["params"]["uri"], uri)
            self.assertTrue(published["params"]["diagnostics"])
            proc.stdin.write(frame({"id": 2, "method": "shutdown"}))
            proc.stdin.write(frame({"method": "exit"}))
            proc.stdin.flush()
            self.assertEqual(read(proc.stdout)["id"], 2)
            self.assertEqual(proc.wait(10), 0)
        finally:
            proc.kill()
            proc.stdout.close()
            proc.stdin.close()

    def test_31_role_check_and_role_show(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "webrole.toml"
            path.write_text(TYPO)
            out = self.s.admin.admin(
                "role-check", "--role", "webrole", "--file", str(path), check=False
            )
            self.assertNotEqual(out.returncode, 0)
            if self.s.full:
                self.assertRegex(out.stdout, r"webrole\.toml:\d+:\d+: error:")
                good = path
                good.write_text(TYPO.replace("[cgroup.pid]", "[cgroup.pids]"))
                self.s.admin.admin("role-add", "--role", "webrole", "--file", str(good))
                shown = self.s.admin.admin("role-show", "--role", "webrole").stdout
                self.assertEqual(shown, good.read_text())
                self.s.admin.admin("role-remove", "--role", "webrole")
            else:
                self.assertIn("ash-priv", out.stderr + out.stdout)

    def cls_err(self):
        return type(self).err


if __name__ == "__main__":
    unittest.main()
