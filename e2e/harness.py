"""Harness for the ASH end-to-end suite. Standard library only.

Two modes:

* ``full``: needs root and a kernel that allows cgroups, eBPF and ACLs (the
  container from ``e2e/Dockerfile`` run with ``--privileged``). It sets the
  system up the way an installation would and starts authd, ash-priv and ashd
  as their own users, with the default paths.
* ``cli``: no privileges. Only authd runs, below a temporary ``--root``; there is
  no ashd and no ash-priv, so no shell can be opened. It covers enrolment, the
  admin commands and the audit log.
"""

from __future__ import annotations

import errno
import fcntl
import grp
import os
import pty
import pwd
import re
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import termios
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

E2E_DIR = Path(__file__).resolve().parent
REPO = E2E_DIR.parent

STACK: Stack | None = None  # set by run_tests.py


def stack() -> Stack:
    """The running stack. Tests use this, not `STACK`, which is `None` until
    `run_tests.py` has started it."""
    assert STACK is not None, "the stack is started by run_tests.py"
    return STACK

# The key of the daemons' audit hash chains (they read it from AUDIT_KEY when
# there is no systemd credential).
AUDIT_KEY = "e2e-0123456789abcdef0123456789abcdef"

HOME_BASE = Path("/var/lib/ash/home")

# The bot tokens `ash-notify` is given for the fake Slack and Discord. They are
# secrets of the notifier: they must reach neither a log nor any reply.
SLACK_TOKEN = "xoxb-e2e-slack-secret-4a9c"
DISCORD_TOKEN = "e2e-discord-secret-7b1d"


def landlock_available() -> bool:
    """Whether the kernel has Landlock ABI 3 or newer, as the kernel says."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    return libc.syscall(444, None, 0, 1) >= 3  # landlock_create_ruleset(VERSION)


def without_landlock(text: str) -> str:
    """The role with its Landlock layer opted out, for a kernel that has none.
    Its `[sandbox.landlock]` table, if it has one, is kept (TOML allows a table
    once) and gets the opt-out; the paths in it are then unused."""
    header = "[sandbox.landlock]"
    if header + "\nenabled = false" in text:
        return text  # a role that opts out by itself needs nothing
    if header in text:
        return text.replace(header, header + "\nenabled = false", 1)
    return text.rstrip("\n") + "\n\n" + header + "\nenabled = false\n"


def find_bin(name: str) -> str:
    if (d := os.environ.get("ASH_BIN_DIR")) and (Path(d) / name).exists():
        return str(Path(d) / name)
    if found := shutil.which(name):
        return found
    for profile in ("release", "debug"):
        p = REPO / "target" / profile / name
        if p.exists():
            return str(p)
    raise FileNotFoundError(f"{name} not found: set ASH_BIN_DIR or build it")


def wait_for(pred, timeout: float, what: str, step: float = 0.1):
    deadline = time.monotonic() + timeout
    while True:
        value = pred()
        if value:
            return value
        if time.monotonic() > deadline:
            raise TimeoutError(f"timed out after {timeout}s waiting for {what}")
        time.sleep(step)


def verify_audit(path):
    """Runs `ash-log-verify` on an audit log. Unordered: the daemons are
    multi-threaded, so entries do not always reach the file in chain order."""
    with open(path) as log:
        return subprocess.run(
            [find_bin("ash-log-verify"), "--key-env", "AUDIT_KEY", "--unordered"],
            stdin=log,
            check=False,
            text=True,
            capture_output=True,
            env={**os.environ, "AUDIT_KEY": AUDIT_KEY},
        )


class FakeNtfy:
    """A ntfy server that keeps what it is sent. A topic that starts with
    `fail-` gets a 500, so the delivery fails after the message was seen."""

    def __init__(self) -> None:
        import http.server
        import threading

        self.messages: list[dict] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("content-length", 0))
                body = self.rfile.read(length).decode()
                topic = self.path.strip("/")
                outer.messages.append(
                    {"topic": topic, "headers": dict(self.headers), "body": body}
                )
                self.send_response(500 if topic.startswith("fail-") else 200)
                self.send_header("content-length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def wait_for(self, topic: str, timeout: float = 15.0) -> dict:
        return wait_for(
            lambda: next((m for m in self.messages if m["topic"] == topic), None),
            timeout,
            f"a message to {topic}",
        )

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class FakeChat:
    """The Slack and Discord web APIs on one server (`/slack/...` and
    `/discord/...`). A user whose id starts with `UFAIL` (Slack) or `666`
    (Discord) cannot be reached, the way a person who closed their DMs cannot.
    Every message it takes is kept as `{service, user, text, authorization}`."""

    def __init__(self) -> None:
        import http.server
        import json
        import threading

        self.messages: list[dict] = []
        self._channels: dict[str, str] = {}
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self) -> None:
                length = int(self.headers.get("content-length", 0))
                body = json.loads(self.rfile.read(length) or b"{}")
                auth = self.headers.get("authorization", "")
                path = self.path
                if path == "/slack/conversations.open":
                    user = body["users"]
                    if user.startswith("UFAIL"):
                        return self.reply(200, {"ok": False, "error": "user_not_found"})
                    channel = f"D{len(outer._channels):08d}"
                    outer._channels[channel] = user
                    return self.reply(200, {"ok": True, "channel": {"id": channel}})
                if path == "/slack/chat.postMessage":
                    user = outer._channels.get(body["channel"], "?")
                    outer.messages.append(
                        {"service": "slack", "user": user, "text": body["text"],
                         "authorization": auth, "body": body}
                    )
                    return self.reply(200, {"ok": True, "ts": "1.0"})
                if path == "/discord/users/@me/channels":
                    user = body["recipient_id"]
                    if user.startswith("666"):
                        return self.reply(403, {"code": 50007, "message": "no"})
                    channel = f"{len(outer._channels) + 1:018d}"
                    outer._channels[channel] = user
                    return self.reply(200, {"id": channel})
                if path.startswith("/discord/channels/") and path.endswith("/messages"):
                    channel = path.split("/")[3]
                    outer.messages.append(
                        {"service": "discord", "user": outer._channels.get(channel, "?"),
                         "text": body["content"], "authorization": auth, "body": body}
                    )
                    return self.reply(200, {"id": "1"})
                self.reply(404, {})

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def wait_for(self, service: str, user: str, timeout: float = 15.0) -> dict:
        return wait_for(
            lambda: next(
                (m for m in self.messages if m["service"] == service and m["user"] == user),
                None,
            ),
            timeout,
            f"a {service} message to {user}",
        )

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class FakeSmtp:
    """An SMTP server that keeps the mail it takes, as `{to, data}`. A
    recipient whose local part starts with `fail-` is refused (550). It offers
    no STARTTLS: `ash-notify` talks to it with `tls = "none"`, which it allows
    for this host only."""

    def __init__(self) -> None:
        import socketserver
        import threading

        self.mails: list[dict] = []
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                def send(line: str) -> None:
                    self.wfile.write(line.encode() + b"\r\n")

                send("220 fake ESMTP")
                to: list[str] = []
                while True:
                    line = self.rfile.readline().decode(errors="replace").strip()
                    if not line:
                        return
                    verb = line.upper()
                    if verb.startswith("EHLO") or verb.startswith("HELO"):
                        send("250 fake")
                    elif verb.startswith("RCPT"):
                        address = line.split("<", 1)[1].split(">", 1)[0]
                        if address.startswith("fail-"):
                            send("550 no such user")
                        else:
                            to.append(address)
                            send("250 ok")
                    elif verb.startswith("DATA"):
                        send("354 go ahead")
                        data = []
                        while True:
                            row = self.rfile.readline().decode(errors="replace")
                            if row in (".\r\n", ".\n", ""):
                                break
                            data.append(row)
                        outer.mails.append({"to": list(to), "data": "".join(data)})
                        send("250 queued")
                    elif verb.startswith("QUIT"):
                        send("221 bye")
                        return
                    else:
                        send("250 ok")

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = Server(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def wait_for(self, address: str, timeout: float = 15.0) -> dict:
        return wait_for(
            lambda: next((m for m in self.mails if address in m["to"]), None),
            timeout,
            f"a mail to {address}",
        )

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def audit_events(path) -> list[dict]:
    import json

    return [
        json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()
    ]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def tcp_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        socket.create_connection((host, port), 0.5).close()
        return True
    except OSError:
        return False


def sh(*argv: str, check: bool = True, **kw) -> subprocess.CompletedProcess:
    proc = subprocess.run(list(argv), check=False, text=True, capture_output=True, **kw)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"{' '.join(argv)} failed ({proc.returncode})\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return proc


# ---------------------------------------------------------------------------
# pty shell


class Shell:
    """``ash connect`` (or anything else) on a pty, driven like a person would."""

    def __init__(self, argv: list[str], env: dict[str, str], user: str | None = None):
        self.argv = argv
        self.buf = ""
        self._pos = 0
        self._n = 0
        self.eof = False
        self.exit_code: int | None = None
        pw = pwd.getpwnam(user) if user else None
        pid, fd = pty.fork()
        if pid == 0:  # child
            try:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                if pw:
                    os.setgroups([])
                    os.setgid(pw.pw_gid)
                    os.setuid(pw.pw_uid)
                os.execvpe(argv[0], argv, env)
            except BaseException:  # noqa: BLE001 - a forked child must never return
                os._exit(127)
        self.pid, self.fd = pid, fd

    # -- reading
    def _pump(self, timeout: float) -> bool:
        if self.eof:
            return False
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return False
        try:
            data = os.read(self.fd, 65536)
        except OSError as err:
            if err.errno != errno.EIO:
                raise
            data = b""
        if not data:
            self.eof = True
            return False
        text = data.decode(errors="replace").replace("\r\n", "\n").replace("\r", "")
        self.buf += text
        return True

    def read_until(self, pattern: str, timeout: float = 30.0):
        """Returns (match, text before it) and consumes up to the match."""
        rx = re.compile(pattern, re.DOTALL)
        deadline = time.monotonic() + timeout
        while True:
            m = rx.search(self.buf, self._pos)
            if m:
                before = self.buf[self._pos : m.start()]
                self._pos = m.end()
                return m, before
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(
                    f"no {pattern!r} within {timeout}s; terminal said: {self.buf[-1500:]!r}"
                )
            if self.eof:
                raise EOFError(
                    f"terminal closed before {pattern!r}; it said: {self.buf[-1500:]!r}"
                )
            self._pump(min(left, 0.5))

    def send(self, text: str) -> None:
        os.write(self.fd, text.encode())

    def run(self, cmd: str, timeout: float = 30.0) -> tuple[int, str]:
        """Runs ``cmd`` in the remote shell, returns (exit status, output).

        Output is what the command printed, without the echoed input and the
        prompt (a trailing ``$ `` or ``# `` is dropped).
        """
        self._n += 1
        tag = f"__RC{self._n}_"
        self.send(f"{cmd}\nprintf '\\n{tag}%d__\\n' $?\n")
        m, before = self.read_until(rf"{tag}(\d+)__", timeout)
        # `before` holds the echo of both lines, then the output.
        echo_end = before.find(f"{tag}%d__")
        text = before[before.index("\n", echo_end) + 1 :] if echo_end >= 0 else before
        text = re.sub(r"[$#] ?\n?$", "", text.rstrip("\n")).strip("\n")
        return int(m.group(1)), text

    def wait_ready(self, timeout: float = 60.0) -> None:
        """Waits for the remote shell to answer."""
        rc, out = self.run("echo ready", timeout)
        assert rc == 0 and "ready" in out, (rc, out)

    # -- control
    def resize(self, rows: int, cols: int) -> None:
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def poll_exit(self) -> int | None:
        if self.exit_code is None:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.exit_code = (
                    os.waitstatus_to_exitcode(status)
                    if os.WIFEXITED(status) or os.WIFSIGNALED(status)
                    else 255
                )
                if self.exit_code < 0:
                    self.exit_code = 128 - self.exit_code
        return self.exit_code

    def wait_exit(self, timeout: float = 30.0) -> int:
        deadline = time.monotonic() + timeout
        while self.poll_exit() is None:
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"still running after {timeout}s; terminal said: {self.buf[-1500:]!r}"
                )
            self._pump(0.2)
        while self._pump(0.05):  # what was left in the pty
            pass
        return self.exit_code  # type: ignore[return-value]

    def close(self) -> None:
        if self.poll_exit() is None:
            with _quiet():
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, 0)
        with _quiet():
            os.close(self.fd)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _quiet:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return True


# ---------------------------------------------------------------------------
# clients


class Client:
    """One machine's ``ash`` profile: its own XDG_CONFIG_HOME."""

    def __init__(self, stack: Stack, name: str, user: str | None):
        self.stack, self.name, self.user = stack, name, user
        self.config_home = stack.clients_dir / name
        self.config_home.mkdir(parents=True, exist_ok=True)
        if user:
            pw = pwd.getpwnam(user)
            os.chown(self.config_home, pw.pw_uid, pw.pw_gid)

    @property
    def env(self) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.config_home),
            "XDG_CONFIG_HOME": str(self.config_home),
            "TERM": "xterm",
        }
        return env

    def run(self, *args: str, input: str | None = None, check: bool = True, timeout=60):
        kw: dict[str, Any] = {}
        if self.user:
            pw = pwd.getpwnam(self.user)
            kw = {"user": pw.pw_uid, "group": pw.pw_gid, "extra_groups": []}
        proc = subprocess.run(
            [find_bin("ash"), *args],
            check=False,
            input=input,
            text=True,
            capture_output=True,
            env=self.env,
            timeout=timeout,
            **kw,
        )
        if check and proc.returncode != 0:
            raise AssertionError(
                f"ash {' '.join(args)} failed ({proc.returncode})\n"
                f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
            )
        return proc

    def admin(self, *args: str, **kw):
        return self.run("admin", *args, **kw)

    def connect(self, role: str, *extra: str) -> Shell:
        return Shell(
            [find_bin("ash"), "connect", "--role", role, *extra],
            self.env,
            user=self.user,
        )

    @property
    def profile_dirs(self) -> list[Path]:
        root = self.config_home / "ash"
        return sorted(p for p in root.iterdir() if p.is_dir()) if root.exists() else []


@dataclass
class Account:
    handle: str
    id: str


def tls_probe(host: str, port: int, ca: str, cert=None, key=None, timeout=10.0):
    """Connects over TLS and waits for the server to do something.

    Returns (kind, detail), kind one of: closed, tls-error, reset, timeout, data.
    """
    ctx = ssl.create_default_context(cafile=ca)
    if cert:
        ctx.load_cert_chain(cert, key)
    try:
        with (
            socket.create_connection((host, port), timeout) as raw,
            ctx.wrap_socket(raw, server_hostname=host) as tls,
        ):
            tls.settimeout(timeout)
            data = tls.recv(4096)
            return ("data", data) if data else ("closed", b"")
    except ssl.SSLError as err:
        return ("tls-error", str(err))
    except (ConnectionError, BrokenPipeError) as err:
        return ("reset", str(err))
    except TimeoutError:
        return ("timeout", "")


# ---------------------------------------------------------------------------
# the stack


class Stack:
    def __init__(self, mode: str):
        assert mode in ("full", "cli")
        self.mode = mode
        self.full = mode == "full"
        self.procs: list[tuple[str, subprocess.Popen]] = []
        self.ntfy: FakeNtfy | None = None
        self.chat: FakeChat | None = None
        self.smtp: FakeSmtp | None = None
        self.roles: set[str] = set()
        self._seq = 0
        if self.full:
            if os.geteuid() != 0:
                raise SystemExit("mode full must run as root, see e2e/README.md")
            self.base = Path("/")
            self.work = Path("/var/lib/e2e")
            self.logs = Path("/var/log/e2e")
            self.authd_port, self.ashd_port = 2223, 2222
            self.client_user: str | None = "tester"
        else:
            self.base = Path(tempfile.mkdtemp(prefix="ash-e2e-"))
            self.work = self.base / "work"
            self.logs = self.base / "logs"
            self.authd_port, self.ashd_port = free_port(), 2222
            self.client_user = None
        self.clients_dir = self.work / "clients"
        self.creds = self.work / "admin-creds"
        self.admin: Client  # set by start()

    def fake_chat(self) -> FakeChat:
        """The Slack and Discord APIs `ash-notify` delivers to (cli mode only)."""
        assert self.chat is not None, "only the cli stack has fake Slack and Discord"
        return self.chat

    def fake_smtp(self) -> FakeSmtp:
        """The mail server `ash-notify` delivers to (cli mode only)."""
        assert self.smtp is not None, "only the cli stack has a fake mail server"
        return self.smtp

    def fake_ntfy(self) -> FakeNtfy:
        """The ntfy that `ash-notify` delivers to (cli mode only)."""
        assert self.ntfy is not None, "only the cli stack has a fake ntfy"
        return self.ntfy

    # -- paths
    @property
    def authd_addr(self) -> str:
        return f"localhost:{self.authd_port}"

    @property
    def ashd_addr(self) -> str:
        return f"localhost:{self.ashd_port}"

    @property
    def authd_audit(self) -> Path:
        return (
            Path("/var/log/ash-auth/audit.jsonl")
            if self.full
            else self.base / "log/authd.jsonl"
        )

    @property
    def notify_audit(self) -> Path:
        return self.base / "log/notify.jsonl"

    ashd_audit = Path("/var/log/ash/audit.jsonl")
    priv_audit = Path("/var/log/ash-priv/audit.jsonl")
    ca_file = Path("/etc/ash/root.crt")

    def authd(self, *args: str) -> list[str]:
        root = [] if self.full else ["--root", str(self.base)]
        return [find_bin("authd"), *root, *args]

    # -- processes
    def spawn(self, name, argv, user=None, groups=(), env=None):
        self.logs.mkdir(parents=True, exist_ok=True)
        kw: dict[str, Any] = {}
        if user:
            pw = pwd.getpwnam(user)
            kw = {
                "user": pw.pw_uid,
                "group": pw.pw_gid,
                "extra_groups": [grp.getgrnam(g).gr_gid for g in groups],
            }
        env = {
            **os.environ,
            "RUST_LOG": os.environ.get("RUST_LOG", "info"),
            "AUDIT_KEY": AUDIT_KEY,
            **(env or {}),
        }
        with open(self.logs / f"{name}.log", "ab") as log:
            proc = subprocess.Popen(
                argv,
                stdout=log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                env=env,
                start_new_session=True,
                **kw,
            )
        self.procs.append((name, proc))
        return proc

    def alive(self, name: str) -> bool:
        return all(p.poll() is None for n, p in self.procs if n == name)

    def stop_daemon(self, name: str, timeout: float = 10.0) -> int | None:
        """SIGTERM, then SIGKILL after `timeout`. Returns the exit status, or
        None if it had to be killed (or was not running)."""
        status = None
        for n, proc in list(self.procs):
            if n == name and proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    status = proc.wait(timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        return status

    # -- bring up / down
    def start(self) -> None:
        for d in (self.work, self.clients_dir, self.logs):
            d.mkdir(parents=True, exist_ok=True)
        if self.full:
            self._prepare_system()
        creds = self.creds if not self.full else Path("/root/admin-creds")
        out = sh(
            *self.authd(
                "bootstrap", "--server-name", "localhost", "--admin-dir", str(creds)
            )
        ).stdout
        if self.full:
            self._chown_tree("ash-auth", "/var/lib/ash-auth", "/etc/ash-auth")
            sh(
                *self.authd(
                    "issue-server-cert",
                    "--server-name",
                    "localhost",
                    "--out-dir",
                    "/etc/ash",
                    "--owner",
                    "ash",
                )
            )
            self._chown_tree("ash-auth", "/var/lib/ash-auth", "/etc/ash-auth")
            self._install_roles_and_config()
            shutil.copytree(creds, self.creds)
            self._chown_tree("tester", str(self.creds))
        self.bootstrap_output = out
        self._start_daemons()
        self.admin = self.client("admin")
        self.admin.admin(
            "import",
            "--authd",
            self.authd_addr,
            "--dir",
            str(self.creds if self.full else creds),
        )

    def _start_daemons(self) -> None:
        if self.full:
            self.spawn("authd", self.authd("start"), user="ash-auth")
            wait_for(lambda: tcp_open(self.authd_port), 30, "authd to listen")
            priv = [find_bin("ash-priv"), "start"]
            if not landlock_available():
                # Docker Desktop's VM kernel has none. ash-priv still refuses
                # every role that has Landlock on: the roles below opt out.
                print(
                    "!! this kernel has no Landlock: ash-priv is started with "
                    "--allow-missing-landlock and the roles opt out of it, so the "
                    "Landlock tests are skipped",
                    flush=True,
                )
                priv.append("--allow-missing-landlock")
            if os.environ.get("E2E_STRACE"):
                # Debugging aid: the failed syscalls of ash-priv, with paths.
                # Stopping the daemon kills it (strace is the process that
                # gets the SIGTERM), so the clean-exit test is not meaningful.
                priv = [
                    "strace", "-f", "-y", "-qq", "-s", "200",
                    "-e", "trace=openat,mkdirat,write,rmdir,unlinkat",
                    "-e", "status=failed",
                    "-o", str(self.logs / "ash-priv.strace"),
                    *priv,
                ]  # fmt: skip
            self.spawn("ash-priv", priv)
            wait_for(
                lambda: (
                    Path("/run/ash-priv/priv.sock").exists()
                    and Path("/run/ash-priv/authd.sock").exists()
                ),
                30,
                "ash-priv sockets",
            )
            self.spawn(
                "ashd",
                [find_bin("ashd"), "start", "--config", "/etc/ash/config.toml"],
                user="ash",
                groups=["ash-auth"],
            )
            wait_for(lambda: tcp_open(self.ashd_port), 30, "ashd to listen")
            for name in ("authd", "ash-priv", "ashd"):
                assert self.alive(name), (
                    f"{name} exited at start, see {self.logs}/{name}.log"
                )
        else:
            self.authd_audit.parent.mkdir(parents=True, exist_ok=True)
            me = pwd.getpwuid(os.getuid()).pw_name
            # ash-notify with a ntfy that is only a fake server on this host
            self.ntfy = FakeNtfy()
            self.chat = FakeChat()
            self.smtp = FakeSmtp()
            notify_creds = self.base / "notify-credentials"
            notify_creds.mkdir(mode=0o700)
            # with a credentials directory the audit key is read from it, as
            # systemd delivers it (`LoadCredential=audit-key:...`)
            (notify_creds / "audit-key").write_text(AUDIT_KEY)
            (notify_creds / "slack-token").write_text(SLACK_TOKEN + "\n")
            (notify_creds / "discord-token").write_text(DISCORD_TOKEN + "\n")
            notify_config = self.base / "notify.toml"
            notify_config.write_text(
                f'[ntfy]\nserver = "{self.ntfy.url}"\n\n'
                f'[slack]\ntoken_credential = "slack-token"\napi = "{self.chat.url}/slack"\n\n'
                f'[discord]\ntoken_credential = "discord-token"\napi = "{self.chat.url}/discord"\n\n'
                f'[email]\nhost = "127.0.0.1"\nport = {self.smtp.port}\ntls = "none"\n'
                f'from = "ash@example.org"\n'
            )
            notify_socket = self.base / "notify.sock"
            self.spawn(
                "ash-notify",
                [
                    find_bin("ash-notify"),
                    "start",
                    "--socket", str(notify_socket),
                    "--config", str(notify_config),
                    "--authd-user", me,
                    "--audit-log", str(self.notify_audit),
                ],
                env={"CREDENTIALS_DIRECTORY": str(notify_creds)},
            )
            wait_for(notify_socket.exists, 30, "ash-notify to listen")
            self.spawn(
                "authd",
                self.authd(
                    "start",
                    "--listen",
                    f"127.0.0.1:{self.authd_port}",
                    "--socket",
                    str(self.base / "authd.sock"),
                    "--audit-log",
                    str(self.authd_audit),
                    "--priv-socket",
                    str(self.base / "no-priv.sock"),
                    "--server-user",
                    me,
                    "--notify-socket",
                    str(notify_socket),
                    "--public-authd",
                    self.authd_addr,
                    "--public-ashd",
                    self.ashd_addr,
                ),
            )
            wait_for(lambda: tcp_open(self.authd_port), 30, "authd to listen")
            for name in ("ash-notify", "authd"):
                assert self.alive(name), f"{name} exited, see {self.logs}/{name}.log"

    def stop(self) -> None:
        for name in ("ashd", "ash-priv", "authd", "ash-notify"):
            self.stop_daemon(name)
        for fake in (self.ntfy, self.chat, self.smtp):
            if fake:
                fake.stop()
        if not self.full and not os.environ.get("E2E_KEEP"):
            shutil.rmtree(self.base, ignore_errors=True)

    # -- system set-up (full mode)
    def _prepare_system(self) -> None:
        self._cgroup_prepare()
        self._ensure_user("ash-auth")
        self._ensure_user("ash", groups=["ash-auth"])
        for path, owner, mode in [
            ("/run/ash-auth", "ash-auth", 0o750),  # authd's socket directory
            ("/var/lib/ash-auth", "ash-auth", 0o700),
            ("/etc/ash-auth", "ash-auth", 0o755),
            ("/var/log/ash-auth", "ash-auth", 0o750),
            ("/etc/ash", "root", 0o755),
            ("/etc/ash/roles", "root", 0o755),
            ("/var/lib/ash/home", "root", 0o755),
            ("/var/log/ash", "ash", 0o750),
            ("/var/log/ash-priv", "root", 0o750),
        ]:
            Path(path).mkdir(parents=True, exist_ok=True)
            shutil.chown(path, owner, owner if owner != "root" else "root")
            os.chmod(path, mode)
        # What the ACL tests look at. The directory is closed to everyone but
        # root; only the ACL of the role opens it.
        data = Path("/srv/data")
        data.mkdir(parents=True, exist_ok=True)
        (data / "hello.txt").write_text("hello\n")
        os.chmod(data / "hello.txt", 0o644)
        os.chmod(data, 0o700)
        shutil.chown(self.work, "tester", "tester")
        shutil.chown(self.clients_dir, "tester", "tester")

    @staticmethod
    def _probe_cgroup_writes() -> str:
        """Tries the writes a role's cgroup limits need, in a scratch cgroup,
        and says which one the kernel refuses (the cgroups crate does not name
        the file in its error)."""
        probe = Path("/sys/fs/cgroup/ash/_probe")
        lines = []
        try:
            probe.mkdir(exist_ok=True)
            for name, value in [
                ("cgroup.controllers", None),
                ("pids.max", "50"),
                ("memory.max", "268435456"),
                ("memory.max", "256M"),
                ("cgroup.subtree_control", "+pids +memory"),
                ("cgroup.subtree_control", "+pids"),
                ("cgroup.procs", "0"),
            ]:
                path = probe / name
                try:
                    if value is None:
                        lines.append(f"{name}: {path.read_text().strip()}")
                    elif name == "cgroup.procs":
                        lines.append(f"{name} <- {value}: skipped")
                    else:
                        path.write_text(value + "\n")
                        lines.append(f"{name} <- {value!r}: ok")
                except OSError as err:
                    lines.append(f"{name} <- {value!r}: {err}")
        except OSError as err:
            lines.append(f"probe: {err}")
        finally:
            try:
                probe.rmdir()
            except OSError:
                pass
        return "\n".join(lines)

    @staticmethod
    def _ensure_user(name: str, groups=()) -> None:
        try:
            pwd.getpwnam(name)
            return
        except KeyError:
            pass
        sh("groupadd", "--system", name)
        cmd = [
            "useradd",
            "--system",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            "-g",
            name,
        ]
        if groups:
            cmd += ["-G", ",".join(groups)]
        sh(*cmd, name)

    @staticmethod
    def _chown_tree(user: str, *paths: str) -> None:
        for path in paths:
            sh("chown", "-R", f"{user}:{user}", path)

    @staticmethod
    def _cgroup_prepare() -> None:
        """Makes the container's cgroup usable as a parent of `ash`.

        cgroup v2 refuses to enable controllers for children while processes
        sit in the cgroup itself, so everything moves to a leaf first (what
        dockerd-in-docker images do).
        """
        root = Path("/sys/fs/cgroup")
        if not (root / "cgroup.controllers").exists():
            raise SystemExit("cgroup v2 is not mounted at /sys/fs/cgroup")
        procs = (root / "cgroup.procs").read_text().split()
        if procs:
            init = root / "init"
            init.mkdir(exist_ok=True)
            for pid in procs:
                with _quiet():
                    (init / "cgroup.procs").write_text(pid)
        for controller in (root / "cgroup.controllers").read_text().split():
            with _quiet():
                (root / "cgroup.subtree_control").write_text(f"+{controller}")

    def _install_roles_and_config(self) -> None:
        for src in sorted((E2E_DIR / "roles").glob("*.toml")):
            self.install_role(src.read_text(), src.stem)
        Path("/etc/ash/config.toml").write_text(
            f"""[session_server]
bind_address = "0.0.0.0"
port = {self.ashd_port}
max_connections = 100
tls_cert_path = "/etc/ash/server.crt"
tls_key_path = "/etc/ash/server.key"
ca_cert_path = "/etc/ash/root.crt"

[backends]
# the default is 30; the tests wait for it
recheck_secs = 5

[logging]
level = "info"
"""
        )

    def homes_have_quotas(self) -> bool:
        """Whether the homes are on an ext4 with per-user quotas turned on, so
        that a role's disk quota can be enforced (see e2e/README.md)."""
        mounts = Path("/proc/self/mountinfo").read_text().splitlines()
        best = None
        for line in mounts:
            head, _, tail = line.partition(" - ")
            fields, rest = head.split(), tail.split()
            if len(fields) < 6 or len(rest) < 3:
                continue
            point = fields[4].replace("\\040", " ")
            if str(HOME_BASE) == point or str(HOME_BASE).startswith(point.rstrip("/") + "/"):
                if best is None or len(point) > len(best[0]):
                    best = (point, rest[0], fields[5].split(",") + rest[2].split(","))
        return bool(best and best[1] == "ext4" and "usrquota" in best[2])

    @staticmethod
    def install_role(text: str, name: str) -> None:
        if not landlock_available():
            text = without_landlock(text)
        path = Path("/etc/ash/roles") / f"{name}.toml"
        path.write_text(text)
        shutil.chown(path, "root", "root")
        os.chmod(path, 0o644)

    # -- helpers for tests
    def client(self, name: str) -> Client:
        return Client(self, name, self.client_user)

    def ensure_role(self, role: str) -> None:
        if role not in self.roles:
            self.admin.admin("role-add", "--role", role)
            self.roles.add(role)

    def make_account(self, handle: str, roles: list[str]) -> Account:
        for role in roles:
            self.ensure_role(role)
        out = self.admin.admin("account-add", "--role", ",".join(roles)).stdout
        m = re.search(r"account (\d+)", out)
        assert m, f"no account id in {out!r}"
        return Account(handle, m.group(1))

    def invite(self, account: Account, role: str, *extra: str) -> str:
        out = self.admin.admin(
            "token",
            "--account",
            account.id,
            "--role",
            role,
            "--ashd",
            self.ashd_addr,
            *extra,
        ).stdout.strip()
        assert out, "empty invite"
        return out

    def enrol(
        self, account: Account, role: str, client: Client | None = None, *extra: str
    ) -> Client:
        if client is None:
            self._seq += 1
            client = self.client(f"{account.handle}-{self._seq}")
        client.run(
            "enrol", "--invite-file", "-", input=self.invite(account, role, *extra)
        )
        return client

    def sessions(self, account: Account) -> list[tuple[str, str]]:
        """(session id, role) of the account's live certificates."""
        out = self.admin.admin("sessions", "--account", account.id).stdout
        rows = []
        for line in out.splitlines()[1:]:
            parts = line.split()  # SESSION ACCOUNT ROLE EXPIRES...
            if len(parts) >= 3:
                rows.append((parts[0], parts[2]))
        return rows

    # -- diagnostics
    def diagnostics(self) -> str:
        parts: list[str] = []

        def cmd(title: str, *argv: str) -> None:
            try:
                r = subprocess.run(
                    argv, check=False, text=True, capture_output=True, timeout=20
                )
                text = (r.stdout + r.stderr).strip()
            except Exception as err:  # noqa: BLE001
                text = f"({err})"
            parts.append(f"--- {title}\n{text}\n")

        for name in ("authd", "ash-priv", "ashd"):
            log = self.logs / f"{name}.log"
            if log.exists():
                lines = log.read_text(errors="replace").splitlines()[-60:]
                parts.append(
                    f"--- {name}.log (last 60 lines)\n" + "\n".join(lines) + "\n"
                )
        strace = self.logs / "ash-priv.strace"
        if strace.exists():
            lines = [
                line
                for line in strace.read_text(errors="replace").splitlines()
                if "/sys/fs/cgroup" in line
            ]
            parts.append(
                "--- ash-priv failed syscalls on cgroup files\n"
                + "\n".join(lines[-40:])
                + "\n"
            )
        if self.full:
            cmd(
                "managed users",
                "sh",
                "-c",
                "getent passwd | grep -E '^ash'; getent group | grep -E '^ashr?'",
            )
            cmd("sockets", "ls", "-l", "/run/ash-auth", "/run/ash-priv")
            cmd(
                "roles",
                "ls",
                "-l",
                "/etc/ash/roles",
                "/var/lib/ash/home",
                "/var/lib/ash/home/.removed",
            )
            cmd(
                "cgroups",
                "find",
                "/sys/fs/cgroup/ash",
                "-maxdepth",
                "2",
                "-name",
                "cgroup.procs",
            )
            cmd(
                "cgroup controllers",
                "sh",
                "-c",
                "cat /sys/fs/cgroup/cgroup.controllers /sys/fs/cgroup/cgroup.subtree_control /sys/fs/cgroup/ash/cgroup.subtree_control",
            )
            parts.append("--- cgroup write probe (what Cgroup::build writes)")
            parts.append(self._probe_cgroup_writes())
            cmd("acl", "getfacl", "-p", "/srv/data")
            cmd("mounts", "sh", "-c", "mount | grep -E ' /srv| /sys/fs/cgroup'")
            cmd("bpf programs", "bpftool", "prog", "show")
            cmd("bpf cgroup tree", "bpftool", "cgroup", "tree")
            cmd("kernel", "uname", "-a")
        return "\n".join(parts)
