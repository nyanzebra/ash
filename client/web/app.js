"use strict";
// The page of `ash admin web`. No framework, no build step, and nothing from
// the server is ever put in the page as markup: it is all `textContent`.

const secret = location.hash.slice(1);
// the address held the secret, the history need not
history.replaceState(null, "", location.pathname);

async function api(method, path, body) {
  const options = { method, headers: { Authorization: "Bearer " + secret } };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch("/api/" + path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || response.statusText);
  return data;
}

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "on") for (const [name, fn] of Object.entries(value)) node.addEventListener(name, fn);
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined) node.append(child.nodeType ? child : String(child));
  }
  return node;
}

function say(text, kind) {
  const box = document.getElementById("notice");
  box.replaceChildren(text ? el("div", { className: kind || "good" }, text) : "");
}

/** Runs `work`, and says what it said or why it failed. */
async function attempt(work, done) {
  try {
    const result = await work();
    if (done) say(typeof done === "function" ? done(result) : done, "good");
    return result;
  } catch (error) {
    say(error.message, "bad");
    return undefined;
  }
}

const time = (seconds) => new Date(seconds * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z";
const list = (items) => (items.length ? items.join(", ") : "-");

function table(headers, rows) {
  return el("table", {},
    el("thead", {}, el("tr", {}, headers.map((h) => el("th", {}, h)))),
    el("tbody", {}, rows.map((row) => el("tr", {}, row.map((cell, at) =>
      el("td", { className: at === 0 ? "id" : "" }, cell))))));
}

function field(label, input) {
  return el("label", {}, label, input);
}

const button = (text, onclick, extra) => el("button", { type: "button", className: extra || "", on: { click: onclick } }, text);

function form(onsubmit, ...children) {
  return el("form", { on: { submit: (event) => { event.preventDefault(); onsubmit(event.target); } } }, ...children);
}

/** An invite is a secret: it is shown once, here, and held nowhere else. */
function showInvite(result, into) {
  const box = el("div", {});
  if (result.delivered) {
    box.append(el("p", {}, "Sent through " + result.delivered + ". It works once, for " + result.minutes +
      " minutes. You never see it."));
  } else {
    box.append(
      el("p", {}, "Hand this over out of band. It works once, for " + result.minutes + " minutes, and is not shown again."),
      el("pre", { className: "secret" }, result.invite),
      button("Copy", () => navigator.clipboard.writeText(result.invite).then(() => say("copied"))));
  }
  into.replaceChildren(box);
}

const csv = (text) => text.split(",").map((s) => s.trim()).filter(Boolean);
const lines = (text) => text.split("\n").map((s) => s.trim()).filter(Boolean);

// ---------------------------------------------------------------- accounts

async function accounts(view) {
  const [rows, roles] = await Promise.all([api("GET", "accounts"), api("GET", "roles")]);
  const detail = el("div", {});
  const select = (account) => {
    const id = account.id;
    const reload = () => show("accounts");
    const invite = el("div", {});
    detail.replaceChildren(
      el("h2", {}, "Account " + id),
      form((f) => attempt(() => api("POST", "account-roles-add", { id, roles: csv(f.roles.value) }), "roles added").then(reload),
        field("Add roles", el("input", { name: "roles", placeholder: "ops, dev", required: true })), el("button", {}, "Add")),
      form((f) => attempt(() => api("POST", "account-roles-remove", { id, roles: csv(f.roles.value) }),
        (r) => "roles removed; revoked sessions: " + r.revoked_sessions).then(reload),
        field("Remove roles", el("input", { name: "roles", required: true })), el("button", { className: "danger" }, "Remove")),
      form((f) => attempt(() => api("POST", "account-providers-add", { id, providers: [f.provider.value.trim()] }), "provider set").then(reload),
        field("Set a provider (kind=where)", el("input", { name: "provider", placeholder: "email=bob@example.com", required: true, size: 32 })), el("button", {}, "Set")),
      form((f) => attempt(() => api("POST", "account-providers-remove", { id, kinds: csv(f.kinds.value) }), "providers removed").then(reload),
        field("Remove providers (kinds)", el("input", { name: "kinds", placeholder: "email, slack", required: true })), el("button", { className: "danger" }, "Remove")),
      el("h2", {}, "Invite"),
      form(async (f) => {
        const body = { account: id, role: f.role.value, additional_device: f.extra.checked };
        if (f.ttl.value) body.ttl = Number(f.ttl.value);
        if (f.deliver.value) body.deliver = f.deliver.value;
        const result = await attempt(() => api("POST", "token", body));
        if (result) { say(""); showInvite(result, invite); }
      },
        field("Role", el("select", { name: "role" }, account.roles.map((r) => el("option", {}, r)))),
        field("Certificate lifetime (seconds)", el("input", { name: "ttl", type: "number", min: 60, placeholder: "28800" })),
        field("Send through", el("select", { name: "deliver" }, el("option", { value: "" }, "show it to me"),
          account.providers.map((p) => el("option", {}, p)))),
        el("label", { className: "check" }, el("input", { name: "extra", type: "checkbox" }), "additional device"),
        el("button", {}, "Make invite")),
      invite,
      el("h2", {}, "Remove"),
      button("Remove this account", async () => {
        if (!confirm("Remove account " + id + " and revoke its sessions?")) return;
        await attempt(() => api("POST", "account-remove", { id }), (r) => "removed; revoked sessions: " + r.revoked_sessions);
        reload();
      }, "danger"));
  };
  view.append(
    el("h2", {}, "Accounts"),
    table(["ID", "Roles", "Providers", ""], rows.map((a) => [a.id, list(a.roles), list(a.providers), button("Open", () => select(a))])),
    el("h2", {}, "New account"),
    form(async (f) => {
      const result = await attempt(() => api("POST", "account-add", { roles: csv(f.roles.value), providers: lines(f.providers.value) }),
        (r) => "account " + r.id);
      if (result) show("accounts");
    },
      field("Roles", el("input", { name: "roles", placeholder: roles.join(", ") || "ops", required: true })),
      field("Providers, one per line", el("textarea", { name: "providers", rows: 2, placeholder: "email=bob@example.com" })),
      el("button", {}, "Create")),
    detail);
}

// ------------------------------------------------------------------- roles

let monaco = null;

function loadEditor() {
  return new Promise((resolve, reject) => {
    if (monaco) return resolve(monaco);
    require.config({ paths: { vs: "/monaco/vs" } });
    self.MonacoEnvironment = { getWorker: () => new Worker("/monaco/vs/assets/editor.worker-Dpo8bqBT.js") };
    require(["vs/index"], (m) => { monaco = m; setupToml(m); resolve(m); }, reject);
  });
}

function setupToml(m) {
  m.languages.register({ id: "toml" });
  m.languages.setLanguageConfiguration("toml", {
    comments: { lineComment: "#" },
    brackets: [["[", "]"], ["{", "}"]],
    autoClosingPairs: [{ open: "[", close: "]" }, { open: "{", close: "}" }, { open: '"', close: '"' }],
  });
  m.languages.setMonarchTokensProvider("toml", {
    tokenizer: {
      root: [
        [/#.*$/, "comment"],
        [/^\s*\[\[?[^\]]*\]\]?/, "type"],
        [/[A-Za-z0-9_-]+(?=\s*=)/, "variable"],
        [/"([^"\\]|\\.)*"/, "string"],
        [/'[^']*'/, "string"],
        [/\b(true|false)\b/, "keyword"],
        [/-?\d[\d_]*(\.\d+)?/, "number"],
      ],
    },
  });
}

/** The editor's side of LSP: one document, held by the server for the page. */
class Session {
  constructor(m, uri, text, onProblems) {
    this.m = m;
    this.uri = uri;
    this.version = 1;
    this.applied = 0;
    this.id = 0;
    this.onProblems = onProblems;
    this.model = m.editor.createModel(text, "toml", m.Uri.parse(uri));
    this.queue = Promise.resolve();
    this.send({ method: "textDocument/didOpen", params: { textDocument: { uri, languageId: "toml", version: 1, text } } });
    this.timer = null;
    this.model.onDidChangeContent(() => {
      clearTimeout(this.timer);
      // quiet for a moment: not a request per key
      this.timer = setTimeout(() => this.sync(), 300);
    });
  }

  /** Tells the server the text as it is now, if it has not been told. */
  sync() {
    if (this.timer === null) return;
    clearTimeout(this.timer);
    this.timer = null;
    this.send({
      method: "textDocument/didChange",
      params: { textDocument: { uri: this.uri, version: ++this.version }, contentChanges: [{ text: this.model.getValue() }] },
    });
  }

  /** Sends one message, in order, and gives back what came of it. */
  send(message, wantId) {
    const run = async () => {
      const out = await api("POST", "lsp", { jsonrpc: "2.0", ...message });
      for (const reply of out) {
        if (reply.method === "textDocument/publishDiagnostics" && reply.params.uri === this.uri) this.problems(reply.params);
      }
      return wantId === undefined ? undefined : out.find((reply) => reply.id === wantId);
    };
    this.queue = this.queue.then(run, run);
    return this.queue.catch((error) => say(error.message, "bad"));
  }

  request(method, params) {
    // a position means something only in the text the server has
    this.sync();
    const id = ++this.id;
    return this.send({ id, method, params }, id).then((reply) => (reply ? reply.result : null));
  }

  problems(params) {
    if (params.version < this.applied) return;
    this.applied = params.version;
    const severity = (s) => (s === 1 ? this.m.MarkerSeverity.Error : this.m.MarkerSeverity.Warning);
    const markers = params.diagnostics.map((d) => ({
      severity: severity(d.severity),
      message: d.message,
      source: d.source,
      startLineNumber: d.range.start.line + 1,
      startColumn: d.range.start.character + 1,
      endLineNumber: d.range.end.line + 1,
      endColumn: d.range.end.character + 1,
    }));
    this.m.editor.setModelMarkers(this.model, "ash", markers);
    this.onProblems(markers);
  }

  dispose() {
    clearTimeout(this.timer);
    this.send({ method: "textDocument/didClose", params: { textDocument: { uri: this.uri } } });
    this.model.dispose();
  }
}

let providersFor = null;

function registerProviders(m) {
  if (providersFor) return;
  const range = (r) => new m.Range(r.start.line + 1, r.start.character + 1, r.end.line + 1, r.end.character + 1);
  const at = (model, position) => ({
    textDocument: { uri: model.uri.toString() },
    position: { line: position.lineNumber - 1, character: position.column - 1 },
  });
  providersFor = {
    completion: m.languages.registerCompletionItemProvider("toml", {
      triggerCharacters: ["[", "."],
      provideCompletionItems: async (model, position) => {
        const session = current && current.model === model ? current : null;
        const items = session ? await session.request("textDocument/completion", at(model, position)) : null;
        return {
          suggestions: (items || []).map((item) => ({
            label: item.label,
            kind: item.kind === 9 ? m.languages.CompletionItemKind.Module : m.languages.CompletionItemKind.Property,
            detail: item.detail,
            documentation: item.documentation && { value: item.documentation.value },
            insertText: item.textEdit.newText,
            range: range(item.textEdit.range),
          })),
        };
      },
    }),
    hover: m.languages.registerHoverProvider("toml", {
      provideHover: async (model, position) => {
        const session = current && current.model === model ? current : null;
        const result = session ? await session.request("textDocument/hover", at(model, position)) : null;
        return result && { range: range(result.range), contents: [{ value: result.contents.value }] };
      },
    }),
  };
}

let current = null;

async function roles(view) {
  const [names, state] = await Promise.all([api("GET", "roles"), api("GET", "state")]);
  const m = await loadEditor();
  registerProviders(m);
  m.editor.setTheme(matchMedia("(prefers-color-scheme: dark)").matches ? "vs-dark" : "vs");

  const pane = el("div", {});
  const problems = el("div", { id: "problems" });
  const open = async (name, text, fresh) => {
    if (current) current.dispose();
    const holder = el("div", { id: "editor" });
    const shown = (markers) => {
      const errors = markers.filter((x) => x.severity === m.MarkerSeverity.Error).length;
      problems.className = errors ? "bad" : markers.length ? "" : "good";
      problems.replaceChildren(...(markers.length ? markers.map((x) => el("div", {},
        button(x.startLineNumber + ":" + x.startColumn, () => { editor.revealLineInCenter(x.startLineNumber); editor.setPosition({ lineNumber: x.startLineNumber, column: x.startColumn }); editor.focus(); }),
        " " + (x.severity === m.MarkerSeverity.Error ? "error: " : "warning: ") + x.message)) : ["No problems: the server would accept this."]));
    };
    pane.replaceChildren(
      el("h2", {}, (fresh ? "New role " : "Role ") + name),
      el("p", { className: "muted" }, "Judged by the server as you type. Completion: Ctrl-Space. Hover a key to see what it is."),
      holder, problems,
      el("p", {},
        button("Save to the server", async () => {
          if (current.model.getValue().length === 0) return say("the definition is empty", "bad");
          await attempt(() => api("POST", "role-add", { role: name, template: current.model.getValue() }), "saved");
          if (fresh) show("roles");
        }),
        " ",
        fresh ? "" : button("Remove role", async () => {
          if (!confirm("Remove role " + name + " and revoke its sessions?")) return;
          await attempt(() => api("POST", "role-remove", { role: name }), (r) => "removed; revoked sessions: " + r.revoked_sessions);
          show("roles");
        }, "danger")));
    const editor = m.editor.create(holder, { model: null, automaticLayout: true, minimap: { enabled: false }, tabSize: 2, scrollBeyondLastLine: false });
    current = new Session(m, "file:///" + name + ".toml", text, shown);
    editor.setModel(current.model);
    current.editor = editor;
    const dispose = current.dispose.bind(current);
    current.dispose = () => { editor.dispose(); dispose(); };
  };

  const edit = async (name) => {
    const stored = await attempt(() => api("GET", "role?role=" + encodeURIComponent(name)));
    if (stored) open(name, stored.template, false);
  };
  const nameInput = el("input", { name: "name", placeholder: "ops", required: true, pattern: "[a-z][a-z0-9_\\-]{0,23}" });
  const start = el("select", { name: "start" }, el("option", { value: "" }, "empty"),
    state.templates.map((t) => el("option", { value: t.name }, t.name)));

  view.append(
    el("h2", {}, "Roles"),
    el("div", { className: "cols" },
      el("div", {},
        el("ul", {}, names.map((n) => el("li", { on: { click: () => edit(n) } }, n))),
        el("h2", {}, "New role"),
        form((f) => {
          const name = f.name.value.trim();
          const template = state.templates.find((t) => t.name === f.start.value);
          const text = template ? template.text.replace(/^role\s*=\s*"[^"]*"/m, 'role = "' + name + '"') : 'role = "' + name + '"\n';
          open(name, text, true);
        }, field("Name", nameInput), field("Start from", start), el("button", {}, "Edit"))),
      pane));
}

// ----------------------------------------------------------------- invites

async function invites(view) {
  const rows = await api("GET", "tokens");
  const invite = el("div", {});
  const target = (t) => (t.account ? t.account + " as " + t.role : "admin " + t.admin);
  view.append(
    el("h2", {}, "Invites waiting to be used"),
    table(["ID", "For", "Expires", ""], rows.map((t) => [t.id, target(t.target) + (t.additional_device ? " (additional device)" : ""), time(t.expires_at),
      button("Cancel", async () => { await attempt(() => api("POST", "token-revoke", { id: t.id }), "cancelled"); show("invites"); }, "danger")])),
    el("p", { className: "muted" }, "An invite for an account is made on the account's page."),
    el("h2", {}, "Invite a new administrator"),
    form(async (f) => {
      const body = { handle: f.handle.value.trim() };
      if (f.deliver.value.trim()) body.deliver = f.deliver.value.trim();
      const result = await attempt(() => api("POST", "invite", body));
      if (result) { say(""); showInvite(result, invite); }
    },
      field("Handle", el("input", { name: "handle", required: true })),
      field("Send it to (kind=where), or leave empty to see it", el("input", { name: "deliver", placeholder: "email=carol@example.org", size: 32 })),
      el("button", {}, "Make invite")),
    invite);
}

// ------------------------------------------------------------------ admins

async function admins(view) {
  const rows = await api("GET", "admins");
  view.append(
    el("h2", {}, "Administrators"),
    table(["ID", "Handle", "Expires", "Revoked", ""], rows.map((a) => [a.id, a.handle, time(a.not_after), a.revoked ? "yes" : "no",
      a.revoked ? "" : button("Revoke", async () => {
        if (!confirm("Revoke administrator " + a.handle + "?")) return;
        await attempt(() => api("POST", "admin-revoke", { id: a.id }), "revoked");
        show("admins");
      }, "danger")])),
    el("p", { className: "muted" }, "New administrators are invited on the Invites page."));
}

// ---------------------------------------------------------------- sessions

async function sessions(view) {
  const result = el("div", {});
  const load = async (f) => {
    const query = "sessions?account=" + encodeURIComponent(f.account.value.trim()) + "&role=" + encodeURIComponent(f.role.value.trim());
    const rows = await attempt(() => api("GET", query));
    if (!rows) return;
    result.replaceChildren(table(["Session", "Account", "Role", "Expires", ""], rows.map((s) => [s.id, s.account, s.role, time(s.expires_at),
      button("Revoke", async () => { await attempt(() => api("POST", "session-revoke", { id: s.id }), "revoked"); load(f); }, "danger")])));
  };
  const filter = form(load, field("Account", el("input", { name: "account" })), field("Role", el("input", { name: "role" })), el("button", {}, "Show"));
  view.append(el("h2", {}, "Sessions"), filter, result);
  load(filter);
}

// -------------------------------------------------------------------- shell

const tabs = { accounts, roles, invites, admins, sessions };
const names = { accounts: "Accounts", roles: "Roles", invites: "Invites", admins: "Admins", sessions: "Sessions" };
let shown = "accounts";

async function show(name) {
  shown = name;
  if (current) { current.dispose(); current = null; }
  document.getElementById("tabs").replaceChildren(...Object.keys(tabs).map((key) =>
    el("button", { type: "button", className: key === name ? "on" : "", on: { click: () => { say(""); show(key); } } }, names[key])));
  const view = document.getElementById("view");
  view.replaceChildren();
  try {
    await tabs[name](view);
  } catch (error) {
    say(error.message, "bad");
  }
}

(async () => {
  if (!secret) {
    say("Open the address that `ash admin web` printed: it has the secret the page needs after the #.", "bad");
    return;
  }
  const state = await attempt(() => api("GET", "state"));
  if (!state) return;
  document.getElementById("where").textContent = state.authd + " (profile " + state.profile + ")";
  show(shown);
})();
