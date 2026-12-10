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
        if (value === undefined || value === null) continue;
        if (key === "on")
            for (const [name, fn] of Object.entries(value))
                node.addEventListener(name, fn);
        else if (key in node && key !== "list") node[key] = value;
        else node.setAttribute(key, value);
    }
    for (const child of children.flat(Infinity)) {
        if (child !== null && child !== undefined && child !== false)
            node.append(child.nodeType ? child : String(child));
    }
    return node;
}

// ----------------------------------------------------------------- notices

function say(text, kind) {
    const box = document.getElementById("notice");
    if (!text) return box.replaceChildren();
    const toast = el(
        "div",
        { className: kind === "bad" ? "bad" : "" },
        el("span", {}, text),
        el(
            "button",
            {
                type: "button",
                className: "quiet",
                title: "dismiss",
                on: { click: () => toast.remove() },
            },
            "×",
        ),
    );
    box.append(toast);
    // good news goes away by itself, a refusal stays until it is read
    if (kind !== "bad") setTimeout(() => toast.remove(), 5000);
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

// ------------------------------------------------------------------ pieces

function when(seconds) {
    const left = seconds - Date.now() / 1000;
    const abs = Math.abs(left);
    const unit =
        abs >= 86400
            ? [Math.round(abs / 86400), "d"]
            : abs >= 3600
              ? [Math.round(abs / 3600), "h"]
              : [Math.max(1, Math.round(abs / 60)), "min"];
    const text =
        left >= 0
            ? "in " + unit[0] + " " + unit[1]
            : unit[0] + " " + unit[1] + " ago";
    return el(
        "span",
        {
            title:
                new Date(seconds * 1000)
                    .toISOString()
                    .replace("T", " ")
                    .slice(0, 19) + "Z",
        },
        text,
    );
}

function idCell(id) {
    return el(
        "span",
        {
            className: "mono",
            title: "click to copy",
            style: "cursor:copy",
            on: {
                click: () =>
                    navigator.clipboard
                        .writeText(id)
                        .then(() => say("copied " + id)),
            },
        },
        id,
    );
}

function table(headers, rows, options) {
    const opts = options || {};
    if (!rows.length)
        return el(
            "div",
            { className: "empty" },
            opts.empty || "Nothing here yet.",
        );
    return el(
        "div",
        { className: "tablewrap" },
        el(
            "table",
            {},
            el(
                "thead",
                {},
                el(
                    "tr",
                    {},
                    headers.map((h) => el("th", {}, h)),
                ),
            ),
            el(
                "tbody",
                {},
                rows.map((row, at) => {
                    const tr = el(
                        "tr",
                        {
                            className: opts.pick
                                ? "pick" + (opts.selected === at ? " on" : "")
                                : "",
                        },
                        row.map((cell, i) =>
                            el(
                                "td",
                                {
                                    className:
                                        i === row.length - 1 &&
                                        headers[i] === ""
                                            ? "actions"
                                            : "",
                                },
                                cell,
                            ),
                        ),
                    );
                    if (opts.pick)
                        tr.addEventListener("click", (event) => {
                            if (!event.target.closest("button")) opts.pick(at);
                        });
                    return tr;
                }),
            ),
        ),
    );
}

const field = (label, input, hint) =>
    el(
        "label",
        { className: "field" },
        label,
        input,
        hint ? el("span", { className: "hint" }, hint) : null,
    );
const button = (text, onclick, extra) =>
    el(
        "button",
        { type: "button", className: extra || "", on: { click: onclick } },
        text,
    );
const badge = (text, kind) =>
    el("span", { className: "badge " + (kind || "") }, text);
const card = (...children) => el("div", { className: "card" }, ...children);
const head = (title, ...extra) =>
    el("div", { className: "card-head" }, el("h2", {}, title), ...extra);

function form(onsubmit, ...children) {
    return el(
        "form",
        {
            className: "row",
            on: {
                submit: (event) => {
                    event.preventDefault();
                    onsubmit(event.target);
                },
            },
        },
        ...children,
    );
}

const csv = (text) =>
    text
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

function chip(text, onremove, className, small) {
    return el(
        "span",
        { className: "chip " + (className || "") + (onremove ? "" : " plain") },
        text,
        small ? el("small", {}, small) : null,
        onremove
            ? el(
                  "button",
                  { type: "button", title: "remove", on: { click: onremove } },
                  "×",
              )
            : null,
    );
}

// ---------------------------------------------------------------- providers

/** How a token reaches a person. The server checks all of this again. */
const PROVIDERS = {
    email: {
        label: "Email",
        placeholder: "bob@example.com",
        hint: "An address. The invite goes to that one person.",
        check: (v) =>
            (v.length <= 254 && /^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$/.test(v)) ||
            "That does not look like an email address.",
    },
    ntfy: {
        label: "ntfy",
        placeholder: "bobs-private-topic",
        hint: "A topic: 1 to 64 letters, digits, _ or -. Treat it like a password: anyone who knows it can read it.",
        check: (v) =>
            /^[A-Za-z0-9_-]{1,64}$/.test(v) ||
            "A topic is 1 to 64 of A-Z, a-z, 0-9, _ and -.",
    },
    slack: {
        label: "Slack",
        placeholder: "U012ABCDEF",
        hint: "A member id (profile → ⋯ → Copy member ID), not a name. The person must be in the workspace.",
        check: (v) =>
            /^[UW][A-Z0-9]{8,31}$/.test(v) ||
            "A Slack member id is U or W followed by 8 to 31 capitals and digits.",
    },
    discord: {
        label: "Discord",
        placeholder: "80351110224678912",
        hint: "A user id: 17 to 20 digits (Developer Mode → Copy User ID). The person must share a server with the bot and allow DMs.",
        check: (v) =>
            /^\d{17,20}$/.test(v) || "A Discord user id is 17 to 20 digits.",
    },
};
const KINDS = Object.keys(PROVIDERS);

/** One-of buttons: a radio group that looks like a segmented control. */
function segmented(name, options, value, onchange) {
    const box = el("div", { className: "seg", role: "radiogroup" });
    for (const option of options) {
        const input = el("input", {
            type: "radio",
            name,
            value: option.value,
            checked: option.value === value,
            disabled: !!option.off,
        });
        input.addEventListener("change", () => onchange(option.value));
        box.append(
            el(
                "label",
                {
                    className: option.off ? "off" : "",
                    title: option.title || "",
                },
                input,
                option.dot
                    ? el("span", { className: "dot " + option.dot })
                    : null,
                option.label,
            ),
        );
    }
    return box;
}

/**
 * Choose where an invite goes: a kind, then what that kind needs, with the
 * rules said and checked as you type. `get()` gives `kind=value`, or null with
 * the problem shown.
 */
function providerFields(options) {
    const opts = options || {};
    const taken = opts.taken || new Set();
    let kind = KINDS.find((k) => !taken.has(k)) || KINDS[0];
    const input = el("input", {
        type: "text",
        autocomplete: "off",
        spellcheck: false,
        size: 34,
    });
    const hint = el("div", { className: "hint" });
    const problem = el("div", { className: "err" });
    const picks = el("div", {});
    const sync = () => {
        const meta = PROVIDERS[kind];
        input.placeholder = meta.placeholder;
        hint.textContent = meta.hint;
        problem.textContent = "";
        input.classList.remove("bad");
        picks.replaceChildren(
            segmented(
                "kind-" + Math.random().toString(36).slice(2),
                KINDS.map((k) => ({
                    value: k,
                    label: PROVIDERS[k].label,
                    dot: k,
                    off: taken.has(k) && !opts.replace,
                    title:
                        taken.has(k) && !opts.replace
                            ? "this account has one already"
                            : "",
                })),
                kind,
                (next) => {
                    kind = next;
                    sync();
                    input.focus();
                },
            ),
        );
    };
    sync();
    input.addEventListener("input", () => {
        problem.textContent = "";
        input.classList.remove("bad");
    });
    const node = el(
        "div",
        {},
        picks,
        el("div", { style: "margin-top:.6rem" }, input),
        hint,
        problem,
    );
    return {
        node,
        input,
        get() {
            const value = input.value.trim();
            const verdict = PROVIDERS[kind].check(value);
            if (verdict !== true) {
                problem.textContent = value ? verdict : "Say where it goes.";
                input.classList.add("bad");
                input.focus();
                return null;
            }
            return kind + "=" + value;
        },
        clear() {
            input.value = "";
        },
    };
}

/** `providerFields` with a button that hands each choice to `onAdd`. */
function providerPicker(options) {
    const fields = providerFields(options);
    const add = async () => {
        const provider = fields.get();
        if (provider && (await options.onAdd(provider)) !== false)
            fields.clear();
    };
    fields.input.addEventListener("keydown", (event) => {
        if (event.key === "Enter") {
            event.preventDefault();
            add();
        }
    });
    return el(
        "div",
        { className: "picker" },
        fields.node,
        el(
            "div",
            { className: "row" },
            button(options.label || "Add", add, "primary"),
        ),
    );
}

/** An invite is a secret: it is shown once, here, and held nowhere else. */
function showInvite(result, into) {
    if (result.delivered) {
        into.replaceChildren(
            el(
                "div",
                { className: "secret-box" },
                el("strong", {}, "Sent through " + result.delivered + "."),
                el(
                    "p",
                    { className: "muted" },
                    "It works once, for " +
                        result.minutes +
                        " minutes. You never see it.",
                ),
            ),
        );
        return;
    }
    const copy = button(
        "Copy invite",
        () =>
            navigator.clipboard
                .writeText(result.invite)
                .then(() => say("copied")),
        "primary",
    );
    into.replaceChildren(
        el(
            "div",
            { className: "secret-box" },
            el("strong", {}, "Hand this over out of band"),
            el(
                "p",
                { className: "muted" },
                "It works once, for " +
                    result.minutes +
                    " minutes, and is not shown again.",
            ),
            el("pre", {}, result.invite),
            el(
                "div",
                { className: "row" },
                copy,
                button("Hide", () => into.replaceChildren()),
            ),
        ),
    );
}

/** "Show it to me", or send it through one of `kinds`. Returns what to ask for. */
function delivery(kinds, onchange) {
    let choice = "";
    const box = el("div", {});
    const pick = segmented(
        "delivery-" + Math.random().toString(36).slice(2),
        [
            { value: "", label: "Show it to me" },
            ...kinds.map((k) => ({
                value: k,
                label: "Send by " + PROVIDERS[k].label,
                dot: k,
            })),
        ],
        "",
        (value) => {
            choice = value;
            if (onchange) onchange(value);
        },
    );
    box.append(pick);
    return { node: box, get: () => choice };
}

// ---------------------------------------------------------------- accounts

let selectedAccount = null;

async function accounts(view) {
    const [rows, roleNames] = await Promise.all([
        api("GET", "accounts"),
        api("GET", "roles"),
    ]);
    const reload = () => show("accounts");
    const chosen = rows.findIndex((a) => a.id === selectedAccount);
    const side = el("div", {});

    const create = () => {
        const roles = el("input", {
            type: "text",
            list: "known-roles",
            placeholder: roleNames.join(", ") || "ops",
            size: 30,
            required: true,
        });
        const added = [];
        const chips = el("div", { className: "chips" });
        const redraw = () =>
            chips.replaceChildren(
                ...added.map((p, at) => {
                    const [kind, ...rest] = p.split("=");
                    return chip(
                        PROVIDERS[kind].label,
                        () => {
                            added.splice(at, 1);
                            redraw();
                        },
                        "kind-" + kind,
                        rest.join("="),
                    );
                }),
            );
        const picker = providerPicker({
            label: "Add this provider",
            onAdd: (provider) => {
                const kind = provider.split("=")[0];
                const at = added.findIndex((p) => p.startsWith(kind + "="));
                if (at >= 0) added.splice(at, 1);
                added.push(provider);
                redraw();
            },
        });
        side.replaceChildren(
            card(
                head("New account"),
                el(
                    "datalist",
                    { id: "known-roles" },
                    roleNames.map((r) => el("option", { value: r })),
                ),
                form(
                    async () => {
                        const result = await attempt(
                            () =>
                                api("POST", "account-add", {
                                    roles: csv(roles.value),
                                    providers: added,
                                }),
                            (r) => "account " + r.id + " created",
                        );
                        if (result) {
                            selectedAccount = result.id;
                            reload();
                        }
                    },
                    el(
                        "div",
                        { className: "grow" },
                        field(
                            "Roles",
                            roles,
                            "Comma separated. A role can be made on the Roles tab.",
                        ),
                    ),
                    el(
                        "div",
                        { style: "width:100%" },
                        el("h3", {}, "How invites reach this person"),
                        el(
                            "p",
                            { className: "muted small" },
                            "Optional. With a provider, the server sends the invite and you never see it. At most one of each kind.",
                        ),
                        chips,
                        picker,
                    ),
                    el(
                        "div",
                        { style: "width:100%" },
                        el(
                            "button",
                            { className: "primary" },
                            "Create account",
                        ),
                    ),
                ),
            ),
        );
    };

    const select = (account) => {
        selectedAccount = account.id;
        const id = account.id;
        const invite = el("div", {});
        const roleInput = el("input", {
            type: "text",
            list: "known-roles",
            placeholder: "role, role",
            size: 22,
        });
        const kindsHeld = new Set(account.providers);
        const deliverBy = delivery(account.providers);
        const roleSelect = el(
            "select",
            {},
            account.roles.map((r) => el("option", {}, r)),
        );
        const ttl = el("input", {
            type: "number",
            min: 60,
            placeholder: "28800",
            style: "width:8rem",
        });
        const extra = el("input", { type: "checkbox" });

        side.replaceChildren(
            card(
                el(
                    "div",
                    { className: "card-head" },
                    el(
                        "div",
                        {},
                        el("h2", {}, "Account"),
                        el("div", { className: "muted" }, idCell(id)),
                    ),
                    button("New account", () => {
                        selectedAccount = null;
                        reload();
                    }),
                ),
                el(
                    "datalist",
                    { id: "known-roles" },
                    roleNames.map((r) => el("option", { value: r })),
                ),

                el(
                    "div",
                    { className: "section" },
                    el("h3", {}, "Roles"),
                    el(
                        "div",
                        { className: "chips" },
                        account.roles.map((r) =>
                            chip(r, async () => {
                                if (
                                    !confirm(
                                        "Take role " +
                                            r +
                                            " from this account? Its sessions in that role end.",
                                    )
                                )
                                    return;
                                await attempt(
                                    () =>
                                        api("POST", "account-roles-remove", {
                                            id,
                                            roles: [r],
                                        }),
                                    (x) =>
                                        "role removed; sessions ended: " +
                                        x.revoked_sessions,
                                );
                                reload();
                            }),
                        ),
                    ),
                    form(
                        async () => {
                            if (!roleInput.value.trim()) return;
                            await attempt(
                                () =>
                                    api("POST", "account-roles-add", {
                                        id,
                                        roles: csv(roleInput.value),
                                    }),
                                "roles added",
                            );
                            reload();
                        },
                        roleInput,
                        el("button", { className: "primary" }, "Add roles"),
                    ),
                ),

                el(
                    "div",
                    { className: "section" },
                    el("h3", {}, "Invite providers"),
                    account.providers.length
                        ? el(
                              "div",
                              { className: "chips" },
                              account.providers.map((k) =>
                                  chip(
                                      PROVIDERS[k] ? PROVIDERS[k].label : k,
                                      async () => {
                                          if (
                                              !confirm(
                                                  "Forget this account's " +
                                                      k +
                                                      " provider?",
                                              )
                                          )
                                              return;
                                          await attempt(
                                              () =>
                                                  api(
                                                      "POST",
                                                      "account-providers-remove",
                                                      { id, kinds: [k] },
                                                  ),
                                              "provider removed",
                                          );
                                          reload();
                                      },
                                      "kind-" + k,
                                  ),
                              ),
                          )
                        : el(
                              "p",
                              { className: "muted" },
                              "None: invites have to be handed over by you.",
                          ),
                    el(
                        "p",
                        { className: "muted small" },
                        "Where each one leads is kept by the server and never shown. Setting a kind again replaces it.",
                    ),
                    providerPicker({
                        replace: true,
                        taken: new Set(),
                        label: kindsHeld.size ? "Set provider" : "Add provider",
                        onAdd: async (provider) => {
                            const ok = await attempt(
                                () =>
                                    api("POST", "account-providers-add", {
                                        id,
                                        providers: [provider],
                                    }),
                                "provider saved",
                            );
                            if (ok) reload();
                            return !!ok;
                        },
                    }),
                ),

                el(
                    "div",
                    { className: "section" },
                    el("h3", {}, "Invite to enrol a certificate"),
                    el(
                        "div",
                        { className: "row" },
                        field("Role", roleSelect),
                        field("Certificate lifetime (seconds)", ttl),
                        el(
                            "label",
                            { className: "check" },
                            extra,
                            "additional device",
                        ),
                    ),
                    el(
                        "div",
                        { style: "margin-top:.7rem" },
                        field("How it gets there", deliverBy.node),
                    ),
                    el(
                        "div",
                        { style: "margin-top:.7rem" },
                        button(
                            "Make invite",
                            async () => {
                                const body = {
                                    account: id,
                                    role: roleSelect.value,
                                    additional_device: extra.checked,
                                };
                                if (ttl.value) body.ttl = Number(ttl.value);
                                if (deliverBy.get())
                                    body.deliver = deliverBy.get();
                                const result = await attempt(() =>
                                    api("POST", "token", body),
                                );
                                if (result) showInvite(result, invite);
                            },
                            "primary",
                        ),
                    ),
                    invite,
                ),

                el(
                    "div",
                    { className: "section" },
                    el("h3", {}, "Danger"),
                    button(
                        "Remove this account",
                        async () => {
                            if (
                                !confirm(
                                    "Remove account " +
                                        id +
                                        " and end its sessions?",
                                )
                            )
                                return;
                            await attempt(
                                () => api("POST", "account-remove", { id }),
                                (r) =>
                                    "removed; sessions ended: " +
                                    r.revoked_sessions,
                            );
                            selectedAccount = null;
                            reload();
                        },
                        "danger",
                    ),
                ),
            ),
        );
    };

    const listing = el("div", {});
    const pickRow = (at) => {
        select(rows[at]);
        listing.replaceChildren(listTable(at));
    };
    const listTable = (selected) =>
        table(
            ["ID", "Roles", "Invites by"],
            rows.map((a) => [
                idCell(a.id),
                el(
                    "div",
                    { className: "chips" },
                    a.roles.map((r) => chip(r)),
                ),
                el(
                    "div",
                    { className: "chips" },
                    a.providers.length
                        ? a.providers.map((k) =>
                              chip(
                                  PROVIDERS[k] ? PROVIDERS[k].label : k,
                                  null,
                                  "kind-" + k,
                              ),
                          )
                        : el("span", { className: "muted" }, "hand over"),
                ),
            ]),
            {
                pick: pickRow,
                selected,
                empty: "No accounts yet. Make the first one.",
            },
        );
    listing.append(listTable(chosen));

    view.append(
        el(
            "div",
            { className: "page-head" },
            el("h1", {}, "Accounts"),
            el(
                "span",
                { className: "muted" },
                rows.length + (rows.length === 1 ? " account" : " accounts"),
            ),
        ),
        el("div", { className: "grid" }, card(listing), side),
    );
    if (chosen >= 0) select(rows[chosen]);
    else create();
}

// ------------------------------------------------------------------- roles

let monaco = null;

function loadEditor() {
    return new Promise((resolve, reject) => {
        if (monaco) return resolve(monaco);
        require.config({ paths: { vs: "/monaco/vs" } });
        self.MonacoEnvironment = {
            getWorker: () =>
                new Worker("/monaco/vs/assets/editor.worker-Dpo8bqBT.js"),
        };
        require(["vs/index"], (m) => {
            monaco = m;
            setupToml(m);
            resolve(m);
        }, reject);
    });
}

function setupToml(m) {
    m.languages.register({ id: "toml" });
    m.languages.setLanguageConfiguration("toml", {
        comments: { lineComment: "#" },
        brackets: [
            ["[", "]"],
            ["{", "}"],
        ],
        autoClosingPairs: [
            { open: "[", close: "]" },
            { open: "{", close: "}" },
            { open: '"', close: '"' },
        ],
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
        this.send({
            method: "textDocument/didOpen",
            params: {
                textDocument: { uri, languageId: "toml", version: 1, text },
            },
        });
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
            params: {
                textDocument: { uri: this.uri, version: ++this.version },
                contentChanges: [{ text: this.model.getValue() }],
            },
        });
    }

    /** Sends one message, in order, and gives back what came of it. */
    send(message, wantId) {
        const run = async () => {
            const out = await api("POST", "lsp", {
                jsonrpc: "2.0",
                ...message,
            });
            for (const reply of out) {
                if (
                    reply.method === "textDocument/publishDiagnostics" &&
                    reply.params.uri === this.uri
                )
                    this.problems(reply.params);
            }
            return wantId === undefined
                ? undefined
                : out.find((reply) => reply.id === wantId);
        };
        this.queue = this.queue.then(run, run);
        return this.queue.catch((error) => say(error.message, "bad"));
    }

    request(method, params) {
        // a position means something only in the text the server has
        this.sync();
        const id = ++this.id;
        return this.send({ id, method, params }, id).then((reply) =>
            reply ? reply.result : null,
        );
    }

    problems(params) {
        if (params.version < this.applied) return;
        this.applied = params.version;
        const severity = (s) =>
            s === 1
                ? this.m.MarkerSeverity.Error
                : this.m.MarkerSeverity.Warning;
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
        this.send({
            method: "textDocument/didClose",
            params: { textDocument: { uri: this.uri } },
        });
        this.model.dispose();
    }
}

let providersFor = null;
let current = null;

function registerProviders(m) {
    if (providersFor) return;
    const range = (r) =>
        new m.Range(
            r.start.line + 1,
            r.start.character + 1,
            r.end.line + 1,
            r.end.character + 1,
        );
    const at = (model, position) => ({
        textDocument: { uri: model.uri.toString() },
        position: {
            line: position.lineNumber - 1,
            character: position.column - 1,
        },
    });
    providersFor = {
        completion: m.languages.registerCompletionItemProvider("toml", {
            triggerCharacters: ["[", "."],
            provideCompletionItems: async (model, position) => {
                const session =
                    current && current.model === model ? current : null;
                const items = session
                    ? await session.request(
                          "textDocument/completion",
                          at(model, position),
                      )
                    : null;
                return {
                    suggestions: (items || []).map((item) => ({
                        label: item.label,
                        kind:
                            item.kind === 9
                                ? m.languages.CompletionItemKind.Module
                                : m.languages.CompletionItemKind.Property,
                        detail: item.detail,
                        documentation: item.documentation && {
                            value: item.documentation.value,
                        },
                        insertText: item.textEdit.newText,
                        range: range(item.textEdit.range),
                    })),
                };
            },
        }),
        hover: m.languages.registerHoverProvider("toml", {
            provideHover: async (model, position) => {
                const session =
                    current && current.model === model ? current : null;
                const result = session
                    ? await session.request(
                          "textDocument/hover",
                          at(model, position),
                      )
                    : null;
                return (
                    result && {
                        range: range(result.range),
                        contents: [{ value: result.contents.value }],
                    }
                );
            },
        }),
    };
}

async function roles(view) {
    const [names, state] = await Promise.all([
        api("GET", "roles"),
        api("GET", "state"),
    ]);
    const m = await loadEditor();
    registerProviders(m);
    const dark = matchMedia("(prefers-color-scheme: dark)");
    const theme = () => m.editor.setTheme(dark.matches ? "vs-dark" : "vs");
    theme();
    dark.addEventListener("change", theme);

    const pane = el("div", {});
    const list = el("ul", { className: "rolelist" });
    const problems = el("div", { id: "problems" });
    let active = null;
    const mark = (name) => {
        active = name;
        for (const li of list.children)
            li.classList.toggle("on", li.dataset.role === name);
    };

    const open = async (name, text, fresh) => {
        if (current) current.dispose();
        mark(fresh ? null : name);
        const holder = el("div", { id: "editor" });
        const shown = (markers) => {
            const errors = markers.filter(
                (x) => x.severity === m.MarkerSeverity.Error,
            ).length;
            problems.className = errors ? "bad" : markers.length ? "" : "good";
            problems.replaceChildren(
                ...(markers.length
                    ? markers.map((x) =>
                          el(
                              "div",
                              {},
                              button(
                                  x.startLineNumber + ":" + x.startColumn,
                                  () => {
                                      editor.revealLineInCenter(
                                          x.startLineNumber,
                                      );
                                      editor.setPosition({
                                          lineNumber: x.startLineNumber,
                                          column: x.startColumn,
                                      });
                                      editor.focus();
                                  },
                              ),
                              el(
                                  "strong",
                                  {},
                                  x.severity === m.MarkerSeverity.Error
                                      ? "error "
                                      : "warning ",
                              ),
                              x.message,
                          ),
                      )
                    : ["✓ No problems: the server would accept this."]),
            );
        };
        problems.textContent = "Checking…";
        pane.replaceChildren(
            card(
                el(
                    "div",
                    { className: "card-head" },
                    el(
                        "div",
                        {},
                        el("h2", {}, name),
                        badge(
                            fresh ? "new, not saved" : "on the server",
                            fresh ? "warn" : "good",
                        ),
                    ),
                    fresh
                        ? null
                        : button(
                              "Remove role",
                              async () => {
                                  if (
                                      !confirm(
                                          "Remove role " +
                                              name +
                                              " and end its sessions?",
                                      )
                                  )
                                      return;
                                  await attempt(
                                      () =>
                                          api("POST", "role-remove", {
                                              role: name,
                                          }),
                                      (r) =>
                                          "removed; sessions ended: " +
                                          r.revoked_sessions,
                                  );
                                  show("roles");
                              },
                              "danger",
                          ),
                    button(
                        "Save to the server",
                        async () => {
                            if (current.model.getValue().length === 0)
                                return say("the definition is empty", "bad");
                            const done = await attempt(
                                () =>
                                    api("POST", "role-add", {
                                        role: name,
                                        template: current.model.getValue(),
                                    }),
                                "saved " + name,
                            );
                            if (done && fresh) show("roles");
                        },
                        "primary",
                    ),
                ),
                el(
                    "p",
                    { className: "muted small" },
                    "Checked by the server as you type, with the same code that reads the file when a session opens. Ctrl-Space completes; hover a key to see what it is.",
                ),
                holder,
                problems,
            ),
        );
        const editor = m.editor.create(holder, {
            model: null,
            automaticLayout: true,
            minimap: { enabled: false },
            tabSize: 2,
            scrollBeyondLastLine: false,
            fontSize: 13,
            padding: { top: 8 },
        });
        current = new Session(m, "file:///" + name + ".toml", text, shown);
        editor.setModel(current.model);
        current.editor = editor;
        const dispose = current.dispose.bind(current);
        current.dispose = () => {
            editor.dispose();
            dispose();
        };
    };

    const edit = async (name) => {
        const stored = await attempt(() =>
            api("GET", "role?role=" + encodeURIComponent(name)),
        );
        if (stored) open(name, stored.template, false);
    };
    for (const name of names) {
        list.append(
            el(
                "li",
                { "data-role": name, on: { click: () => edit(name) } },
                el("span", { className: "ok-dot" }, "●"),
                name,
            ),
        );
    }
    if (!names.length)
        list.append(
            el(
                "li",
                { className: "muted", style: "cursor:default" },
                "No roles yet",
            ),
        );

    const nameInput = el("input", {
        type: "text",
        required: true,
        placeholder: "ops",
        size: 16,
        pattern: "[a-z][a-z0-9_\\-]{0,23}",
        title: "lower case letters, digits, - and _, starting with a letter",
    });
    const start = el(
        "select",
        {},
        el("option", { value: "" }, "an empty file"),
        state.templates.map((t) => el("option", { value: t.name }, t.name)),
    );

    view.append(
        el(
            "div",
            { className: "page-head" },
            el("h1", {}, "Roles"),
            el(
                "span",
                { className: "muted" },
                "What a role may do is a file the server reads each time a session opens.",
            ),
        ),
        el(
            "div",
            { className: "editor-layout" },
            el(
                "div",
                {},
                card(el("h3", {}, "On the server"), list),
                card(
                    el("h3", {}, "New role"),
                    el(
                        "form",
                        {
                            on: {
                                submit: (event) => {
                                    event.preventDefault();
                                    const name = nameInput.value.trim();
                                    const template = state.templates.find(
                                        (t) => t.name === start.value,
                                    );
                                    const text = template
                                        ? template.text.replace(
                                              /^role\s*=\s*"[^"]*"/m,
                                              'role = "' + name + '"',
                                          )
                                        : 'role = "' + name + '"\n';
                                    open(name, text, true);
                                },
                            },
                        },
                        field("Name", nameInput),
                        el("div", { style: "height:.6rem" }),
                        field("Start from", start),
                        el(
                            "div",
                            { style: "margin-top:.7rem" },
                            el(
                                "button",
                                { className: "primary" },
                                "Open in editor",
                            ),
                        ),
                    ),
                ),
            ),
            pane,
        ),
    );
    if (!active)
        pane.append(
            el(
                "div",
                { className: "empty" },
                "Pick a role to edit, or start a new one.",
            ),
        );
}

// ----------------------------------------------------------------- invites

async function invites(view) {
    const rows = await api("GET", "tokens");
    const invite = el("div", {});
    const target = (t) =>
        t.account
            ? el(
                  "span",
                  {},
                  el("span", { className: "mono" }, t.account),
                  " as ",
                  chip(t.role),
              )
            : el("span", {}, "administrator ", el("strong", {}, t.admin));
    const handle = el("input", {
        type: "text",
        required: true,
        placeholder: "carol",
        size: 18,
        pattern: "[a-z][a-z0-9_]{0,15}",
        title: "lower case letters, digits and _, starting with a letter, at most 16",
    });
    let how = "";
    const fields = providerFields({ replace: true });
    fields.node.hidden = true;
    const deliverBy = el(
        "div",
        {},
        segmented(
            "admin-delivery",
            [
                { value: "", label: "Show it to me" },
                { value: "send", label: "Send it to them" },
            ],
            "",
            (value) => {
                how = value;
                fields.node.hidden = !value;
            },
        ),
    );

    const send = async () => {
        const body = { handle: handle.value.trim() };
        if (how) {
                  const provider = fields.get();
            if (!provider) return;
            body.deliver = provider;
        }
        if (!body.handle) return handle.focus();
        const result = await attempt(() => api("POST", "invite", body));
        if (result) showInvite(result, invite);
    };

    view.append(
        el(
            "div",
            { className: "page-head" },
            el("h1", {}, "Invites"),
            el(
                "span",
                { className: "muted" },
                "Single use, and gone after ten minutes. Their secrets are never listed.",
            ),
        ),
        el(
            "div",
            { className: "grid" },
            card(
                head("Waiting to be used"),
                table(
                    ["ID", "For", "Expires", ""],
                    rows.map((t) => [
                        idCell(t.id),
                        el(
                            "span",
                            {},
                            target(t.target),
                            t.additional_device
                                ? [" ", badge("additional device")]
                                : null,
                        ),
                        when(t.expires_at),
                        button(
                            "Cancel",
                            async () => {
                                await attempt(
                                    () =>
                                        api("POST", "token-revoke", {
                                            id: t.id,
                                        }),
                                    "cancelled",
                                );
                                show("invites");
                            },
                            "danger",
                        ),
                    ]),
                    { empty: "No invites waiting." },
                ),
                el(
                    "p",
                    { className: "muted small" },
                    "An invite for an account is made on the account's page.",
                ),
            ),
            card(
                head("Invite a new administrator"),
                el("div", { className: "row" }, field("Handle", handle)),
                el(
                    "div",
                    { style: "margin-top:.8rem" },
                    field("How it gets there", deliverBy),
                ),
                el("div", { style: "margin-top:.6rem" }, fields.node),
                el(
                    "div",
                    { style: "margin-top:.8rem" },
                    button("Make invite", send, "primary"),
                ),
                invite,
            ),
        ),
    );
}

// ------------------------------------------------------------------ admins

async function admins(view) {
    const rows = await api("GET", "admins");
    view.append(
        el(
            "div",
            { className: "page-head" },
            el("h1", {}, "Administrators"),
            el(
                "span",
                { className: "muted" },
                "New administrators are invited on the Invites tab.",
            ),
        ),
        card(
            table(
                ["ID", "Handle", "Certificate", "", ""],
                rows.map((a) => [
                    idCell(a.id),
                    el("strong", {}, a.handle),
                    a.revoked
                        ? badge("revoked", "bad")
                        : el("span", {}, "expires ", when(a.not_after)),
                    a.revoked ? "" : badge("active", "good"),
                    a.revoked
                        ? ""
                        : button(
                              "Revoke",
                              async () => {
                                  if (
                                      !confirm(
                                          "Revoke administrator " +
                                              a.handle +
                                              "?",
                                      )
                                  )
                                      return;
                                  await attempt(
                                      () =>
                                          api("POST", "admin-revoke", {
                                              id: a.id,
                                          }),
                                      "revoked",
                                  );
                                  show("admins");
                              },
                              "danger",
                          ),
                ]),
                { empty: "No administrators." },
            ),
        ),
    );
}

// ---------------------------------------------------------------- sessions

async function sessions(view) {
    const result = el("div", {});
    const account = el("input", { type: "text", placeholder: "any", size: 28 });
    const role = el("input", { type: "text", placeholder: "any", size: 16 });
    const load = async () => {
        const query =
            "sessions?account=" +
            encodeURIComponent(account.value.trim()) +
            "&role=" +
            encodeURIComponent(role.value.trim());
        const rows = await attempt(() => api("GET", query));
        if (!rows) return;
        result.replaceChildren(
            table(
                ["Session", "Account", "Role", "Expires", ""],
                rows.map((s) => [
                    idCell(s.id),
                    idCell(s.account),
                    chip(s.role),
                    when(s.expires_at),
                    button(
                        "Revoke",
                        async () => {
                            await attempt(
                                () =>
                                    api("POST", "session-revoke", { id: s.id }),
                                "revoked",
                            );
                            load();
                        },
                        "danger",
                    ),
                ]),
                { empty: "No sessions match." },
            ),
        );
    };
    view.append(
        el(
            "div",
            { className: "page-head" },
            el("h1", {}, "Sessions"),
            el(
                "span",
                { className: "muted" },
                "Certificates that have been issued and have not run out or been revoked.",
            ),
        ),
        card(
            form(
                load,
                field("Account", account),
                field("Role", role),
                el("button", { className: "primary" }, "Show"),
            ),
        ),
        card(result),
    );
    load();
}

// -------------------------------------------------------------------- shell

const tabs = { accounts, roles, invites, admins, sessions };
const names = {
    accounts: "Accounts",
    roles: "Roles",
    invites: "Invites",
    admins: "Admins",
    sessions: "Sessions",
};
let shown = "accounts";

async function show(name) {
    shown = name;
    if (current) {
        current.dispose();
        current = null;
    }
    document.getElementById("tabs").replaceChildren(
        ...Object.keys(tabs).map((key) =>
            el(
                "button",
                {
                    type: "button",
                    className: key === name ? "on" : "",
                    on: {
                        click: () => {
                            say("");
                            show(key);
                        },
                    },
                },
                names[key],
            ),
        ),
    );
    // each tab draws into a page of its own: one that is still loading when
    // another is chosen finishes into a page nobody sees
    const view = el("div", {});
    document.getElementById("view").replaceChildren(view);
    try {
        await tabs[name](view);
    } catch (error) {
        say(error.message, "bad");
    }
}

(async () => {
    if (!secret) {
        say(
            "Open the address that `ash admin web` printed: it has the secret the page needs after the #.",
            "bad",
        );
        return;
    }
    const state = await attempt(() => api("GET", "state"));
    if (!state) return;
    document.getElementById("where").textContent =
        state.authd + " · profile " + state.profile;
    show(shown);
})();
