//! A language server for role definitions, so that any editor (and the page of
//! `ash admin web`) can say what the server would say about a file, as it is
//! typed. It speaks LSP over stdio (`ash admin lsp`) and takes single
//! messages from the web page.
//!
//! The judgement is not made here: every check goes to authd and from there
//! to `ash-priv`, which is what reads the file when a session opens. What is
//! here is the protocol, the positions, and completion and hover from the
//! schema of the file (`ash_role::schema`).

use std::collections::{BTreeSet, HashMap};

use anyhow::{Result, anyhow, ensure};
use api::role;
use ash_role::{Diagnostic, Severity, schema};
use ash_types::Role;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    sync::mpsc,
    time::{Duration, sleep},
};

use crate::ops::Remote;

/// The most one LSP message may be. A role file is at most 32 KiB.
pub(crate) const MAX_MESSAGE: usize = 1 << 20;
/// Documents an editor may have open at once.
const MAX_DOCS: usize = 32;
/// How long an editor must be quiet before a document is checked.
const DEBOUNCE: Duration = Duration::from_millis(300);

/// Where the judgement of a definition comes from.
pub(crate) trait Backend {
    async fn check(&self, role: Role, text: Vec<u8>) -> Result<ash_role::Diagnostics>;
}

impl Backend for Remote {
    async fn check(&self, role: Role, text: Vec<u8>) -> Result<ash_role::Diagnostics> {
        self.call(role::Validate {
            role,
            template: text.try_into()?,
        })
        .await
    }
}

impl<T: Backend> Backend for std::sync::Arc<T> {
    async fn check(&self, role: Role, text: Vec<u8>) -> Result<ash_role::Diagnostics> {
        (**self).check(role, text).await
    }
}

/// Prints `items` as `file:line:column: severity: message`, and says how many
/// of them are errors.
pub(crate) fn report(name: &str, text: &str, items: &[Diagnostic]) -> usize {
    let lines = Lines::new(text);
    for item in items {
        let (line, column) = lines.position(item.start as usize);
        let severity = match item.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        println!(
            "{name}:{}:{}: {severity}: {}",
            line + 1,
            column + 1,
            item.message
        );
    }
    items
        .iter()
        .filter(|item| item.severity == Severity::Error)
        .count()
}

/// Line starts of a text, to turn byte offsets into LSP positions (a line
/// and a column counted in UTF-16 units) and back.
struct Lines<'t> {
    text: &'t str,
    starts: Vec<usize>,
}

impl<'t> Lines<'t> {
    fn new(text: &'t str) -> Self {
        let starts = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(at, _)| at + 1))
            .collect();
        Self { text, starts }
    }

    /// Zero-based line and column of a byte offset (rounded down to a
    /// character boundary, and to the end of the text).
    fn position(&self, offset: usize) -> (u32, u32) {
        let mut offset = offset.min(self.text.len());
        while !self.text.is_char_boundary(offset) {
            offset -= 1;
        }
        let line = self.starts.partition_point(|start| *start <= offset) - 1;
        let column = self.text[self.starts[line]..offset].encode_utf16().count();
        (line as u32, column as u32)
    }

    /// The byte offset of a position. A column past the end of the line is
    /// the end of the line, a line past the end is the end of the text.
    fn offset(&self, line: u32, column: u32) -> usize {
        let Some(start) = self.starts.get(line as usize).copied() else {
            return self.text.len();
        };
        let end = self
            .starts
            .get(line as usize + 1)
            .map_or(self.text.len(), |next| next - 1);
        let mut units = 0;
        for (at, c) in self.text[start..end].char_indices() {
            if units >= column {
                return start + at;
            }
            units += c.len_utf16() as u32;
        }
        end
    }

    fn line(&self, line: u32) -> &'t str {
        let Some(start) = self.starts.get(line as usize).copied() else {
            return "";
        };
        let end = self
            .starts
            .get(line as usize + 1)
            .map_or(self.text.len(), |next| next - 1);
        &self.text[start..end]
    }

    fn range(&self, start: usize, end: usize) -> Value {
        let (a, b) = (self.position(start), self.position(end));
        json!({
            "start": { "line": a.0, "character": a.1 },
            "end": { "line": b.0, "character": b.1 },
        })
    }
}

struct Doc {
    text: String,
    version: i64,
}

/// The state of one editor's session.
pub(crate) struct Server<B> {
    backend: B,
    docs: HashMap<String, Doc>,
    dirty: BTreeSet<String>,
    exited: bool,
}

impl<B: Backend> Server<B> {
    pub(crate) fn new(backend: B) -> Self {
        Self {
            backend,
            docs: HashMap::new(),
            dirty: BTreeSet::new(),
            exited: false,
        }
    }

    /// The editor said `exit`.
    pub(crate) fn exited(&self) -> bool {
        self.exited
    }

    /// Documents that changed and have not been checked.
    pub(crate) fn has_pending(&self) -> bool {
        !self.dirty.is_empty()
    }

    /// Takes one message and returns what is to be sent back at once. A
    /// document that was opened or changed is only marked: see [`Self::flush`].
    pub(crate) async fn handle(&mut self, message: Value) -> Vec<Value> {
        let id = message.get("id").cloned();
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            return vec![]; // a response to nothing we asked
        };
        let uri = params["textDocument"]["uri"].as_str().unwrap_or_default();
        match (method, id) {
            ("initialize", Some(id)) => vec![reply(id, initialized())],
            ("shutdown", Some(id)) => vec![reply(id, Value::Null)],
            ("exit", _) => {
                self.exited = true;
                vec![]
            }
            ("textDocument/didOpen", _) => {
                let doc = &params["textDocument"];
                let text = doc["text"].as_str().unwrap_or_default();
                let version = doc["version"].as_i64().unwrap_or(0);
                self.set(uri, text, version);
                vec![]
            }
            ("textDocument/didChange", _) => {
                // the whole text is sent each time (`change: 1`)
                let changes = params["contentChanges"].as_array();
                if let Some(text) = changes
                    .and_then(|c| c.last())
                    .and_then(|c| c["text"].as_str())
                {
                    let version = params["textDocument"]["version"].as_i64().unwrap_or(0);
                    self.set(uri, text, version);
                }
                vec![]
            }
            ("textDocument/didClose", _) => {
                self.docs.remove(uri);
                self.dirty.remove(uri);
                vec![publish(uri, None, vec![])]
            }
            ("textDocument/completion", Some(id)) => {
                let result = self.at(uri, &params, completion);
                vec![reply(id, result)]
            }
            ("textDocument/hover", Some(id)) => {
                let result = self.at(uri, &params, hover);
                vec![reply(id, result)]
            }
            (_, Some(id)) => vec![error(id, -32601, &format!("`{method}` is not supported"))],
            _ => vec![],
        }
    }

    /// Checks the documents that changed, and returns their diagnostics.
    pub(crate) async fn flush(&mut self) -> Vec<Value> {
        let mut out = vec![];
        for uri in std::mem::take(&mut self.dirty) {
            let Some(doc) = self.docs.get(&uri) else {
                continue;
            };
            let items = self.diagnostics(&uri, &doc.text).await;
            out.push(publish(&uri, Some(doc.version), items));
        }
        out
    }

    fn set(&mut self, uri: &str, text: &str, version: i64) {
        if !self.docs.contains_key(uri) && self.docs.len() >= MAX_DOCS {
            return;
        }
        let text = text.to_owned();
        self.docs.insert(uri.to_owned(), Doc { text, version });
        self.dirty.insert(uri.to_owned());
    }

    fn at(&self, uri: &str, params: &Value, work: fn(&Lines<'_>, u32, u32) -> Value) -> Value {
        let Some(doc) = self.docs.get(uri) else {
            return Value::Null;
        };
        let position = &params["position"];
        let line = position["line"].as_u64().unwrap_or(0) as u32;
        let column = position["character"].as_u64().unwrap_or(0) as u32;
        work(&Lines::new(&doc.text), line, column)
    }

    /// What is wrong with `text`, as LSP diagnostics.
    async fn diagnostics(&self, uri: &str, text: &str) -> Vec<Value> {
        let lines = Lines::new(text);
        let one = |severity: u8, message: &str| {
            vec![json!({
                "range": lines.range(0, 0),
                "severity": severity,
                "source": "ash",
                "message": message,
            })]
        };
        if text.len() > ash_role::MAX_TEMPLATE_LEN {
            return one(
                1,
                &format!(
                    "a role definition is at most {} bytes, this is {}",
                    ash_role::MAX_TEMPLATE_LEN,
                    text.len()
                ),
            );
        }
        let Some(role) = role_of(uri, text) else {
            return one(
                2,
                "cannot tell which role this is: name the file `<role>.toml` or set `role = \"...\"`",
            );
        };
        match self.backend.check(role, text.as_bytes().to_vec()).await {
            Ok(found) => found
                .items
                .iter()
                .map(|item| {
                    json!({
                        "range": lines.range(item.start as usize, item.end as usize),
                        "severity": match item.severity { Severity::Error => 1, Severity::Warning => 2 },
                        "source": "ash",
                        "message": item.message,
                    })
                })
                .collect(),
            Err(err) => one(2, &format!("cannot check this against the server: {err:#}")),
        }
    }
}

/// The role a document is the definition of: the name of its file, or else
/// what it says itself.
fn role_of(uri: &str, text: &str) -> Option<Role> {
    let named = uri
        .rsplit('/')
        .next()
        .and_then(|name| name.strip_suffix(".toml"))
        .map(Role::from)
        .filter(Role::is_valid);
    named.or_else(|| {
        let says = text.lines().find_map(|line| {
            let value = line.trim().strip_prefix("role")?.trim_start();
            let value = value.strip_prefix('=')?;
            Some(value.split('#').next()?.trim().trim_matches('"').to_owned())
        })?;
        Some(Role::from(says)).filter(Role::is_valid)
    })
}

fn initialized() -> Value {
    json!({
        "capabilities": {
            "textDocumentSync": { "openClose": true, "change": 1 },
            "completionProvider": { "triggerCharacters": ["[", "."] },
            "hoverProvider": true,
        },
        "serverInfo": { "name": "ash admin lsp", "version": env!("CARGO_PKG_VERSION") },
    })
}

fn reply(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn publish(uri: &str, version: Option<i64>, diagnostics: Vec<Value>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": { "uri": uri, "version": version, "diagnostics": diagnostics },
    })
}

/// `[sandbox.landlock]` -> `sandbox.landlock`.
fn header(line: &str) -> Option<String> {
    let inner = line.trim().strip_prefix('[')?;
    let inner = inner.strip_prefix('[').unwrap_or(inner);
    let inner = inner.split('#').next()?.trim_end();
    let inner = inner.strip_suffix(']')?;
    let inner = inner.strip_suffix(']').unwrap_or(inner);
    Some(
        inner
            .split('.')
            .map(|p| p.trim().trim_matches('"'))
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// The table that line `line` is in.
fn table_at(lines: &Lines<'_>, line: u32) -> String {
    (0..line)
        .rev()
        .find_map(|n| header(lines.line(n)))
        .unwrap_or_default()
}

fn parent(path: &str) -> &str {
    path.rsplit_once('.').map_or("", |(parent, _)| parent)
}

fn leaf(path: &str) -> &str {
    path.rsplit_once('.').map_or(path, |(_, leaf)| leaf)
}

fn markdown(key: &schema::Key) -> Value {
    json!({ "kind": "markdown", "value": format!("`{}`\n\n{}", key.path, key.doc) })
}

fn is_name(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// What may be written at the cursor: a table name after `[`, a key at the
/// start of a line.
fn completion(lines: &Lines<'_>, line: u32, column: u32) -> Value {
    let text = lines.line(line);
    let cursor = lines.offset(line, column) - lines.offset(line, 0);
    let before = &text[..cursor];
    let typed = before.trim_start();
    let item = |key: &schema::Key, from: usize, new_text: String| {
        let start = lines.offset(line, 0) + from;
        json!({
            "label": leaf_label(key),
            "kind": if key.table { 9 } else { 10 },
            "detail": key.path,
            "documentation": markdown(key),
            "textEdit": {
                "range": lines.range(start, lines.offset(line, 0) + cursor),
                "newText": new_text,
            },
        })
    };

    if let Some(prefix) = typed.strip_prefix('[') {
        if prefix.contains(']') {
            return json!([]);
        }
        let from = before.len() - prefix.len();
        let items: Vec<_> = schema::KEYS
            .iter()
            .filter(|key| key.table)
            .map(|key| item(key, from, format!("{}]", key.path)))
            .collect();
        return json!(items);
    }
    if !is_name(typed) {
        return json!([]);
    }
    let table = table_at(lines, line);
    let from = before.len() - typed.len();
    let items: Vec<_> = schema::KEYS
        .iter()
        .filter(|key| !key.table && parent(key.path) == table)
        .map(|key| item(key, from, format!("{} = {}", leaf(key.path), key.example)))
        .collect();
    json!(items)
}

fn leaf_label(key: &schema::Key) -> String {
    if key.table {
        format!("[{}]", key.path)
    } else {
        leaf(key.path).to_owned()
    }
}

/// What the key or table under the cursor is.
fn hover(lines: &Lines<'_>, line: u32, column: u32) -> Value {
    let text = lines.line(line);
    let indent = text.len() - text.trim_start().len();
    let start = lines.offset(line, 0);
    let found = if let Some(path) = header(text) {
        schema::find(&path).map(|key| (key, text.len()))
    } else {
        let name_len = text[indent..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .unwrap_or(text.len() - indent);
        let name = &text[indent..indent + name_len];
        let is_key = text[indent + name_len..].trim_start().starts_with('=');
        let path = match table_at(lines, line).as_str() {
            "" => name.to_owned(),
            table => format!("{table}.{name}"),
        };
        match (is_key && !name.is_empty(), schema::find(&path)) {
            (true, Some(key)) => Some((key, indent + name_len)),
            _ => None,
        }
    };
    let cursor = lines.offset(line, column) - start;
    match found {
        Some((key, end)) if (indent..=end).contains(&cursor) => json!({
            "contents": markdown(key),
            "range": lines.range(start + indent, start + end),
        }),
        _ => Value::Null,
    }
}

/// Reads one message: `Content-Length: n`, a blank line, n bytes of JSON.
/// `None` at the end of the input.
async fn read_message<R: tokio::io::AsyncBufRead + Unpin>(input: &mut R) -> Result<Option<Value>> {
    let mut length = None;
    loop {
        let mut line = String::new();
        // a header is short: do not read an endless line into memory
        let read = input.take(1024).read_line(&mut line).await?;
        if read == 0 {
            return Ok(None);
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("Content-Length:") {
            length = Some(value.trim().parse::<usize>()?);
        }
    }
    let length = length.ok_or_else(|| anyhow!("a message without Content-Length"))?;
    ensure!(
        length <= MAX_MESSAGE,
        "a message of {length} bytes is too large"
    );
    let mut body = vec![0; length];
    input.read_exact(&mut body).await?;
    Ok(Some(serde_json::from_slice(&body)?))
}

async fn write_message<W: tokio::io::AsyncWrite + Unpin>(
    out: &mut W,
    message: &Value,
) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    out.write_all(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes())
        .await?;
    out.write_all(&body).await?;
    out.flush().await?;
    Ok(())
}

/// `ash admin lsp`: serves one editor on stdin and stdout until it says
/// `exit` or goes away. Documents are checked once the editor has been quiet
/// for a moment, so typing does not make a request per key.
pub(crate) async fn serve(remote: Remote) -> Result<()> {
    let (sender, mut messages) = mpsc::channel(64);
    // reading is done apart: a read that is cut short by the timer below
    // would lose the part of the message it had taken
    tokio::spawn(async move {
        let mut input = BufReader::new(tokio::io::stdin());
        loop {
            match read_message(&mut input).await {
                Ok(Some(message)) => {
                    if sender.send(Ok(message)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => return,
                Err(err) => {
                    let _ = sender.send(Err(err)).await;
                    return;
                }
            }
        }
    });

    let mut out = tokio::io::stdout();
    let mut server = Server::new(remote);
    loop {
        let out_messages = tokio::select! {
            message = messages.recv() => match message {
                Some(message) => server.handle(message?).await,
                None => return Ok(()),
            },
            () = sleep(DEBOUNCE), if server.has_pending() => server.flush().await,
        };
        for message in &out_messages {
            write_message(&mut out, message).await?;
        }
        if server.exited() {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct Fake {
        asked: Mutex<Vec<(String, String)>>,
        answer: Result<Vec<Diagnostic>, String>,
    }

    impl Fake {
        fn saying(items: Vec<Diagnostic>) -> Self {
            Self {
                asked: Mutex::new(vec![]),
                answer: Ok(items),
            }
        }
    }

    impl Backend for &Fake {
        async fn check(&self, role: Role, text: Vec<u8>) -> Result<ash_role::Diagnostics> {
            let text = String::from_utf8(text).unwrap();
            self.asked.lock().unwrap().push((role.to_string(), text));
            match &self.answer {
                Ok(items) => Ok(ash_role::Diagnostics {
                    items: items.clone().try_into().unwrap(),
                }),
                Err(message) => Err(anyhow!("{message}")),
            }
        }
    }

    fn notification(method: &str, params: Value) -> Value {
        json!({ "jsonrpc": "2.0", "method": method, "params": params })
    }

    fn request(id: u64, method: &str, params: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
    }

    fn open(uri: &str, text: &str) -> Value {
        notification(
            "textDocument/didOpen",
            json!({ "textDocument": { "uri": uri, "version": 1, "text": text } }),
        )
    }

    fn at(uri: &str, line: u32, character: u32) -> Value {
        json!({ "textDocument": { "uri": uri }, "position": { "line": line, "character": character } })
    }

    mod positions {
        use super::*;

        #[test]
        fn lines_and_columns_count_utf16_units() {
            let text = "a = \"é\"\nb = \"😀x\"\n";
            let lines = Lines::new(text);
            assert_eq!(lines.position(0), (0, 0));
            // after `é` (two bytes, one unit)
            assert_eq!(lines.position("a = \"é".len()), (0, 6));
            // after the emoji: four bytes, two units
            let after = text.find('x').unwrap();
            assert_eq!(lines.position(after), (1, 7));
            assert_eq!(lines.offset(1, 7), after);
            assert_eq!(lines.position(text.len()), (2, 0));
        }

        #[test]
        fn a_position_is_always_somewhere_in_the_text() {
            let text = "ab\ncd";
            let lines = Lines::new(text);
            assert_eq!(lines.offset(0, 99), 2, "the end of the line");
            assert_eq!(lines.offset(9, 0), text.len(), "the end of the text");
            // inside a character: rounded down, never a panic
            let lines = Lines::new("é");
            assert_eq!(lines.position(1), (0, 0));
            assert_eq!(lines.position(99), (0, 1));
        }
    }

    mod diagnostics {
        use super::*;

        fn error_at(start: u32, end: u32) -> Diagnostic {
            Diagnostic {
                severity: Severity::Error,
                start,
                end,
                message: "bad".to_owned(),
            }
        }

        #[tokio::test]
        async fn what_the_server_says_is_published_where_it_says_it() {
            let fake = Fake::saying(vec![error_at(6, 10)]);
            let mut server = Server::new(&fake);
            let uri = "file:///etc/ash/roles/ops.toml";
            assert!(
                server
                    .handle(open(uri, "a = 1\nbogus = 2\n"))
                    .await
                    .is_empty()
            );
            assert!(server.has_pending());

            let out = server.flush().await;
            assert!(!server.has_pending());
            let params = &out[0]["params"];
            assert_eq!(out[0]["method"], "textDocument/publishDiagnostics");
            assert_eq!(params["uri"], uri);
            let d = &params["diagnostics"][0];
            assert_eq!(d["range"]["start"], json!({ "line": 1, "character": 0 }));
            assert_eq!(d["range"]["end"], json!({ "line": 1, "character": 4 }));
            assert_eq!(d["severity"], 1);
            assert_eq!(d["message"], "bad");
            // the role is the file's, and the text is sent whole
            assert_eq!(
                *fake.asked.lock().unwrap(),
                [("ops".to_owned(), "a = 1\nbogus = 2\n".to_owned())]
            );
        }

        #[tokio::test]
        async fn only_the_last_state_of_a_burst_of_changes_is_checked() {
            let fake = Fake::saying(vec![]);
            let mut server = Server::new(&fake);
            let uri = "file:///ops.toml";
            server.handle(open(uri, "a")).await;
            for text in ["ab", "abc"] {
                let change = notification(
                    "textDocument/didChange",
                    json!({ "textDocument": { "uri": uri, "version": 2 }, "contentChanges": [{ "text": text }] }),
                );
                server.handle(change).await;
            }
            server.flush().await;
            assert_eq!(fake.asked.lock().unwrap().len(), 1);
            assert_eq!(fake.asked.lock().unwrap()[0].1, "abc");
        }

        #[tokio::test]
        async fn a_buffer_without_a_name_is_the_role_it_says_it_is() {
            let fake = Fake::saying(vec![]);
            let mut server = Server::new(&fake);
            server
                .handle(open("untitled:1", "role = \"dev\" # mine\n"))
                .await;
            server.flush().await;
            assert_eq!(fake.asked.lock().unwrap()[0].0, "dev");

            let out = {
                server.handle(open("untitled:2", "x = 1\n")).await;
                server.flush().await
            };
            let d = &out[0]["params"]["diagnostics"][0];
            assert_eq!(d["severity"], 2);
            assert!(d["message"].as_str().unwrap().contains("which role"), "{d}");
            assert_eq!(fake.asked.lock().unwrap().len(), 1, "nothing was sent");
        }

        #[tokio::test]
        async fn an_unreachable_server_is_a_warning_not_a_failure() {
            let fake = Fake {
                asked: Mutex::new(vec![]),
                answer: Err("no route".to_owned()),
            };
            let mut server = Server::new(&fake);
            server.handle(open("file:///ops.toml", "")).await;
            let out = server.flush().await;
            let d = &out[0]["params"]["diagnostics"][0];
            assert_eq!(d["severity"], 2);
            assert!(d["message"].as_str().unwrap().contains("no route"));
        }

        #[tokio::test]
        async fn an_oversized_text_is_not_sent() {
            let fake = Fake::saying(vec![]);
            let mut server = Server::new(&fake);
            let big = "#".repeat(ash_role::MAX_TEMPLATE_LEN + 1);
            server.handle(open("file:///ops.toml", &big)).await;
            let out = server.flush().await;
            assert_eq!(out[0]["params"]["diagnostics"][0]["severity"], 1);
            assert!(fake.asked.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn closing_clears_and_only_so_many_documents_are_kept() {
            let fake = Fake::saying(vec![error_at(0, 1)]);
            let mut server = Server::new(&fake);
            for n in 0..MAX_DOCS + 5 {
                server
                    .handle(open(&format!("file:///r{n}.toml"), "x"))
                    .await;
            }
            assert_eq!(server.flush().await.len(), MAX_DOCS);

            let close = notification(
                "textDocument/didClose",
                json!({ "textDocument": { "uri": "file:///r0.toml" } }),
            );
            let out = server.handle(close).await;
            assert_eq!(out[0]["params"]["diagnostics"], json!([]));
        }
    }

    mod protocol {
        use super::*;

        #[tokio::test]
        async fn it_says_what_it_can_do_and_refuses_what_it_cannot() {
            let fake = Fake::saying(vec![]);
            let mut server = Server::new(&fake);
            let out = server.handle(request(1, "initialize", json!({}))).await;
            let caps = &out[0]["result"]["capabilities"];
            assert_eq!(caps["hoverProvider"], true);
            assert_eq!(caps["textDocumentSync"]["change"], 1);

            let out = server
                .handle(request(2, "textDocument/rename", json!({})))
                .await;
            assert_eq!(out[0]["error"]["code"], -32601);
            // an unknown notification is none of our business
            assert!(
                server
                    .handle(notification("$/progress", json!({})))
                    .await
                    .is_empty()
            );

            let out = server.handle(request(3, "shutdown", json!({}))).await;
            assert_eq!(out[0]["result"], Value::Null);
            assert!(!server.exited());
            server.handle(notification("exit", json!({}))).await;
            assert!(server.exited());
        }

        #[tokio::test]
        async fn messages_are_framed_with_their_length() {
            let message = json!({ "jsonrpc": "2.0", "id": 1, "method": "shutdown" });
            let mut wire = vec![];
            write_message(&mut wire, &message).await.unwrap();
            wire.extend_from_slice(b"Content-Length: 2\r\n\r\n{}");

            let mut input = BufReader::new(&wire[..]);
            assert_eq!(read_message(&mut input).await.unwrap(), Some(message));
            assert_eq!(read_message(&mut input).await.unwrap(), Some(json!({})));
            assert_eq!(read_message(&mut input).await.unwrap(), None);
        }

        #[tokio::test]
        async fn a_message_that_is_too_large_or_has_no_length_is_refused() {
            let wire = format!("Content-Length: {}\r\n\r\n", MAX_MESSAGE + 1);
            assert!(
                read_message(&mut BufReader::new(wire.as_bytes()))
                    .await
                    .is_err()
            );
            let wire = "Content-Type: x\r\n\r\n{}";
            assert!(
                read_message(&mut BufReader::new(wire.as_bytes()))
                    .await
                    .is_err()
            );
            let wire = "Content-Length: 5\r\n\r\n{}";
            assert!(
                read_message(&mut BufReader::new(wire.as_bytes()))
                    .await
                    .is_err()
            );
        }
    }

    mod completion_and_hover {
        use super::*;

        const URI: &str = "file:///ops.toml";

        async fn ask(text: &str, method: &str, line: u32, character: u32) -> Value {
            let fake = Fake::saying(vec![]);
            let mut server = Server::new(&fake);
            server.handle(open(URI, text)).await;
            let out = server
                .handle(request(1, method, at(URI, line, character)))
                .await;
            out[0]["result"].clone()
        }

        fn labels(items: &Value) -> Vec<&str> {
            items
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["label"].as_str().unwrap())
                .collect()
        }

        #[tokio::test]
        async fn keys_are_offered_for_the_table_the_cursor_is_in() {
            let text = "role = \"ops\"\n[sandbox.landlock]\nre";
            let items = ask(text, "textDocument/completion", 2, 2).await;
            assert_eq!(labels(&items), ["enabled", "read", "write", "exec"]);
            let read = &items[1];
            assert_eq!(read["textEdit"]["newText"], "read = [\"/srv/data\"]");
            // the edit replaces what was typed
            assert_eq!(
                read["textEdit"]["range"]["start"],
                json!({ "line": 2, "character": 0 })
            );
            assert_eq!(
                read["textEdit"]["range"]["end"],
                json!({ "line": 2, "character": 2 })
            );

            let top = ask("", "textDocument/completion", 0, 0).await;
            assert_eq!(labels(&top), ["role", "shell"]);
        }

        #[tokio::test]
        async fn tables_are_offered_after_a_bracket_and_nothing_inside_a_value() {
            let items = ask("[sa", "textDocument/completion", 0, 3).await;
            assert!(labels(&items).contains(&"[sandbox.seccomp]"));
            assert_eq!(
                items
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|i| i["detail"] == "sandbox.seccomp")
                    .unwrap()["textEdit"]["newText"],
                "sandbox.seccomp]"
            );
            let none = ask("shell = \"/bi", "textDocument/completion", 0, 12).await;
            assert_eq!(none, json!([]));
        }

        #[tokio::test]
        async fn hovering_a_key_or_a_header_says_what_it_is() {
            let text = "[cgroup.pids]\nmax = 20\n";
            let on_key = ask(text, "textDocument/hover", 1, 1).await;
            let value = on_key["contents"]["value"].as_str().unwrap();
            assert!(value.contains("cgroup.pids.max"), "{value}");
            assert_eq!(
                on_key["range"]["start"],
                json!({ "line": 1, "character": 0 })
            );

            let on_header = ask(text, "textDocument/hover", 0, 3).await;
            assert!(
                on_header["contents"]["value"]
                    .as_str()
                    .unwrap()
                    .contains("cgroup.pids")
            );

            // on the value, on an unknown key, and past the text: nothing
            assert_eq!(ask(text, "textDocument/hover", 1, 8).await, Value::Null);
            assert_eq!(
                ask("bogus = 1", "textDocument/hover", 0, 2).await,
                Value::Null
            );
            assert_eq!(ask(text, "textDocument/hover", 50, 0).await, Value::Null);
        }
    }
}
