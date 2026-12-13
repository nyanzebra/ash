//! What is wrong with a role definition, and where.
//!
//! The server refuses a definition with a sentence (`rolefile::parse`). An
//! editor wants every problem at once, each at the place in the text it is
//! about. This module walks the same checks, over the spanned syntax tree, and
//! answers with byte ranges. It is the same rules, not a second set: a test
//! holds it to that (`diagnose` has an error exactly when `parse` fails).
//!
//! Three stages, because each needs the one before:
//! 1. the text is TOML (syntax errors, each with its place)
//! 2. it has the shape of a role (`RoleConfig`: unknown keys, wrong types,
//!    missing tables; serde stops at the first, so this stage reports one)
//! 3. what the shape cannot say: the role is the file's, the shell is a path,
//!    the network policy holds, the `[sandbox]` table is sound (all of them)
//!
//! Warnings are things the server accepts and an admin may not mean: an ACL the
//! file system ceiling would deny, an opt-out of a layer.

use std::ops::Range;

use ash_role::{Diagnostic, Diagnostics, MAX_DIAGNOSTICS, Severity};
use ash_types::Role;
use serde_spanned::Spanned;
use toml::de::{DeString, DeTable, DeValue};

use crate::{rolefile, sandbox};

/// The diagnostics of `text` as the definition of `role`.
pub fn diagnose(text: &str, role: &Role) -> Diagnostics {
    let mut found = Found::new(text);

    // 1. is it TOML
    let (table, errors) = DeTable::parse_recoverable(text);
    if !errors.is_empty() {
        for error in &errors {
            found.error(error.span(), error.message());
        }
        return found.done();
    }

    // 2. does it have the shape of a role
    let read = match rolefile::read(text) {
        Ok(read) => read,
        Err(error) => {
            found.error(error.span(), error.message());
            return found.done();
        }
    };
    let config = read.config;
    // a key that nothing reads is an error here too (see `rolefile::read`)
    for key in &read.ignored {
        let path: Vec<&str> = key.split('.').collect();
        found.error(
            span_of_key(table.get_ref(), &path),
            &format!("unknown key `{key}`: nothing reads it"),
        );
    }

    // 3. what is true of a role of that shape
    let table = table.get_ref();
    if config.role != *role {
        found.error(
            span_of(table, &["role"]),
            &format!(
                "this file defines role `{}`, it is being saved as `{role}`: they must be the same",
                config.role
            ),
        );
    }
    if !role.is_valid() {
        found.error(
            span_of(table, &["role"]),
            &format!("`{role}` is not a role name ([a-z][a-z0-9_-], at most 24 characters)"),
        );
    }
    if !config.shell.is_absolute() {
        found.error(
            span_of(table, &["shell"]),
            "the shell must be an absolute path",
        );
    }
    if let Err(error) = config.ebpf.network.validate() {
        found.error(
            span_of(table, &["ebpf", "network"]),
            &format!("network policy: {error}"),
        );
    }
    for problem in config.sandbox.problems() {
        let path: Vec<&str> = problem.key.split('.').collect();
        found.error(item_or_key(table, &path, problem.index), &problem.message);
    }

    // warnings: accepted, and probably not meant
    let layers = sandbox::Layers::for_role(&config.sandbox, std::path::Path::new("/home"));
    if let Some(plan) = &layers.landlock {
        let acl: Vec<&str> = config.acl.rules.iter().map(|r| r.path.as_str()).collect();
        for path in sandbox::landlock::unreachable(acl.iter().copied(), plan) {
            let n = acl.iter().position(|p| *p == path);
            found.warn(
                acl_path_span(table, n),
                &format!(
                    "the ACL on {path} is under no [sandbox.landlock] rule, so the ceiling denies what it grants: add the path to `read`, `write` or `exec`"
                ),
            );
        }
    }
    for deviation in config.sandbox.deviations() {
        found.warn(
            span_of(table, &["sandbox"]),
            &format!("{deviation}: an opt-out or relaxation, it is written into the audit record of every session of this role"),
        );
    }
    found.done()
}

/// Collects diagnostics for one text, with spans made safe.
struct Found<'t> {
    text: &'t str,
    items: Vec<Diagnostic>,
}

impl<'t> Found<'t> {
    fn new(text: &'t str) -> Self {
        Self {
            text,
            items: vec![],
        }
    }

    fn push(&mut self, severity: Severity, span: Option<Range<usize>>, message: &str) {
        if self.items.len() >= MAX_DIAGNOSTICS {
            return;
        }
        let len = self.text.len();
        // a diagnostic without a place is about the whole definition: its start
        let span = span.unwrap_or(0..0);
        let (mut start, mut end) = (span.start.min(len), span.end.min(len));
        if end < start {
            (start, end) = (end, start);
        }
        // never inside a character
        while !self.text.is_char_boundary(start) {
            start -= 1;
        }
        while !self.text.is_char_boundary(end) {
            end += 1;
        }
        self.items.push(Diagnostic {
            severity,
            start: start as u32,
            end: end as u32,
            message: message.to_owned(),
        });
    }

    fn error(&mut self, span: Option<Range<usize>>, message: &str) {
        self.push(Severity::Error, span, message);
    }

    fn warn(&mut self, span: Option<Range<usize>>, message: &str) {
        self.push(Severity::Warning, span, message);
    }

    fn done(mut self) -> Diagnostics {
        // in the order of the text, errors before warnings at one place
        self.items
            .sort_by_key(|d| (d.start, d.severity == Severity::Warning));
        // `push` stops at MAX_DIAGNOSTICS, so this never truncates.
        Diagnostics {
            items: self.items.try_into().unwrap_or_default(),
        }
    }
}

type Entry<'a, 'i> = (&'a Spanned<DeString<'i>>, &'a Spanned<DeValue<'i>>);

/// The key and value at `path` in nested tables.
fn lookup<'a, 'i>(table: &'a DeTable<'i>, path: &[&str]) -> Option<Entry<'a, 'i>> {
    let (first, rest) = path.split_first()?;
    let (key, value) = table
        .iter()
        .find(|(key, _)| key.get_ref().as_ref() == *first)?;
    if rest.is_empty() {
        return Some((key, value));
    }
    match value.get_ref() {
        DeValue::Table(inner) => lookup(inner, rest),
        _ => None,
    }
}

/// The key at `path` (not its value): where an unknown key is.
fn span_of_key(table: &DeTable<'_>, path: &[&str]) -> Option<Range<usize>> {
    lookup(table, path).map(|(key, _)| key.span())
}

/// Where the value at `path` is, or its key if it has none (a table header).
fn span_of(table: &DeTable<'_>, path: &[&str]) -> Option<Range<usize>> {
    let (key, value) = lookup(table, path)?;
    match value.get_ref() {
        // a table is spread over its header and body: point at the key
        DeValue::Table(_) => Some(key.span()),
        _ => Some(value.span()),
    }
}

/// The `index`-th item of the list at `path`, else the list, else its key.
fn item_or_key(table: &DeTable<'_>, path: &[&str], index: Option<usize>) -> Option<Range<usize>> {
    let (key, value) = lookup(table, path)?;
    if let (Some(n), DeValue::Array(items)) = (index, value.get_ref())
        && let Some(item) = items.get(n)
    {
        return Some(item.span());
    }
    Some(match value.get_ref() {
        DeValue::Table(_) => key.span(),
        _ => value.span(),
    })
}

/// The `path` of the `n`-th ACL rule.
fn acl_path_span(table: &DeTable<'_>, n: Option<usize>) -> Option<Range<usize>> {
    let (_, rules) = lookup(table, &["acl", "rules"])?;
    let DeValue::Array(rules) = rules.get_ref() else {
        return None;
    };
    let rule = rules.get(n?)?;
    let DeValue::Table(rule) = rule.get_ref() else {
        return Some(rule.span());
    };
    span_of(rule, &["path"]).or_else(|| Some(rules.get(n?)?.span()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::rolefile;

    const GOOD: &str =
        "role = \"ro\"\n\n[acl]\nrules = []\n\n[cgroup]\n\n[ebpf.network]\ndenied_addresses = []\n";

    fn ro() -> Role {
        Role::from("ro")
    }

    fn errors(text: &str) -> Vec<(String, String)> {
        let found = diagnose(text, &ro());
        found
            .items
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| {
                (
                    text[d.start as usize..d.end as usize].to_owned(),
                    d.message.clone(),
                )
            })
            .collect()
    }

    fn warnings(text: &str) -> Vec<(String, String)> {
        let found = diagnose(text, &ro());
        found
            .items
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .map(|d| {
                (
                    text[d.start as usize..d.end as usize].to_owned(),
                    d.message.clone(),
                )
            })
            .collect()
    }

    mod agrees_with_the_server {
        use super::*;

        /// What the server decides for `text`, as `define` would.
        fn server_accepts(text: &str) -> bool {
            rolefile::parse(text, &ro(), Path::new("ro.toml")).is_ok()
        }

        fn broken() -> Vec<String> {
            let with = |from: &str, to: &str| GOOD.replace(from, to);
            vec![
                "not toml at all".to_owned(),
                "role = ".to_owned(),
                "role = \"ro\"\n[acl\nrules = []".to_owned(),
                with("role = \"ro\"", "role = \"rw\""),
                with("role = \"ro\"", "role = \"ro\"\nshell = \"sh\""),
                with("role = \"ro\"", "role = \"ro\"\nsurprise = 1"),
                with("[cgroup]", "[cgroup]\nbogus = true"),
                with("[cgroup]", "[sandbox.landlock]\nread = [\"rel\"]\n[cgroup]"),
                with(
                    "[cgroup]",
                    "[sandbox.seccomp]\ndeny = [\"mounnt\"]\n[cgroup]",
                ),
                with(
                    "[cgroup]",
                    "[sandbox.isolation]\nmount_namespace = false\n[cgroup]",
                ),
                with("[cgroup]", "[sandbox.disk]\nquota = \"lots\"\n[cgroup]"),
                with(
                    "denied_addresses = []",
                    "denied_addresses = [{ ip = \"nope\", port = \"80\" }]",
                ),
                with("[acl]\nrules = []\n", ""),
                String::new(),
            ]
        }

        #[test]
        fn a_good_definition_has_no_errors() {
            assert!(server_accepts(GOOD));
            assert!(errors(GOOD).is_empty(), "{:?}", errors(GOOD));
        }

        #[test]
        fn an_error_is_there_exactly_when_the_server_refuses() {
            for text in broken() {
                assert!(!server_accepts(&text), "the server accepts {text:?}");
                assert!(!errors(&text).is_empty(), "no error for {text:?}");
            }
        }

        #[test]
        fn every_template_is_clean() {
            for (name, text) in crate::rolefile::template_sources() {
                let role = Role::from(name);
                let found = diagnose(text, &role);
                let bad: Vec<_> = found
                    .items
                    .iter()
                    .filter(|d| d.severity == Severity::Error)
                    .collect();
                assert!(bad.is_empty(), "{name}: {bad:?}");
                assert!(
                    rolefile::parse(text, &role, Path::new(name)).is_ok(),
                    "{name}"
                );
            }
        }
    }

    mod the_editor_schema {
        use ash_role::schema;

        use super::*;

        fn visit(path: &str, value: &toml::Value, seen: &mut Vec<String>) {
            seen.push(path.to_owned());
            let leaf = schema::find(path).is_some_and(|key| !key.table);
            if let (false, toml::Value::Table(table)) = (leaf, value) {
                for (name, value) in table {
                    let inner = if path.is_empty() {
                        name.clone()
                    } else {
                        format!("{path}.{name}")
                    };
                    visit(&inner, value, seen);
                }
            }
        }

        /// `GOOD` with `key` set to its example.
        fn with(key: &schema::Key) -> String {
            let mut doc: toml::Table = GOOD.parse().unwrap();
            let value: toml::Value = if key.table {
                toml::Value::Table(Default::default())
            } else {
                format!("v = {}", key.example)
                    .parse::<toml::Table>()
                    .unwrap_or_else(|e| panic!("{}: {e}", key.path))
                    .remove("v")
                    .unwrap()
            };
            let mut names: Vec<_> = key.path.split('.').collect();
            let last = names.pop().unwrap();
            let mut at = &mut doc;
            for name in names {
                at = at
                    .entry(name)
                    .or_insert_with(|| toml::Value::Table(Default::default()))
                    .as_table_mut()
                    .unwrap();
            }
            at.entry(last).or_insert(value);
            toml::to_string(&doc).unwrap()
        }

        #[test]
        fn everything_it_offers_is_read_by_the_server() {
            for key in schema::KEYS {
                let text = with(key);
                let read = rolefile::read(&text).unwrap_or_else(|e| panic!("{}: {e}", key.path));
                assert!(read.ignored.is_empty(), "{}: {:?}", key.path, read.ignored);
            }
        }

        #[test]
        fn everything_the_templates_use_is_in_it() {
            let mut seen = vec![];
            let sources = crate::rolefile::template_sources();
            for (name, text) in &sources {
                let table: toml::Table = text.parse().unwrap_or_else(|e| panic!("{name}: {e}"));
                visit("", &toml::Value::Table(table), &mut seen);
            }
            for path in seen.iter().filter(|path| !path.is_empty()) {
                assert!(
                    schema::find(path).is_some(),
                    "`{path}` is not in the schema"
                );
            }
        }
    }

    mod points_at_the_text {
        use super::*;

        #[test]
        fn a_syntax_error_is_where_the_syntax_is_wrong() {
            let found = errors("role = \"ro\"\n[acl\nrules = []\n");
            assert!(!found.is_empty());
            // somewhere in the broken header, not at the start of the file
            let text = "role = \"ro\"\n[acl\nrules = []\n";
            let d = &diagnose(text, &ro()).items[0];
            assert!(d.start as usize >= "role = \"ro\"\n".len(), "{d:?}");
        }

        #[test]
        fn a_misspelt_table_is_named_where_it_is_written() {
            // `[cgroup.pid]` for `[cgroup.pids]` once left a role without a
            // process limit, silently: the e2e suite sends this text
            let text = "role = \"ro\"\n\n[acl]\nrules = []\n\n[cgroup.pid]\nmax = 10\n\n[ebpf.network]\ndenied_addresses = []\n";
            let found = diagnose(text, &ro());
            let error = found
                .items
                .iter()
                .find(|d| d.severity == Severity::Error)
                .expect("an error");
            assert!(error.message.contains("cgroup.pid"), "{error:?}");
            let line = text[..error.start as usize].matches('\n').count();
            assert!((5..=6).contains(&line), "line {line}: {error:?}");
        }

        #[test]
        fn an_unknown_key_is_that_key() {
            let text = GOOD.replace("[cgroup]", "[cgroup]\nbogus = true");
            let found = errors(&text);
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(found[0].0, "bogus");
            assert!(found[0].1.contains("bogus"), "{found:?}");
        }

        #[test]
        fn a_role_that_is_not_the_files_is_the_roles_value() {
            let text = GOOD.replace("role = \"ro\"", "role = \"rw\"");
            let found = errors(&text);
            assert_eq!(found[0].0, "\"rw\"");
            assert!(found[0].1.contains("`rw`") && found[0].1.contains("`ro`"));
        }

        #[test]
        fn a_relative_shell_is_the_shell_value() {
            let text = GOOD.replace("role = \"ro\"", "role = \"ro\"\nshell = \"sh\"");
            assert_eq!(errors(&text)[0].0, "\"sh\"");
        }

        #[test]
        fn a_bad_list_item_is_that_item_and_every_bad_item_is_reported() {
            let text = GOOD.replace(
                "[cgroup]",
                "[sandbox.landlock]\nread = [\"/ok\", \"rel\", \"/a/../b\"]\n[cgroup]",
            );
            let found = errors(&text);
            let spans: Vec<_> = found.iter().map(|(t, _)| t.as_str()).collect();
            assert_eq!(spans, ["\"rel\"", "\"/a/../b\""], "{found:?}");
        }

        #[test]
        fn an_unknown_syscall_is_its_name_in_the_list() {
            let text = GOOD.replace(
                "[cgroup]",
                "[sandbox.seccomp]\ndeny = [\"chroot\", \"mounnt\"]\n[cgroup]",
            );
            let found = errors(&text);
            assert_eq!(found[0].0, "\"mounnt\"");
            assert!(found[0].1.contains("mounnt"));
        }

        #[test]
        fn a_bad_network_policy_is_the_network_table() {
            let text = GOOD.replace(
                "denied_addresses = []",
                "denied_addresses = [{ ip = \"nope\", port = \"80\" }]",
            );
            let found = errors(&text);
            assert!(found[0].1.starts_with("network policy"), "{found:?}");
        }

        #[test]
        fn everything_is_in_the_order_of_the_text() {
            let text = GOOD
                .replace("role = \"ro\"", "role = \"rw\"\nshell = \"sh\"")
                .replace("[cgroup]", "[sandbox.landlock]\nread = [\"rel\"]\n[cgroup]");
            let starts: Vec<_> = diagnose(&text, &ro())
                .items
                .iter()
                .map(|d| d.start)
                .collect();
            let mut sorted = starts.clone();
            sorted.sort_unstable();
            assert_eq!(starts, sorted);
            assert!(starts.len() >= 3);
        }
    }

    mod warns {
        use super::*;

        #[test]
        fn about_an_acl_the_ceiling_denies_and_points_at_its_path() {
            let text = GOOD.replace(
                "rules = []",
                "rules = [{ path = \"/srv/data\", permissions = [{ Group = { name = \"ashr-ro\", flags = 0, perms = \"r-x\" } }] }]",
            );
            let w = warnings(&text);
            assert_eq!(w.len(), 1, "{w:?}");
            assert_eq!(w[0].0, "\"/srv/data\"");
            assert!(w[0].1.contains("[sandbox.landlock]"), "{w:?}");
            // and naming it silences it
            let named = format!("{text}\n[sandbox.landlock]\nread = [\"/srv/data\"]\n");
            assert!(warnings(&named).is_empty(), "{:?}", warnings(&named));
        }

        #[test]
        fn about_an_opt_out_and_it_is_not_an_error() {
            let text = format!("{GOOD}\n[sandbox.seccomp]\nenabled = false\n");
            assert!(errors(&text).is_empty());
            let w = warnings(&text);
            assert_eq!(w.len(), 1);
            assert!(
                w[0].1.contains("seccomp:off") && w[0].1.contains("audit"),
                "{w:?}"
            );
        }
    }

    mod stays_inside_the_text {
        use super::*;

        fn within(text: &str) {
            for d in diagnose(text, &ro()).items.iter() {
                let (s, e) = (d.start as usize, d.end as usize);
                assert!(s <= e && e <= text.len(), "{d:?} in {} bytes", text.len());
                assert!(
                    text.is_char_boundary(s) && text.is_char_boundary(e),
                    "{d:?}"
                );
            }
        }

        #[test]
        fn for_broken_and_for_multibyte_text() {
            for text in [
                "",
                "é",
                "role = \"é\"\n",
                "role = \"ro\"\n# ✓ ünïcode comment\nshell = \"sh\"\n",
                "role = \"ro\"\n[acl\n",
                "\u{feff}role = \"ro\"",
                &"x".repeat(5000),
            ] {
                within(text);
            }
        }

        #[test]
        fn and_is_capped() {
            let many: String = (0..200).map(|n| format!("bogus{n} = 1\n")).collect();
            let found = diagnose(&format!("role = \"ro\"\n{many}"), &ro());
            assert!(found.items.len() <= MAX_DIAGNOSTICS);
        }
    }
}
