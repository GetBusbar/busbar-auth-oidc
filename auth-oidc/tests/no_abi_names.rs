// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Ensures production plugin source references only the typed SDK interface, never raw wire paths.

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
    Star,
    Bang,
}

fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut found = Vec::new();
    for (i, (line, tok)) in toks.iter().enumerate() {
        if !matches!(tok, Tok::Word(word) if word == ROOT) {
            continue;
        }
        if toks.get(i + 1).is_some_and(|t| t.1 == Tok::Path) {
            walk_tree(&toks, i + 2, &mut vec![ROOT.to_owned()], &mut found);
        } else {
            // A crate alias or bare import would let later paths avoid the root name.
            found.push((*line, ROOT.to_owned()));
        }
    }
    found
}

fn walk_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<(usize, String)>,
) -> usize {
    match toks.get(at) {
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            let after = toks.get(at + 1).map(|t| &t.1);
            // `export!` is a macro call, not an import of the `export` module.
            let is_leaf = !matches!(after, Some(Tok::Path | Tok::Bang));
            if banned(&prefix[1..]) || (is_leaf && imports_module(&prefix[1..])) {
                found.push((*line, prefix.join("::")));
            }
            let end = match after {
                Some(Tok::Path) => walk_tree(toks, at + 2, prefix, found),
                // The local name after `as` is not an SDK path segment.
                Some(Tok::Word(word)) if word == "as" => at + 3,
                _ => at + 1,
            };
            prefix.pop();
            end
        }
        Some((line, Tok::Star)) => {
            found.push((*line, format!("{}::*", prefix.join("::"))));
            at + 1
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, found);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

/// Whether a path that ends here binds a local name for the crate or for a module that holds a `PAIRS` item.
fn imports_module(path: &[String]) -> bool {
    let holds_pair = |name: &str| PAIRS.iter().any(|(module, _)| *module == name);
    match path {
        [only] => only == "self" || holds_pair(only),
        [first, last] => last == "self" && holds_pair(first),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            ('*', _, _) => out.push((line, Tok::Star)),
            ('!', _, _) => out.push((line, Tok::Bang)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                take_word(&mut chars, &mut word);
                if matches!(word.as_str(), "r" | "br") && matches!(chars.peek(), Some('#' | '"')) {
                    let mut hashes = 0;
                    while chars.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if chars.next_if_eq(&'"').is_some() {
                        skip_string(&mut chars, &mut line, hashes);
                        continue;
                    }
                    // `r#name` is a raw identifier: keep the name without its prefix.
                    if word == "r" && hashes == 1 {
                        word.clear();
                        take_word(&mut chars, &mut word);
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn take_word(chars: &mut Chars<'_>, word: &mut String) {
    while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
        word.push(c);
    }
}

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                chars.next();
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}

#[test]
fn crate_aliases_module_aliases_and_globs_are_reported() {
    for src in [
        "use busbar_plugin_sdk as sdk; fn f() { sdk::ffi::x(); }",
        "extern crate busbar_plugin_sdk as sdk;",
        "use busbar_plugin_sdk::{self as sdk};",
        "use busbar_plugin_sdk::auth; type T = auth::tag::X;",
        "use busbar_plugin_sdk::auth as a; type T = a::tag::X;",
        "use busbar_plugin_sdk::auth::{self};",
        "use busbar_plugin_sdk::auth::{self as a};",
        "use busbar_plugin_sdk::{fail::Fail, auth as a};",
        "use busbar_plugin_sdk::*;",
        "use busbar_plugin_sdk::auth::*;",
        "use busbar_plugin_sdk::{fail::Fail, auth::*};",
    ] {
        assert!(!scan(src).is_empty(), "not reported: {src}");
    }
}

#[test]
fn typed_imports_and_sdk_macros_stay_clean() {
    for src in [
        "use busbar_plugin_sdk::typed::auth::{self, Deny};",
        "use busbar_plugin_sdk::need::egress;",
        "use busbar_plugin_sdk::need::{egress, SecretHandle};",
        "use busbar_plugin_sdk::{fail as need, typed::Ctx};",
        "busbar_plugin_sdk::export!(busbar_auth_oidc::PLUGIN);",
    ] {
        let found = scan(src);
        assert!(found.is_empty(), "wrongly reported: {src}: {found:?}");
    }
}

#[test]
fn raw_identifiers_do_not_hide_sdk_paths() {
    let ffi = "busbar_plugin_sdk::ffi".to_owned();
    assert_eq!(
        scan("fn f(r#type: u8) {}\nuse busbar_plugin_sdk::ffi::X;"),
        [(2, ffi.clone())]
    );
    assert_eq!(scan("use busbar_plugin_sdk::r#ffi::X;"), [(1, ffi.clone())]);
    // Raw string contents stay ignored, and scanning resumes after the literal.
    let after_literal =
        "const A: &str = r#\"busbar_plugin_sdk::ffi::X\"#;\nuse busbar_plugin_sdk::ffi::X;";
    assert_eq!(scan(after_literal), [(2, ffi)]);
}
