//! Every ```toml block of the documentation (`docs/**/*.md` and `README.md`) goes through
//! the config loader's strict parse (`config::parse_document`, the entry point of every
//! loader), so a key the docs show and zion does not know, or a value of the wrong type,
//! fails here instead of in an operator's zion.toml.
//!
//! A block is a fragment: it is merged onto a minimal document (`[server]`, `[tls]`, one
//! upstream and one route) and the result is parsed. Only the parse is checked, not the
//! semantic validation that reads files (certificates, CA bundles). A block that is another
//! file, such as a Cargo.toml excerpt, starts with the line `# Cargo.toml` and is skipped.
//!
//! The `[sovereign]` and `[sovereign_aimp]` sections exist only in builds with their
//! features, hence the cfg: CI's `test (all-features)` job runs this.
use std::path::{Path, PathBuf};

const BASE: &str = "[server]\nlisten_http = \"127.0.0.1:80\"\nlisten_https = \"127.0.0.1:443\"\n\
    [tls]\ncert_path = \"c.pem\"\nkey_path = \"k.pem\"\n\
    [upstreams]\nbackend = \"http://127.0.0.1:1\"\n\
    [[route]]\npath = \"/{*rest}\"\nupstream = \"backend\"\n";

/// `over` merged into `base`: tables key by key, anything else replaced.
fn merge(base: &mut toml::Value, over: toml::Value) {
    match (base, over) {
        (toml::Value::Table(b), toml::Value::Table(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(bv) if bv.is_table() && v.is_table() => merge(bv, v),
                    _ => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, o) => *b = o,
    }
}

fn markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if !path.ends_with("node_modules") {
                markdown_files(&path, out);
            }
        } else if path.extension().is_some_and(|x| x == "md") {
            out.push(path);
        }
    }
}

/// `(line of the opening fence, block)` for every ```toml block of `text`.
fn toml_blocks(text: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((i, line)) = lines.next() {
        if line.trim_start().starts_with("```toml") {
            let mut block = String::new();
            for (_, line) in lines.by_ref() {
                if line.trim_start().starts_with("```") {
                    break;
                }
                block.push_str(line);
                block.push('\n');
            }
            blocks.push((i + 1, block));
        }
    }
    blocks
}

#[test]
fn every_toml_block_of_the_docs_is_a_config_zion_parses() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    markdown_files(&root.join("docs"), &mut files);
    files.push(root.join("README.md"));
    files.sort();
    let (mut checked, mut failures) = (0, Vec::new());
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        for (line, block) in toml_blocks(&text) {
            let shown = format!("{}:{line}", file.strip_prefix(root).unwrap().display());
            if block.lines().map(str::trim).find(|l| !l.is_empty()) == Some("# Cargo.toml") {
                continue;
            }
            let fragment: toml::Value = match toml::from_str(&block) {
                Ok(v) => v,
                Err(e) => {
                    failures.push(format!("{shown}: not TOML: {e}"));
                    continue;
                }
            };
            let mut doc: toml::Value = toml::from_str(BASE).unwrap();
            merge(&mut doc, fragment);
            let raw = toml::to_string(&doc).unwrap();
            if let Err(e) = crate::config::parse_document(&raw, &shown) {
                failures.push(e);
            }
            checked += 1;
        }
    }
    assert!(checked > 50, "only {checked} blocks found: is docs/ there?");
    assert!(
        failures.is_empty(),
        "{} of {checked} blocks:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn a_key_zion_does_not_know_fails_the_check() {
    let mut doc: toml::Value = toml::from_str(BASE).unwrap();
    merge(
        &mut doc,
        toml::from_str("[server]\nlisten_htp = \"x\"\n").unwrap(),
    );
    let raw = toml::to_string(&doc).unwrap();
    assert!(crate::config::parse_document(&raw, "t").is_err());
    assert_eq!(toml_blocks("a\n```toml\nx = 1\n```\n").len(), 1);
}
