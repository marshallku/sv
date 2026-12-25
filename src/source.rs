use std::collections::BTreeMap;
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};

const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Variables by name. A value is `None` when it is not valid UTF-8.
pub type Variables = BTreeMap<String, Option<String>>;

pub fn from_process() -> Variables {
    env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok())))
        // Windows keeps per-drive directories in names such as `=C:`.
        .filter(|(name, _)| !name.starts_with('='))
        .collect()
}

/// Finds `name` the way the platform does: ignoring case on Windows only.
pub fn find<'a>(variables: &'a Variables, name: &str) -> Option<(&'a String, &'a Option<String>)> {
    variables.get_key_value(name).or_else(|| {
        variables
            .iter()
            .find(|(key, _)| cfg!(windows) && key.eq_ignore_ascii_case(name))
    })
}

pub struct EnvFile {
    pub variables: Variables,
    /// 1-based numbers of lines that are neither blank, a comment nor one assignment.
    pub skipped: Vec<usize>,
}

/// Reads `[export] NAME=value` lines without running anything: no expansion, the last
/// duplicate wins, and quoted values may span lines. Errors never quote the file.
pub fn from_file(path: &Path) -> Result<EnvFile> {
    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if u64::try_from(bytes.len())? > MAX_FILE_BYTES {
        bail!("{} is larger than {MAX_FILE_BYTES} bytes", path.display());
    }
    let Ok(text) = String::from_utf8(bytes) else {
        bail!("{} is not valid UTF-8", path.display());
    };
    if text.contains('\0') {
        return Ok(parse_environ(&text));
    }
    parse(text.trim_start_matches('\u{feff}')).with_context(|| format!("failed to parse {}", path.display()))
}

/// `/proc/PID/environ`: raw `NAME=value` entries, each ended by a NUL.
fn parse_environ(text: &str) -> EnvFile {
    let entries = text.split('\0').filter_map(|entry| entry.split_once('='));
    let variables = entries
        .map(|(name, value)| (name.to_owned(), Some(value.to_owned())))
        .collect();
    EnvFile {
        variables,
        skipped: Vec::new(),
    }
}

fn parse(text: &str) -> Result<EnvFile> {
    let mut variables = Variables::new();
    let mut skipped = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((name, raw)) = assignment(trimmed) else {
            skipped.push(index + 1);
            continue;
        };
        let Some(quote) = raw.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            let value = strip_comment(raw);
            if holds_another_assignment(value) {
                skipped.push(index + 1);
            } else {
                variables.insert(name.to_owned(), Some(value.to_owned()));
            }
            continue;
        };
        let mut quoted = raw.strip_prefix(quote).unwrap_or(raw).to_owned();
        let (value, rest) = loop {
            if let Some(closed) = unquote(&quoted, quote) {
                break closed;
            }
            let Some((_, next)) = lines.next() else {
                bail!("the quote opened on line {} is never closed", index + 1);
            };
            quoted.push('\n');
            quoted.push_str(next);
        };
        if strip_comment(&rest).is_empty() {
            variables.insert(name.to_owned(), Some(value));
        } else {
            skipped.push(index + 1);
        }
    }
    Ok(EnvFile { variables, skipped })
}

fn assignment(line: &str) -> Option<(&str, &str)> {
    let line = match line.strip_prefix("export") {
        Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim_start(),
        _ => line,
    };
    let (name, value) = line.split_once('=')?;
    let name = name.trim_end();
    let valid = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    valid.then(|| (name, value.trim_start()))
}

/// `A=1 B=2` in a shell file would otherwise show B's value as part of A's.
fn holds_another_assignment(value: &str) -> bool {
    value.split_whitespace().skip(1).any(|word| assignment(word).is_some())
}

fn strip_comment(raw: &str) -> &str {
    if raw.trim_start().starts_with('#') {
        return "";
    }
    raw.split_once(" #").map_or(raw, |(value, _)| value).trim()
}

/// Splits text that follows an opening quote into the value and what follows the closing one.
fn unquote(text: &str, quote: char) -> Option<(String, String)> {
    let mut value = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == quote {
            return Some((value, chars.collect()));
        }
        if c != '\\' || quote == '\'' {
            value.push(c);
            continue;
        }
        match chars.next()? {
            'n' => value.push('\n'),
            escaped @ ('"' | '\\' | '$' | '`') => value.push(escaped),
            other => value.extend(['\\', other]),
        }
    }
    None
}
