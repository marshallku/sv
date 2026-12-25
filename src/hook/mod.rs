mod bash;
mod files;
mod powershell;
mod programs;

use std::io::{self, Read};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::policy::Policy;
use crate::source::{self, Variables};

const MAX_PAYLOAD_BYTES: u64 = 16 * 1024 * 1024;
/// `bash -c "bash -c ..."` is followed this deep.
const MAX_NESTING: usize = 8;

#[derive(Deserialize)]
struct Payload {
    tool_name: String,
    #[serde(default)]
    tool_input: ToolInput,
}

#[derive(Default, Deserialize)]
struct ToolInput {
    command: Option<String>,
    file_path: Option<String>,
    path: Option<String>,
    glob: Option<String>,
    output_mode: Option<String>,
}

/// What a tool call would print.
#[derive(Debug, PartialEq)]
enum Leak {
    Everything,
    Variable(String),
    File(String),
}

impl Leak {
    fn reason(&self) -> String {
        match self {
            Self::Everything => "[sv] Blocked: this prints every environment variable, secrets included. \
                Run `sv ls` for the names, then `sv get NAME` for one value."
                .to_owned(),
            Self::Variable(name) => format!(
                "[sv] Blocked: this prints {name}, which is hidden. `sv get {name}` tells whether it is set and how \
                long it is. Passing the variable to a command that uses it is fine."
            ),
            Self::File(path) => format!(
                "[sv] Blocked: this prints {path}, which may hold secrets. Run `sv ls -f {path}` for the names, then \
                `sv get NAME -f {path}` for one value. Loading the file without printing it is fine."
            ),
        }
    }
}

/// Reads a `PreToolUse` payload from stdin and returns the hook's answer.
/// A payload that cannot be judged is denied.
pub fn answer() -> Value {
    match judge_stdin() {
        Ok(None) => json!({}),
        Ok(Some(leak)) => deny(&leak.reason()),
        Err(error) => deny(&format!("[sv] Blocked: the hook could not judge this call: {error:#}")),
    }
}

fn deny(reason: &str) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    })
}

fn judge_stdin() -> Result<Option<Leak>> {
    let mut bytes = Vec::new();
    io::stdin()
        .take(MAX_PAYLOAD_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("failed to read the payload")?;
    if u64::try_from(bytes.len())? > MAX_PAYLOAD_BYTES {
        bail!("the payload is larger than {MAX_PAYLOAD_BYTES} bytes");
    }
    // The serde error can quote the payload, which may hold a secret.
    let Ok(payload) = serde_json::from_slice::<Payload>(&bytes) else {
        bail!("the payload is not a PreToolUse call");
    };
    let input = payload.tool_input;
    let tool = payload.tool_name.as_str();
    if !matches!(tool, "Bash" | "PowerShell" | "Read" | "Grep") {
        return Ok(None);
    }
    let known = Known::load()?;
    match tool {
        "Bash" => bash::judge(&input.command.context("the call has no command")?, &known, 0),
        "PowerShell" => powershell::judge(&input.command.context("the call has no command")?, &known, 0),
        "Read" => {
            let path = input.file_path.context("the call has no file_path")?;
            Ok(files::holds_secrets(&path).then_some(Leak::File(path)))
        }
        _ if input.output_mode.as_deref() == Some("content") => Ok([input.path, input.glob]
            .into_iter()
            .flatten()
            .find(|path| files::holds_secrets(path))
            .map(Leak::File)),
        _ => Ok(None),
    }
}

struct Known {
    policy: Policy,
    environment: Variables,
}

impl Known {
    fn load() -> Result<Self> {
        Ok(Self {
            policy: Policy::load()?,
            environment: source::from_process(),
        })
    }

    /// Whether printing `name` at byte `at` of the command would show a hidden value.
    fn hides(&self, name: &str, scope: &Scope, at: usize) -> bool {
        if scope.holds_literal(name, at) {
            return false;
        }
        if let Some((name, value)) = source::find(&self.environment, name) {
            return self.policy.hides(name, value.as_deref());
        }
        // Lowercase names outside the environment are script locals such as `$key`, unless a
        // sourced file may have set them.
        let may_be_exported = scope.sources_file || !name.contains(|c: char| c.is_ascii_lowercase());
        may_be_exported && self.policy.hides(name, None)
    }
}

/// What one command text says about its own variables.
#[derive(Default)]
struct Scope {
    /// In source order.
    bindings: Vec<Binding>,
    sources_file: bool,
}

struct Binding {
    name: String,
    at: usize,
    /// The value is text visible in the command, or a line that was read.
    literal: bool,
}

impl Scope {
    fn holds_literal(&self, name: &str, at: usize) -> bool {
        let last = self
            .bindings
            .iter()
            .rfind(|binding| binding.name == name && binding.at < at);
        last.is_some_and(|binding| binding.literal)
    }
}
