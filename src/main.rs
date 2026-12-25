mod classify;
mod hook;
mod policy;
mod source;

use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};

use crate::policy::Policy;
use crate::source::Variables;

const EXIT_NOT_SET: u8 = 1;
const EXIT_ERROR: u8 = 2;
const EXIT_HIDDEN: u8 = 3;

/// Set by coding agents in the shells they start.
const AGENT_MARKERS: [&str; 3] = ["CLAUDECODE", "CODEX_THREAD_ID", "CODEX_SANDBOX"];

/// Look at environment variables without dumping secrets.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List names only; hidden ones are marked
    Ls {
        #[command(flatten)]
        source: Source,
    },
    /// Print one value. Exits 1 when it is not set and 3 when it is hidden
    Get {
        name: String,
        #[command(flatten)]
        source: Source,
    },
    /// Never print the values of these names
    Hide {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Let these values be printed; works only when a person runs it in a terminal
    Allow {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Claude Code PreToolUse hook: deny tool calls that would print secrets
    Hook,
}

#[derive(Args)]
struct Source {
    /// Read a .env-style file instead of the current environment
    #[arg(short, long, value_name = "FILE")]
    file: Option<PathBuf>,
}

impl Source {
    fn read(&self) -> Result<Variables> {
        let Some(path) = &self.file else {
            return Ok(source::from_process());
        };
        let file = source::from_file(path)?;
        for line in &file.skipped {
            eprintln!("sv: skipped line {line}: not a single NAME=value");
        }
        Ok(file.variables)
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("sv: {error:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run(command: Command) -> Result<ExitCode> {
    match command {
        Command::Ls { source } => list(&source.read()?),
        Command::Get { name, source } => get(&name, &source.read()?),
        Command::Hide { names } => {
            validate(&names)?;
            Policy::hide(&names)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Allow { names } => {
            validate(&names)?;
            require_person()?;
            Policy::allow(&names)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Hook => print(&format!("{}\n", hook::answer())),
    }
}

fn list(variables: &Variables) -> Result<ExitCode> {
    let policy = Policy::load()?;
    let mut text = String::new();
    for (name, value) in variables {
        text.push_str(name);
        if policy.hides(name, value.as_deref()) {
            text.push_str("\thidden");
        }
        text.push('\n');
    }
    print(&text)
}

fn get(name: &str, variables: &Variables) -> Result<ExitCode> {
    let policy = Policy::load()?;
    let Some((name, value)) = source::find(variables, name) else {
        eprintln!("sv: {name} is not set");
        return Ok(ExitCode::from(EXIT_NOT_SET));
    };
    if policy.hides(name, value.as_deref()) {
        let length = value.as_ref().map_or(0, |value| value.chars().count());
        eprintln!("sv: {name} is set but hidden ({length} chars). Use it as ${name} without printing it.");
        eprintln!("sv: if it is not a secret, a person can run `sv allow {name}` in a terminal.");
        return Ok(ExitCode::from(EXIT_HIDDEN));
    }
    let Some(value) = value else {
        bail!("{name} is not valid UTF-8");
    };
    print(&format!("{value}\n"))
}

fn print(text: &str) -> Result<ExitCode> {
    match io::stdout().write_all(text.as_bytes()) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error).context("failed to write the output"),
        _ => Ok(ExitCode::SUCCESS),
    }
}

/// A `NAME=value` argument would store the value in the policy file.
fn validate(names: &[String]) -> Result<()> {
    if names.iter().any(|name| name.is_empty() || name.contains(['=', '\n'])) {
        bail!("pass names only, without values");
    }
    Ok(())
}

fn require_person() -> Result<()> {
    let agent = AGENT_MARKERS.iter().any(|marker| env::var_os(marker).is_some());
    if agent || !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        bail!("`sv allow` must be run by a person in their own terminal; ask the user to run it");
    }
    Ok(())
}
