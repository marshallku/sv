use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::classify::{name_looks_secret, value_looks_secret};

const POLICY_FILE: &str = "policy.toml";
const LOCK_FILE: &str = "policy.lock";

/// The owner's decisions about names. Names are stored uppercase because Windows treats
/// environment variable names case-insensitively.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    hide: BTreeSet<String>,
    #[serde(default)]
    allow: BTreeSet<String>,
}

impl Policy {
    /// Reads the saved policy; a missing file is an empty policy, an unreadable one is an error.
    pub fn load() -> Result<Self> {
        Self::read(&config_dir()?.join(POLICY_FILE))
    }

    /// `value` is `None` when only the name is known.
    pub fn hides(&self, name: &str, value: Option<&str>) -> bool {
        let key = name.to_ascii_uppercase();
        if self.hide.contains(&key) {
            return true;
        }
        if self.allow.contains(&key) {
            return false;
        }
        name_looks_secret(name) || value.is_some_and(value_looks_secret)
    }

    pub fn hide(names: &[String]) -> Result<()> {
        Self::update(|policy| {
            for name in names {
                let key = name.to_ascii_uppercase();
                policy.allow.remove(&key);
                policy.hide.insert(key);
            }
        })
    }

    pub fn allow(names: &[String]) -> Result<()> {
        Self::update(|policy| {
            for name in names {
                let key = name.to_ascii_uppercase();
                policy.hide.remove(&key);
                policy.allow.insert(key);
            }
        })
    }

    fn read(path: &Path) -> Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error).with_context(|| format!("failed to read {}", path.display())),
        };
        // The TOML error quotes the offending line, which must not reach a transcript.
        toml::from_str(&text).map_err(|_| anyhow!("{} is not a valid policy file", path.display()))
    }

    fn update(change: impl FnOnce(&mut Self)) -> Result<()> {
        let dir = config_dir()?;
        fs::create_dir_all(&dir).with_context(|| format!("failed to create {}", dir.display()))?;
        let lock_path = dir.join(LOCK_FILE);
        let lock = File::create(&lock_path).with_context(|| format!("failed to open {}", lock_path.display()))?;
        lock.lock()
            .with_context(|| format!("failed to lock {}", lock_path.display()))?;

        let path = dir.join(POLICY_FILE);
        let mut policy = Self::read(&path)?;
        change(&mut policy);
        // A dotfiles manager may have made the file a symlink; replace its target, not the link.
        let target = fs::canonicalize(&path).unwrap_or(path);
        let text = toml::to_string(&policy).context("failed to serialize the policy")?;
        let parent = target.parent().unwrap_or(&dir);
        let mut temp = tempfile::NamedTempFile::new_in(parent)
            .with_context(|| format!("failed to create a file in {}", parent.display()))?;
        temp.write_all(text.as_bytes()).context("failed to write the policy")?;
        temp.as_file().sync_all().context("failed to write the policy")?;
        temp.persist(&target)
            .with_context(|| format!("failed to replace {}", target.display()))?;
        Ok(())
    }
}

fn config_dir() -> Result<PathBuf> {
    let set = |name: &str| env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    let base = set("XDG_CONFIG_HOME")
        .or_else(|| if cfg!(windows) { set("APPDATA") } else { None })
        .or_else(|| env::home_dir().map(|home| home.join(".config")))
        .context("no home directory: set HOME or XDG_CONFIG_HOME")?;
    Ok(base.join("sv"))
}
