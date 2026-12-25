/// Endings of files that are committed templates or encrypted.
const SAFE_ENDINGS: [&str; 9] = [
    ".example",
    ".sample",
    ".template",
    ".dist",
    ".defaults",
    ".age",
    ".gpg",
    ".enc",
    ".vault",
];

/// Expressions in source code, not files.
const NOT_FILES: [&str; 3] = ["process.env", "meta.env", "import.meta.env"];

/// Judges by the path text alone; globs such as `.env*` count as the files they match.
pub fn holds_secrets(path: &str) -> bool {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    if path.starts_with("/proc/") && path.ends_with("/environ") {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or_default();
    if name.starts_with('!') || NOT_FILES.contains(&name) || SAFE_ENDINGS.iter().any(|end| name.ends_with(end)) {
        return false;
    }
    if matches!(name, ".envrc" | ".secrets" | ".dev.vars") {
        return true;
    }
    if let Some(rest) = name.strip_prefix(".env") {
        return rest.is_empty() || (rest.starts_with(['.', '*']) && !rest.starts_with(".example"));
    }
    name.strip_suffix(".env")
        .or_else(|| name.strip_suffix(".env*"))
        .is_some_and(|stem| !matches!(stem, "example" | "sample" | "template"))
}
