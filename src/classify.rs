use std::sync::LazyLock;

use regex::Regex;

/// Names that match a secret pattern but are known to hold a path.
const NOT_SECRET: [&str; 3] = ["PWD", "OLDPWD", "SSH_AUTH_SOCK"];

static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix)
        token | secret | passw(or)?d | passphrase | credential | private | api_?key
        | (^|[_.-]) (key|keys|pass|pwd|auth|cookie|creds?|dsn|webhook|pat|jwt) ([_.-]|$)",
    )
    .expect("regex literal is valid")
});

static SECRET_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        [a-zA-Z][a-zA-Z0-9+.-]*://[^\s@/]*:[^\s]+@
        | -----BEGIN\ [A-Z\ ]*PRIVATE\ KEY
        | \b(gh[pousr]_|github_pat_|glpat-|xox[a-z]-|sk-|sk_live_|rk_live_|npm_|AKIA|ASIA|AIza)[A-Za-z0-9_-]{16,}
        | \beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.
        | (?i:hooks\.slack\.com/services/|discord(app)?\.com/api/webhooks/)
        | (?i:(password|passwd|pwd|token|secret|api_?key|sig|signature)=[^\s&;])",
    )
    .expect("regex literal is valid")
});

pub fn name_looks_secret(name: &str) -> bool {
    !NOT_SECRET.iter().any(|known| known.eq_ignore_ascii_case(name)) && SECRET_NAME.is_match(name)
}

pub fn value_looks_secret(value: &str) -> bool {
    SECRET_VALUE.is_match(value)
}
