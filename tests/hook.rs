use std::fs;
use std::path::Path;

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::{Value, json};
use tempfile::TempDir;

fn ask(config: &Path, stdin: &str) -> Value {
    let mut command = cargo_bin_cmd!("sv");
    command.env_clear().env("XDG_CONFIG_HOME", config);
    // Windows cannot start most processes without it.
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    command
        .env("MY_TOKEN", "hunter2")
        .env("NODE_ENV", "test")
        .env("DATABASE_URL", "postgres://app:hunter2@db/app");
    let output = command.arg("hook").write_stdin(stdin).output().expect("sv runs");
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).expect("the answer is JSON")
}

/// The denial reason, or `None` when the call is allowed.
fn denial(tool: &str, input: &Value) -> Option<String> {
    let config = TempDir::new().expect("a temporary directory");
    let answer = ask(
        config.path(),
        &json!({"tool_name": tool, "tool_input": input}).to_string(),
    );
    if answer == json!({}) {
        return None;
    }
    let output = &answer["hookSpecificOutput"];
    assert_eq!(output["hookEventName"], "PreToolUse");
    assert_eq!(output["permissionDecision"], "deny");
    Some(
        output["permissionDecisionReason"]
            .as_str()
            .expect("a reason")
            .to_owned(),
    )
}

fn check(tool: &str, denied: &[(&str, &str)], allowed: &[&str]) {
    let mut wrong = Vec::new();
    for (command, advice) in denied {
        match denial(tool, &json!({"command": command})) {
            Some(reason) if reason.contains(advice) => {}
            other => wrong.push(format!(
                "should be denied with {advice:?}: {command}\n    got {other:?}"
            )),
        }
    }
    for command in allowed {
        if let Some(reason) = denial(tool, &json!({"command": command})) {
            wrong.push(format!("should be allowed: {command}\n    got {reason}"));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn bash_commands_that_print_secrets_are_denied_and_uses_are_not() {
    let all = "`sv ls`";
    let token = "`sv get MY_TOKEN`";
    let file = "`sv ls -f .env`";
    check(
        "Bash",
        &[
            ("env", all),
            ("/usr/bin/env | sort", all),
            ("cd /x && env | grep -i cloud | head -5", all),
            ("env -u A B=1", all),
            ("printenv", all),
            ("env --null", all),
            ("printenv --null", all),
            ("export -p", all),
            ("export", all),
            ("declare -x", all),
            ("set | grep X", all),
            ("sudo -u me env", all),
            ("bash -lc 'env | sort'", all),
            ("eval \"env\"", all),
            ("(env)", all),
            ("if true; then env; fi", all),
            ("env 2>/dev/null", all),
            ("env >&2", all),
            ("env | tee /tmp/out", all),
            ("echo \"$(env)\"", all),
            ("cat <(env)", all),
            ("env | while read l; do echo $l; done", all),
            ("powershell -Command 'gci env:'", all),
            ("tr '\\0' '\\n' < /proc/$$/environ", "/environ"),
            ("printenv MY_TOKEN", token),
            ("echo $MY_TOKEN", token),
            ("MY_TOKEN=$MY_TOKEN; echo $MY_TOKEN", token),
            ("echo $MY_TOKEN; MY_TOKEN=", token),
            ("MY_TOKEN=x true; echo $MY_TOKEN", token),
            ("for MY_TOKEN in \"$MY_TOKEN\"; do echo $MY_TOKEN; done", token),
            ("MY_TOKEN=x; MY_TOKEN=$(cat t); echo $MY_TOKEN", token),
            ("API_KEY=$apiKey; echo $API_KEY", "`sv get API_KEY`"),
            ("echo \"token: ${MY_TOKEN:-unset}\"", token),
            ("echo \"${MY_TOKEN:0:4}...\"", token),
            ("printf '%s' \"$MY_TOKEN\" | head -c 4", token),
            ("cat <<< \"$MY_TOKEN\"", token),
            ("cat <<EOF\n$MY_TOKEN\nEOF", token),
            ("declare -p MY_TOKEN", token),
            ("echo $(printf %s $MY_TOKEN | base64)", token),
            ("echo $DATABASE_URL", "`sv get DATABASE_URL`"),
            ("source .env && echo $apiToken", "`sv get apiToken`"),
            ("API_KEY=$(jq -r .key x.json); echo $API_KEY", "`sv get API_KEY`"),
            ("cat .env", file),
            ("head -n 5 .env", file),
            ("cat .env | sed 's/=.*foo/bar/'", file),
            ("sed 's/=.*/&/' .env", file),
            ("cat < .env", file),
            ("grep -v '^#' .env", file),
            ("grep -e FOO .env", file),
            ("sed -n 1,5p .env", file),
            ("cat app/.env.local", "`sv ls -f app/.env.local`"),
            ("cat .env*", "`sv ls -f .env*`"),
            ("cat .env | python3 -c 'import sys; print(sys.stdin.read())'", file),
            ("cat ~/.secrets", "`sv ls -f ~/.secrets`"),
        ],
        &[
            "env FOO=1 cargo test",
            "env -i PATH=/bin sh script.sh",
            "env > /tmp/out",
            "env | wc -l",
            "env | grep -q '^MY_TOKEN='",
            "env | cut -d= -f1",
            "env | sed 's/=.*//'",
            "cat .env | sed 's/=.*/=<redacted>/'",
            "awk -F= '{print $1}' .env",
            "command -v env",
            "env --help",
            "X=$(env)",
            "set -euo pipefail",
            "export FOO=1",
            "declare -f name",
            "printenv NODE_ENV",
            "echo $NODE_ENV",
            "echo ${MY_TOKEN:+set} ${#MY_TOKEN}",
            "[ -n \"$MY_TOKEN\" ] && echo set",
            "echo '$MY_TOKEN'",
            "curl -H \"Authorization: Bearer $MY_TOKEN\" https://example.com",
            "echo \"$(curl -H \"Authorization: $MY_TOKEN\" https://example.com)\"",
            "echo \"$MY_TOKEN\" | docker login --password-stdin",
            "echo \"MY_TOKEN=$MY_TOKEN\" > .env",
            "cat > .env <<EOF\nT=$MY_TOKEN\nEOF",
            "cat <<EOF > .env\nT=$MY_TOKEN\nEOF",
            "cat <<EOF | kubectl apply -f -\nT=$MY_TOKEN\nEOF",
            "for key in a b; do echo $key; done",
            "for KEY in a b; do echo $KEY; done",
            "while read -r KEY; do echo $KEY; done < names.txt",
            "KEY=abc; echo $KEY",
            "MY_TOKEN=abc; echo $MY_TOKEN",
            "for MY_TOKEN in one two; do echo $MY_TOKEN; done",
            "set -a; source .env; set +a; cargo run",
            "export $(grep -v '^#' .env | xargs)",
            "cp .env .env.bak",
            "cat .env | python3 upload.py",
            "cat .env | ssh host 'cat > .env'",
            "cat .env.example",
            "grep .env .gitignore",
            "rg process.env src",
            "grep -c . .env",
            "sed -i 's/A/B/' .env",
            "ls -la .env",
            "sv ls -f .env",
            "npm run env",
            "",
        ],
    );
}

#[test]
fn powershell_commands_that_print_secrets_are_denied_and_uses_are_not() {
    let all = "`sv ls`";
    let token = "`sv get MY_TOKEN`";
    let file = "`sv ls -f .env`";
    check(
        "PowerShell",
        &[
            ("Get-ChildItem Env:", all),
            ("gci env:* | Sort-Object Name", all),
            ("dir env:\\ | Format-Table", all),
            ("[Environment]::GetEnvironmentVariables()", all),
            ("cmd /c set", all),
            ("pwsh -Command \"gci env:\"", all),
            ("if ($true) { gci env: }", all),
            ("$env:MY_TOKEN", token),
            ("\"token: $env:MY_TOKEN\"", token),
            ("Write-Host $env:MY_TOKEN", token),
            ("echo \"a ${env:MY_TOKEN}\"", token),
            ("(Get-Item env:MY_TOKEN).Value; Get-Item env:MY_TOKEN", token),
            ("Get-Content .env", file),
            ("gc .env | Select-String KEY", file),
            ("type .env", file),
            ("Select-String -Pattern KEY -Path .env", file),
        ],
        &[
            "$env:NODE_ENV",
            "$env:MY_TOKEN = 'x'",
            "$x = Get-Content .env",
            "if ($env:MY_TOKEN) { 'set' }",
            "$env:MY_TOKEN.Length",
            "$env:MY_TOKEN -ne $null",
            "$env:MY_TOKEN | docker login --password-stdin",
            "curl.exe -H \"Authorization: $env:MY_TOKEN\" https://example.com",
            "Get-Content .env > copy.txt",
            "Get-Content .env.example",
            "Get-ChildItem src",
            "Select-String .env README.md",
        ],
    );
}

#[test]
fn file_tools_are_denied_only_when_they_show_an_env_file() {
    let cases = [
        ("Read", json!({"file_path": "/app/.env"}), true),
        ("Read", json!({"file_path": "C:\\app\\.env.production"}), true),
        ("Read", json!({"file_path": "/app/prod.env"}), true),
        ("Read", json!({"file_path": "/app/.env.example"}), false),
        ("Read", json!({"file_path": "/app/src/env.rs"}), false),
        (
            "Grep",
            json!({"pattern": "KEY", "path": "/app/.env", "output_mode": "content"}),
            true,
        ),
        (
            "Grep",
            json!({"pattern": "KEY", "glob": ".env*", "output_mode": "content"}),
            true,
        ),
        (
            "Grep",
            json!({"pattern": "KEY", "glob": "!.env", "output_mode": "content"}),
            false,
        ),
        ("Grep", json!({"pattern": "KEY", "path": "/app/.env"}), false),
        ("Write", json!({"file_path": "/app/.env"}), false),
    ];
    for (tool, input, denied) in cases {
        assert_eq!(denial(tool, &input).is_some(), denied, "{tool} {input}");
    }
}

#[test]
fn a_call_that_cannot_be_judged_is_denied_without_quoting_it() {
    let config = TempDir::new().unwrap();
    for payload in [
        "",
        "not json hunter2",
        r#"{"tool_name": "Bash", "tool_input": {"command": ["hunter2"]}}"#,
        r#"{"tool_name": "Bash"}"#,
        r#"{"tool_name": "Read", "tool_input": {}}"#,
    ] {
        let answer = ask(config.path(), payload);
        assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "deny", "{payload}");
        assert!(!answer.to_string().contains("hunter2"));
    }
    fs::create_dir(config.path().join("sv")).unwrap();
    fs::write(config.path().join("sv/policy.toml"), "hide = [").unwrap();
    for payload in [
        r#"{"tool_name": "Bash", "tool_input": {"command": "ls"}}"#,
        r#"{"tool_name": "Read", "tool_input": {"file_path": "/a"}}"#,
    ] {
        let answer = ask(config.path(), payload);
        assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "deny", "{payload}");
    }
}
