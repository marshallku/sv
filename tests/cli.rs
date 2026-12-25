use std::fs;
use std::path::Path;
use std::thread;

use assert_cmd::{Command, cargo::cargo_bin_cmd};
use predicates::prelude::*;
use tempfile::TempDir;

const SECRET: &str = "hunter2-value";

fn sv(config: &Path) -> Command {
    let mut command = cargo_bin_cmd!("sv");
    command.env_clear().env("XDG_CONFIG_HOME", config);
    // Windows cannot start most processes without it.
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    command
}

#[test]
fn ls_marks_hidden_names_and_prints_no_value() {
    let config = TempDir::new().unwrap();
    sv(config.path())
        .args(["ls"])
        .env("NODE_ENV", "development")
        .env("MY_TOKEN", SECRET)
        .assert()
        .success()
        .stdout(predicate::str::is_match(r"(?m)^NODE_ENV$").unwrap())
        .stdout(predicate::str::contains("MY_TOKEN\thidden\n"))
        .stdout(predicate::str::contains(SECRET).not())
        .stdout(predicate::str::contains("development").not());
}

#[test]
fn get_prints_ordinary_values_and_withholds_secret_ones() {
    let config = TempDir::new().unwrap();
    let visible = [
        ("NODE_ENV", "development"),
        ("PWD", "/work"),
        ("SSH_AUTH_SOCK", "/run/ssh"),
        ("API_URL", "https://example.com:8080/v1"),
        ("KEYBOARD", "us"),
        ("EMPTY", ""),
    ];
    for (name, value) in visible {
        sv(config.path())
            .args(["get", name])
            .env(name, value)
            .assert()
            .success()
            .stdout(format!("{value}\n"));
    }
    let hidden = [
        ("GITHUB_TOKEN", SECRET),
        ("apiKey", SECRET),
        ("DB_PASS", SECRET),
        ("AWS_ACCESS_KEY_ID", SECRET),
        ("DATABASE_URL", "postgres://app:hunter2@db/app"),
        ("REDIS", "redis://:hunter2@cache:6379"),
        ("GH", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
        ("CONN", "Server=db;Password=hunter2"),
        ("CERT", "-----BEGIN RSA PRIVATE KEY-----\nhunter2"),
    ];
    for (name, value) in hidden {
        sv(config.path())
            .args(["get", name])
            .env(name, value)
            .assert()
            .code(3)
            .stdout("")
            .stderr(predicate::str::contains(format!("({} chars)", value.chars().count())))
            .stderr(predicate::str::contains("hunter2").not());
    }
}

#[test]
fn get_reports_a_name_that_is_not_set() {
    let config = TempDir::new().unwrap();
    sv(config.path()).args(["get", "NOPE"]).assert().code(1).stdout("");
}

#[test]
fn owner_lists_override_the_heuristics() {
    let config = TempDir::new().unwrap();
    fs::create_dir(config.path().join("sv")).unwrap();
    fs::write(
        config.path().join("sv/policy.toml"),
        "allow = [\"PUBLIC_KEY\", \"INTERNAL_HOST\"]\n",
    )
    .unwrap();
    sv(config.path())
        .args(["get", "PUBLIC_KEY"])
        .env("PUBLIC_KEY", "abc")
        .assert()
        .success()
        .stdout("abc\n");

    sv(config.path()).args(["hide", "internal_host"]).assert().success();
    sv(config.path())
        .args(["get", "INTERNAL_HOST"])
        .env("INTERNAL_HOST", SECRET)
        .assert()
        .code(3)
        .stdout("");
    sv(config.path())
        .args(["get", "PUBLIC_KEY"])
        .env("PUBLIC_KEY", "abc")
        .assert()
        .success();
}

#[test]
fn a_broken_policy_file_is_an_error_that_shows_nothing() {
    let config = TempDir::new().unwrap();
    fs::create_dir(config.path().join("sv")).unwrap();
    fs::write(config.path().join("sv/policy.toml"), format!("hide = [\"{SECRET}\"")).unwrap();
    for name in ["INTERNAL_HOST", "NOT_SET"] {
        sv(config.path())
            .args(["get", name])
            .env("INTERNAL_HOST", SECRET)
            .assert()
            .code(2)
            .stdout("")
            .stderr(predicate::str::contains(SECRET).not());
    }
}

#[test]
fn allow_is_refused_without_a_terminal() {
    let config = TempDir::new().unwrap();
    sv(config.path()).args(["allow", "MY_TOKEN"]).assert().code(2);
    sv(config.path())
        .args(["get", "MY_TOKEN"])
        .env("MY_TOKEN", SECRET)
        .assert()
        .code(3);
}

#[test]
fn hide_rejects_an_assignment_without_echoing_it() {
    let config = TempDir::new().unwrap();
    let argument = format!("MY_TOKEN={SECRET}");
    sv(config.path())
        .args(["hide", &argument])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(SECRET).not());
}

#[test]
fn concurrent_hides_are_all_kept() {
    let config = TempDir::new().unwrap();
    let names: Vec<String> = (0..16).map(|n| format!("HOST_{n}")).collect();
    thread::scope(|scope| {
        for name in &names {
            scope.spawn(|| sv(config.path()).args(["hide", name]).assert().success());
        }
    });
    for name in &names {
        sv(config.path()).args(["get", name]).env(name, "x").assert().code(3);
    }
}

#[test]
fn reads_env_files_without_expanding_or_leaking() {
    let config = TempDir::new().unwrap();
    let file = config.path().join("sample.env");
    fs::write(
        &file,
        concat!(
            "\u{feff}# comment\r\n",
            "PLAIN=one two # note\r\n",
            "export HOST='a # b'\r\n",
            "ESCAPED=\"say \\\"hi\\\"\"\n",
            "MULTI=\"first\nsecond\"\n",
            "RAW=$(whoami)\n",
            "DUP=old\nDUP=new\n",
            "QUERY=https://example.com/?page=1&limit=20\n",
            "A=\"x\" B_TOKEN=\"hunter2-value\"\n",
            "echo hunter2-value\n",
            "B=x DB_PASS=hunter2-value\n",
            "C=x;export DB_PASS=hunter2-value\n",
        ),
    )
    .unwrap();
    let expected = [
        ("PLAIN", "one two"),
        ("HOST", "a # b"),
        ("ESCAPED", "say \"hi\""),
        ("MULTI", "first\nsecond"),
        ("RAW", "$(whoami)"),
        ("DUP", "new"),
        ("QUERY", "https://example.com/?page=1&limit=20"),
    ];
    for (name, value) in expected {
        sv(config.path())
            .args(["get", name, "-f"])
            .arg(&file)
            .assert()
            .success()
            .stdout(format!("{value}\n"));
    }
    sv(config.path())
        .args(["ls", "-f"])
        .arg(&file)
        .assert()
        .success()
        .stdout("DUP\nESCAPED\nHOST\nMULTI\nPLAIN\nQUERY\nRAW\n")
        .stderr(predicate::str::contains("line 11"))
        .stderr(predicate::str::contains("line 12"))
        .stderr(predicate::str::contains("line 13"))
        .stderr(predicate::str::contains("line 14"))
        .stderr(predicate::str::contains(SECRET).not());
}

#[test]
fn reads_a_process_environment_file() {
    let config = TempDir::new().unwrap();
    let file = config.path().join("environ");
    fs::write(&file, format!("HOST=a \"b\nc\0MY_TOKEN={SECRET}\0")).unwrap();
    sv(config.path())
        .args(["ls", "-f"])
        .arg(&file)
        .assert()
        .success()
        .stdout("HOST\nMY_TOKEN\thidden\n");
    sv(config.path())
        .args(["get", "HOST", "-f"])
        .arg(&file)
        .assert()
        .success()
        .stdout("a \"b\nc\n");
}

#[test]
fn an_unclosed_quote_is_an_error_that_does_not_quote_the_file() {
    let config = TempDir::new().unwrap();
    let file = config.path().join("broken.env");
    fs::write(&file, format!("OK=1\nMY_TOKEN=\"{SECRET}\n")).unwrap();
    sv(config.path())
        .args(["ls", "-f"])
        .arg(&file)
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::contains("line 2"))
        .stderr(predicate::str::contains(SECRET).not());
}
