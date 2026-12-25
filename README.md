# sv

Look at environment variables without dumping secrets into a coding agent's transcript.
Runs on Linux, macOS and Windows.

```
sv ls [-f .env]        # names only; hidden ones are marked
sv get NAME [-f .env]  # one value, unless it is hidden
sv hide NAME...        # never print these
sv allow NAME...       # print these; only a person in a terminal can run it
```

`sv get` exits 0 with the value, 1 when the name is not set, 3 when it is hidden (nothing on stdout,
the length on stderr) and 2 on any other error.

## What is hidden

1. Names you passed to `sv hide`.
2. Otherwise, names you passed to `sv allow` are shown.
3. Otherwise, names that look secret (`TOKEN`, `SECRET`, `PASSWORD`, `KEY`, ...) and values that do
   (`scheme://user:pass@host`, `ghp_...`, private keys, JWTs).

The list holds names, never values, in `sv/policy.toml` under `$XDG_CONFIG_HOME`, `%APPDATA%` on
Windows, or `~/.config`. Names match case-insensitively. Run `sv ls` now and then and hide what the
rules missed.

`-f` reads `[export] NAME=value` lines. It never runs or expands anything, and reports skipped lines
by number only.

## Claude Code hook

`sv hook` is a `PreToolUse` hook. It denies tool calls that would print secrets and names the `sv`
command to run instead. In `~/.claude/settings.json`:

```json
{
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "Bash|PowerShell|Read|Grep",
                "hooks": [{ "type": "command", "command": "sv hook" }]
            }
        ]
    }
}
```

| Denied | Allowed |
|---|---|
| `env`, `printenv`, `export -p`, `env \| grep X` | `env A=1 cmd`, `env \| cut -d= -f1`, `env > file` |
| `echo $MY_TOKEN`, `echo ${MY_TOKEN:0:4}` | `echo ${MY_TOKEN:+set}`, `curl -H "Bearer $MY_TOKEN"` |
| `cat .env`, `grep KEY .env`, `Get-Content .env` | `source .env`, `export $(cat .env \| xargs)`, `cp .env x` |
| `gci env:`, `$env:MY_TOKEN` | `if ($env:MY_TOKEN) { ... }` |

A call it cannot read, or a broken policy file, is denied.

## Scope

This prevents accidents. It is not a security boundary: a process running as you can read whatever
you can. The hook judges command text, so it does not see what programs and scripts print
(`python -c "print(os.environ)"`, `set -x`), a recursive `grep -r` that reaches a `.env`, or
environments elsewhere (`docker exec app env`, `ssh host env`).

## Install

```
cargo install --path .
```
