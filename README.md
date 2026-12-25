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

## Scope

This prevents accidents. It is not a security boundary: a process running as you can read whatever
you can.

## Install

```
cargo install --path .
```
