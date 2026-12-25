use super::files;

/// Programs that print the files they are given, or their input.
const READERS: [&str; 34] = [
    "awk", "base64", "bat", "cat", "column", "comm", "cut", "diff", "egrep", "fgrep", "fold", "gawk", "grep", "head",
    "hexdump", "jq", "less", "more", "nl", "od", "paste", "rev", "rg", "sed", "sort", "strings", "tac", "tail", "tee",
    "tr", "uniq", "xxd", "yq", "zcat",
];

/// Their first operand is a pattern or a program, not a file.
const PATTERN_FIRST: [&str; 9] = ["awk", "egrep", "fgrep", "gawk", "grep", "jq", "rg", "sed", "yq"];

const INTERPRETERS: [&str; 5] = ["node", "perl", "python", "python3", "ruby"];

/// `/usr/bin/Env.EXE` -> `env`
pub fn base_name(program: &str) -> String {
    let name = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    name.strip_suffix(".exe").map(str::to_owned).unwrap_or(name)
}

pub fn is_reader(program: &str) -> bool {
    READERS.contains(&program)
}

/// Whether the program repeats text from its input or files on stdout.
pub fn repeats_input(program: &str, args: &[&str]) -> bool {
    if INTERPRETERS.contains(&program) {
        return args.iter().any(|arg| short_flag(arg, 'c') || short_flag(arg, 'e'));
    }
    is_reader(program) && !prints_no_values(program, args)
}

/// The first secret file whose content the program would print.
pub fn printed_file(program: &str, args: &[&str]) -> Option<String> {
    if !is_reader(program) || prints_no_values(program, args) {
        return None;
    }
    let pattern_in_option = args.iter().any(|arg| {
        short_flag(arg, 'e') || short_flag(arg, 'f') || arg.starts_with("--regexp") || arg.starts_with("--file")
    });
    let skipped = usize::from(PATTERN_FIRST.contains(&program) && !pattern_in_option);
    args.iter()
        .filter(|arg| !arg.starts_with('-'))
        .skip(skipped)
        .find(|arg| files::holds_secrets(arg))
        .map(|arg| (*arg).to_owned())
}

fn prints_no_values(program: &str, args: &[&str]) -> bool {
    let long = |names: &[&str]| args.iter().any(|arg| names.contains(arg));
    let short = |flags: &[char]| args.iter().any(|arg| flags.iter().any(|flag| short_flag(arg, *flag)));
    match program {
        "grep" | "egrep" | "fgrep" | "rg" => {
            short(&['q', 'c', 'l', 'L']) || long(&["--quiet", "--silent", "--count", "--files-with-matches"])
        }
        "sed" => args
            .iter()
            .any(|arg| arg.starts_with("-i") || arg.starts_with("--in-place") || removes_values(arg)),
        "cut" => {
            short(&['d']) && args.iter().any(|arg| arg.ends_with('=')) && args.iter().any(|arg| arg.ends_with("f1"))
        }
        "awk" | "gawk" => {
            args.iter().any(|arg| arg.trim_start_matches("-F") == "=")
                && args.iter().any(|arg| arg.contains("$1"))
                && !args
                    .iter()
                    .any(|arg| arg.contains("$0") || arg.contains("$2") || arg.contains("$NF"))
        }
        "diff" => short(&['q']) || long(&["--brief"]),
        _ => false,
    }
}

/// `s/=.*//` and `s/=.*/=<redacted>/`, which match every value whole.
fn removes_values(script: &str) -> bool {
    let replacement = script.strip_prefix("s/=.*/").and_then(|rest| rest.strip_suffix('/'));
    replacement.is_some_and(|text| !text.contains(['&', '/', '\\']))
}

fn short_flag(arg: &str, flag: char) -> bool {
    arg.strip_prefix('-').is_some_and(|flags| {
        flags.chars().take_while(char::is_ascii_alphabetic).any(|c| c == flag) && !flags.starts_with('-')
    })
}
