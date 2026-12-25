use anyhow::{Context, Result};
use tree_sitter::{Node, Parser};

use super::programs::{base_name, is_reader, printed_file, repeats_input};
use super::{Known, Leak, MAX_NESTING, Scope, files};

/// Finds the first thing `command` would print that it should not.
pub fn judge(command: &str, known: &Known, depth: usize) -> Result<Option<Leak>> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_powershell::LANGUAGE.into())
        .context("the PowerShell grammar does not load")?;
    let tree = parser.parse(command, None).context("the command could not be parsed")?;
    Judge {
        text: command,
        known,
        depth,
    }
    .statement(tree.root_node())
}

/// Every method is called only for code whose output reaches the transcript.
struct Judge<'a> {
    text: &'a str,
    known: &'a Known,
    depth: usize,
}

impl<'a> Judge<'a> {
    fn statement(&self, node: Node) -> Result<Option<Leak>> {
        match node.kind() {
            "assignment_expression" => Ok(None),
            "pipeline_chain" => self.pipeline(node),
            _ => {
                let condition = node.child_by_field_name("condition");
                self.first(
                    children(node)
                        .into_iter()
                        .filter(|child| Some(*child) != condition)
                        .collect(),
                    Self::statement,
                )
            }
        }
    }

    fn first(&self, nodes: Vec<Node>, judge: fn(&Self, Node) -> Result<Option<Leak>>) -> Result<Option<Leak>> {
        for node in nodes {
            if let Some(leak) = judge(self, node)? {
                return Ok(Some(leak));
            }
        }
        Ok(None)
    }

    fn pipeline(&self, node: Node) -> Result<Option<Leak>> {
        for stage in children(node).into_iter().rev() {
            let leak = if stage.kind() == "command" {
                self.command(stage)?
            } else {
                self.expression(stage)?
            };
            if leak.is_some() {
                return Ok(leak);
            }
            if stage.kind() == "command" && !self.repeats_input(stage) {
                break;
            }
        }
        Ok(None)
    }

    fn repeats_input(&self, stage: Node) -> bool {
        let (program, args) = self.words(stage);
        let shows = [
            "select",
            "select-object",
            "select-string",
            "sls",
            "where",
            "where-object",
            "?",
            "sort",
            "sort-object",
            "foreach",
            "foreach-object",
            "%",
            "out-string",
            "out-host",
            "out-default",
            "write-output",
            "write-host",
            "tee-object",
            "convertto-json",
            "findstr",
        ];
        !self.writes_file(stage)
            && (shows.contains(&program.as_str())
                || program.starts_with("format-")
                || matches!(program.as_str(), "ft" | "fl")
                || repeats_input(&program, &strs(&args)))
    }

    fn writes_file(&self, command: Node) -> bool {
        let elements = command
            .child_by_field_name("command_elements")
            .map(children)
            .unwrap_or_default();
        elements
            .into_iter()
            .filter(|element| element.kind() == "redirection")
            .any(|redirection| {
                let text = self.of(redirection).trim();
                [">", "1>", "*>"].iter().any(|operator| text.starts_with(operator)) && !text.contains('&')
            })
    }

    fn command(&self, node: Node) -> Result<Option<Leak>> {
        if self.writes_file(node) {
            return Ok(None);
        }
        let (program, args) = self.words(node);
        let args = strs(&args);
        for arg in args.iter().filter(|_| {
            matches!(
                program.as_str(),
                "get-childitem" | "gci" | "ls" | "dir" | "get-item" | "gi" | "get-content" | "gc"
            )
        }) {
            let Some(name) = strip_env_drive(arg) else {
                continue;
            };
            if name.is_empty() || name.contains('*') {
                return Ok(Some(Leak::Everything));
            }
            if self.hides(name) {
                return Ok(Some(Leak::Variable(name.to_owned())));
            }
        }
        match program.as_str() {
            "env" | "printenv" if args.is_empty() => Ok(Some(Leak::Everything)),
            "printenv" => Ok(args
                .iter()
                .find(|name| self.hides(name))
                .map(|name| Leak::Variable((*name).to_owned()))),
            "cmd" => {
                let sets = args
                    .iter()
                    .skip_while(|arg| !arg.eq_ignore_ascii_case("/c"))
                    .skip(1)
                    .copied()
                    .collect::<Vec<_>>();
                Ok(sets
                    .join(" ")
                    .trim()
                    .eq_ignore_ascii_case("set")
                    .then_some(Leak::Everything))
            }
            "powershell" | "pwsh" if self.depth < MAX_NESTING => {
                let flag = args
                    .iter()
                    .position(|arg| arg.eq_ignore_ascii_case("-command") || arg.eq_ignore_ascii_case("-c"));
                let script = flag
                    .and_then(|flag| args.get(flag + 1..))
                    .map(|script| script.join(" "));
                script.map_or(Ok(None), |script| judge(&script, self.known, self.depth + 1))
            }
            "echo" | "write" | "write-output" | "write-host" => self.first(
                node.child_by_field_name("command_elements").into_iter().collect(),
                Self::reveal,
            ),
            "get-content" | "gc" | "type" => Ok(first_file(&args, 0)),
            "select-string" | "sls" | "findstr" => {
                let named = args.iter().any(|arg| arg.eq_ignore_ascii_case("-pattern"));
                Ok(first_file(&args, usize::from(!named)))
            }
            program if is_reader(program) => Ok(printed_file(program, &args).map(Leak::File)),
            _ => Ok(None),
        }
    }

    /// A bare `$env:X` or `"...$env:X"` prints itself; comparisons and member access do not.
    fn expression(&self, node: Node) -> Result<Option<Leak>> {
        let text = self.of(node).to_ascii_lowercase();
        if text.contains("::getenvironmentvariables(") {
            return Ok(Some(Leak::Everything));
        }
        let mut inner = node;
        while let [only] = children(inner).as_slice() {
            if matches!(inner.kind(), "variable" | "string_literal" | "parenthesized_expression") {
                break;
            }
            inner = *only;
        }
        match inner.kind() {
            "variable" | "string_literal" => self.reveal(inner),
            "parenthesized_expression" => self.statement(inner),
            _ => Ok(None),
        }
    }

    fn reveal(&self, node: Node) -> Result<Option<Leak>> {
        match node.kind() {
            "variable" => {
                let name = self.of(node).trim_start_matches(['$', '{']).trim_end_matches('}');
                let hidden = strip_env_drive(name).filter(|name| self.hides(name));
                Ok(hidden.map(|name| Leak::Variable(name.to_owned())))
            }
            "pipeline" | "statement_list" => self.statement(node),
            "member_access" | "comparison_operator" => Ok(None),
            _ => self.first(children(node), Self::reveal),
        }
    }

    fn words(&self, command: Node) -> (String, Vec<String>) {
        let program = command
            .child_by_field_name("command_name")
            .map_or("", |name| self.of(name));
        let elements = command
            .child_by_field_name("command_elements")
            .map(children)
            .unwrap_or_default();
        let args = elements
            .into_iter()
            .filter(|element| !matches!(element.kind(), "command_argument_sep" | "redirection"))
            .map(|element| self.of(element).trim().trim_matches(['"', '\'']).to_owned())
            .collect();
        (base_name(program), args)
    }

    fn of(&self, node: Node) -> &'a str {
        self.text.get(node.byte_range()).unwrap_or_default()
    }

    fn hides(&self, name: &str) -> bool {
        self.known.hides(
            name,
            &Scope {
                sources_file: true,
                ..Scope::default()
            },
            0,
        )
    }
}

fn strip_env_drive(text: &str) -> Option<&str> {
    let (drive, name) = text.split_once(':')?;
    drive
        .eq_ignore_ascii_case("env")
        .then(|| name.trim_start_matches(['\\', '/']))
}

fn first_file(args: &[&str], skipped: usize) -> Option<Leak> {
    let operands = args.iter().filter(|arg| !arg.starts_with('-'));
    operands
        .skip(skipped)
        .find(|arg| files::holds_secrets(arg))
        .map(|path| Leak::File((*path).to_owned()))
}

fn strs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

fn children(node: Node) -> Vec<Node> {
    node.named_children(&mut node.walk()).collect()
}
