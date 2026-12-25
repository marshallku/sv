use anyhow::{Context, Result};
use tree_sitter::{Node, Parser};

use super::programs::{base_name, printed_file, repeats_input};
use super::{Binding, Known, Leak, MAX_NESTING, Scope, files, powershell};

/// Finds the first thing `command` would print that it should not. Shell that does not parse
/// is judged by the parts that do.
pub fn judge(command: &str, known: &Known, depth: usize) -> Result<Option<Leak>> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .context("the bash grammar does not load")?;
    let tree = parser.parse(command, None).context("the command could not be parsed")?;
    let mut scope = Scope::default();
    let source = Source { text: command };
    source.collect_scope(tree.root_node(), &mut scope);
    Judge {
        source,
        known,
        scope,
        depth,
    }
    .statement(tree.root_node())
}

struct Source<'a> {
    text: &'a str,
}

impl<'a> Source<'a> {
    fn of(&self, node: Node) -> &'a str {
        self.text.get(node.byte_range()).unwrap_or_default()
    }

    fn collect_scope(&self, node: Node, scope: &mut Scope) {
        let mut bind = |name: &str, literal| {
            scope.bindings.push(Binding {
                name: name.to_owned(),
                at: node.start_byte(),
                literal,
            });
        };
        match node.kind() {
            "for_statement" => {
                if let Some(variable) = node.child_by_field_name("variable") {
                    let mut items = children(node).into_iter().filter(|part| part.kind() != "do_group");
                    bind(self.of(variable), !items.any(expands));
                }
            }
            // `A=1 command` sets A for that command only.
            "variable_assignment" if node.parent().is_none_or(|parent| parent.kind() != "command") => {
                if let Some(name) = node.child_by_field_name("name") {
                    bind(self.of(name), !node.child_by_field_name("value").is_some_and(expands));
                }
            }
            "command" => {
                let words = self.words(node);
                match words.first().map(|word| word.text.as_str()) {
                    Some("read") => words.iter().skip(1).for_each(|word| bind(&word.text, true)),
                    Some("source" | ".") => scope.sources_file = true,
                    _ => {}
                }
            }
            _ => {}
        }
        for child in children(node) {
            self.collect_scope(child, scope);
        }
    }

    /// The program and its arguments, unquoted; assignments and redirections are left out.
    fn words<'t>(&self, command: Node<'t>) -> Vec<Word<'t>> {
        children(command)
            .into_iter()
            .filter(|node| {
                !matches!(node.kind(), "variable_assignment" | "comment") && !node.kind().ends_with("redirect")
            })
            .map(|node| Word {
                node,
                text: self.unquote(node),
            })
            .collect()
    }

    fn unquote(&self, node: Node) -> String {
        let text = self.of(node);
        match node.kind() {
            "raw_string" => text.trim_matches('\'').to_owned(),
            "string" => {
                let inner = text
                    .strip_prefix('"')
                    .and_then(|text| text.strip_suffix('"'))
                    .unwrap_or(text);
                inner.replace("\\\"", "\"").replace("\\$", "$").replace("\\\\", "\\")
            }
            "concatenation" => children(node).into_iter().map(|part| self.unquote(part)).collect(),
            "command_name" => children(node)
                .first()
                .map_or_else(|| text.to_owned(), |part| self.unquote(*part)),
            "word" => text.replace('\\', ""),
            _ => text.to_owned(),
        }
    }
}

struct Word<'t> {
    node: Node<'t>,
    text: String,
}

/// Every method is called only for code whose stdout reaches the transcript.
struct Judge<'a> {
    source: Source<'a>,
    known: &'a Known,
    scope: Scope,
    depth: usize,
}

impl Judge<'_> {
    fn statement(&self, node: Node) -> Result<Option<Leak>> {
        match node.kind() {
            "command" => self.command(node),
            "declaration_command" => Ok(self.declaration(node)),
            "pipeline" => self.pipeline(node),
            "redirected_statement" => self.redirected(node),
            // Their output becomes a value, a test or a word instead of being printed.
            "variable_assignment" | "command_substitution" | "process_substitution" | "test_command" => Ok(None),
            _ => self.first_leak(children(node)),
        }
    }

    fn first_leak(&self, nodes: Vec<Node>) -> Result<Option<Leak>> {
        for node in nodes {
            if let Some(leak) = self.statement(node)? {
                return Ok(Some(leak));
            }
        }
        Ok(None)
    }

    fn pipeline(&self, node: Node) -> Result<Option<Leak>> {
        for stage in children(node).into_iter().rev() {
            if let Some(leak) = self.statement(stage)? {
                return Ok(Some(leak));
            }
            if !self.repeats_stdin(stage) {
                break;
            }
        }
        Ok(None)
    }

    fn repeats_stdin(&self, stage: Node) -> bool {
        match stage.kind() {
            "comment" => true,
            "pipeline" => children(stage).into_iter().all(|stage| self.repeats_stdin(stage)),
            "command" => {
                let words = self.source.words(stage);
                let words = unwrap(&words);
                let Some((program, args)) = words.split_first() else {
                    return false;
                };
                let args = texts(args);
                match base_name(&program.text).as_str() {
                    "xargs" => {
                        let mut rest = args
                            .iter()
                            .skip_while(|arg| arg.starts_with('-') || arg.parse::<u32>().is_ok());
                        rest.next().is_none_or(|program| matches!(*program, "echo" | "printf"))
                    }
                    program => repeats_input(program, &args),
                }
            }
            "redirected_statement" => {
                !self.stdout_leaves(stage)
                    && stage
                        .child_by_field_name("body")
                        .is_some_and(|body| self.repeats_stdin(body))
            }
            _ => true,
        }
    }

    fn redirected(&self, node: Node) -> Result<Option<Leak>> {
        let Some(body) = node.child_by_field_name("body") else {
            return self.first_leak(children(node));
        };
        // `cat <<EOF | next` nests the rest of the pipeline inside the heredoc.
        let rest: Vec<Node> = children(node)
            .into_iter()
            .filter(|child| child.kind() == "heredoc_redirect")
            .flat_map(children)
            .filter(|child| matches!(child.kind(), "pipeline" | "command" | "redirected_statement" | "list"))
            .collect();
        for next in &rest {
            if let Some(leak) = self.statement(*next)? {
                return Ok(Some(leak));
            }
        }
        if self.stdout_leaves(node) || rest.iter().any(|next| !self.repeats_stdin(*next)) {
            return Ok(None);
        }
        if let Some(leak) = self.statement(body)? {
            return Ok(Some(leak));
        }
        if !self.repeats_stdin(body) {
            return Ok(None);
        }
        for redirect in children(node) {
            let leak = match redirect.kind() {
                "file_redirect" => self.input_file(redirect),
                "heredoc_redirect" => {
                    let bodies = children(redirect)
                        .into_iter()
                        .filter(|child| child.kind() == "heredoc_body");
                    self.first_reveal(bodies.collect())?
                }
                _ => None,
            };
            if leak.is_some() {
                return Ok(leak);
            }
        }
        Ok(None)
    }

    fn input_file(&self, redirect: Node) -> Option<Leak> {
        let reads = has_token(redirect, "<");
        let path = self
            .source
            .unquote(redirect.child_by_field_name("destination").filter(|_| reads)?);
        files::holds_secrets(&path).then_some(Leak::File(path))
    }

    /// Whether stdout goes to a file. `cat <<EOF > file` nests the redirection in the heredoc.
    fn stdout_leaves(&self, node: Node) -> bool {
        children(node).into_iter().any(|redirect| match redirect.kind() {
            "heredoc_redirect" => self.stdout_leaves(redirect),
            "file_redirect" => {
                let writes = [">", ">>", ">|", "&>", "&>>"]
                    .iter()
                    .any(|operator| has_token(redirect, operator));
                let descriptor = redirect
                    .child_by_field_name("descriptor")
                    .map_or("1", |fd| self.source.of(fd));
                let target = redirect
                    .child_by_field_name("destination")
                    .map_or("", |to| self.source.of(to));
                writes && descriptor == "1" && !matches!(target, "/dev/stdout" | "/dev/stderr" | "/dev/tty")
            }
            _ => false,
        })
    }

    fn declaration(&self, node: Node) -> Option<Leak> {
        let keyword = node.child(0).map_or("", |keyword| self.source.of(keyword));
        if !matches!(keyword, "export" | "declare" | "typeset") {
            return None;
        }
        let words: Vec<&str> = children(node).into_iter().map(|child| self.source.of(child)).collect();
        let (flags, names): (Vec<&str>, Vec<&str>) = words.iter().partition(|word| word.starts_with('-'));
        let lists = flags
            .iter()
            .all(|flag| flag.chars().all(|c| matches!(c, '-' | 'p' | 'x' | 'g')));
        if names.is_empty() {
            return lists.then_some(Leak::Everything);
        }
        let prints = flags.iter().any(|flag| flag.contains('p')) && keyword != "export";
        names
            .into_iter()
            .find(|name| prints && self.hides(name, node))
            .map(|name| Leak::Variable(name.to_owned()))
    }

    fn command(&self, node: Node) -> Result<Option<Leak>> {
        let words = self.source.words(node);
        let words = unwrap(&words);
        let Some((program, args)) = words.split_first() else {
            return Ok(None);
        };
        let program = base_name(&program.text);
        let texts = texts(args);
        match program.as_str() {
            "env" => Ok((!asks_for_help(&texts)).then_some(Leak::Everything)),
            "set" if args.is_empty() => Ok(Some(Leak::Everything)),
            "printenv" => {
                let mut names = texts.iter().filter(|arg| !arg.starts_with('-')).peekable();
                if names.peek().is_none() {
                    return Ok((!asks_for_help(&texts)).then_some(Leak::Everything));
                }
                Ok(names
                    .find(|name| self.hides(name, node))
                    .map(|name| Leak::Variable((*name).to_owned())))
            }
            "echo" | "printf" | "print" => self.first_reveal(args.iter().map(|word| word.node).collect()),
            "eval" => self.nested(&texts.join(" "), judge),
            "bash" | "sh" | "zsh" | "dash" | "ksh" => {
                let script = texts
                    .iter()
                    .position(|arg| arg.starts_with('-') && !arg.starts_with("--") && arg.ends_with('c'));
                script
                    .and_then(|flag| texts.get(flag + 1))
                    .map_or(Ok(None), |script| self.nested(script, judge))
            }
            "powershell" | "pwsh" => {
                let script = texts
                    .iter()
                    .position(|arg| arg.eq_ignore_ascii_case("-command") || arg.eq_ignore_ascii_case("-c"));
                let script = script
                    .and_then(|flag| texts.get(flag + 1..))
                    .map(|script| script.join(" "));
                script.map_or(Ok(None), |script| self.nested(&script, powershell::judge))
            }
            program if repeats_input(program, &texts) => {
                if let Some(path) = printed_file(program, &texts) {
                    return Ok(Some(Leak::File(path)));
                }
                let inputs = children(node)
                    .into_iter()
                    .filter(|child| child.kind() == "herestring_redirect");
                let substitutions = args
                    .iter()
                    .map(|word| word.node)
                    .filter(|node| node.kind() == "process_substitution");
                self.first_reveal(inputs.chain(substitutions).collect())
            }
            _ => Ok(None),
        }
    }

    fn nested(&self, script: &str, judge: fn(&str, &Known, usize) -> Result<Option<Leak>>) -> Result<Option<Leak>> {
        if self.depth >= MAX_NESTING {
            return Ok(None);
        }
        judge(script, self.known, self.depth + 1)
    }

    /// Judges text that is about to be printed: what do its expansions show?
    fn first_reveal(&self, nodes: Vec<Node>) -> Result<Option<Leak>> {
        for node in nodes {
            let leak = match node.kind() {
                "command_substitution" | "process_substitution" => self.first_leak(children(node))?,
                "simple_expansion" | "expansion" => self.expansion(node)?,
                _ => self.first_reveal(children(node))?,
            };
            if leak.is_some() {
                return Ok(leak);
            }
        }
        Ok(None)
    }

    fn expansion(&self, node: Node) -> Result<Option<Leak>> {
        let mut parts = children(node);
        let variable = parts
            .iter()
            .position(|part| part.kind() == "variable_name")
            .map(|index| parts.remove(index));
        // `${#X}` prints a length and `${X:+set}` prints other text.
        let shows_value = !["#", ":+", "+"].iter().any(|operator| has_token(node, operator));
        if let Some(name) = variable
            .map(|name| self.source.of(name))
            .filter(|name| shows_value && self.hides(name, node))
        {
            return Ok(Some(Leak::Variable(name.to_owned())));
        }
        self.first_reveal(parts)
    }

    fn hides(&self, name: &str, at: Node) -> bool {
        self.known.hides(name, &self.scope, at.start_byte())
    }
}

/// Drops `sudo`, `timeout 5`, `env A=1` and the like. A bare `env` is kept.
fn unwrap<'w, 't>(mut words: &'w [Word<'t>]) -> &'w [Word<'t>] {
    loop {
        let Some((program, args)) = words.split_first() else {
            return words;
        };
        let (options_with_value, operands): (&[&str], usize) = match base_name(&program.text).as_str() {
            "command" if args.first().is_some_and(|arg| matches!(arg.text.as_str(), "-v" | "-V")) => return words,
            "builtin" | "command" | "exec" | "nohup" | "setsid" | "stdbuf" | "time" => (&[], 0),
            "sudo" | "doas" => (&["-u", "-g"], 0),
            "nice" => (&["-n"], 0),
            "timeout" => (&["-s", "-k"], 1),
            "env" => (&["-u", "-C"], 0),
            _ => return words,
        };
        let mut rest = args;
        while let Some((word, after)) = rest.split_first() {
            let text = word.text.as_str();
            let assignment = text.split_once('=').is_some_and(|(name, _)| !name.contains('/'));
            if options_with_value.contains(&text) {
                rest = after.split_first().map_or(after, |(_, after)| after);
            } else if text.starts_with('-') || assignment {
                rest = after;
            } else {
                break;
            }
        }
        rest = rest.get(operands..).unwrap_or_default();
        if rest.is_empty() {
            return words;
        }
        words = rest;
    }
}

fn asks_for_help(args: &[&str]) -> bool {
    args.iter().any(|arg| matches!(*arg, "--help" | "--version"))
}

fn texts<'w>(words: &'w [Word]) -> Vec<&'w str> {
    words.iter().map(|word| word.text.as_str()).collect()
}

fn children(node: Node) -> Vec<Node> {
    node.named_children(&mut node.walk()).collect()
}

fn has_token(node: Node, token: &str) -> bool {
    node.children(&mut node.walk()).any(|child| child.kind() == token)
}

/// Whether the text depends on a variable or on a command's output.
fn expands(node: Node) -> bool {
    matches!(node.kind(), "command_substitution" | "simple_expansion" | "expansion")
        || children(node).into_iter().any(expands)
}
