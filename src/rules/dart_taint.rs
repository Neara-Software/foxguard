//! Intraprocedural, flow-insensitive taint analysis for Dart / Flutter.
//!
//! # Scope
//!
//! Mirrors the other intra-file engines (`swift_taint`, `scala_taint`):
//!
//! - **Per function.** Each `function_declaration` / `method_declaration` body
//!   is analyzed independently; taint does not cross function boundaries.
//! - **Per file.** No cross-file analysis.
//! - **Flow-insensitive.** Statements are processed in source order; a clean
//!   reassignment clears a name.
//!
//! # Dart grammar node kinds used here (tree-sitter-dart)
//!
//! - `function_declaration` / `method_declaration` — a `function_body` child
//!   wrapping a `block`.
//! - `initialized_variable_definition` — `identifier` plus the initializer
//!   expression (`var q = …`).
//! - `static_final_declaration` — the `const`/`final` equivalent.
//! - `assignment_expression` — `assignable_expression` target plus value.
//! - `string_literal` — carries a `template_substitution` child when the string
//!   uses `"$x"` / `"${expr}"` interpolation.
//! - `additive_expression` — a `+` concatenation. **Note:** unlike Swift's
//!   grammar this has no `lhs`/`rhs` field names, so operands are read
//!   positionally from the named children.
//! - `call_expression` — callee is a bare `identifier` or a `member_expression`
//!   (`db.rawQuery`); arguments live in an `arguments` child.
//!
//! # Source model
//!
//! Two source shapes are recognised, and a spec may use either or both:
//!
//! 1. **String construction** — a string built by interpolation or by
//!    concatenation with a non-literal operand, encoded with the
//!    [`STRING_CONSTRUCTION_SENTINEL`] the same way `swift_taint` does. This is
//!    the low-confidence "dynamically assembled string" shape.
//! 2. **Real input calls / accessors** — [`NodeMatcher::Call`],
//!    [`NodeMatcher::MethodName`], and [`NodeMatcher::Attribute`] sources, so
//!    genuine entry points such as `stdin.readLineSync()` and
//!    `Platform.environment` are modelled rather than only string shape.
//!
//! Sanitizers collapse a value to clean: a call whose callee matches a
//! sanitizer matcher yields no taint and is not descended into.

use crate::rules::common::{walk_tree, AliasTable};
use crate::rules::taint_engine::{node_text, walk_scope_nodes as walk_taint_scope_nodes};
pub use crate::rules::taint_engine::{NodeMatcher, TaintFinding, TaintSpec};
use std::collections::HashMap;
use tree_sitter::Node;

/// Sentinel `ParamName` source name encoding the Dart "string built by
/// interpolation/concatenation" source shape. No real Dart identifier can equal
/// it, so it is only ever interpreted by this engine's string-construction
/// recognition.
pub const STRING_CONSTRUCTION_SENTINEL: &str = "$<dart-string-construction>";

#[derive(Clone, Debug)]
struct TaintInfo {
    description: String,
    line: usize,
    hops: u8,
}

#[derive(Default)]
struct TaintState {
    tainted: HashMap<String, TaintInfo>,
}

impl TaintState {
    fn taint(&mut self, name: String, info: TaintInfo) {
        self.tainted.insert(name, info);
    }

    fn clear(&mut self, name: &str) {
        self.tainted.remove(name);
    }

    fn info(&self, name: &str) -> Option<&TaintInfo> {
        self.tainted.get(name)
    }
}

// ─── Public API ──────────────────────────────────────────────────────────────

/// Run the Dart taint engine over every function inside `root`, returning one
/// [`TaintFinding`] per source→sink flow.
pub fn analyze_tree(
    root: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    _aliases: Option<&AliasTable>,
) -> Vec<TaintFinding> {
    let mut findings = Vec::new();
    walk_tree(root, source, &mut |node, src| {
        if is_scope_node(node.kind()) {
            analyze_scope(node, src, spec, &mut findings);
        }
    });
    findings
}

/// All Dart taint rule IDs paired with their specs. Consumed by
/// [`crate::rules::builtin_taint_specs_for_language`].
pub fn dart_taint_rule_specs() -> Vec<(&'static str, TaintSpec)> {
    vec![
        ("dart/taint-sql-injection", sql_injection_spec()),
        ("dart/taint-command-injection", command_injection_spec()),
        ("dart/taint-path-traversal", path_traversal_spec()),
    ]
}

/// Taint sources shared by the Dart rules: a dynamically-constructed string,
/// plus the genuine process-input entry points.
pub fn dart_taint_sources() -> Vec<NodeMatcher> {
    vec![
        NodeMatcher::ParamName {
            names: vec![STRING_CONSTRUCTION_SENTINEL.into()],
            description: "dynamically constructed string".into(),
        },
        NodeMatcher::MethodName {
            method: "readLineSync".into(),
            description: "stdin.readLineSync() (process input)".into(),
        },
        NodeMatcher::Attribute {
            root: "Platform".into(),
            field: "environment".into(),
            description: "Platform.environment (process environment)".into(),
        },
    ]
}

/// Sanitizers: values coerced through a numeric parse or URI encoding can no
/// longer carry an injection payload.
pub fn dart_taint_sanitizers() -> Vec<NodeMatcher> {
    vec![
        NodeMatcher::Call {
            canonical: "int.parse".into(),
            description: "int.parse() coerces to a number".into(),
        },
        NodeMatcher::Call {
            canonical: "num.parse".into(),
            description: "num.parse() coerces to a number".into(),
        },
        NodeMatcher::Call {
            canonical: "int.tryParse".into(),
            description: "int.tryParse() coerces to a number".into(),
        },
        NodeMatcher::Call {
            canonical: "Uri.encodeComponent".into(),
            description: "Uri.encodeComponent() escapes the value".into(),
        },
    ]
}

fn sql_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: dart_taint_sources(),
        sinks: vec![
            NodeMatcher::MethodName {
                method: "rawQuery".into(),
                description: "rawQuery() with tainted SQL (SQL injection)".into(),
            },
            NodeMatcher::MethodName {
                method: "rawInsert".into(),
                description: "rawInsert() with tainted SQL (SQL injection)".into(),
            },
            NodeMatcher::MethodName {
                method: "rawUpdate".into(),
                description: "rawUpdate() with tainted SQL (SQL injection)".into(),
            },
            NodeMatcher::MethodName {
                method: "rawDelete".into(),
                description: "rawDelete() with tainted SQL (SQL injection)".into(),
            },
        ],
        sanitizers: dart_taint_sanitizers(),
    }
}

fn command_injection_spec() -> TaintSpec {
    TaintSpec {
        sources: dart_taint_sources(),
        sinks: vec![
            NodeMatcher::Call {
                canonical: "Process.run".into(),
                description: "Process.run() with tainted command (command injection)".into(),
            },
            NodeMatcher::Call {
                canonical: "Process.runSync".into(),
                description: "Process.runSync() with tainted command (command injection)".into(),
            },
            NodeMatcher::Call {
                canonical: "Process.start".into(),
                description: "Process.start() with tainted command (command injection)".into(),
            },
        ],
        sanitizers: dart_taint_sanitizers(),
    }
}

fn path_traversal_spec() -> TaintSpec {
    TaintSpec {
        sources: dart_taint_sources(),
        sinks: vec![
            NodeMatcher::Call {
                canonical: "File".into(),
                description: "File() opened from a tainted path (path traversal)".into(),
            },
            NodeMatcher::Call {
                canonical: "Directory".into(),
                description: "Directory() opened from a tainted path (path traversal)".into(),
            },
        ],
        sanitizers: dart_taint_sanitizers(),
    }
}

// ─── Per-scope analysis ──────────────────────────────────────────────────────

fn analyze_scope(scope: Node<'_>, source: &str, spec: &TaintSpec, out: &mut Vec<TaintFinding>) {
    let body = find_scope_body(scope).unwrap_or(scope);
    let mut state = TaintState::default();

    // Three passes so taint reaches names assigned before their source is seen.
    for _ in 0..3 {
        propagate_assignments(body, source, spec, &mut state);
    }
    find_sinks(body, source, spec, &state, out);
}

fn propagate_assignments(scope: Node<'_>, source: &str, spec: &TaintSpec, state: &mut TaintState) {
    walk_scope_nodes(scope, source, &mut |node, src| match node.kind() {
        "initialized_variable_definition" | "static_final_declaration" => {
            let Some(name) = declared_name(node, src) else {
                return;
            };
            let Some(value) = declared_value(node) else {
                return;
            };
            match expression_taint(value, src, spec, state) {
                Some(info) => state.taint(name.to_string(), bump_hops(info)),
                None => state.clear(name),
            }
        }
        "assignment_expression" => {
            let mut cursor = node.walk();
            let children: Vec<_> = node.named_children(&mut cursor).collect();
            let (Some(target), Some(value)) = (children.first(), children.last()) else {
                return;
            };
            if children.len() < 2 {
                return;
            }
            let Some(name) = assignment_target_name(*target, src) else {
                return;
            };
            match expression_taint(*value, src, spec, state) {
                Some(info) => state.taint(name.to_string(), bump_hops(info)),
                None => state.clear(name),
            }
        }
        _ => {}
    });
}

fn find_sinks(
    scope: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    state: &TaintState,
    out: &mut Vec<TaintFinding>,
) {
    walk_scope_nodes(scope, source, &mut |node, src| {
        if node.kind() != "call_expression" {
            return;
        }
        let Some(sink_description) = match_sink(node, src, spec) else {
            return;
        };
        if let Some(info) = sink_argument_taint(node, src, spec, state) {
            out.push(taint_finding_for_node(node, info, sink_description));
        }
    });
}

// ─── Taint evaluation ────────────────────────────────────────────────────────

fn expression_taint(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    state: &TaintState,
) -> Option<TaintInfo> {
    // Known-tainted local.
    let text = node_text(node, source);
    if let Some(info) = state.info(text) {
        return Some(info.clone());
    }

    if node.kind() == "identifier" {
        return state.info(text).cloned();
    }

    if node.kind() == "call_expression" {
        // A sanitizing call collapses to clean; do not descend into its
        // arguments, or the tainted argument would leak the taint back out.
        if match_sanitizer(node, source, spec).is_some() {
            return None;
        }
        if let Some(desc) = match_source_call(node, source, spec) {
            return Some(TaintInfo {
                description: desc,
                line: node.start_position().row + 1,
                hops: 0,
            });
        }
    }

    // `Platform.environment[...]` and similar attribute sources.
    if matches!(node.kind(), "member_expression" | "assignable_expression") {
        if let Some(desc) = match_source_attribute(node, source, spec) {
            return Some(TaintInfo {
                description: desc,
                line: node.start_position().row + 1,
                hops: 0,
            });
        }
    }

    // Source shape: a string built by interpolation or by concatenation with a
    // non-literal operand.
    if source_wants_string_construction(spec) {
        if let Some(desc) = string_construction_taint(node, source) {
            return Some(TaintInfo {
                description: desc,
                line: node.start_position().row + 1,
                hops: 0,
            });
        }
    }

    // Generic: descend into children (covers parenthesized expressions,
    // `additive_expression` operands, index expressions, etc.).
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(info) = expression_taint(child, source, spec, state) {
            return Some(info);
        }
    }
    None
}

/// True when the spec carries the string-construction sentinel source.
fn source_wants_string_construction(spec: &TaintSpec) -> bool {
    spec.sources.iter().any(|m| {
        matches!(m, NodeMatcher::ParamName { names, .. }
            if names.iter().any(|n| n == STRING_CONSTRUCTION_SENTINEL))
    })
}

/// Description if `node` is a string built by interpolation (`"…$x…"`) or by
/// concatenation with a non-literal operand (`"lit" + x`, `x + "lit"`).
fn string_construction_taint(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "string_literal" => {
            if has_interpolation(node, source) {
                Some("dynamically interpolated string".to_string())
            } else {
                None
            }
        }
        "additive_expression" => {
            // Dart's additive_expression has no lhs/rhs fields; read the named
            // operands positionally.
            let mut cursor = node.walk();
            let operands: Vec<_> = node.named_children(&mut cursor).collect();
            if operands.len() < 2 {
                return None;
            }
            let lhs = operands[0];
            let rhs = operands[operands.len() - 1];
            let lhs_str = lhs.kind() == "string_literal";
            let rhs_str = rhs.kind() == "string_literal";
            if lhs_str != rhs_str {
                Some("dynamically concatenated string".to_string())
            } else if lhs_str && rhs_str {
                None
            } else {
                string_construction_taint(lhs, source)
                    .or_else(|| string_construction_taint(rhs, source))
            }
        }
        _ => None,
    }
}

/// True when a `string_literal` contains `$…` interpolation.
fn has_interpolation(node: Node<'_>, source: &str) -> bool {
    let mut interpolated = false;
    walk_tree(node, source, &mut |n, _| {
        if n.kind() == "template_substitution" {
            interpolated = true;
        }
    });
    interpolated
}

fn match_sink(node: Node<'_>, source: &str, spec: &TaintSpec) -> Option<String> {
    match_against(node, source, &spec.sinks)
}

fn match_sanitizer(node: Node<'_>, source: &str, spec: &TaintSpec) -> Option<String> {
    match_against(node, source, &spec.sanitizers)
}

fn match_source_call(node: Node<'_>, source: &str, spec: &TaintSpec) -> Option<String> {
    match_against(node, source, &spec.sources)
}

/// Match a `call_expression` callee against `matchers`.
///
/// [`NodeMatcher::Call`] compares the full callee text (`Process.run`), so
/// dotted static calls match exactly. [`NodeMatcher::MethodName`] compares only
/// the final segment (`rawQuery`), so any receiver matches.
fn match_against(node: Node<'_>, source: &str, matchers: &[NodeMatcher]) -> Option<String> {
    let callee = call_callee_text(node, source)?;
    let final_segment = callee.rsplit('.').next().unwrap_or(callee);
    matchers.iter().find_map(|matcher| match matcher {
        NodeMatcher::Call { canonical, .. } if canonical == callee => {
            Some(matcher.description().to_string())
        }
        NodeMatcher::MethodName { method, .. } if method == final_segment => {
            Some(matcher.description().to_string())
        }
        _ => None,
    })
}

/// Match a member access such as `Platform.environment` against the spec's
/// [`NodeMatcher::Attribute`] sources.
fn match_source_attribute(node: Node<'_>, source: &str, spec: &TaintSpec) -> Option<String> {
    let text = node_text(node, source);
    let mut segments = text.split('.');
    let root = segments.next()?;
    let field = text.rsplit('.').next()?;
    spec.sources.iter().find_map(|matcher| match matcher {
        NodeMatcher::Attribute {
            root: want_root,
            field: want_field,
            ..
        } if want_root == root && want_field == field => Some(matcher.description().to_string()),
        _ => None,
    })
}

fn sink_argument_taint(
    node: Node<'_>,
    source: &str,
    spec: &TaintSpec,
    state: &TaintState,
) -> Option<TaintInfo> {
    let args = call_arguments(node)?;
    let mut cursor = args.walk();
    for arg in args.named_children(&mut cursor) {
        if let Some(info) = expression_taint(arg, source, spec, state) {
            return Some(info);
        }
    }
    None
}

fn bump_hops(mut info: TaintInfo) -> TaintInfo {
    info.hops = info.hops.saturating_add(1);
    info
}

fn taint_finding_for_node(
    node: Node<'_>,
    source_info: TaintInfo,
    sink_description: String,
) -> TaintFinding {
    let start = node.start_position();
    let end = node.end_position();
    TaintFinding {
        sink_start_byte: node.start_byte(),
        sink_end_byte: node.end_byte(),
        sink_line: start.row + 1,
        sink_column: start.column + 1,
        sink_end_line: end.row + 1,
        sink_end_column: end.column + 1,
        source_description: source_info.description,
        sink_description,
        source_line: source_info.line,
        source_range: None,
        rule_id_hint: None,
        hops: source_info.hops.max(1),
    }
}

// ─── AST helpers ─────────────────────────────────────────────────────────────

fn walk_scope_nodes(scope: Node<'_>, source: &str, visitor: &mut impl FnMut(Node<'_>, &str)) {
    walk_taint_scope_nodes(scope, source, is_scope_node, visitor);
}

fn is_scope_node(kind: &str) -> bool {
    matches!(kind, "function_declaration" | "method_declaration")
}

fn find_scope_body(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let body = node
        .children(&mut cursor)
        .find(|child| child.kind() == "function_body");
    body
}

fn declared_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "identifier" {
            return Some(node_text(child, source));
        }
    }
    None
}

fn declared_value<'a>(node: Node<'a>) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    let children: Vec<_> = node.named_children(&mut cursor).collect();
    children
        .into_iter()
        .next_back()
        .filter(|last| last.kind() != "identifier")
}

fn assignment_target_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    match node.kind() {
        "identifier" => Some(node_text(node, source)),
        // `assignable_expression` wraps `a` or `a.b`; taint the root name.
        _ => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "identifier" {
                    return Some(node_text(child, source));
                }
            }
            None
        }
    }
}

/// Callee text of a `call_expression` — `print`, `Process.run`, `db.rawQuery`.
fn call_callee_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "call_expression" {
        return None;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "identifier" | "member_expression" => return Some(node_text(child, source)),
            "arguments" => break,
            _ => {}
        }
    }
    None
}

fn call_arguments<'a>(node: Node<'a>) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    let args = node.children(&mut cursor).find(|c| c.kind() == "arguments");
    args
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parser::parse_file;
    use crate::Language;

    fn run(src: &str, spec: &TaintSpec) -> Vec<TaintFinding> {
        let tree = parse_file(src, Language::Dart).expect("dart parse");
        assert!(
            !tree.root_node().has_error(),
            "Dart taint fixture must parse cleanly:\n{src}"
        );
        analyze_tree(tree.root_node(), src, spec, None)
    }

    #[test]
    fn interpolated_sql_into_raw_query_fires() {
        let src = r#"
void handler(String input) {
  var q = "SELECT * FROM t WHERE n = $input";
  db.rawQuery(q);
}
"#;
        let f = run(src, &sql_injection_spec());
        assert_eq!(f.len(), 1, "interpolated SQL must fire, got {f:?}");
        assert!(f[0].sink_description.contains("rawQuery"));
    }

    #[test]
    fn concatenated_sql_into_raw_query_fires() {
        let src = r#"
void handler(String input) {
  var q = "SELECT * FROM t WHERE n = " + input;
  db.rawQuery(q);
}
"#;
        let f = run(src, &sql_injection_spec());
        assert_eq!(f.len(), 1, "concatenated SQL must fire, got {f:?}");
    }

    #[test]
    fn inline_interpolation_into_raw_query_fires() {
        let src = r#"
void handler(String input) {
  db.rawQuery("SELECT * FROM t WHERE n = $input");
}
"#;
        let f = run(src, &sql_injection_spec());
        assert_eq!(f.len(), 1, "inline interpolated SQL must fire, got {f:?}");
    }

    #[test]
    fn literal_sql_into_raw_query_is_clean() {
        let src = r#"
void handler() {
  var q = "SELECT * FROM t";
  db.rawQuery(q);
}
"#;
        let f = run(src, &sql_injection_spec());
        assert!(f.is_empty(), "literal SQL must not fire, got {f:?}");
    }

    #[test]
    fn stdin_input_into_process_run_fires() {
        let src = r#"
void handler() {
  var cmd = stdin.readLineSync();
  Process.run(cmd, []);
}
"#;
        let f = run(src, &command_injection_spec());
        assert_eq!(f.len(), 1, "stdin source must reach Process.run, got {f:?}");
    }

    #[test]
    fn int_parse_sanitizes_before_process_run() {
        let src = r#"
void handler() {
  var raw = stdin.readLineSync();
  var safe = int.parse(raw);
  Process.run("kill", [safe]);
}
"#;
        let f = run(src, &command_injection_spec());
        assert!(f.is_empty(), "int.parse must sanitize, got {f:?}");
    }

    #[test]
    fn interpolated_path_into_file_fires() {
        let src = r#"
void handler(String name) {
  var p = "/data/$name";
  var f = File(p);
}
"#;
        let f = run(src, &path_traversal_spec());
        assert_eq!(f.len(), 1, "interpolated path must fire, got {f:?}");
    }

    #[test]
    fn taint_does_not_cross_function_boundaries() {
        let src = r#"
void a(String input) {
  var q = "SELECT $input";
}

void b() {
  db.rawQuery(q);
}
"#;
        let f = run(src, &sql_injection_spec());
        assert!(
            f.is_empty(),
            "engine is intraprocedural; taint must not leak across functions, got {f:?}"
        );
    }

    #[test]
    fn clean_reassignment_clears_taint() {
        let src = r#"
void handler(String input) {
  var q = "SELECT $input";
  q = "SELECT 1";
  db.rawQuery(q);
}
"#;
        let f = run(src, &sql_injection_spec());
        assert!(
            f.is_empty(),
            "clean reassignment must clear taint, got {f:?}"
        );
    }
}
