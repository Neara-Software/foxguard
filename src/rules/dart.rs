//! Built-in security rules for Dart / Flutter.
//!
//! # Grammar notes (tree-sitter-dart)
//!
//! The node kinds these rules rely on, all confirmed against the grammar:
//!
//! - `call_expression` — callee is either a bare `identifier` (`print(x)`) or a
//!   `member_expression` (`db.rawQuery`); arguments live in an `arguments` child.
//! - `top_level_variable_declaration` → `static_final_declaration_list` →
//!   `static_final_declaration` (`identifier` + value) for `const`/`final` at
//!   top level.
//! - `local_variable_declaration` → `initialized_variable_definition`
//!   (`identifier` + value) for `var x = …` inside a body.
//! - `assignment_expression` → `assignable_expression` target + value.
//! - `string_literal` wraps `string_literal_double_quotes` /
//!   `string_literal_single_quotes`; an interpolated `"$x"` carries a
//!   `template_substitution` child. This is how Dart string interpolation is
//!   distinguished from a plain literal.
//! - `additive_expression` for `+` concatenation.
//!
//! # Precision
//!
//! The dynamic-argument rules constant-fold `const`/`final` string literals
//! (see [`dart_const_string_names`]) so a literal routed through a named
//! constant is not reported, mirroring the approach in `swift.rs`.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::impl_rule;
use crate::rules::common::{
    get_source_line, hardcoded_secret_re, is_secret_value_long_enough, make_finding, walk_tree,
};
use crate::rules::dart_taint;
use crate::{Language, Severity};

// ─── Static regexes (compiled once) ──────────────────────────────────────────

fn dart_weak_crypto_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // `package:crypto` exposes top-level `md5` / `sha1` digest objects.
        Regex::new(r"\b(md5|sha1)\s*\.\s*convert\b")
            .expect("static Dart weak crypto regex should compile")
    })
}

fn dart_sql_keywords_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b")
            .expect("static Dart SQL keyword regex should compile")
    })
}

fn dart_const_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // `const NAME = "literal"` / `final NAME = 'literal'`, optionally typed.
        // The body classes reject `$` so interpolated strings are never folded
        // in as constants.
        Regex::new(
            r#"(?m)\b(?:const|final)\s+(?:[A-Za-z_][A-Za-z0-9_<>, ]*\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"\\$]*)"|'([^'\\$]*)')"#,
        )
        .expect("static Dart const decl regex should compile")
    })
}

/// Names bound to plain, non-interpolated string literals via `const` / `final`.
/// Used to avoid flagging a literal that merely travels through a named
/// constant.
fn dart_const_string_names(source: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    for caps in dart_const_decl_re().captures_iter(source) {
        if let Some(name) = caps.get(1) {
            names.insert(name.as_str().to_string());
        }
    }
    names
}

// ─── AST helpers ─────────────────────────────────────────────────────────────

/// Callee text of a `call_expression` — `print` for `print(x)`, `db.rawQuery`
/// for `db.rawQuery(x)`. Returns `None` for call shapes without a simple callee
/// (e.g. an immediately-invoked expression).
fn dart_callee<'a>(node: tree_sitter::Node, source: &'a str) -> Option<&'a str> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "identifier" | "member_expression" => return Some(&source[child.byte_range()]),
            _ => continue,
        }
    }
    None
}

/// The `arguments` child of a `call_expression`.
fn dart_arguments<'a>(node: tree_sitter::Node<'a>) -> Option<tree_sitter::Node<'a>> {
    let mut cursor = node.walk();
    let found = node.children(&mut cursor).find(|c| c.kind() == "arguments");
    found
}

/// Named argument nodes of a call, in source order.
fn dart_argument_nodes<'a>(node: tree_sitter::Node<'a>) -> Vec<tree_sitter::Node<'a>> {
    let Some(args) = dart_arguments(node) else {
        return Vec::new();
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor).collect()
}

/// True when a `string_literal` contains `$…` interpolation.
fn dart_string_is_interpolated(node: tree_sitter::Node, source: &str) -> bool {
    let mut interpolated = false;
    walk_tree(node, source, &mut |n, _| {
        if n.kind() == "template_substitution" {
            interpolated = true;
        }
    });
    interpolated
}

/// True when `node` is a value that is safely constant: a non-interpolated
/// string literal, a number, or a reference to a known string constant.
fn dart_value_is_constant(node: tree_sitter::Node, source: &str, consts: &HashSet<String>) -> bool {
    match node.kind() {
        "string_literal" => !dart_string_is_interpolated(node, source),
        "decimal_integer_literal" | "decimal_floating_point_literal" | "true" | "false" => true,
        "identifier" => consts.contains(&source[node.byte_range()]),
        // `"a" + "b"` is constant only when both sides are.
        "additive_expression" => {
            let mut cursor = node.walk();
            let all_constant = node
                .named_children(&mut cursor)
                .all(|child| dart_value_is_constant(child, source, consts));
            all_constant
        }
        _ => false,
    }
}

/// A list literal whose elements are all constant (`['-c', 'ls']`).
fn dart_list_is_constant(node: tree_sitter::Node, source: &str, consts: &HashSet<String>) -> bool {
    let mut cursor = node.walk();
    let all_constant = node
        .named_children(&mut cursor)
        .all(|child| dart_value_is_constant(child, source, consts));
    all_constant
}

/// True when any argument of the call is dynamic (not a constant literal).
fn dart_call_has_dynamic_arg(
    node: tree_sitter::Node,
    source: &str,
    consts: &HashSet<String>,
) -> bool {
    dart_argument_nodes(node).iter().any(|arg| {
        if arg.kind() == "list_literal" {
            return !dart_list_is_constant(*arg, source, consts);
        }
        !dart_value_is_constant(*arg, source, consts)
    })
}

/// The identifier a declaration binds, for `static_final_declaration` and
/// `initialized_variable_definition` shapes.
fn dart_declared_name<'a>(node: tree_sitter::Node, source: &'a str) -> Option<&'a str> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "identifier" {
            return Some(&source[child.byte_range()]);
        }
    }
    None
}

/// The value expression a declaration binds (the last named child that is not
/// the bound identifier).
fn dart_declared_value<'a>(node: tree_sitter::Node<'a>) -> Option<tree_sitter::Node<'a>> {
    let mut cursor = node.walk();
    let children: Vec<_> = node.named_children(&mut cursor).collect();
    children.into_iter().next_back().filter(|last| {
        // A declaration with only the identifier has no value.
        last.kind() != "identifier"
    })
}

/// Unquoted contents of a string literal node.
fn dart_string_inner<'a>(node: tree_sitter::Node, source: &'a str) -> &'a str {
    let text = &source[node.byte_range()];
    text.trim_start_matches(['r'])
        .trim_matches(|c| c == '"' || c == '\'')
}

// ─── Rules ───────────────────────────────────────────────────────────────────

pub struct NoHardcodedSecret;

impl_rule! {
    NoHardcodedSecret,
    id = "dart/no-hardcoded-secret",
    severity = Severity::High,
    cwe = Some("CWE-798"),
    description = "Hardcoded secret or credential detected",
    language = Language::Dart,
    fn check_with_context(_self, source, tree, ctx) {
        let mut findings = Vec::new();
        let secret_pattern = hardcoded_secret_re();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if !matches!(
                node.kind(),
                "static_final_declaration" | "initialized_variable_definition"
            ) {
                return;
            }
            let Some(name) = dart_declared_name(node, src) else {
                return;
            };
            if !secret_pattern.is_match(name) {
                return;
            }
            let Some(value) = dart_declared_value(node) else {
                return;
            };
            if value.kind() != "string_literal" {
                return;
            }
            // An interpolated value is read from somewhere else at runtime —
            // that is the safe pattern, not a hardcoded secret.
            if dart_string_is_interpolated(value, src) {
                return;
            }
            let inner = dart_string_inner(value, src);
            if !is_secret_value_long_enough(inner, ctx.secret_thresholds) {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "Hardcoded secret assigned to a credential-named binding — load it from the environment or secure storage instead",
                node,
                src,
            ));
        });

        findings
    }
}

pub struct NoCommandInjection;

impl_rule! {
    NoCommandInjection,
    id = "dart/no-command-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-78"),
    description = "Potential command injection via Process with dynamic arguments",
    language = Language::Dart,
    fn check(_self, source, tree) {
        let mut findings = Vec::new();
        let consts = dart_const_string_names(source);

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() != "call_expression" {
                return;
            }
            let Some(callee) = dart_callee(node, src) else {
                return;
            };
            if !matches!(
                callee,
                "Process.run" | "Process.runSync" | "Process.start" | "Process.killPid"
            ) {
                return;
            }
            if !dart_call_has_dynamic_arg(node, src, &consts) {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "Process invoked with a dynamic command or argument list — validate or allow-list the input to prevent command injection",
                node,
                src,
            ));
        });

        findings
    }
}

pub struct NoWeakCrypto;

impl_rule! {
    NoWeakCrypto,
    id = "dart/no-weak-crypto",
    severity = Severity::Medium,
    cwe = Some("CWE-327"),
    description = "Weak hash algorithm (MD5 or SHA-1) from package:crypto",
    language = Language::Dart,
    fn check(_self, source, tree) {
        let mut findings = Vec::new();
        let pattern = dart_weak_crypto_re();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() != "call_expression" {
                return;
            }
            let text = &src[node.byte_range()];
            if !pattern.is_match(text) {
                return;
            }
            // Only report the call itself, not every enclosing expression.
            let Some(callee) = dart_callee(node, src) else {
                return;
            };
            if !pattern.is_match(callee) {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "MD5/SHA-1 is cryptographically broken — use sha256 or better for security-relevant hashing",
                node,
                src,
            ));
        });

        findings
    }
}

pub struct NoInsecureTransport;

impl_rule! {
    NoInsecureTransport,
    id = "dart/no-insecure-transport",
    severity = Severity::Medium,
    cwe = Some("CWE-319"),
    description = "Cleartext HTTP URL used for network communication",
    language = Language::Dart,
    fn check(_self, source, tree) {
        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() != "string_literal" {
                return;
            }
            let inner = dart_string_inner(node, src);
            if !inner.starts_with("http://") {
                return;
            }
            // localhost / loopback over cleartext is a normal development and
            // test setup, not a transport-security finding.
            let host = inner.trim_start_matches("http://");
            if host.starts_with("localhost")
                || host.starts_with("127.0.0.1")
                || host.starts_with("[::1]")
                || host.starts_with("0.0.0.0")
            {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "Cleartext http:// endpoint — use https:// so traffic is encrypted in transit",
                node,
                src,
            ));
        });

        findings
    }
}

pub struct NoTlsDisabled;

impl_rule! {
    NoTlsDisabled,
    id = "dart/no-tls-disabled",
    severity = Severity::Critical,
    cwe = Some("CWE-295"),
    description = "TLS certificate validation disabled via badCertificateCallback",
    language = Language::Dart,
    fn check(_self, source, tree) {
        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() != "assignment_expression" {
                return;
            }
            let mut cursor = node.walk();
            let children: Vec<_> = node.named_children(&mut cursor).collect();
            let Some(target) = children.first() else {
                return;
            };
            if !src[target.byte_range()].ends_with("badCertificateCallback") {
                return;
            }
            let Some(value) = children.last() else {
                return;
            };
            // Flag only a callback that unconditionally returns true; a real
            // pinning implementation returns a computed value.
            let value_text = src[value.byte_range()].replace(char::is_whitespace, "");
            if !value_text.ends_with("=>true") && !value_text.contains("returntrue") {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "badCertificateCallback unconditionally returns true, accepting any TLS certificate — this defeats certificate validation entirely",
                node,
                src,
            ));
        });

        findings
    }
}

pub struct NoSqlInjection;

impl_rule! {
    NoSqlInjection,
    id = "dart/no-sql-injection",
    severity = Severity::High,
    cwe = Some("CWE-89"),
    description = "SQL query built by string interpolation or concatenation",
    language = Language::Dart,
    fn check(_self, source, tree) {
        let mut findings = Vec::new();
        let sql_keywords = dart_sql_keywords_re();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() != "call_expression" {
                return;
            }
            let Some(callee) = dart_callee(node, src) else {
                return;
            };
            // sqflite's raw* family takes a SQL string directly. `query()` is
            // the safe builder API and is deliberately excluded.
            let is_raw_sql = callee.ends_with(".rawQuery")
                || callee.ends_with(".rawInsert")
                || callee.ends_with(".rawUpdate")
                || callee.ends_with(".rawDelete")
                || callee.ends_with(".execute");
            if !is_raw_sql {
                return;
            }

            let Some(first_arg) = dart_argument_nodes(node).into_iter().next() else {
                return;
            };
            let arg_text = &src[first_arg.byte_range()];
            if !sql_keywords.is_match(arg_text) {
                return;
            }

            let dynamic = match first_arg.kind() {
                "string_literal" => dart_string_is_interpolated(first_arg, src),
                "additive_expression" => true,
                _ => false,
            };
            if !dynamic {
                return;
            }

            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "SQL statement assembled by interpolation or concatenation — use parameterised arguments (the `?` placeholder list) instead",
                node,
                src,
            ));
        });

        findings
    }
}

pub struct NoPathTraversal;

impl_rule! {
    NoPathTraversal,
    id = "dart/no-path-traversal",
    severity = Severity::High,
    cwe = Some("CWE-22"),
    description = "File or Directory opened from a dynamically built path",
    language = Language::Dart,
    fn check(_self, source, tree) {
        let mut findings = Vec::new();
        let consts = dart_const_string_names(source);

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if node.kind() != "call_expression" {
                return;
            }
            let Some(callee) = dart_callee(node, src) else {
                return;
            };
            if !matches!(callee, "File" | "Directory" | "File.fromUri" | "Directory.fromUri") {
                return;
            }
            if !dart_call_has_dynamic_arg(node, src, &consts) {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "Filesystem path built from a dynamic value — normalise and confine it to an expected base directory to prevent path traversal",
                node,
                src,
            ));
        });

        findings
    }
}

pub struct NoWebviewJavascriptEnabled;

impl_rule! {
    NoWebviewJavascriptEnabled,
    id = "dart/no-webview-js-enabled",
    severity = Severity::Medium,
    cwe = Some("CWE-79"),
    description = "WebView configured with unrestricted JavaScript execution",
    language = Language::Dart,
    fn check(_self, source, tree) {
        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            // `JavaScriptMode.unrestricted` reads as a member_expression.
            if node.kind() != "member_expression" {
                return;
            }
            if &src[node.byte_range()] != "JavaScriptMode.unrestricted" {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "WebView runs JavaScript unrestricted — only enable this for trusted content, and never for a remote URL you do not control",
                node,
                src,
            ));
        });

        findings
    }
}

pub struct NoInsecureRandom;

impl_rule! {
    NoInsecureRandom,
    id = "dart/no-insecure-random",
    severity = Severity::Medium,
    cwe = Some("CWE-338"),
    description = "Non-cryptographic Random used for a security-sensitive value",
    language = Language::Dart,
    fn check(_self, source, tree) {
        let mut findings = Vec::new();

        walk_tree(tree.root_node(), source, &mut |node, src| {
            if !matches!(
                node.kind(),
                "static_final_declaration" | "initialized_variable_definition"
            ) {
                return;
            }
            let Some(name) = dart_declared_name(node, src) else {
                return;
            };
            let lowered = name.to_ascii_lowercase();
            let security_sensitive = ["token", "secret", "nonce", "salt", "otp", "key", "session"]
                .iter()
                .any(|needle| lowered.contains(needle));
            if !security_sensitive {
                return;
            }
            let text = &src[node.byte_range()];
            // `Random.secure()` is the correct CSPRNG and must not be flagged.
            if !text.contains("Random(") || text.contains("Random.secure(") {
                return;
            }
            findings.push(make_finding(
                _self.id(),
                _self.severity(),
                _self.cwe(),
                "Security-sensitive value derived from dart:math Random, which is not cryptographically secure — use Random.secure()",
                node,
                src,
            ));
        });

        findings
    }
}

// ─── Taint rules ─────────────────────────────────────────────────────────────

/// Per-rule metadata for Dart taint findings. Mirrors `SwiftTaintRuleMeta`.
struct DartTaintRuleMeta<'a> {
    rule_id: &'a str,
    severity: Severity,
    cwe: Option<&'a str>,
    fix_suggestion: Option<&'a str>,
    format_description: fn(&str, &str) -> String,
}

fn dart_taint_sql_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} flows to {sink} — use the parameterised `?` placeholder form instead of building SQL by hand")
}

fn dart_taint_command_injection_desc(src: &str, sink: &str) -> String {
    format!("{src} flows to {sink} — pass a fixed executable with an argument list, and allow-list any dynamic value")
}

fn dart_taint_path_traversal_desc(src: &str, sink: &str) -> String {
    format!(
        "{src} flows to {sink} — normalise the path and confine it to an expected base directory"
    )
}

fn dart_taint_meta(rule_id: &str) -> Option<DartTaintRuleMeta<'static>> {
    match rule_id {
        "dart/taint-sql-injection" => Some(DartTaintRuleMeta {
            rule_id: "dart/taint-sql-injection",
            severity: Severity::Critical,
            cwe: Some("CWE-89"),
            fix_suggestion: None,
            format_description: dart_taint_sql_injection_desc,
        }),
        "dart/taint-command-injection" => Some(DartTaintRuleMeta {
            rule_id: "dart/taint-command-injection",
            severity: Severity::Critical,
            cwe: Some("CWE-78"),
            fix_suggestion: None,
            format_description: dart_taint_command_injection_desc,
        }),
        "dart/taint-path-traversal" => Some(DartTaintRuleMeta {
            rule_id: "dart/taint-path-traversal",
            severity: Severity::High,
            cwe: Some("CWE-22"),
            fix_suggestion: None,
            format_description: dart_taint_path_traversal_desc,
        }),
        _ => None,
    }
}

fn map_dart_taint_finding(
    meta: &DartTaintRuleMeta<'_>,
    source: &str,
    finding: dart_taint::TaintFinding,
) -> crate::Finding {
    crate::Finding {
        rule_id: meta.rule_id.to_string(),
        severity: meta.severity,
        cwe: meta.cwe.map(|s| s.to_string()),
        description: (meta.format_description)(
            &finding.source_description,
            &finding.sink_description,
        ),
        file: String::new(),
        line: finding.sink_line,
        column: finding.sink_column,
        end_line: finding.sink_end_line,
        end_column: finding.sink_end_column,
        snippet: get_source_line(source, finding.sink_start_byte),
        source_line: if finding.source_line == 0 {
            None
        } else {
            Some(finding.source_line)
        },
        source_description: Some(finding.source_description),
        sink_line: Some(finding.sink_line),
        sink_description: Some(finding.sink_description),
        fix_suggestion: meta.fix_suggestion.map(|s| s.to_string()),
        sink_start_byte: None,
        sink_end_byte: None,
        confidence: crate::default_confidence(),
        taint_hops: None,
        tags: vec![],
        crypto_algorithm: None,
        cnsa2_deadline: None,
        dep_name: None,
        dep_version: None,
        dep_ecosystem: None,
        dep_vulnerability_id: None,
        dep_fixed_version: None,
        dep_source: None,
        dep_vulnerability_severity: None,
        dep_path: vec![],
        dep_purl: None,
        crypto_material: None,
    }
}

/// Run every enabled Dart taint rule over `tree` in a single dispatch loop.
/// Mirrors `run_swift_taint_batched`.
pub fn run_dart_taint_batched(
    source: &str,
    tree: &tree_sitter::Tree,
    enabled_rule_ids: &HashSet<&str>,
) -> Vec<crate::Finding> {
    let mut findings = Vec::new();
    for (rule_id, spec) in dart_taint::dart_taint_rule_specs() {
        if !enabled_rule_ids.contains(rule_id) {
            continue;
        }
        let Some(meta) = dart_taint_meta(rule_id) else {
            continue;
        };
        for finding in dart_taint::analyze_tree(tree.root_node(), source, &spec, None) {
            findings.push(map_dart_taint_finding(&meta, source, finding));
        }
    }
    findings
}

/// Run a single Dart taint rule. Used by the rule structs' `check()` path for
/// direct unit tests; the scanner uses [`run_dart_taint_batched`].
fn run_dart_taint_single(
    rule_id: &str,
    source: &str,
    tree: &tree_sitter::Tree,
    spec: &dart_taint::TaintSpec,
) -> Vec<crate::Finding> {
    let Some(meta) = dart_taint_meta(rule_id) else {
        return Vec::new();
    };
    dart_taint::analyze_tree(tree.root_node(), source, spec, None)
        .into_iter()
        .map(|t| map_dart_taint_finding(&meta, source, t))
        .collect()
}

fn dart_spec_for(rule_id: &str) -> dart_taint::TaintSpec {
    dart_taint::dart_taint_rule_specs()
        .into_iter()
        .find(|(id, _)| *id == rule_id)
        .map(|(_, spec)| spec)
        .unwrap_or_default()
}

pub struct TaintSqlInjection;

impl_rule! {
    TaintSqlInjection,
    id = "dart/taint-sql-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-89"),
    description = "Tainted value reaches a raw SQL sink",
    language = Language::Dart,
    fn check(_self, source, tree) {
        run_dart_taint_single(_self.id(), source, tree, &dart_spec_for(_self.id()))
    }
}

pub struct TaintCommandInjection;

impl_rule! {
    TaintCommandInjection,
    id = "dart/taint-command-injection",
    severity = Severity::Critical,
    cwe = Some("CWE-78"),
    description = "Tainted value reaches an OS command sink",
    language = Language::Dart,
    fn check(_self, source, tree) {
        run_dart_taint_single(_self.id(), source, tree, &dart_spec_for(_self.id()))
    }
}

pub struct TaintPathTraversal;

impl_rule! {
    TaintPathTraversal,
    id = "dart/taint-path-traversal",
    severity = Severity::High,
    cwe = Some("CWE-22"),
    description = "Tainted value reaches a filesystem path sink",
    language = Language::Dart,
    fn check(_self, source, tree) {
        run_dart_taint_single(_self.id(), source, tree, &dart_spec_for(_self.id()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parser::parse_file;
    use crate::rules::Rule;
    use crate::Finding;

    fn findings_for(rule: &dyn Rule, source: &str) -> Vec<Finding> {
        let tree = parse_file(source, Language::Dart).expect("Dart fixture must parse");
        assert!(
            !tree.root_node().has_error(),
            "Dart test fixture must parse without errors:\n{source}"
        );
        rule.check(source, &tree)
    }

    #[test]
    fn flags_hardcoded_secret() {
        let hits = findings_for(
            &NoHardcodedSecret,
            "const apiKey = \"EXAMPLE-FAKE-CREDENTIAL-DO-NOT-USE-0000\";\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ignores_secret_read_from_environment() {
        let hits = findings_for(
            &NoHardcodedSecret,
            "final apiKey = \"${Platform.environment['API_KEY']}\";\n",
        );
        assert!(hits.is_empty(), "interpolated value is not hardcoded");
    }

    #[test]
    fn flags_process_run_with_dynamic_command() {
        let hits = findings_for(
            &NoCommandInjection,
            "void f(String userInput) {\n  Process.run(userInput, []);\n}\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ignores_process_run_with_literal_command() {
        let hits = findings_for(
            &NoCommandInjection,
            "void f() {\n  Process.run('ls', ['-la']);\n}\n",
        );
        assert!(hits.is_empty(), "fully literal invocation is safe");
    }

    #[test]
    fn ignores_process_run_routed_through_a_constant() {
        let hits = findings_for(
            &NoCommandInjection,
            "const cmd = 'ls';\nvoid f() {\n  Process.run(cmd, []);\n}\n",
        );
        assert!(hits.is_empty(), "const-folded literal is safe");
    }

    #[test]
    fn flags_md5_use() {
        let hits = findings_for(
            &NoWeakCrypto,
            "void f(List<int> bytes) {\n  var d = md5.convert(bytes);\n}\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ignores_sha256() {
        let hits = findings_for(
            &NoWeakCrypto,
            "void f(List<int> bytes) {\n  var d = sha256.convert(bytes);\n}\n",
        );
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_cleartext_http_url() {
        let hits = findings_for(
            &NoInsecureTransport,
            "void f() {\n  var u = Uri.parse('http://api.example.com/v1');\n}\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ignores_localhost_and_https() {
        let hits = findings_for(
            &NoInsecureTransport,
            "void f() {\n  var a = Uri.parse('http://localhost:8080/x');\n  var b = Uri.parse('https://api.example.com');\n}\n",
        );
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_disabled_certificate_validation() {
        let hits = findings_for(
            &NoTlsDisabled,
            "void f(HttpClient client) {\n  client.badCertificateCallback = (cert, host, port) => true;\n}\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ignores_real_certificate_pinning() {
        let hits = findings_for(
            &NoTlsDisabled,
            "void f(HttpClient client) {\n  client.badCertificateCallback = (cert, host, port) => host == 'pinned.example.com';\n}\n",
        );
        assert!(hits.is_empty(), "a computed callback is not a bypass");
    }

    #[test]
    fn flags_interpolated_raw_query() {
        let hits = findings_for(
            &NoSqlInjection,
            "void f(db, String id) {\n  db.rawQuery('SELECT * FROM t WHERE id = $id');\n}\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn flags_concatenated_raw_query() {
        let hits = findings_for(
            &NoSqlInjection,
            "void f(db, String id) {\n  db.rawQuery('SELECT * FROM t WHERE id = ' + id);\n}\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ignores_parameterised_query() {
        let hits = findings_for(
            &NoSqlInjection,
            "void f(db, String id) {\n  db.rawQuery('SELECT * FROM t WHERE id = ?', [id]);\n}\n",
        );
        assert!(hits.is_empty(), "placeholder query is the safe form");
    }

    #[test]
    fn flags_dynamic_file_path() {
        let hits = findings_for(
            &NoPathTraversal,
            "void f(String name) {\n  var f = File('/data/' + name);\n}\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ignores_literal_file_path() {
        let hits = findings_for(
            &NoPathTraversal,
            "void f() {\n  var f = File('/etc/config.yaml');\n}\n",
        );
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_unrestricted_webview_javascript() {
        let hits = findings_for(
            &NoWebviewJavascriptEnabled,
            "void f(controller) {\n  controller.setJavaScriptMode(JavaScriptMode.unrestricted);\n}\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn flags_insecure_random_token() {
        let hits = findings_for(
            &NoInsecureRandom,
            "void f() {\n  var sessionToken = Random().nextInt(999999);\n}\n",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ignores_secure_random() {
        let hits = findings_for(
            &NoInsecureRandom,
            "void f() {\n  var sessionToken = Random.secure().nextInt(999999);\n}\n",
        );
        assert!(hits.is_empty());
    }
}
