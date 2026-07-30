//! Dart Semgrep parity micro-pattern suite.
//!
//! Mirrors `tests/semgrep_parity_kotlin.rs`. These tests exist because Dart AST
//! pattern matching was silently broken: a bare Dart statement such as
//! `print(x);` parses **without error** into an `external_function_declaration`,
//! so the `has_error()`-based wrapping heuristic never fired and every
//! statement/expression pattern compiled to a node kind that could not match.
//! Only `pattern-regex` worked. The cases below are therefore deliberately
//! statement- and expression-level, with both `$METAVAR` and `...`.
//!
//! Semgrep comparison runs only when `semgrep` is on PATH; the suite stays
//! green in restricted environments.

mod common;

use common::semgrep_parity_harness::{foxguard_findings, skip_if_semgrep_missing, write_file};
use tempfile::TempDir;

/// The Dart fixture shared by the pattern tests. The `Process.run` call is on
/// line 5, `db.rawQuery` on line 6, and `print` on line 7.
const FIXTURE: &str = "import 'dart:io';\n\
\n\
Future<void> handler(String userInput, db) async {\n\
  final cmd = userInput;\n\
  await Process.run(cmd, []);\n\
  await db.rawQuery('SELECT 1');\n\
  print(cmd);\n\
}\n";

fn compare_with_semgrep(
    repo: &std::path::Path,
    rules: &std::path::Path,
    target: &str,
    foxguard: &[common::semgrep_parity_harness::NormalizedFinding],
) {
    if skip_if_semgrep_missing() {
        return;
    }
    use common::semgrep_parity_harness::semgrep_findings;
    let semgrep = semgrep_findings(repo, rules, target);
    if semgrep.is_empty() {
        return;
    }
    let foxguard_lines: std::collections::BTreeSet<_> =
        foxguard.iter().map(|f| (&f.path, f.line)).collect();
    let semgrep_lines: std::collections::BTreeSet<_> =
        semgrep.iter().map(|f| (&f.path, f.line)).collect();
    assert_eq!(
        foxguard_lines, semgrep_lines,
        "foxguard and semgrep disagree on the Dart finding locations"
    );
}

/// A bare call pattern with an argument ellipsis must match a call expression.
/// This is the exact shape that matched nothing before the Dart arm was added
/// to `prepare_pattern_for_grammar`.
#[test]
fn test_parity_dart_call_pattern_with_ellipsis() {
    let repo = TempDir::new().expect("failed to create temp dir");
    let rules = write_file(
        repo.path(),
        "rules/print.yaml",
        r#"
rules:
  - id: dart-print-call
    languages: [dart]
    severity: WARNING
    message: "Avoid print in production code"
    pattern: print(...)
"#,
    );
    write_file(repo.path(), "handler.dart", FIXTURE);

    let foxguard = foxguard_findings(repo.path(), &rules, "handler.dart");
    assert!(
        !foxguard.is_empty(),
        "foxguard must match `print(...)` in Dart; got no findings"
    );
    assert!(
        foxguard.iter().any(|f| f.line == 7),
        "expected a finding on line 7 (the print call); got: {foxguard:?}"
    );

    compare_with_semgrep(repo.path(), &rules, "handler.dart", &foxguard);
}

/// A metavariable argument combined with an ellipsis. `...` is a hard parse
/// error inside a Dart argument list, and `Process.run($CMD, ...)` used to
/// degrade into a Dart 3 `object_pattern`.
#[test]
fn test_parity_dart_metavariable_argument() {
    let repo = TempDir::new().expect("failed to create temp dir");
    let rules = write_file(
        repo.path(),
        "rules/process.yaml",
        r#"
rules:
  - id: dart-process-run
    languages: [dart]
    severity: ERROR
    message: "Review Process.run invocation"
    pattern: Process.run($CMD, ...)
"#,
    );
    write_file(repo.path(), "handler.dart", FIXTURE);

    let foxguard = foxguard_findings(repo.path(), &rules, "handler.dart");
    assert!(
        !foxguard.is_empty(),
        "foxguard must match `Process.run($CMD, ...)` in Dart; got no findings"
    );
    assert!(
        foxguard.iter().any(|f| f.line == 5),
        "expected a finding on line 5 (the Process.run call); got: {foxguard:?}"
    );

    compare_with_semgrep(repo.path(), &rules, "handler.dart", &foxguard);
}

/// A metavariable *receiver* with a method call — the shape most registry rules
/// use.
#[test]
fn test_parity_dart_metavariable_receiver() {
    let repo = TempDir::new().expect("failed to create temp dir");
    let rules = write_file(
        repo.path(),
        "rules/rawquery.yaml",
        r#"
rules:
  - id: dart-raw-query
    languages: [dart]
    severity: ERROR
    message: "Review raw SQL"
    pattern: $DB.rawQuery(...)
"#,
    );
    write_file(repo.path(), "handler.dart", FIXTURE);

    let foxguard = foxguard_findings(repo.path(), &rules, "handler.dart");
    assert!(
        foxguard.iter().any(|f| f.line == 6),
        "expected a finding on line 6 (the rawQuery call); got: {foxguard:?}"
    );

    compare_with_semgrep(repo.path(), &rules, "handler.dart", &foxguard);
}

/// `mode: taint` parity for Dart: an interpolated string reaching `rawQuery`.
/// Exercises the YAML taint bridge (`to_dart_spec`), not just the Rust specs.
#[test]
fn test_parity_taint_mode_dart_interpolation_to_raw_query() {
    let repo = TempDir::new().expect("failed to create temp dir");
    let rules = write_file(
        repo.path(),
        "rules/taint.yaml",
        r#"
rules:
  - id: dart-taint-sql-injection
    mode: taint
    languages: [dart]
    severity: ERROR
    message: "Tainted value flows to rawQuery"
    pattern-sources:
      - pattern: stdin.readLineSync(...)
    pattern-sinks:
      - pattern: $DB.rawQuery(...)
"#,
    );
    // The sink call is on line 4.
    write_file(
        repo.path(),
        "Handler.dart",
        "void handler(db) {\n  var name = stdin.readLineSync();\n  var q = \"SELECT * FROM t WHERE n = '$name'\";\n  db.rawQuery(q);\n}\n",
    );

    let foxguard = foxguard_findings(repo.path(), &rules, "Handler.dart");
    assert!(
        !foxguard.is_empty(),
        "foxguard must detect the Dart taint flow (stdin.readLineSync → rawQuery); got no findings"
    );
    assert!(
        foxguard.iter().any(|f| f.line == 4),
        "foxguard finding should be on line 4 (the sink); got: {foxguard:?}"
    );

    compare_with_semgrep(repo.path(), &rules, "Handler.dart", &foxguard);
}
