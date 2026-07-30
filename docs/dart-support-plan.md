# Dart support: implementation plan

Status: proposal. Covers (A) SCA — `pubspec.lock` dependency vulnerabilities via
OSV's `Pub` ecosystem, and (B) SAST — real AST pattern matching for Dart through
the Semgrep-compatible bridge, plus a Rust rule set and an intra-file taint
engine.

## Current state

Dart is **half-wired**. Everything structural exists; the matching layer does not.

Already present:

| Touchpoint | File | State |
| --- | --- | --- |
| Cargo dependency | `Cargo.toml` (`tree-sitter-dart = "0.2"`) | done |
| `Language::Dart` variant + `Display` | `src/lib.rs:76`, `src/lib.rs:119` | done |
| Grammar wiring | `src/engine/parser.rs:49` | done |
| `.dart` extension → language | `src/engine/scanner.rs:478` | done |
| Comment prefixes (`//`, `/*`) | `src/engine/scanner.rs:861` | done |
| `languages: [dart]` YAML mapping | `src/rules/semgrep_compat.rs:2542`, `:2602` | done |
| Generic-mode fan-out | `src/rules/generic_mode.rs:86` | done |
| Registry-coverage accounting | `src/bin/registry_coverage.rs:160` | done |
| Website rule export (`dartRules`) | `src/bin/gen_rules_ts.rs:67,105,141` | done |

Missing or wrong:

| Touchpoint | File | Consequence today |
| --- | --- | --- |
| AST pattern matching | `src/rules/semgrep_compat.rs:1243` | **the blocker** — see below |
| Block-comment ignore | `src/engine/scanner.rs:798` | `/* foxguard: ignore */` silently does nothing in `.dart` (Dart has `/* */`; this is a live bug independent of the rest) |
| `LANGUAGE_ORDER` | `src/bin/gen_rules_ts.rs:17` | `dartRules` never emitted to the website, even though the export name exists at `:141` |
| Reserved namespace | `RESERVED_RULE_ID_NAMESPACES`, `src/rules/semgrep_compat.rs:3099` | `dart/` is not reserved, so external YAML can squat the built-in namespace |
| `pubspec.lock` | `src/deps.rs:359` | no Dart SCA at all |
| Manifest detection | `src/engine/scanner.rs:409` | manifest/PQC rules never see pub files |
| `TAINT_DISPATCH` | `src/engine/scanner.rs:96` | no taint |
| YAML taint bridge | `src/rules/semgrep_taint.rs:3498` | `mode: taint` YAML rules unsupported for Dart |
| Rust rules | `src/rules/dart.rs` (absent) | zero built-in Dart rules |
| Taint engine | `src/rules/dart_taint.rs` (absent) | — |
| Editor support | `vscode-extension/src/supportedFiles.ts:4` | `.dart` absent; extension skips Dart files |
| Docs | `COMPATIBILITY.md:146`, `README.md:29`, `Cargo.toml` description | Dart unlisted |
| Coverage matrix | `tests/cross_language_matrix.rs` | no Dart row |

### The blocker, measured

Built `target/release/foxguard` at `2bb6d3b` and ran a scratch rule pack against
a Dart file. Results:

- `pattern-regex: 'print\('` → **fires**.
- `pattern: print(...)` → **0 matches**.
- `pattern: Process.run($CMD, ...)` → **0 matches**.
- `pattern: var $X = await http.get(...);` → **0 matches**.
- `pattern: "import 'dart:io';"` → **fires** (top-level declaration).
- `pattern: |` / `void main() { ... }` → **fires** (top-level declaration).

So the existing `test_dart_pattern_loads_and_matches`
(`src/rules/semgrep_compat.rs:5524`) passes only because it asserts on
`pattern-regex`. Dart AST support is untested and non-functional for the
statement/expression patterns that make up nearly every real registry rule.

### Root cause

Three distinct grammar interactions, confirmed by dumping `tree-sitter-dart`
parses directly:

**1. Bare statements parse "successfully" into the wrong node kind.**
`prepare_pattern_for_grammar` (`src/rules/semgrep_compat.rs:1243`) only wraps a
pattern when the bare parse has errors — that is how the Go arm decides to inject
`package _` / `func _() { … }`. Dart defeats this heuristic:

```
=== "print(x);" ===
has_error: false
source_file
  external_function_declaration
    function_signature
      identifier "print"
      formal_parameter_list "(x)"
```

`print(x);` is a valid top-level *external function declaration* in Dart. The
pattern compiles cleanly to `function_signature` and is then compared against
`call_expression` nodes in the target — a kind mismatch, so zero matches, no
error, no warning. Wrapping it makes it the right kind:

```
=== "void _() { print(x); }" ===
has_error: false
  function_declaration
    function_signature "void _()"
    function_body
      block
        expression_statement
          call_expression "print(x)"
            identifier "print"
            arguments "(x)"
```

`has_error()` is therefore **not** a usable trigger for Dart. The wrap decision
has to be made on the resulting node *kind*, not on parse success.

**2. `...` is a hard parse error inside argument lists.** Dart's `...` spread
operator is only legal in collection literals, so `print(...)` yields `ERROR`
nodes, and `Process.run($CMD, ...)` degrades even worse — the whole statement
reinterprets as an `object_pattern` (Dart 3 pattern matching):

```
ERROR "Process.run($CMD, ...)"
  object_pattern
    type_identifier "Process"
    type_identifier "run"
    constant_pattern "$CMD"
    ERROR "..."
```

Go already solves this with `GO_ELLIPSIS_PLACEHOLDER`
(`src/rules/semgrep_compat.rs:1234`), and `is_ellipsis_pattern`
(`:2074`) already recognises that placeholder. Verified the same substitution
parses cleanly under Dart:

```
=== "void _() { print(__foxguard_semgrep_ellipsis); }" ===
has_error: false
  … call_expression "print(__foxguard_semgrep_ellipsis)"
       identifier "print"
       arguments "(__foxguard_semgrep_ellipsis)"
```

**3. `$X` metavariables need *no* rewriting — except inside strings.**
Unlike Go, `$` is a legal Dart identifier character, so `var $X = 1;` parses to
`identifier "$X"` directly. But inside a string literal, `$` is interpolation:

```
"$a b"  →  string_literal
             template_substitution
               "$" (anon)
               identifier_dollar_escaped "a"
             template_chars_double_single " b"
```

A pattern like `"SELECT $TABLE"` therefore parses as an interpolation node, not
as a literal containing a metavariable. This affects string-shaped patterns only
and is called out as a known limitation below rather than solved in phase 1.

## Phase A — SCA: `pubspec.lock` → OSV `Pub`

Self-contained and independent of the SAST work; ship it first.

OSV's `Pub` ecosystem is live and populated — verified against the real API:

```
POST api.osv.dev/v1/query {"package":{"name":"dio","ecosystem":"Pub"},"version":"4.0.0"}
→ GHSA-9324-jv53-9cc8 (CVE-2021-31402, CRLF injection), fixed 5.0.0

POST … {"package":{"name":"http","ecosystem":"Pub"},"version":"0.13.0"}
→ GHSA-4rgh-jx4f-qfcq (CVE-2020-35669, header injection), fixed 0.13.3
```

Advisories carry `purl: pkg:pub/<name>` and use `"type": "ECOSYSTEM"` ranges.

### A1. Lockfile kind and parser — `src/deps.rs`

1. Add `LockfileKind::Pubspec`; register `"pubspec.lock"` in `lockfile_kind`
   (`src/deps.rs:359`) and dispatch in `parse_lockfile_packages` (`:372`).
2. Write `parse_pubspec_lock`. The format is YAML:

   ```yaml
   packages:
     dio:
       dependency: "direct main"
       description:
         name: dio
         sha256: "…"
         url: "https://pub.dev"
       source: hosted
       version: "5.4.0"
   sdks:
     dart: ">=3.0.0 <4.0.0"
   ```

   Parse with `serde_yaml_ng` (already a dependency). Emit a `PackageRef` only
   when `source == "hosted"` — this mirrors the `crates.io-index` guard in
   `parse_cargo_lock` (`:397`) and correctly skips `git`, `path`, and `sdk`
   dependencies, which have no OSV coverage and would otherwise produce
   phantom packages. Prefer `description.name` over the map key when present
   (they differ under dependency overrides).
3. Span reporting: reuse `find_name_version_offset` / `find_pattern_span`
   against the `version: "x.y.z"` line so findings point at the pinned version
   rather than the file head.

### A2. Ecosystem plumbing — `src/deps.rs`

4. `package_purl` (`:743`): add `"Pub" => format!("pkg:pub/{name}@{version}")`.
   Without this the fallback is `pkg:generic/…`, which breaks CycloneDX output
   and any purl-keyed advisory matching.
5. **`compare_ecosystem_versions` (`:1302`) — do not skip this.** It currently
   returns `None` for anything that is not PyPI / npm / crates.io. Pub
   advisories use `ECOSYSTEM` ranges, which route here, so a `None` means every
   Dart advisory silently fails to match and the scanner reports clean. Pub
   versions are semver 2.0, so add `Pub` to the `compare_semver_versions` arm
   alongside npm.
6. `normalize_package_name` (`:717`): pub.dev names are already lowercase
   `[a-z0-9_]`, so the `_ => name.to_string()` default is correct. No change —
   noted so it is not "fixed" into something wrong.
7. `ecosystems_equal` (`:1265`): no alias needed; OSV and our string are both
   `Pub`.

### A3. Manifest-language detection — `src/engine/scanner.rs`

8. Add `"pubspec.lock"` to the exact-filename match in `detect_config_language`
   (`:409`) so the manifest rule set (`src/rules/manifest.rs`, including the PQC
   dependency checks) sees it. Consider `pubspec.yaml` too — it is the
   declaration file and is the right target for "manifest declares X" rules,
   though it is deliberately *not* a lockfile and must stay out of
   `lockfile_kind` (unpinned ranges → false version matches).
9. Optionally add a `PubspecLockPqCrypto` rule alongside the existing
   `CargoLockPqCrypto` / `PnpmLockPqCrypto` family in `src/rules/manifest.rs`,
   keyed by `applies_to_filename = "pubspec.lock"`, seeded with pub PQ
   packages (`pointycastle`, `cryptography`, `oqs`-bindings).

### A4. Tests and docs

10. `tests/fixtures/deps/pubspec.lock` — a fixture with a hosted package, a git
    package, and a path package, asserting only the hosted one is extracted.
11. Extend `parses_supported_lockfiles` (`src/deps.rs:1455`) and add a
    version-comparison test pinning the `dio 4.0.0 < 5.0.0` case.
12. `docs/dependency-scanning.md` (already stale — it omits `yarn.lock`) and the
    "six lockfile formats" claim in `www/src/content/blog/why-we-ship-a-cbom.md:26`.

Note: an in-flight worktree at `.claude/worktrees/bazel-java-sca/` is adding
Java/Bazel SCA. Both touch `lockfile_kind`, `parse_lockfile_packages`,
`package_purl`, and `compare_ecosystem_versions` — coordinate or rebase to avoid
a four-way conflict in `src/deps.rs`.

## Phase B — SAST: make Dart AST patterns actually match

### B1. Grammar preparation — `src/rules/semgrep_compat.rs`

13. Generalise the two Go constants. `GO_ELLIPSIS_PLACEHOLDER` (`:1234`) is
    already consumed language-neutrally by `is_ellipsis_pattern` (`:2082`);
    rename to `SEMGREP_ELLIPSIS_PLACEHOLDER` and leave `GO_METAVAR_PREFIX`
    Go-specific (Dart does not need it — `$X` is a valid Dart identifier).
14. Add a `Language::Dart` arm to `prepare_pattern_for_grammar` (`:1243`):

    - Replace `...` with the ellipsis placeholder **unconditionally** — it is a
      parse error in every statement position, and the placeholder is an inert
      identifier elsewhere. Guard the collection-literal spread case (`[...a]`)
      if a rule ever needs it; out of scope for phase 1.
    - Then decide the wrapper on **node kind, not `has_error()`**. Parse the
      bare source; if `first_meaningful_node` yields a top-level declaration
      kind (`class_declaration`, `import_or_export`, `enum_declaration`,
      `mixin_declaration`, `extension_declaration`, `function_declaration`,
      or a genuine top-level `function_signature` *with* a return type), keep
      it bare. Otherwise — including the `external_function_declaration` /
      bare-`function_signature` case that a call expression degrades into —
      wrap in `void _() { <pattern> }` and re-parse.
    - If the wrapped form still errors, fall back to a class-member wrapper
      `class _ { void _() { <pattern> } }` for patterns that are only valid
      inside a class body.

    The `external_function_declaration` misparse is the single most important
    detail here: a naive port of the Go arm will compile without warning and
    match nothing, exactly as today.

15. Teach `first_meaningful_node` (`:1486`) to unwrap the synthetic Dart
    wrapper, mirroring the existing Go `func _()` unwrap (`:1512`). Dart's shape
    is `function_declaration → function_signature (name `_`) + function_body →
    block → <stmt>`, so the drill-down differs from Go's `statement_list`. Gate
    on the `_` name so user-supplied function patterns are untouched.

### B2. Node-kind coverage

16. `SCOPE_KINDS` (`:2152`) already contains `block`, `class_body`,
    `function_body`, `source_file`, and `method_declaration`. Verify whether
    Dart's `class_member` wrapper node needs adding for declaration visibility.
17. `opens_new_named_scope` (`:1927`) bounds deep block-`...` search. Add Dart's
    `function_declaration`, `method_declaration`, `class_declaration`,
    `mixin_declaration`, and `extension_declaration` so a `...` inside one
    function body does not leak into a sibling. Dart closures should stay
    transparent, matching the existing lambda treatment.
18. `metavariable_type_enforceable` (`:744`): Dart is statically typed and
    `formal_parameter` carries a `type` child (confirmed: `formal_parameter →
    type → type_identifier "String"`, `identifier "s"`), so a `Language::Dart`
    arm in `decl_type_for` (`:2213`) is worthwhile — but it is a **follow-up**,
    not phase 1. Leaving Dart out means `metavariable-type:` rules are skipped
    rather than silently over-matching, which is the safe default.

### B3. Rust rule set — `src/rules/dart.rs`

19. New module following `src/rules/swift.rs` (1051 lines) as the closest
    template: same `impl_rule!` macro, same per-rule fixture tests. Registration
    goes in `src/rules/mod.rs` — `pub mod dart;` near `:37` and the rule structs
    in the `RuleRegistry::new()` list near `:679`.
20. Reserve the `dart/` namespace in `RESERVED_RULE_ID_NAMESPACES`
    (`src/rules/semgrep_compat.rs:13`) so external YAML packs cannot collide
    with built-in ids. The list is currently `py, js, go, java, php, ruby, cs,
    csharp, swift, kotlin, rs, rust, config, manifest` — note `scala/`,
    `solidity/`, `apex/`, and `bash/` are already missing despite having Rust
    rules, so this is a pre-existing gap worth closing in the same pass.
21. Add `Language::Dart` to `LANGUAGE_ORDER` (`src/bin/gen_rules_ts.rs:17`).
    Without it the `dartRules` export at `:141` is never populated and the rules
    are invisible on foxguard.dev.
22. Add `Language::Dart` to the block-comment ignore list
    (`src/engine/scanner.rs:798`) — Dart uses `/* */`, so
    `/* foxguard: ignore */` should work. This is a standalone bug fix that can
    land immediately, ahead of everything else.
23. Candidate rules, aimed at Flutter/Dart's actual risk surface:
    - `dart/no-hardcoded-secret` — API keys and tokens in `const`/`final`.
    - `dart/no-command-injection` — `Process.run` / `Process.start` /
      `Process.runSync` with a non-literal command.
    - `dart/no-weak-crypto` — `package:crypto` `md5` / `sha1`.
    - `dart/no-insecure-transport` — `http://` URLs in `Uri.parse`,
      `http.get`, `dio.get`.
    - `dart/no-tls-disabled` — `badCertificateCallback: (_, __, ___) => true`
      on `HttpClient`, the canonical Flutter TLS-bypass idiom.
    - `dart/no-sql-injection` — `sqflite` `rawQuery` / `rawInsert` /
      `rawUpdate` / `rawDelete` with a concatenated or interpolated string.
    - `dart/no-path-traversal` — `File(...)` / `Directory(...)` built from
      request-derived input.
    - `dart/no-webview-js-enabled` — `webview_flutter` with
      `JavaScriptMode.unrestricted` plus an untrusted URL.
    - `dart/no-insecure-storage` — secrets written to `SharedPreferences`
      rather than `flutter_secure_storage`.
    - `dart/no-debug-print-secret` — `print` / `debugPrint` of a
      credential-named variable.

    Node kinds are confirmed against the grammar: `call_expression` with
    `member_expression` callee and an `arguments` child;
    `additive_expression` for `+` concatenation; `string_literal` →
    `template_substitution` for `"$x"` interpolation;
    `initialized_variable_definition` for `var q = …`;
    `assignment_expression` with `assignable_expression` target.

24. Regenerate `www/src/data/rules.ts` via `src/bin/gen_rules_ts.rs` — CI
    enforces no drift (`CONTRIBUTING.md:16`, `tests/rule_inventory.rs`).

### B4. Taint engine — `src/rules/dart_taint.rs`

25. New module modelled on `src/rules/swift_taint.rs` (663 lines): intra-file,
    intraprocedural, flow-insensitive, collapse-to-clean sanitizers. Four
    registration points, all easy to miss:
    - `TaintEngine::Dart` variant (`src/rules/mod.rs:63`)
    - arm in `builtin_taint_specs_for_language` (`src/rules/mod.rs:984`)
    - row in `TAINT_DISPATCH` (`src/engine/scanner.rs:96`), in the
      **intra-file** group alongside Swift/Scala/Apex
    - arm in `check_with_context` (`src/rules/semgrep_taint.rs:3498`) plus a
      `to_dart_spec(&GenericSpec)` converter, mirroring `to_swift_spec`
      (`semgrep_taint.rs:2818`). This is what makes `mode: taint` **YAML** rules
      work for Dart; the Rust specs work without it.
26. The Swift engine's `STRING_CONSTRUCTION_SENTINEL` idiom transfers directly —
    Dart's `additive_expression` and `template_substitution` are the exact
    analogues of Swift's `additive_expression` and `line_string_literal`
    interpolation, so treating "string built by interpolation or by
    concatenation with a non-literal operand" as a low-confidence source is the
    right starting shape.
27. Sources: `HttpRequest.uri.queryParameters`, `request.body`,
    `Platform.environment`, `stdin.readLineSync()`, shelf `Request` params,
    `TextEditingController.text`, deep-link / `Uri` query params.
    Sinks: `Process.run`/`start`, `rawQuery` family, `File`/`Directory` paths,
    `WebViewController.loadRequest`, `Uri.parse` in an outbound call (SSRF).
    Sanitizers: `int.parse` / `num.parse`, `Uri.encodeComponent`,
    allow-list membership checks.
28. Cross-file taint (`src/rules/cross_file.rs`) is explicitly **out of scope** —
    it is wired for 8 languages today and Dart should land intra-file first,
    matching how Swift, Scala, Solidity, Bash, and Apex shipped.

### B5. Tests

29. `tests/semgrep_parity_dart.rs` — mirrors `tests/semgrep_parity_kotlin.rs`,
    using the shared `tests/common/semgrep_parity_harness.rs` (it skips when
    `semgrep` is not on PATH). Must include at least one **statement-level** and
    one **expression-level** pattern with both `$METAVAR` and `...`, which is
    precisely what is broken today.
30. Replace the misleading `test_dart_pattern_loads_and_matches`
    (`src/rules/semgrep_compat.rs:5524`) — it asserts `pattern-regex` while
    claiming to test Dart patterns. Keep a regex case, add real AST cases.
31. `tests/fixtures/vulnerable.dart` + `tests/fixtures/safe.dart`, and
    `tests/fixtures/vulnerable_dart_taint.dart` +
    `tests/fixtures/safe_dart_taint.dart`, following the existing naming
    convention.
32. Add a `MatrixRow` for Dart in `tests/cross_language_matrix.rs` (and the
    secret-fixture template at `:361`). `parses_dart_without_errors` already
    exists at `src/engine/parser.rs:194`.
33. Add `.dart` to `vscode-extension/src/supportedFiles.ts:4` and the
    `languages` ids in `vscode-extension/package.json`. That list currently lags
    core badly — `.scala`, `.hs`, `.dart`, `.sol` are all missing — so scope this
    to Dart or fix the whole list deliberately.

## Documentation

34. `README.md:29` (12 → 13 source languages), `README.md:30` (14 → 15 taint
    languages), `ARCHITECTURE.md:3` and `:21`, `docs/taint-tracking.md:15` and
    `:39`, `COMPATIBILITY.md:146` language mapping list, `Cargo.toml`
    `description` ("12 source languages"), `www/src/data/compare.ts:6`,
    `www/src/pages/github.astro:82`, `CONTRIBUTING.md` language checklist.
    Blog posts under `www/src/content/blog/` are dated artifacts — leave alone.
35. `COMPATIBILITY.md` — record the string-interpolation metavariable limitation
    from root-cause item 3.
36. `CONTRIBUTING.md:26-34` "Adding a language" is a 7-step list that is missing
    roughly 15 of the real touchpoints (`detect_language`, `comment_markers`,
    `LANGUAGE_ORDER`, `ALL_LANGUAGES`, `REGEX_MODE_ALL_LANGUAGES`,
    `TAINT_DISPATCH`, the cross-language matrix, the vscode extension, …).
    Worth correcting while this is fresh — the omissions are exactly why Dart
    ended up half-wired.

## Sequencing

0. **Quick fix, no dependencies** — step 22 (block-comment ignore). One line.
1. **Phase A** (SCA) — independent, small, immediately shippable. Steps 1–12.
2. **B1 + B2** (grammar prep) — the unblock. Land with parity tests (29, 30)
   before any rules exist, so the rules are written against a working matcher.
3. **B3** (Rust rules) — steps 19–24.
4. **B4** (taint) — steps 25–28.
5. **Tests + docs** — steps 31–36, folded into the PRs that create the surface.

Splitting B1 from B3 matters: writing rules first against a matcher that
silently returns zero matches produces rules that look correct, pass no
meaningful test, and ship broken. The `external_function_declaration` misparse
means the failure mode is *silence*, not a test error.

## Estimate

| Phase | Scope | Rough size |
| --- | --- | --- |
| 0 | block-comment fix | 1 line + test |
| A | pubspec.lock SCA | ~150 lines + fixture |
| B1/B2 | grammar prep | ~120 lines, high care |
| B3 | 10 Rust rules | ~900 lines, follows `swift.rs` |
| B4 | taint engine | ~700 lines + `to_dart_spec` |
| Docs/tests | — | ~300 lines |

## Known limitations to document, not fix

- `$X` inside a Dart string literal parses as interpolation
  (`template_substitution`), so `pattern: "SELECT $TABLE"` will not bind
  `$TABLE`. Workaround is `pattern-regex` or `metavariable-regex` on the
  enclosing expression.
- Dart 3 record and pattern-matching syntax overlaps with Semgrep's pattern
  syntax in ways that can reinterpret a pattern (see the `object_pattern`
  misparse above). The placeholder substitution in B1 removes the observed
  case; others may surface.
- `metavariable-type:` is unsupported for Dart until `resolve_declared_type`
  gains an arm (item 16); such rules are skipped, not silently loosened.
