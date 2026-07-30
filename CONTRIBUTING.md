# Contributing to foxguard

## Adding a rule

Each language has its own rule file in `src/rules/`. To add a new rule:

1. Add a struct in the appropriate language file (e.g., `src/rules/javascript.rs`)
2. Use the `impl_rule!` macro to define rule metadata and the check body — see any existing rule for the pattern
3. Register it in `src/rules/mod.rs` inside `RuleRegistry::new()`
4. Add a test case to the corresponding fixture in `tests/fixtures/`
5. Regenerate the website rule inventory: `cargo run --bin gen_rules_ts > www/src/data/rules.ts`
6. Run `cargo test` and `cargo clippy -- -D warnings`

The `impl_rule!` macro (defined in `src/rules/mod.rs`) eliminates boilerplate — each rule is a one-liner for metadata plus the check logic. Look at any existing rule in `src/rules/go.rs` for the pattern.

The Rust registry is the single source of truth for rule metadata. `www/src/data/rules.ts` is generated from it by `src/bin/gen_rules_ts.rs` and must not be hand-edited. The `rule-inventory-check` CI job and the `rule_inventory` cargo test both fail if the committed file drifts from the generator output.

### Rust vs YAML rule packs

Use a YAML rule pack under `rules/<area>/<class>/` if the detection is Semgrep-shaped — `pattern-regex` / `pattern-not-regex` with `paths.include` / `paths.exclude`, scoped to a specific bug class or vendor corpus. Drop the YAML in place and rebuild; `include_dir!` snapshots `rules/` at compile time and `RuleRegistry::new()` registers it alongside the Rust core. See [`rules/README.md`](./rules/README.md) for the layout and calibration-test convention.

YAML rule IDs must use a pack-specific namespace, for example `kernel/dirty-frag/<rule-name>` or `acme/security/<rule-name>`. Do not use reserved built-in namespaces: `py/`, `js/`, `go/`, `java/`, `php/`, `ruby/`, `cs/`, `csharp/`, `swift/`, `kotlin/`, `rs/`, `rust/`, `config/`, or `manifest/`.

Add a Rust rule (per the steps above) when the detection needs cross-file taint, custom Rust types or traits, or non-trivial AST analysis that the Semgrep-compat surface can't express.

## Adding a language

Most of these sites are **not** enforced by the compiler. Missing one usually
means the language half-works in a way that looks fine — Dart shipped with a
grammar, a `Language` variant, and extension detection, yet every AST pattern
silently matched nothing for several releases. Work the list.

**Required — the compiler catches these:**

1. Add the tree-sitter grammar to `Cargo.toml`
2. Add a `Language` variant plus a `Display` arm in `src/lib.rs`
3. Add the grammar arm in `src/engine/parser.rs`
4. Add the `comment_markers` arm in `src/engine/scanner.rs`
5. Add slug / display name / array name in `src/bin/gen_rules_ts.rs`

**Required — silently wrong if missed:**

6. `detect_language` in `src/engine/scanner.rs` (else files are never scanned)
7. `map_language` in `src/rules/semgrep_compat.rs` (else YAML rules never load)
8. `REGEX_MODE_ALL_LANGUAGES` in `src/rules/semgrep_compat.rs`
9. `ALL_LANGUAGES` in `src/rules/generic_mode.rs`
10. The block-comment list in `src/engine/scanner.rs`, if the language has
    `/* */` (else `/* foxguard: ignore */` does nothing)
11. `LANGUAGE_ORDER` in `src/bin/gen_rules_ts.rs`, if the language will have
    Rust rules (else they never reach the website)
12. `RESERVED_RULE_ID_NAMESPACES` in `src/rules/semgrep_compat.rs`, so external
    YAML can't squat your rule-id namespace

**Check that AST patterns actually match.** Write a `languages: [<lang>]` rule
with a *statement-level* `pattern:` using both `$METAVAR` and `...`, and confirm
it fires. If the grammar can't parse a bare statement — or parses it into a
declaration node, as Dart does — add an arm to `prepare_pattern_for_grammar`
(`src/rules/semgrep_compat.rs`) and teach `first_meaningful_node` to unwrap it.
Do not rely on `has_error()` alone to decide whether wrapping is needed.

**Optional, per depth of support:**

13. `src/rules/<language>.rs` + `pub mod` + a `register_rules!` block in
    `src/rules/mod.rs`
14. Taint: `<language>_taint.rs`, a `TaintEngine` variant, an arm in
    `builtin_taint_specs_for_language`, a row in `TAINT_DISPATCH`
    (`src/engine/scanner.rs`), an arm plus `to_<lang>_spec` in
    `src/rules/semgrep_taint.rs`, **and** the language-detection match in the
    same file that gates which taint rules load
15. `metavariable-type:` support: `decl_type_for` and
    `metavariable_type_enforceable`

**Tests and docs:**

16. `parses_<lang>_without_errors` in `src/engine/parser.rs`
17. `tests/fixtures/vulnerable.<ext>` and `safe.<ext>`
18. A `MatrixRow` in `tests/cross_language_matrix.rs` (and bump the row count)
19. `tests/semgrep_parity_<lang>.rs`
20. Regenerate `www/src/data/rules.ts`
21. `vscode-extension/src/supportedFiles.ts` and `package.json`
22. Language counts in `README.md`, `ARCHITECTURE.md`, `Cargo.toml`,
    `docs/taint-tracking.md`, `COMPATIBILITY.md`

## Development

```sh
cargo build              # build
cargo test               # run tests
cargo clippy -- -D warnings  # lint
cargo fmt                # format
```

## Project structure

```
src/              # Rust source
  rules/          # One file per language (javascript.rs, python.rs, etc.)
  engine/         # Scanner, parser
  report/         # Terminal, JSON, SARIF output
  secrets.rs      # Secrets scanning
www/              # foxguard.dev (Astro)
  src/data/       # Rule data for the website
  src/content/    # Blog posts (markdown)
vscode-extension/ # VS Code extension
packages/npm/     # npm wrapper (downloads binary)
action/           # GitHub Action
benchmarks/       # Benchmark suite
```

## Releasing

```sh
./scripts/release.sh 0.6.1
```

This prepares a tag-driven release:

- bumps Cargo, npm, and VS Code extension versions
- refreshes the tracked VS Code lockfile
- runs the verification suite
- commits the release metadata
- pushes `main` and the `v*` tag

The GitHub `Release` workflow then:

- verifies the tag matches all package versions
- builds the release binaries
- creates the GitHub Release
- publishes crates.io, npm, and the VS Code extension

For the full runbook and recovery rules, see [`RELEASING.md`](./RELEASING.md).

Required GitHub repository secrets:

- `CARGO_REGISTRY_TOKEN`
- `NPM_TOKEN`
- `VSCE_PAT`

## Pull requests

- One feature or fix per PR
- Include tests for new rules
- Run `cargo fmt` and `cargo clippy` before submitting
- If you added or modified rules, regenerate `www/src/data/rules.ts` with `cargo run --bin gen_rules_ts > www/src/data/rules.ts` and commit the result
