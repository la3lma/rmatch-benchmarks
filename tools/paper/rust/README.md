# Rust `regex` paper adapter

[main.rs](main.rs) follows the `rust/regex` runner in the
[POPL 2025 RE# artifact](https://zenodo.org/records/13937348).
[Cargo.toml](Cargo.toml) pins `regex` 1.10.2 and `regex-automata` 0.4.3.
[Cargo.lock](Cargo.lock) preserves the artifact's six engine dependency
versions and checksums. Build from the repository root with a Rust toolchain
that reads Cargo lockfile version 4.

```sh
cargo build --locked --release --manifest-path tools/paper/rust/Cargo.toml
tools/paper/rust/target/release/paper-rust "$CASE_DIR" "$WARMUP_MS" "$MEASURE_MS"
```

The adapter compiles the entire pattern as one expression with
`regex_automata::meta::Regex::builder().build_many`. The 100 MiB NFA limit,
default DFA cache and byte-oriented matching follow Rebar. Input files
must be valid UTF-8. The Unicode flag controls character classes and case
folding independently of the engine's byte mode. In ASCII mode, matches can
split a UTF-8 character. The case-insensitive flag comes from `case.txt`.

Each timed scan uses `find_iter` to count matches or sum their **byte lengths**.
The replay reports half-open byte offsets. Matches are leftmost-first and
non-overlapping. For example, `a|aa` on `aaa` finds three single letters.
The [RE# adapter](../resharp/README.md) finds two matches. Verify the actual
spans after converting offsets to common units, even when totals agree.
