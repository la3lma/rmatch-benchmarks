# RE# paper adapter

[Program.cs](Program.cs) runs **RE# 1.0.6 on .NET 10.0.11**. This is the
[RC2 survey](../../occasional/resharp/REVIEW.md) engine applied to the
[POPL 2025 benchmark models](https://zenodo.org/records/13937348).
The original artifact targeted .NET 9 and included its own RE# assemblies.
The [build script](../build_resharp.py) verifies the RC2 project, package
lock and engine assembly hashes.

With SDK 10.0.400 installed in `$WORK/sdk`, run from the repository root.
If the pinned SDK is on `PATH` instead, use `dotnet` in the final command.

```sh
python3 -B tools/occasional/resharp/fsharp.py --fetch
python3 -B tools/paper/build_resharp.py "$WORK"
"$WORK/sdk/dotnet" exec --roll-forward Disable --fx-version 10.0.11 \
  "$WORK/bin/Driver.dll" "$CASE_DIR" "$WARMUP_MS" "$MEASURE_MS"
```

The adapter decodes UTF-8 strictly and preserves line endings. It registers
one expression using `HighThroughputDefaults`. `Regex.FromRegex` handles
ordinary literals such as `_`, `&` and `~`. The two case flags set
`IgnoreCase` and `UseDotnetUnicode`. Turning off .NET Unicode classes still
leaves a UTF-16 input, so a dot can behave differently from a byte search.

Each timed scan uses `Count` for the count model or sums the **UTF-16 lengths**
returned by `ValueMatches` for the count-spans model. The untimed replay
uses `ValueMatches` for both and reports half-open UTF-16 offsets.
RE# selects leftmost-longest matches without overlap. Compare replayed spans
with the [Rust adapter](../rust/README.md) after accounting for the different
offset units and alternation semantics.
