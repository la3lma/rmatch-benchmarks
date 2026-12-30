# Java Pattern and rmatch RC2 fixture preparation

The experiment uses the signed Maven Central core artifact for `no.rmz:rmatch:3.0.0-RC2`. The JAR in the RC2 release bundle matches the released artifact digest in manifest.json. Its SHA-256 is `eb2e44e70b2719abd9b7aeafa899e1996a81636dc03c7b49298397307c1758ec`.

## Recreate offline

Use Python 3.11 or newer. The five source URLs and required SHA-256 values are in [manifest.json](manifest.json). Supply unchanged local copies. No new downloads are performed by these scripts.

```sh
python3 -B prepare.py --out "$NEW_DIRECTORY" \
  --book wuthr10.txt --vocab real-words-in-wuthering-heights.txt \
  --toml gitleaks.toml --rust rust-src-tools-3b0d4813.txt --jar rmatch-3.0.0-RC2.jar
cmp manifest.json "$NEW_DIRECTORY/fixtures/manifest.json"
```

The preparation script creates core.jar and fixtures/ under the destination. It refuses modified sources or an existing fixtures directory. Preserve the book's embedded notices. Keep corpus data and generated extracts in private scratch.

## What the answers mean

| Fixture | Registrations | Input | Expected output |
|---|---:|---|---:|
| wuthering-1k | 1,000 | Whole book, 675,259 bytes | 9,073 spans |
| wuthering-10k | 10,000 | Same whole book | 164,429 spans |
| gitleaks | 221 | 239,738 complete ASCII records | 14 pairs |
| gitleaks-sample | 221 | 7,506 deliberately enriched records | 14 pairs |
| sanity-words | 6 | Synthetic Unicode and overlap control | 29 spans |
| sanity-rules | 221 | 11 synthetic records | 8 pairs |

Each directory has original patterns.txt, names.txt, input.txt, gold.count and gold.sha. The digest covers a headerless stream of sorted big-endian unsigned 32-bit tuples. The runner generates hits.bin separately and checks its bytes before measuring. Names are one per line in registration order. Preserve whitespace.

**Dictionary.** We deduplicate the vocabulary, keep entries made of ASCII letters, digits, underscores and spaces, sort them and take the first 1,000 or 10,000. Each word names its registration. Search for exact case-sensitive substrings, including overlapping occurrences. The preparation script verifies the original TSV digest and the original sorted text output using 1-based IDs. It then computes a binary reference with 0-based IDs and half-open UTF-16 offsets in rule, start, end order. The prior comparison used tools/occasional/text_cases.py. The sanity case tests a duplicated word, nested matches, supplementary characters, CRLF and an absent word.

**Gitleaks.** Read v8.30.1 TOML in order, skipping the single path-only pkcs12-file rule. The 221 IDs have 220 distinct expressions. Registration indices 26 and 27 are bittrex-access-key and bittrex-secret-key. Both must fire when their shared expression matches. This test measures content regexes alone. Split the Rust tools corpus on LF, omit 225 non-ASCII records and retain blank lines and CR characters. Emit one pair (record, rule) per matching registration per record. Both indices start at zero.

The full ordered reference was reconstructed using the two matching rule names identified by the original study. Six records match generic-api-key and eight match sourcegraph-access-token. The complete pair stream matches the pinned SHA-256 from [the Gitleaks runner](../../../gitleaks/run.py). All engines must still search all 221 rules independently of this answer key.

**Java spelling.** patterns-java.txt differs from the TOML in two places. Rule 7 (airtable-personnal-access-token, spelling as shipped) expands POSIX alnum to its ASCII ranges. Rule 117 (jwt-base64) replaces 34 Python-style named groups with noncapturing groups. This benchmark only inspects presence and these expressions contain no backreferences. The synthetic cases exercise both translations with positive and negative examples. The original full corpus has no hits for either translated rule.

**Hit-enriched sample.** gitleaks-sample takes every 32nd ASCII record beginning at zero and inserts all 14 matching rows in original order. This deliberately changes hit density. Report it separately and avoid extrapolating to full-file times.

## Optional independent control checks

With Python regex 2025.11.3 installed, run the following in the preparation directory.

```sh
python3 -B verify_controls.py "$NEW_DIRECTORY/fixtures"
```

The script prints the checked counts and digests for both synthetic inputs. The script checks every word at every start. For the rules it checks both pattern files against all 11 records and compares the ordered binary digests. Python regex uses its own strict-end spelling for four expressions. The stored patterns are unchanged. Passing these checks supports the specific fixtures and does not establish general regex dialect equivalence.
