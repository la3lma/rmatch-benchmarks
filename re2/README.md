# Native RE2

These two C++ adapters measure different contracts. The 18-workload adapter enumerates spans. The [Gitleaks adapter](../gitleaks/README.md) reports each matching record and rule once using an unanchored RE2::Set.

From the repository root, use CMake 3.22 or newer and a C++17 compiler. The script checks the SHA-256 of both released source archives before extracting and building them. Use a clean checkout and a native terminal on each host.

```sh
mkdir -p re2/sources
curl -fLsS --proto '=https' https://codeload.github.com/google/re2/tar.gz/refs/tags/2026-12-08 -o re2/sources/re2.tgz
curl -fLsS --proto '=https' https://codeload.github.com/abseil/abseil-cpp/tar.gz/refs/tags/20260817.0 -o re2/sources/absl.tgz
sh re2/build.sh
```

The build produces `re2/obj/runner` and `re2/obj/re2-set`. The former accepts the fixture directory, scan count, overlap flag and expected hit count in that order. Pass 12 scans and set the overlap flag to 1 for `rust-structure-full` and 0 elsewhere. After the JSON timing record the driver emits a separate replay of rule IDs and byte offsets for verification. Keep this replay outside the timed section.
