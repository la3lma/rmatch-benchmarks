#!/bin/sh
# Run inside a private stage with base.jar, jni/ and workdata/ already present.
set -eu
src=$(cd "$(dirname "$0")" && pwd)
: "${JAVA21:?absolute path to JDK 21}"
export JAVA_HOME="$JAVA21" RMATCH_JAR="$PWD/base.jar"
case "$(uname -s):$(uname -m)" in
  Darwin:arm64)
    : "${VS:?native Vectorscan prefix}"
    /usr/bin/clang++ -std=c++17 -O3 -Wall -Wextra -Werror -arch arm64 -I"$VS/include" \
        "$src/scan.cpp" "$VS/lib/libhs.a" -o vectorscan ;;
  Linux:x86_64)
    : "${HS_ROOT:?directory containing avx2 and avx512 Hyperscan builds}"
    for v in avx2 avx512; do
      "${CXX:-g++}" -std=c++17 -O3 -Wall -Wextra -Werror -I"$HS_ROOT/include" \
        "$src/scan.cpp" "$HS_ROOT/$v/lib/libhs.a" -o "hs-$v"
    done ;;
  *) echo "Unsupported platform" >&2; exit 1 ;;
esac
for mod in bytes events filters triples tuples wide; do sh "jni/$mod/build.sh"; done
if [ "${PRECOMPILED:-0}" != 1 ]; then
  path=base.jar
  for jar in jni/*/build/*.jar; do path="$path:$jar"; done
  "$JAVA21/bin/javac" -proc:none --release 21 --module-path "$path" --add-modules ALL-MODULE-PATH -d . "$src/Measure.java"
fi
