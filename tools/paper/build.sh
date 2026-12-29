#!/usr/bin/env bash
# Build in a new directory. All generated files except the shared pinned
# FSharp.Core feed and normal package caches live under that directory.
set -euo pipefail
umask 077
test "$#" -eq 1 || { echo 'Usage: bash tools/paper/build.sh NEW_DIRECTORY' >&2; exit 2; }
: "${JAVA21:?Set JAVA21 to a JDK 21 home}" "${JAVA27:?Set JAVA27 to a JDK 27 home}"
: "${RMATCH_SOURCE:?Set RMATCH_SOURCE to a full rmatch git checkout}"
here=$(cd "$(dirname "$0")" && pwd -P)
revision=554627b16e7e1dc9ac4d6adf1a43c87852bf0fb8
unset JAVA_TOOL_OPTIONS JAVA_OPTS JDK_JAVA_OPTIONS _JAVA_OPTIONS CLASSPATH JNI_INCLUDE PRECOMPILED
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_MULTILEVEL_LOOKUP=0
for home in "$JAVA21" "$JAVA27"; do
  [[ $home = /* && -x "$home/bin/java" ]] || { echo 'Use absolute JDK paths' >&2; exit 2; }
done
case "$(uname -sm)" in
  'Darwin arm64') target=aarch64-apple-darwin ;;
  'Linux x86_64') target=x86_64-unknown-linux-gnu ;;
  *) echo 'Use a native Apple Silicon or Linux x86-64 shell' >&2; exit 2 ;;
esac
git -C "$RMATCH_SOURCE" cat-file -e "$revision^{commit}"
mkdir -- "$1"
work=$(cd "$1" && pwd -P)
export JAVA_HOME="$JAVA21" RMATCH_JAR="$work/base.jar"
curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 90 \
  https://repo.maven.apache.org/maven2/no/rmz/rmatch/3.0.0-RC2/rmatch-3.0.0-RC2.jar -o "$RMATCH_JAR"
python3 -B - "$here" "$RMATCH_JAR" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from run import DIGEST, PIN, require
require(DIGEST(Path(sys.argv[2]).read_bytes()) == PIN, "RC2 binary")
PY
mkdir "$work/jni"
git -C "$RMATCH_SOURCE" archive "$revision" rmatch-jni/wide rmatch-jni/events |
  tar -xf - -C "$work/jni" --strip-components 1
for module in wide events; do sh "$work/jni/$module/build.sh"; done
"$JAVA21/bin/javac" --release 21 -Xlint:all -Werror \
  -cp "$work/base.jar:$work/jni/events/build/*:$work/jni/wide/build/*" \
  -d "$work/classes" "$here/java/Paper.java"
python3 -B "$here/../occasional/resharp/fsharp.py" --fetch
python3 -B "$here/build_resharp.py" "$work/managed"
cp -R "$work/managed/bin" "$work/net"
cargo build --manifest-path "$here/rust/Cargo.toml" --target-dir "$work/target" \
  --target "$target" --locked --release
cp "$work/target/$target/release/paper-rust" "$work/paper-rust"
mkdir "$work/records"
