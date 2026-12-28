#!/bin/sh
# Build from verified release archives in a new directory.
set -eu
cd "$(dirname "$0")"
for path in obj abseil-cpp-20260817.0 re2-2026-12-08; do
    if test -e "$path" || test -L "$path"; then
        echo "Use a fresh build directory. $path already exists." >&2
        exit 1
    fi
done
if command -v sha256sum >/dev/null; then
    sha256sum -c sources.sha
else
    shasum -a 256 -c sources.sha
fi
tar -xzf sources/absl.tgz
tar -xzf sources/re2.tgz
cmake -S . -B obj -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF
cmake --build obj --parallel 4 --target runner re2-set
