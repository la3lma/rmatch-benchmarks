#!/bin/sh
# Build two independent runtimes on a Zen 5 machine. Pass Hyperscan 5.4.2 source as $1.
set -eu
src=$(cd "$1" && pwd)
mkdir -p include/hs
for v in avx512 avx2; do
  flags="-march=znver5"
  if [ "$v" = avx2 ]; then flags="$flags -mno-avx512f"; fi
  cmake -S "$src" -B "$v" -G Ninja -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DCMAKE_BUILD_TYPE=Release -DFAT_RUNTIME=OFF -DBUILD_STATIC_LIBS=ON -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_C_FLAGS="$flags" -DCMAKE_CXX_FLAGS="$flags -include cstdint -include limits"
  grep -q '^HAVE_AVX2:INTERNAL=1' "$v/CMakeCache.txt"
  if [ "$v" = avx512 ]; then
    grep -q '^HAVE_AVX512VBMI:INTERNAL=1' "$v/CMakeCache.txt"
  elif grep -q '^HAVE_AVX512.*:INTERNAL=1' "$v/CMakeCache.txt"; then
    echo 'Unexpected AVX-512 support in AVX2 control' >&2; exit 1
  fi
  cmake --build "$v" --target hs -j "${JOBS:-8}"
done
cp "$src"/src/hs.h "$src"/src/hs_common.h "$src"/src/hs_compile.h "$src"/src/hs_runtime.h avx512/hs_version.h include/hs/
