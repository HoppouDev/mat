#!/bin/sh
# Writes the C header from crates/mat_c/src, or with --check fails when it is out of date.
set -e
cd "$(dirname "$0")/.."
header=crates/mat_c/include/mat.h
cbindgen=$(command -v cbindgen || echo target/tools/bin/cbindgen)
if [ ! -x "$cbindgen" ]; then
  echo "needs cbindgen: cargo install cbindgen --version 0.29.4 --locked --root target/tools" >&2
  exit 1
fi
set -- "${1:-}"
if [ "$1" = --check ]; then set -- --verify; else set --; fi
"$cbindgen" "$@" --quiet --config crates/mat_c/cbindgen.toml --crate mat_c crates/mat_c --output "$header"
