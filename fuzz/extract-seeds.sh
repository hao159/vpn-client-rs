#!/usr/bin/env bash
# Rebuilds fuzz/corpus from the seeds each crate's `testing::fuzz::seeds()` derives from
# fixtures and unit-test vectors (no network), minimized with `cargo fuzz cmin`.
set -euo pipefail
cd "$(dirname "$0")/.."
toolchain="+$(sed -n 's/^channel = "\(.*\)"/\1/p' fuzz/rust-toolchain.toml)"
raw="target/fuzz-seeds-raw"
rm -rf "$raw"
cargo "$toolchain" run --quiet --manifest-path fuzz/Cargo.toml --example extract_seeds -- "$raw"
for t in $(cargo "$toolchain" fuzz list); do
    rm -rf "fuzz/corpus/$t"
    mkdir -p "fuzz/corpus/$t"
    [ -d "$raw/$t" ] || { echo "no seeds for $t" >&2; exit 1; }
    cp "$raw/$t"/* "fuzz/corpus/$t/"
    cargo "$toolchain" fuzz cmin "$t" "fuzz/corpus/$t" >/dev/null 2>&1
    echo "$t: $(ls "fuzz/corpus/$t" | wc -l) seeds"
done
du -sh fuzz/corpus
