#!/bin/bash -eu

# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# Every target in fuzz/, built with the sanitizer ClusterFuzzLite asks for,
# each with its seeds (fuzz/seeds/<target>/) as its starting corpus
cd "$SRC/pqcrypta-proxy/fuzz"
# The image's nightly predates APIs the proxy uses (AtomicUsize::try_update,
# stable since 1.95): the nightly the proxy's build hosts run, here too
TOOLCHAIN=nightly-2026-10-02
rustup toolchain install "$TOOLCHAIN" --profile minimal
# -a: optimized, with debug assertions and overflow checks on
cargo +"$TOOLCHAIN" fuzz build -O -a
for target in fuzz_targets/*.rs; do
    name=$(basename "$target" .rs)
    cp "target/x86_64-unknown-linux-gnu/release/$name" "$OUT/"
    if [ -d "seeds/$name" ]; then
        (cd "seeds/$name" && zip -q -r "$OUT/${name}_seed_corpus.zip" .)
    fi
done
