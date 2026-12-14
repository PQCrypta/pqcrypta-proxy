# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# OSS-Fuzz's Rust builder (nightly and cargo-fuzz), pinned by digest
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:728df31ce4865904cf5a222e2744af838873cf4bb5f30d6931a5614788d25261
COPY . $SRC/pqcrypta-proxy
WORKDIR $SRC/pqcrypta-proxy
COPY .clusterfuzzlite/build.sh $SRC/
