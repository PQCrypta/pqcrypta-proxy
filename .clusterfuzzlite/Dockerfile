# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# OSS-Fuzz's Rust builder (nightly and cargo-fuzz), pinned by digest
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:99ce521d18330119973205ac941a46f3aa5a1b13eb41d193127d1a1321e95c84
COPY . $SRC/pqcrypta-proxy
WORKDIR $SRC/pqcrypta-proxy
COPY .clusterfuzzlite/build.sh $SRC/
