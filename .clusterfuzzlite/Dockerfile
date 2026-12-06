# SPDX-FileCopyrightText: 2025-2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# OSS-Fuzz's Rust builder (nightly and cargo-fuzz), pinned by digest
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:3f35ec0cc553e88fc93f2b4c3a10a49b2cbd16ee93b63c1bab088ad17737ed87
COPY . $SRC/pqcrypta-proxy
WORKDIR $SRC/pqcrypta-proxy
COPY .clusterfuzzlite/build.sh $SRC/
