# SPDX-FileCopyrightText: 2026 PQCrypta <contact@pqcrypta.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

# ClusterFuzzLite's image, pinned by digest (Dependabot moves it), with its
# GitHub API module replaced by github_api.py beside this file: that module's
# docstring says what it changes and why. Upstream builds its build_fuzzers
# and run_fuzzers images from one Dockerfile that differs only in the
# entrypoint, which action.yml names for the step.
#
# ClusterFuzzLite moves into its upstream ubuntu-24-04 image, which has not
# got the module, when .clusterfuzzlite/project.yaml names that
# base_os_version; this project's names none.
FROM gcr.io/oss-fuzz-base/clusterfuzzlite-build-fuzzers:v1@sha256:6b7d470c6b67d6d36f7f69a47a7d6cd3cab3dcf5f4a37b838022ea1f4bbf17b6
COPY github_api.py /opt/oss-fuzz/infra/cifuzz/filestore/github_actions/github_api.py
