# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Multi-arch proof toolchain
#
# This Dockerfile builds all tools from source via opam on a multi-arch base,
# so it runs NATIVELY on the host arch (usually: arm64 or amd64).

# NOTE: The pinned SHA hash is the manifest-LIST digest of the image,
#       so that `docker build --platform <arch>` selects the appropriate
#       arch-specific sub-image (one of: amd64, arm64, ppc64le, s390x).
FROM ocaml/opam:debian-12-ocaml-4.14@sha256:152ac355878a791984fa84367bd7e9852bd9b658f4141102b3ee0719b31c4c7c

# Pinned major dependencies
ARG FRAMAC_VER=32.0
ARG WHY3_VER=1.8.2
ARG ALTERGO_VER=2.5.4

# Install the exact pinned toolchain from the lockfile.
# Regenerate pinned toolchain after any intended change with:
#   docker run --rm <this-image> opam switch export - > proof/shared/docker/toolchain.opam.export
# NOTE: The committed WP proof cache is only reusable with exact matching
#       versions of why3 and its configured provers.
# NOTE: opam 2.x installs related (unpinned) apt dependencies automatically
COPY --chown=opam:opam toolchain.opam.export /tmp/toolchain.opam.export
RUN sudo apt-get update -qq && \
    opam switch import --yes /tmp/toolchain.opam.export && \
    rm /tmp/toolchain.opam.export

# 1. Detect/configure the Alt-Ergo prover for why3.
# 2. Fail if the toolchain is not the exact set the committed cache was built with.
RUN set -eux; \
    opam exec -- why3 config detect; \
    opam exec -- frama-c -version | grep -q "^${FRAMAC_VER}"; \
    opam exec -- why3 --version | grep -q "version ${WHY3_VER}"; \
    opam exec -- frama-c -wp-detect | grep -qF "[Alt-Ergo:${ALTERGO_VER}]"

# Pick up the fixed ca-certificates (emSign ECC Root CA - G3 removal) without
# re-pinning the base. Last layer, so the toolchain layers above stay cached.
RUN sudo apt-get update -qq && \
    sudo apt-get install -y --no-install-recommends --only-upgrade ca-certificates && \
    sudo rm -rf /var/lib/apt/lists/*
