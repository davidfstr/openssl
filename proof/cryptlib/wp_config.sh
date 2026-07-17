# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Unused variables OK. Read by caller.
# shellcheck disable=SC2034
# shellcheck shell=sh

# ------------------------------------------------------------------------------
# Target

TARGET_FILE="$REPO_ROOT/crypto/cryptlib.c"
# crypto.h defines OPENSSL_die contract
TARGET_SPEC_HEADERS="$REPO_ROOT/include/openssl/crypto.h"

# ------------------------------------------------------------------------------
# Scope

SCOPE_MUST_COVER="OPENSSL_die OPENSSL_isservice OPENSSL_showfatal"
SCOPE_ENTRYPOINTS="OPENSSL_die OPENSSL_isservice"
SCOPE_FUNCTIONS="OPENSSL_die OPENSSL_isservice OPENSSL_showfatal"
SCOPE_TRUST_BASE="abort vfprintf"
SCOPE_ALLOW_MISSING_SPEC=""

# ------------------------------------------------------------------------------
# Solver

MEMORY_MODEL="Typed"

PROVERS="alt-ergo"

WP_EXTRA_FLAGS=""

# safestack.h has very many void*/char* casts
WP_WARNINGS="-kernel-warn-key typing:incompatible-types-call=inactive"

# ------------------------------------------------------------------------------
