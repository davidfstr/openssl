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

TARGET_FILE="$REPO_ROOT/crypto/packet.c"
TARGET_SPEC_HEADERS="$PROOF_DIR/packet_spec.h"

# ------------------------------------------------------------------------------
# Scope

SCOPE_MUST_COVER="
    WPACKET_init_static_len
    WPACKET_memcpy
    WPACKET_put_bytes__
    WPACKET_cleanup"
SCOPE_ENTRYPOINTS="$SCOPE_MUST_COVER"
SCOPE_FUNCTIONS="
    $SCOPE_MUST_COVER
    WPACKET_allocate_bytes WPACKET_reserve_bytes WPACKET_get_curr
    maxmaxsize wpacket_intern_init_len put_value
    ossl_assert_int"
SCOPE_TRUST_BASE="
    OPENSSL_die
    CRYPTO_zalloc CRYPTO_free
    BUF_MEM_grow
    memcpy"
SCOPE_ALLOW_MISSING_SPEC=""

# ------------------------------------------------------------------------------
# Solver

# Typed+cast: packet.c's GETBUF macro interchanges unsigned char* (staticbuf)
# with a cast from BUF_MEM's char* data.
MEMORY_MODEL="Typed+cast"

PROVERS="alt-ergo"

WP_EXTRA_FLAGS=""

# safestack.h has very many void*/char* casts
WP_WARNINGS="-kernel-warn-key typing:incompatible-types-call=inactive"

# ------------------------------------------------------------------------------
