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

TARGET_FILE="$REPO_ROOT/crypto/punycode.c"
TARGET_SPEC_HEADERS="$PROOF_DIR/../punycode_packet/packet_spec.h"

# ------------------------------------------------------------------------------
# Scope

SCOPE_MUST_COVER="ossl_punycode_decode ossl_a2ulabel"
SCOPE_ENTRYPOINTS="ossl_a2ulabel"
SCOPE_FUNCTIONS="ossl_a2ulabel has_ace_prefix codepoint2utf8 ossl_punycode_decode adapt is_basic digit_decoded mod_uint ossl_assert_int"
SCOPE_TRUST_BASE="
    OPENSSL_die
    WPACKET_init_static_len WPACKET_memcpy WPACKET_put_bytes__ WPACKET_cleanup
    memmove strchr strlen strncmp"
SCOPE_ALLOW_MISSING_SPEC=""

# ------------------------------------------------------------------------------
# Solver

# Typed+cast: punycode's ossl_a2ulabel treats its output buffer `out` as both
# char* and unsigned char* interchangeably, addressing the same memory.
# Therefore need Typed+cast rather than just Typed.
MEMORY_MODEL="Typed+cast"

# Alt-Ergo alone closes every goal for punycode.
PROVERS="alt-ergo"

# -instantiate:
#     WP defines the contracts of memory-related stdlib functions
#     (memcmp, memcpy, memmove, memset) to be BYTE-wise only.
#     WP's default Typed model partitions memory by pointer type, and thus does not
#     treat a memmove of "k uint32 elements at p" as equivalent to "4*k bytes at (char*)p".
#     -instantiate rewrites the call to a generated element-wise memmove_uint.
#     
#     TRUST-BASE CAVEAT: The generated memmove_uint's own `assigns` clause stays [Unknown],
#     encoding the assumption "a libc memmove of 4k bytes behaves as an element-wise
#     move of k uint32s." The typed-vs-byte memory-model gap is relocated from
#     $TARGET_FILE to string.h but not solved.
#
# -wp-literals:
#     Exposes the contents of string literals to the provers. Needed so that
#     HAS_PREFIX(inptr, "xn--") -- a strncmp against a literal -- yields the
#     4-character prefix facts the later asserts depend on.
WP_EXTRA_FLAGS="-instantiate -wp-literals"

# safestack.h has very many void*/char* casts
WP_WARNINGS="-kernel-warn-key typing:incompatible-types-call=inactive"

# ------------------------------------------------------------------------------
