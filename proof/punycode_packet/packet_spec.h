/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/*
 * ACSL contracts for the WPACKET functions in crypto/packet.c that
 * crypto/punycode.c calls.
 */

#include "internal/packet.h"

/* Enable inline packet.c ACSL annotations that apply in a punycode context */
#define PROOF_PUNYCODE_PACKET_SPEC

/*----------------------------------------------------------------------------*/
/* Invariants */

/*
 * WPACKET's state between WPACKET calls, from successful init until cleanup,
 * within punycode's ossl_a2ulabel implementation.
 *   - fixed static buffer (staticbuf != NULL, buf == NULL)
 *   - no length-prefix bytes (lenbytes == 0)
 *   - forward writing (endfirst == 0)
 */
/*@ predicate wpacket_static_inv(WPACKET *pkt) =
      \valid(pkt) &&
      pkt->staticbuf != \null && pkt->buf == \null &&
      pkt->subs != \null &&
      pkt->endfirst == 0 &&
      pkt->curr == pkt->written &&
      pkt->written <= pkt->maxsize &&
      \valid(pkt->staticbuf + (0 .. pkt->maxsize - 1));
*/

/*
 * WPACKET's state between WPACKET calls, at init and cleanup only,
 * within punycode's ossl_a2ulabel implementation:
 *   - no sub-packets beyond the root
 *
 * Deliberately NOT folded into the widely-used wpacket_static_inv
 * to keep it a separate small proof goal that is only needed when
 * initializing and freeing a WPACKET.
 */
/*@ predicate wpacket_sub_is_root(WPACKET *pkt) =
      \valid(pkt->subs) &&
      pkt->subs->parent == \null;
*/

/*----------------------------------------------------------------------------*/
/* Contracts: Direct Callees of Punycode */

/*@ requires \valid(pkt);
    requires \valid(buf + (0 .. len - 1));
    requires len > 0;
    requires lenbytes == 0;
    terminates \true;
    exits \false;
    assigns *pkt;
    ensures \result == 0 || \result == 1;
    ensures \result == 1 ==>
        wpacket_static_inv(pkt) &&
        wpacket_sub_is_root(pkt) &&
        pkt->staticbuf == buf &&
        pkt->written == 0 &&
        pkt->maxsize == len;
*/
int WPACKET_init_static_len(WPACKET *pkt, unsigned char *buf, size_t len,
    size_t lenbytes);

/*@ requires wpacket_static_inv(pkt);
    requires \valid_read((unsigned char *)src + (0 .. len - 1));
    requires \separated((unsigned char *)src + (0 .. len - 1),
        pkt->staticbuf
            + (pkt->written .. \min(pkt->written + len, pkt->maxsize) - 1));
    terminates \true;
    exits \false;
    assigns pkt->curr, pkt->written,
        pkt->staticbuf
            [pkt->written .. \min(pkt->written + len, pkt->maxsize) - 1];
    ensures wpacket_static_inv(pkt);
    ensures pkt->staticbuf == \old(pkt->staticbuf);
    ensures pkt->maxsize == \old(pkt->maxsize);
    ensures \result == 0 || \result == 1;
    ensures \result == 1 ==> pkt->written == \old(pkt->written) + len;
    ensures \result == 0 ==> pkt->written == \old(pkt->written);
*/
int WPACKET_memcpy(WPACKET *pkt, const void *src, size_t len);

/*@ requires wpacket_static_inv(pkt);
    // SCOPE ASSERTION: Punycode only uses WPACKET_put_bytes_u8, which uses bytes == 1.
    requires bytes == 1;
    // SCOPE ASSERTION: Punycode only uses '.' and '\0', within the <= 0xFF limit
    // required by bytes == 1.
    requires val <= 0xFF;
    terminates \true;
    exits \false;
    assigns pkt->curr, pkt->written,
        pkt->staticbuf
            [pkt->written .. \min(pkt->written + bytes, pkt->maxsize) - 1];
    ensures wpacket_static_inv(pkt);
    ensures pkt->staticbuf == \old(pkt->staticbuf);
    ensures pkt->maxsize == \old(pkt->maxsize);
    ensures \result == 0 || \result == 1;
    ensures \result == 1 ==> pkt->written == \old(pkt->written) + bytes;
    ensures \result == 0 ==> pkt->written == \old(pkt->written);
*/
int WPACKET_put_bytes__(WPACKET *pkt, uint64_t val, size_t bytes);

/*@ requires \valid(pkt);
    // pkt->subs can be NULL if init failed.
    requires pkt->subs == \null || wpacket_sub_is_root(pkt);
    terminates \true;
    exits \false;
    assigns pkt->subs \from \nothing;
    frees pkt->subs;
    ensures pkt->subs == \null;
*/
void WPACKET_cleanup(WPACKET *pkt);

/*----------------------------------------------------------------------------*/
/* Contracts: Indirect Callees of Punycode */

/*@ requires wpacket_static_inv(pkt);
    requires len != 0;
    requires allocbytes == \null || \valid(allocbytes);
    requires \separated(allocbytes, pkt);
    terminates \true;
    exits \false;
    assigns pkt->written, pkt->curr, *allocbytes;
    ensures \result == 0 || \result == 1;
    ensures \result == 0 ==>
        pkt->written == \old(pkt->written) &&
        pkt->curr == \old(pkt->curr);
    ensures \result == 1 ==>
        pkt->written == \old(pkt->written) + len &&
        pkt->curr == \old(pkt->curr) + len &&
        pkt->written <= pkt->maxsize;
    ensures \result == 1 && allocbytes != \null ==>
        *allocbytes == pkt->staticbuf + \old(pkt->curr);
*/
int WPACKET_allocate_bytes(WPACKET *pkt, size_t len, unsigned char **allocbytes);

/*@ requires wpacket_static_inv(pkt);
    requires len != 0;
    requires allocbytes == \null || \valid(allocbytes);
    requires \separated(allocbytes, pkt);
    terminates \true;
    exits \false;
    assigns *allocbytes;
    ensures \result == 0 || \result == 1;
    ensures \result == 1 ==>
        pkt->written + len <= pkt->maxsize;
    ensures \result == 1 && allocbytes != \null ==>
        *allocbytes == pkt->staticbuf + pkt->curr;
*/
int WPACKET_reserve_bytes(WPACKET *pkt, size_t len, unsigned char **allocbytes);

/*@ // Universal
    requires \valid_read(pkt);
    // SCOPE ASSERTION: wpacket_static_inv(pkt) requires pkt->staticbuf != \null
    requires pkt->staticbuf != \null;
    // SCOPE ASSERTION: wpacket_static_inv(pkt) requires pkt->endfirst == 0
    requires pkt->endfirst == 0;
    terminates \true;
    exits \false;
    assigns \result \from pkt->staticbuf, pkt->curr;
    ensures \result == pkt->staticbuf + pkt->curr;
*/
unsigned char *WPACKET_get_curr(WPACKET *pkt);

/*@ // SCOPE ASSERTION: wpacket_static_inv(pkt) requires pkt->buf == NULL,
    // which makes BUF_MEM_grow unreachable from its unique caller in
    // WPACKET_reserve_bytes.
    requires \false;
    terminates \true;
    exits \false;
    assigns \nothing;
*/
size_t BUF_MEM_grow(BUF_MEM *str, size_t len);

/*----------------------------------------------------------------------------*/
