# Automated Proofs

## Abstract

Currently OpenSSL uses *automated tests* (plus other tools like fuzzing, 
Valgrind, and ASAN) to detect bugs. Although these techniques are effective in 
*finding* many bugs, they are not sufficient to *eliminate* any class of bugs.

This design doc introduces **automated (machine-checked) proofs**, using 
Frama-C WP, that entirely eliminate certain common classes of bugs within 
proof-covered code. In particular various kinds of memory unsafety bugs,
C undefined behavior, and non-termination are eliminated. See
§"Proof Guarantees and Non-Guarantees" for more details.

Similar to tests, proofs may be written alongside new code to reduce the 
number of bugs in that new code. Afterwards those proofs run automatically 
on pull requests touching proof-covered code to detect regressions, via the
`proofs.yml` workflow.

Proofs may also be backfilled for existing code to identify latent bugs to fix:
- This design doc introduces an initial backfilled proof of
  OpenSSL's Punycode parser in `crypto/punycode.c`. If that proof were
  written at the same time as Punycode's initial implementation, the
  2 memory safety CVEs (CVE-2022-3602 and CVE-2022-3786) later filed on that
  code would have been caught immediately, before shipping to users.
    - Additionally that proof identifies 1 previously-undiscovered input condition
      (`*pout_length == UINT_MAX` in `ossl_punycode_decode`) that causes the parser
      to crash with a divide-by-zero rather than return an error result.
- The author recommends prioritizing incrementally add proof coverage to all
  code that handles attacker-controlled inputs: See §"Proof Coverage Roadmap"
  for more details.

Proofs are run during continuous integration (CI) by the `proofs.yml` workflow,
whenever proof-covered code or proving infrastructure changes during a
pull request. Additionally proofs are run daily in case the workflow's declared
scope drifts silently and changes are made to covered yet undeclared code.

During an initial provisional period, proof failures in CI are treated as
NONBLOCKING, marking the workflow run with warning annotations rather than
failing it outright. The goal is to get experience with the kinds of 
code changes that break already-written proofs, learn how to fix those common
kinds of breaks, and document the learned fix strategies before requiring
other contributors to themselves fix proofs simultaneously with code
modifications. During this learning period the author (David Foster) will 
monitor proof failures in CI, fix them, and document learnings. The criteria to
exit this transitional period is in §"Transitioning Proof Failures to Blocking".

In total, this design doc:
- Adds a new top-level standalone `proof/` directory, entirely independent
  of OpenSSL's build system. It assumes only that a shell (dash, bash, or zsh)
  and Perl is available to run its scripts.
- Adds a proof runner at `proof/run_proofs.sh`, initially supporting
  Frama-C WP proofs targeting C source code.
    - The author hopes to extend this proof runner in the future to support
      proofs which target x86_64 and arm64 perlasm.
- Introduces a structure for defining proofs in `proof/NAME/` plus related
  inline ACSL comments in proof-covered .c and .h code
- Adds an initial proof for `crypto/punycode.c` (and all functions it calls) in:
    - `proof/punycode/` -- Targets entrypoint functions of `crypto/punycode.c`.
    - `proof/punycode_packet/` -- Targets all WPACKET functions in 
      `crypto/packet.c` called by `punycode.c`.
    - `proof/cryptlib/` -- Targets the `OPENSSL_die` function called by 
      `punycode.c`, plus all other entrypoint functions of `crypto/cryptlib.c`.
- Adds a `.github/workflows/proofs.yml` workflow to run all proofs
  (1) whenever proof-covered code is modified by a pull request and
  (2) daily, in case the workflow's declared scope drifts silently or changes
  are made to covered yet undeclared code.


## Motivation

In 2026 we are seeing the emergence of AI models that can autonomously weaponize
security vulnerabilities into exploit chains, such as Claude Mythos and OpenAI's
unreleased AI responsible for the Hugging Face intrusion of July 2026 [^1].
Thus for any well-funded adversary with access to these models it will become 
increasingly easy to exploit (not just find) vulnerabilities. Therefore the
author (David Foster) is motivated to eliminate common vulnerability classes 
entirely, using formal verification.

Memory unsafety is a large source of bugs in general, and is responsible for
most (12 of 17, 71%) of HIGH/CRITICAL-severity CVEs as ranked by OpenSSL
in the last decade (Aug 2016-2026): buffer overflows, out-of-bounds writes,
use-after-free, NULL dereference, and type confusion. Traditional testing,
fuzzing, and tools like Valgrind/ASAN catch a lot of these bugs but not all
of them. Frama-C WP formal verification proofs can catch ALL occurrences of
a large subset of memory unsafety bugs: 8 of the 12 (67%) memory unsafety CVEs,
related to spatial memory errors and NULL dereferences within the annotated
region, would have been caught immediately upon adding proof coverage.
The remaining 4 CVEs, related to temporal safety and type confusion, would
need to be caught by other techniques. See §"Appendix: OpenSSL CVE Analysis"
for more details.


## Proof Guarantees and Non-Guarantees

A completed proof guarantees, for each function in the proof scope:
- Every read/write through a pointer or array is valid:
    - There are no out-of-bound reads or writes.
    - There are no NULL dereferences.
    - There are no wild pointer dereferences.
- Every indirect function call through a pointer targets a function
  with the expected signature.
- There is no *signed* integer overflow,
  including `-INT_MIN`, `INT_MIN / -1`, or `INT_MIN % -1`.
- There is no division or modulo by zero.
- Bit shifts are never negative or >= the type's width.
- Functions do not write to memory outside their declared `assigns` footprint.
- The function terminates on all inputs, unless its contract declares a weaker
  `terminates` condition than the default.
- The function never exits the process - via failing an `ossl_assert`, calling
  `exit()`, or calling `abort()` - unless its contract declares a weaker
  `exits` condition than the default.
- The function's preconditions, behavior assumptions, and loop invariants are
  self-consistent, so none of the above is proved vacuously. Contradictory
  combinations are flagged by `-wp-smoke-tests` on every proof run.

These guarantees are conditional on:
- Callers establishing each function's preconditions.
- The correctness of the assumed specifications listed in each module's
  `trust_base.txt`. These are hand-written and not themselves proved.
- WP's `Typed` memory model, which assumes separation between memory regions of
  distinct types.
- The C source semantics. The proof says nothing about the machine code that a
  particular compiler emits from that source, nor about hand-written assembly.

Note however proof-covered code does NOT guarantee the following:
- There are no reads of uninitialized memory.
- There are no use-after-frees.
- There are no double-frees.
- There are no frees of non-heap pointers.
- There is no *unsigned* integer overflow.
- There is no value truncation when converting to a narrower type.
- The code runs in constant time.
- There are no data races. Proofs assume sequential, single-threaded execution.
- The code is functionally correct. Only the properties above and whatever each
  contract explicitly states are proved.


## Anatomy of a Proof

A Frama-C WP proof is defined in a `proof/NAME/` directory with the structure:

```
proof/NAME/            proof directory; its presence enrolls it in CI
    wp_config.sh       marks this a WP proof; target, scope, and solver settings
    trust_base.txt     what the proof assumes, printed on success
    wp-cache/          committed WP proof cache
```

`wp_config.sh` defines the .c file containing proof-covered code:

```sh
TARGET_FILE="$REPO_ROOT/crypto/punycode.c"
```

It also defines the functions in that .c file which are proven,
usually all the public (non-static) functions in the file:

```sh
SCOPE_MUST_COVER="ossl_punycode_decode ossl_a2ulabel"
SCOPE_ENTRYPOINTS="$SCOPE_MUST_COVER"
```

A proof-covered function contains special **ACSL comments** that look like
`/*@ ... */`. These comments define *machine-checked* preconditions, 
assertions, invariants, and postconditions of functions, loops, and other
code elements, but do not affect the runtime behavior of code. For example:

```c
/*@ requires valid_read_string(s);
    assigns \nothing;
    ensures \result != 0 ==>
        strlen(s) >= 4 &&
        s[0] == 'x' && s[1] == 'n' && s[2] == '-' && s[3] == '-';
*/
static ossl_inline int has_ace_prefix(const char *s)
{
    return HAS_PREFIX(s, "xn--");
}
```

Notice that the syntax of ACSL comments resembles regular C code, although
with a few new kinds of:

- statements (`requires`, `assigns`, `ensures`, etc),
- expressions (`EXPR ==> EXPR` implications, `X < Y < Z` chained inequalities, etc), and
- atoms (`\result`, `\nothing`, etc).

ACSL comment locations and roles:

- Some ACSL comments on a function declare **input obligations** that the
  function's caller must satisfy, such as `requires valid_read_string(s);`
  requiring that the `s` argument point to a valid NUL-terminated string.

- Other ASCL comments on a function declare **output obligations** that the 
  function's body must satisfy, such as `assigns \nothing` requiring that no heap
  memory be modified or `ensures (\result != 0) ==> (strlen(s) >= 4);` requiring
  that if the function returned a `0` then the length of `s` must be >= 4.

- ACSL comments can also appear **before a loop**, to define a `loop invariant`
  that must hold at the start of any loop iteration, locations that may be 
  assigned in the loop (i.e. a `loop assigns`), or a strictly decreasing
  expression that proves loop termination (i.e. a `loop variant`):
  
  ```c
  unsigned int written_out = 0;
  
  /*@ loop invariant 0 <= loop <= basic_count;
      loop invariant written_out == loop;
      loop assigns loop, written_out, pDecoded[0 .. basic_count - 1];
      loop variant basic_count - loop;
  */
  for (loop = 0; loop < basic_count; loop++) {
      pDecoded[loop] = pEncoded[loop];
      written_out++;
  }
  ```

- Some ACSL comments like `assert` may appear **between any regular C statements**.
  An `assert` defines a condition believed to be true that Frama-C WP will 
  attempt to prove explicitly, based on other program facts it can deduce.
  
  ```c
  /*@ assert (base - t) > 0; */
  if (w > maxint / (base - t))
      return 0;
  /*@ assert w * (base - t) <= maxint; */
  ```


## Running a Proof

The `proof/run_proofs.sh` script is used to run proofs.

To run an individual proof like "punycode", use:

```sh
proof/run_proofs.sh punycode
```

To run all proofs, use:

```sh
proof/run_proofs.sh
```

The output of running an individual proof looks like:

```
=== building proof toolchain (openssl-proof-tools) ===
Success

=== proof: punycode  (check-scope) ===
+ docker run ... proof/shared/run_wp_proof.sh punycode check-scope
check-scope OK: verified scope matches the in-tree functions
  reachable from ossl_a2ulabel.
  SCOPE_FUNCTIONS = { adapt codepoint2utf8 digit_decoded ... }
  SCOPE_TRUST_BASE = { OPENSSL_die WPACKET_cleanup ... }

=== proof: punycode  (prove: cache=update, par=max) ===
+ docker run ... proof/shared/run_wp_proof.sh punycode prove
...
[wp] Proved goals:  406 / 406
  Terminating:       5
  Unreachable:       5
  Qed:             287 (1ms-71ms-5.6s)
  Alt-Ergo 2.5.4:  109 (10ms-334ms-10.4s)
  Smoke Tests:      13 / 13
proof OK: punycode: all 406 goals proved

## ☑️ Proofs passed (pass=1)

Proofs: punycode

What this means, and what it does NOT mean:

Frama-C's WP plugin discharged every verification obligation, symbolically and
for all inputs, for the functions in scope. In particular all memory accesses
are safe, all functions in scope terminate, and there is no undefined behavior.
However the result holds only MODULO each proof's explicit trust base and
caller obligations, reproduced below.

### global (assumed by every proof)

...

### punycode

- PROVED: All public functions:
    - ossl_a2ulabel
    - ossl_punycode_decode
- TRUST BASE (ASSUMED only):
    - ...
- TRUST BASE (assumed here, CHECKED externally):
    - ...
- CALLER OBLIGATIONS
    - ossl_punycode_decode:
        - *pout_length < UINT_MAX to avoid a divide-by-zero.
    - ossl_a2ulabel:
        - strlen(in) <= PTRDIFF_MAX
        - out != NULL
        - outlen > 0
        - out[0 .. outlen-1] is valid
        - out does not overlap in

OK (pass=1)
```

Running all proofs provides similar output, but includes every proof in `proof/`.

When all proofs are run in continuous integration, the summary of the completed
`proofs.yml` workflow run shows the same output as above, modulo some small
differences in Markdown formatting.


## Fixing a Failing Proof

As experience is gained with the common types of code changes that cause an
existing proof to break, then means for fixing those failures will be
documented in `proof/README.md` at §"Troubleshooting > Proof Failures".

At the time this design doc is written, the author (David Foster) does not know
what kinds of proof breaks will be common.

The author has listed himself as a point of contact in
§"Troubleshooting > Contact" for debugging proof issues. Hopefully other
maintainers interested in Frama-C WP proofs will also volunteer to be listed
as support contacts over time.


## Writing a New Proof

A guide for writing new proofs will be documented in `proof/README.md`
at §"Writing New Proofs" and revised over time as the author and other
contributors gain experience.


## The Proof Toolchain

The tools used to run proofs - currently Frama-C, why3, and Alt-Ergo - are
defined in `proof/shared/docker/Dockerfile` and pinned to specific versions.

Keeping these tools in a Docker container - rather than installing them on
the host directly - makes it easy for contributors to run proofs locally
using the same configuration as continuous integration workflows. Additionally
the built container can be cached by continuous integration workflows to
skip rebuilding it so long as the related proof workflow runs at least every
7 days (the TTL of the GitHub Actions cache). Because the workflow is configured
to run at least daily, the cache should always be available to use.

Tool versions are pinned because prover capabilities change over time
and because the proof cache - discussed further in §"The Proof Cache" - is tied
to the specific tool versions.


## The Proof Cache

Each `proof/NAME/` contains a `wp-cache` directory that is *committed* to git.

Contributors must regenerate the committed proof cache after making
structural modifications to proof-covered code by running
`proofs/run_proofs.sh --save`. If this is not done, stale cache warnings
may appear in CI as described below.

The committed proof cache enables proofs to run in CI deterministically:
CI runs all proofs by replaying from the proof cache. When the proof cache is
fresh, this process is deterministic, fast, and cannot timeout.
If the proof cache is stale, CI will fallback to proving non-cached goals live
on a best-effort basis (hopefully without timing out) and will log a
warning annotation to the workflow run.

The cache directory contains one content-addressed JSON file per cached
proof goal, named by a hash. Each file's contents looks like
`{ "prover": "Alt-Ergo:2.5.4", "verdict": "valid", "time": <s>, "steps": <n> }`:
- `steps` is deterministic: The same prover+version gives identical steps on
  any machine architecture, provided that no timeout occurs.
- `time` is wall-clock, machine-specific, and EXCLUDED from the goal's hashed identity.


## Rationale for using Frama-C WP

TODO:
- Research alternatives. Consider tradeoffs.
    - Research (in progress) in:
      plan/soundness-verification/frama-c-vs-others/
        - ⚠️ WARNING: Analyses contaminated, as judged at end of
          SYNTHESIS/take3/take3-transcript.md. Need a fresh research base
          where only validated analyses are retained. AIs should not
          read without explicit direction to avoid introducing biases to
          current reasoning.
- Presuming that Frama-C WP remains a top contender, synthesize explanation of
  why to use it vs. alternatives.
- If other top contenders emerge, decide on how to approach usage:
    - Pair with Frama-C WP as primary tool for different categories of code
      (as "categories" are described in §"Proof Coverage Roadmap")
    - Pair with Frama-C WP as secondary tool, to complement its blindspots
      (e.g. allocation, concurrency, etc)
    - Don't use Frama-C WP. The contender appears to be a strictly better
      primary tool for the intended use cases.


## Proof Coverage Roadmap

TODO:
- Identify OpenSSL's various modules exposed to attacker controlled inputs.
- Research the characteristics of each module, ideally partitioning them into 
  categories based on behavior that is likely to affect the difficulty of writing 
  proofs against category members.
    - Early research in:
      plan/soundness-verification/frama-c-vs-others/wp-where-usable-vs-not/
        - Tentative categories: Readers, Materializers, Islands
    - Early candidate categories:
        - Readers (ssl/rio, ssl/record, ssl/statem + PACKET)
        - Materializers (crypto/asn1, crypto/x509)
        - Islands (isolated modules that x509 calls, like Punycode)
- Experiment with using Frama-C WP (on code with minimal allocations),
  CBMC-with-contracts (on code with heavy allocation usage, ownership/lifetime
  tracking, etc), and perhaps other tools, for each identified module category.
- Draft the roadmap, identifying modules, categories, and the plan to cover
  each category.


## Transitioning Proof Failures to Blocking

The author would like to transition proof failures to be BLOCKING over time,
preventing merge of pull requests and preventing releases of OpenSSL, given
certain conditions are met:

- Any proof failure on the main branch has a fix posted as a pull request
  within 8 work days (Mon-Fri) of being detected by the daily CI run.
- The above fix cadence is successfully maintained for 6 consecutive months.

The hope is that proof failures can become blocking within approximately 1 year
of proofs being introduced to OpenSSL, around Aug 2027.


## Appendix: OpenSSL CVE Analysis

Of the 17 vulnerabilities OpenSSL rated HIGH/CRITICAL between August 2016-2026,
12 (71%) were memory-safety defects.

Applying this proof configuration retrospectively:
- 7 of those 12 memory-safety CVEs would have been caught outright:
  they are out-of-bounds reads and writes or dereferences of a possibly-NULL
  callee result, on buffers whose extent is stated in the enclosing function's
  own contract.
    - Caveat: 3 of them (CVE-2016-7054, CVE-2021-3711, CVE-2022-2274) sit in
      files whose callees are perlasm-generated or sit behind a provider
      boundary, so proving them would require accepting a large trust base.
- 1 more (CVE-2021-3449) would have been caught conditionally, if given a
  libssl-wide scope carrying a state invariant on the `SSL` structure.

The remaining 4 memory-safety CVEs would NOT have been caught: 
- 2 CVEs were use-after-free defects, which Frama-C WP cannot detect.
- 2 CVEs were type confusions through the `GENERAL_NAME` union.
  WP's `Typed` memory model assumes rather than proves that regions
  of distinct types do not overlap.

Additionally, 1 of the non memory-safety defects (CVE-2022-0778) would have been
caught as a non-termination issue.

### CVEs in scope

- CVE-2016-6304
    - Severity: High
    - Defect: OCSP status extension permits unbounded memory growth
    - Class: Other (resource exhaustion)
    - Verdict: n/a
- CVE-2016-6309
    - Severity: Critical
    - Defect: `s->init_msg` left dangling after `BUF_MEM_grow_clean()`
      reallocates `init_buf->data`, then written through
    - Class: Memory unsafety (write to freed memory)
    - Verdict: ❌ WOULD NOT CATCH - no allocation model; `frees`, `\fresh` and
      `\dangling` are unavailable
- CVE-2016-7054
    - Severity: High
    - Defect: `memset(out, 0, plen)` executed after `out += plen`, writing
      `plen` bytes past the record buffer
    - Class: Memory unsafety (heap buffer overflow)
    - Verdict: ✅ WOULD CATCH - `requires \valid(out + (0 .. len-1))` makes the
      write unprovable
- CVE-2017-3733
    - Severity: High
    - Defect: Encrypt-Then-MAC state flag flipped mid-renegotiation, crashing
      the record layer
    - Class: Other (protocol state error)
    - Verdict: n/a
- CVE-2020-1967
    - Severity: High
    - Defect: `tls1_lookup_sigalg()` returns NULL for unknown codepoints; the
      result is dereferenced unconditionally
    - Class: Memory unsafety (NULL dereference)
    - Verdict: ✅ WOULD CATCH
- CVE-2020-1971
    - Severity: High
    - Defect: `GENERAL_NAME.d` union - an `EDIPARTYNAME *` stored by the ASN.1
      template is read back as an `ASN1_TYPE *`
    - Class: Memory unsafety (type confusion)
    - Verdict: ❌ WOULD NOT CATCH - the `Typed` model assumes the two type
      regions do not alias, which is false of this program
- CVE-2021-3449
    - Severity: High
    - Defect: `peer_sigalgslen` not zeroed when `peer_sigalgs` is freed on
      renegotiation, so a loop indexes a NULL array
    - Class: Memory unsafety (NULL dereference)
    - Verdict: 🔶 CONDITIONAL - requires the invariant
      `peer_sigalgs == NULL ==> peer_sigalgslen == 0` on the `SSL` structure
      and every writer of those fields in scope
- CVE-2021-3450
    - Severity: High
    - Defect: `X509_V_FLAG_X509_STRICT` overwrites the result of the CA check
    - Class: Other (certificate verification logic)
    - Verdict: n/a
- CVE-2021-3711
    - Severity: High
    - Defect: `for (i = 0; i != msg_len; ++i) ptext_buf[i] = ...` with
      `msg_len` taken from the ASN.1 ciphertext and never bounded by
      `*ptext_len`
    - Class: Memory unsafety (buffer overflow)
    - Verdict: ✅ WOULD CATCH
- CVE-2022-0778
    - Severity: High
    - Defect: `BN_mod_sqrt()` loops forever on a non-prime modulus
    - Class: Other (non-termination)
    - Verdict: ✅ WOULD CATCH (despite not being a memory safety issue);
      impossible to write a `loop variant` that would prove termination
- CVE-2022-2274
    - Severity: High
    - Defect: `factor_size` in bits (2048) passed to
      `bn_reduce_once_in_place()`, which expects a `BN_ULONG` count (32),
      giving a 64x out-of-bounds read and write
    - Class: Memory unsafety (out-of-bounds write)
    - Verdict: ✅ WOULD CATCH - `\valid(r + (0 .. num-1))` is not dischargeable
      when `num` is 2048 and the operand holds 32 words
- CVE-2022-3602
    - Severity: High
    - Defect: Punycode decoder writes `pDecoded[]` past `max_out`
    - Class: Memory unsafety (stack buffer overflow)
    - Verdict: ✅ WOULD CATCH - not hypothetically; the annotations now in
      `crypto/punycode.c` do not admit the pre-fix code
- CVE-2022-3786
    - Severity: High
    - Defect: `ossl_a2ulabel()` writes '.' past the end of `out` and fails to
      NUL-terminate
    - Class: Memory unsafety (stack buffer overflow)
    - Verdict: ✅ WOULD CATCH - not hypothetically; the annotations now in
      `crypto/punycode.c` do not admit the pre-fix code
- CVE-2023-0286
    - Severity: High
    - Defect: `x400Address` declared `ASN1_TYPE *` in the public header while
      an `ASN1_STRING *` is stored, passing an arbitrary pointer to `memcmp`
    - Class: Memory unsafety (type confusion)
    - Verdict: ❌ WOULD NOT CATCH - the `Typed` model assumes the two type
      regions do not alias, which is false of this program
- CVE-2024-12797
    - Severity: High
    - Defect: RFC 7250 raw public key handshake does not abort on
      authentication failure
    - Class: Other (protocol logic)
    - Verdict: n/a
- CVE-2025-15467
    - Severity: High
    - Defect: `ossl_asn1_type_get_octetstring_int()` called with an
      attacker-controlled length into `unsigned char iv[EVP_MAX_IV_LENGTH]`
    - Class: Memory unsafety (stack out-of-bounds write)
    - Verdict: ✅ WOULD CATCH
- CVE-2026-45447
    - Severity: High
    - Defect: `PKCS7_verify()` error path calls `BIO_free_all(p7bio)`, freeing
      the caller-owned `indata` BIO
    - Class: Memory unsafety (use-after-free)
    - Verdict: ❌ WOULD NOT CATCH - no allocation model; `frees`, `\fresh` and
      `\dangling` are unavailable

### Method and caveats

- Source: OpenSSL's machine-readable advisory metadata, the `secjson/`
  records in <https://github.com/openssl/release-metadata>. Severities are
  OpenSSL's own ratings, which differ from NVD CVSS scores.

- Window: `datePublic` from 2016-08-03 to 2026-08-03 inclusive.
  Note that advisories predating 2015 (outside the window) carry no OpenSSL
  severity rating at all.

- CVE counts are not bug counts. Memory-safety defects found by CI or OSS-Fuzz
  and fixed without an advisory are not represented.

- The verdicts of "WOULD CATCH" vs. "WOULD NOT CATCH" apply at the time a
  vulnerable implementation is proof-annotated. Ideally this would be done
  immediately at the time code containing a defect was written, to prevent
  the defect from ever shipping.


## Footnotes

[^1]: Hugging Face, "Anatomy of a Frontier Lab Agent Intrusion: A Technical Timeline of the July 2026 Incident", July 2026. <https://huggingface.co/blog/agent-intrusion-technical-timeline>
