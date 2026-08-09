# Formal proofs (`proof/`)

Machine-checked proofs about OpenSSL source code, run in CI against a pinned
toolchain. Proves the absence of memory safety issues, non-termination, and
undefined behavior in proof-covered code.


## Directory Layout

```
proof/
  run_proofs.sh        entrypoint: runs every proof in the pinned container
  shared/              infrastructure used by run_proofs.sh
    docker/Dockerfile  pinned Frama-C WP + provers toolchain
    run_wp_proof.sh    runs a WP proof
    check-scope.pl     WP proof scope drift analysis
    test/              unit tests for the proof runner (run_proofs.sh --test)
  global/
    trust_base.txt     the trust base assumed by ALL proofs, printed on success
  
  punycode/            proof directory; its presence enrolls it in CI
    wp_config.sh       marks this a WP proof; target, scope, and solver settings
    trust_base.txt     what the proof assumes, printed on success
    wp-cache/          committed WP proof cache (CI --load replays it; see below)
```


## Running Proofs

`run_proofs.sh` has three proof workflows that differ only in how they use the
committed proof cache:

```sh
proof/run_proofs.sh              # (default) PROVE locally: race the solvers,
                                 #   cache to a gitignored scratch dir. Fast,
                                 #   for a human iterating on the proof.
proof/run_proofs.sh --save       # REGENERATE the committed cache from scratch,
                                 #   deterministically, to be re-committed.
proof/run_proofs.sh --load       # USE the committed cache only: no solver runs,
                                 #   fail on any miss. Deterministic. CI uses this.
```

Exit status is 0 if and only if every proof passes.

An individual proof, like the one at `proof/punycode/` can be run with:

```sh
proof/run_proofs.sh punycode
```

If a proof is failing, rerun with `--debug` to report each unproven obligation
with its source location, and to suppress the per-proof trust base on success:

```sh
proof/run_proofs.sh punycode --debug
```

Add `--timeout=N` to shorten the per-goal solver timeout (default 30s), so that
a genuinely unprovable goal is reported sooner:

```sh
proof/run_proofs.sh punycode --debug --timeout=5
```

A proof can also be driven from a local toolchain installation, outside the
pinned Docker container. For WP proofs you must have Frama-C, Alt-Ergo, and
optionally additional provers installed and on `PATH`:

```sh
proof/run_proofs.sh punycode --no-docker
```


## Troubleshooting

If you make structural changes to proof-covered C code - which contains inline
ACSL comments that look like `/*@ ... */` - then the embedded proof may fail
and require updates to pass again. It is also possible that the proof may
continue to pass but the proof cache becomes stale.

### Stale Proof Cache

If CI or a local run of `proof/run_proofs.sh` says `⚠️ Committed cache stale`,
then you need to run:

```sh
PROOF_NAME=...
proof/run_proofs.sh $PROOF_NAME --save
git add proof/$PROOF_NAME/wp-cache
git commit -m "proof/$PROOF_NAME: Update proof cache"
```

Until the proof cache is updated, proof runs in CI may take longer to complete
and may report false failures (due to live proving timeouts).

### Proof Failures

If CI or a local run of `proof/run_proofs.sh` says `❌ Proofs FAILED`,
then it's your lucky day to learn about formal verification. 🙂

Currently all proofs in `proof/` are **Frama-C WP proofs**.
Read the §"Introduction to WP Proofs" section below to get started learning
about the `/*@ ... */` ACSL comments in proof-covered code, so that you can
debug failures related to the proof obligations created by ACSL statements.

> TODO: Provide specific examples of common types of proof failures introduced
> by modifying existing code, once there is some experience to determine what
> those common failure types are.

### Contact

If a change you are making breaks a proof in CI and you cannot work out how to
fix the annotations, contact **David Foster** (@davidfstr, david AT dafoster DOT net)
for assistance.


## Writing New Proofs

> TODO: Write a tutorial showing how to systematically write new Frama-C WP
> proofs from scratch on existing code.


## Appendix: Introduction to WP Proofs

"punycode" is an example of proof-covered code. The "punycode" proof covers the
2 public (non-static) functions declared in crypto/punycode.c,
ossl_a2ulabel and ossl_punycode_decode.

Each of those functions is annotated with ACSL comments that look like
`/*@ ... */`. For example:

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

Some ACSL comments on a function declare **input obligations** that the
function's caller must satisfy, such as `requires valid_read_string(s);`
requiring that the `s` argument point to a valid NUL-terminated string.

Other ASCL comments on a function declare **output obligations** that the 
function's body must satisfy, such as `assigns \nothing` requiring that no heap
memory be modified or `ensures (\result != 0) ==> (strlen(s) >= 4);` requiring
that if the function returned a `0` then the length of `s` must be >= 4.

ACSL comments can also appear **before a loop**, to define a `loop invariant`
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

Some ACSL comments like `assert` may appear **between any regular C statements**.
An `assert` defines a condition believed to be true that Frama-C WP will 
attempt to prove explicitly, based on other program facts it can deduce.

```c
/*@ assert (base - t) > 0; */
if (w > maxint / (base - t))
    return 0;
/*@ assert w * (base - t) <= maxint; */
```

For more information about ACSL comments, see:

- [ACSL Mini-Tutorial, by Virgile Prevosto](https://www.frama-c.com/download/acsl-tutorial.pdf)
- [ANSI/ISO C Specification Language, Version 1.23, Implementation in Frama-C 32.1](https://frama-c.com/download/frama-c-acsl-implementation.pdf)
