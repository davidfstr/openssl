#! /bin/sh
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Runs all proofs inside a pinned Docker toolchain.
# Exits 0 iff every step of every proof passes.
# 
# Supported shells:
# - bash/zsh (developer hosts)
# - dash (in container)

# Allow use of 'local', which is non-POSIX, but recognized by every supported shell
# shellcheck disable=SC3043

set -u

# zsh: Enable field splitting of unquoted expansions, which this script depends on
if [ -n "${ZSH_VERSION:-}" ]; then
    setopt shwordsplit
fi

# Stop on ^C
# shellcheck disable=SC2329  # invoked indirectly, via trap
on_interrupt() {
    trap '' INT TERM
    echo
    echo "$0: interrupted" >&2
    exit 130
}
trap on_interrupt INT TERM

PROOF_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(dirname "$PROOF_DIR")
IMAGE=openssl-proof-tools
CONTACT="David Foster (@davidfstr, david AT dafoster DOT net)"

# Not a proof: holds the trust base assumed by EVERY proof. See its README.txt.
GLOBAL_NAME=global
GLOBAL_TRUST_BASE="$PROOF_DIR/$GLOBAL_NAME/trust_base.txt"

usage() {
    cat >&2 <<EOF
usage: $0 [--load | --save | --test] [--debug] [--timeout=N] [--no-docker]
          [--no-build] [--report-file <path>] [<proof>...]
  (default)     prove locally: race solvers, cache to a scratch dir (fast)
  --load        replay the committed cache (CI): re-prove on a miss; a stale
                cache still passes with an advisory, only a real regression fails
  --save        wipe + regenerate each proof's committed cache deterministically,
                then verify it stands alone offline
  --test        unit-test the proof helpers (proof/shared); needs Perl
  --debug       (default workflow only) report each unproven obligation with its
                source location, and suppress the per-proof trust base on success
  --timeout=N   per-goal solver timeout in seconds; doesn't apply to --save/--test
  --no-docker   use a local Frama-C install instead of the container
  --no-build    reuse an already-present '$IMAGE' image instead of building it
                (CI builds + caches the image via buildx before calling this)
  --report-file write the final Markdown report to <path>, in addition to
                stdout; CI appends it to the GitHub job summary
  <proof>...    run only these proofs (e.g. 'punycode cryptlib');
                default is every proof under proof/*/wp_config.sh
EOF
}

# ------------------------------------------------------------------------------
# Main

# $DOCKER_DO below is a word list and is deliberately unquoted.
# shellcheck disable=SC2086
main() {
    parse_arguments "$@"
    reject_overridden_env

    if [ "$workflow" = test ]; then
        run_proof_helper_tests
        exit $?
    fi

    # Select proofs early, to fail fast
    local proof_names
    proof_names=$(select_proofs) || exit $?

    require_global_trust_base

    build_generated_headers
    build_toolchain_image

    # Run from the repo root so every path used in $DOCKER_DO can be relative
    cd "$REPO_ROOT" || exit 1

    if [ "$use_docker" = yes ]; then
        # Run toolchain inside container
        DOCKER_DO="docker run --rm -v $REPO_ROOT:/src -w /src $IMAGE"
    else
        # Run toolchain on host machine
        DOCKER_DO=""
    fi
    
    # Per-goal solver timeout. Precedence:
    # 1. --timeout flag
    # 2. FRAMAC_WP_TIMEOUT
    # 3. run_wp_proof.sh's default
    local effective_timeout="${timeout_opt:-${FRAMAC_WP_TIMEOUT:-}}"
    local timeout_arg="FRAMAC_WP_TIMEOUT=$effective_timeout"
    local timeout_note=''
    if [ -n "$effective_timeout" ]; then
        timeout_note=", timeout=$effective_timeout"
    fi

    # Run WP proofs
    local passes=''
    local failures=''
    local stale=''
    local name
    for name in $proof_names; do
        local     local_cache=proof/$name/.wp-cache-local
        local committed_cache=proof/$name/wp-cache
        
        # Check whether functions reachable from proof entrypoints have changed
        echo
        echo "=== proof: $name  (check-scope) ==="
        if ! run $DOCKER_DO proof/shared/run_wp_proof.sh "$name" check-scope; then
            failures="$failures $name/check-scope"
            continue
        fi

        case $workflow in
        prove)
            # Prove online, non-deterministic OK (par=max)
            local prove_mode=prove
            if [ "$debug" = yes ]; then
                # Add source-located report of every unproven obligation
                prove_mode=prove+report
            fi
            echo
            echo "=== proof: $name  ($prove_mode: cache=update, par=max$timeout_note) ==="
            if ! run $DOCKER_DO env \
                    FRAMAC_WP_CACHE=update \
                    FRAMAC_WP_CACHEDIR="$local_cache" \
                    FRAMAC_WP_PAR=max "$timeout_arg" \
                    proof/shared/run_wp_proof.sh "$name" "$prove_mode"; then
                failures="$failures $name/prove"
            else
                passes="$passes $name"
            fi
            ;;
        load)
            # Prove offline, using cache only
            echo
            echo "=== proof: $name  (load tier 1: offline, no solver) ==="
            if run $DOCKER_DO env \
                    FRAMAC_WP_CACHE=offline \
                    FRAMAC_WP_CACHEDIR="$committed_cache" \
                    FRAMAC_WP_PAR=1 "$timeout_arg" \
                    proof/shared/run_wp_proof.sh "$name" prove; then
                # Proof holds. Cache fresh.
                passes="$passes $name"
                continue
            fi

            # Prove online, non-deterministic OK (par=max), read-only cache
            echo
            echo "=== proof: $name  (load tier 2: replay, re-prove on miss$timeout_note) ==="
            if run $DOCKER_DO env \
                    FRAMAC_WP_CACHE=replay \
                    FRAMAC_WP_CACHEDIR="$committed_cache" \
                    FRAMAC_WP_PAR=max "$timeout_arg" \
                    proof/shared/run_wp_proof.sh "$name" prove; then
                passes="$passes $name"
                stale="$stale $name"
            else
                failures="$failures $name/prove"
            fi
            ;;
        save)
            # Clear cache
            run rm -rf "$committed_cache"
            run mkdir -p "$committed_cache"

            # Prove online, deterministically (par=1). Rebuild cache.
            echo
            echo "=== proof: $name  (save: cache=rebuild, par=1$timeout_note) ==="
            if ! run $DOCKER_DO env \
                    FRAMAC_WP_CACHE=rebuild \
                    FRAMAC_WP_CACHEDIR="$committed_cache" \
                    FRAMAC_WP_PAR=1 "$timeout_arg" \
                    proof/shared/run_wp_proof.sh "$name" prove; then
                failures="$failures $name/prove"
                continue
            fi

            # Ensure proves offline, using cache only
            echo
            echo "=== proof: $name  (verify committed cache stands alone: offline) ==="
            if ! run $DOCKER_DO env \
                    FRAMAC_WP_CACHE=offline \
                    FRAMAC_WP_CACHEDIR="$committed_cache" \
                    FRAMAC_WP_PAR=1 "$timeout_arg" \
                    proof/shared/run_wp_proof.sh "$name" prove; then
                failures="$failures $name/cache-verify"
            else
                passes="$passes $name"
            fi
            ;;
        *)
            echo "$0: unknown workflow: $workflow" >&2
            exit 1
            ;;
        esac
    done

    if [ -n "$failures" ]; then
        print_report FAIL "$passes" "$failures" "$stale"
        exit 1
    else
        print_report OK "$passes" "$failures" "$stale"
        exit 0
    fi
}

# ------------------------------------------------------------------------------
# Parse Arguments

parse_arguments() {
    # Arguments, available globally in this script
    workflow=prove
    workflow_explicit=''  # which --load/--save/--test selector was given, if any
    debug=no
    timeout_opt=''
    use_docker=yes
    build_image=yes
    requested_names=''
    report_file=''

    # Detect GitHub Actions
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        gha=yes
    else
        gha=no
    fi

    while [ $# -gt 0 ]; do
        case $1 in
            --load)      select_workflow load ;;
            --save)      select_workflow save ;;
            --test)      select_workflow test ;;
            --debug)     debug="yes" ;;
            --timeout=*) timeout_opt="${1#--timeout=}" ;;
            --timeout)
                if [ $# -lt 2 ]; then
                    reject "--timeout requires a value (seconds)"
                fi
                timeout_opt="$2"
                shift
                ;;
            --no-docker) use_docker="no" ;;
            --no-build)  build_image="no" ;;
            --report-file)
                if [ $# -lt 2 ]; then
                    reject "--report-file requires a path"
                fi
                report_file="$2"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                echo "$0: unknown option: $1" >&2
                usage
                exit 2
                ;;
            *) requested_names="$requested_names $1" ;;
        esac
        shift
    done

    if [ -n "$timeout_opt" ]; then
        case $timeout_opt in
            [1-9]|[1-9][0-9]*) : ;;  # valid
            *) reject "--timeout must be a positive integer (seconds): got '$timeout_opt'" ;;
        esac
    fi

    reject_inapplicable_options
}

# select_workflow <name> -- Set the workflow, rejecting a conflicting selector.
select_workflow() {
    if [ -n "$workflow_explicit" ] && [ "$workflow_explicit" != "$1" ]; then
        reject "conflicting workflow selectors: --$workflow_explicit and --$1"
    fi
    workflow="$1"
    workflow_explicit="$1"
}

# Reject options that do not apply to the selected workflow:
# * --debug applies to the default workflow only;
# * --timeout applies to every workflow except --save and --test
reject_inapplicable_options() {
    case $workflow in
    prove)
        : # every option applies
        ;;
    load)
        [ "$debug" = yes ] && incompatible "--debug" "--load"
        ;;
    save)
        [ "$debug" = yes ] && incompatible "--debug" "--save"
        [ -n "$timeout_opt" ] && reject "--timeout does not apply to --save (would produce an incomplete committed cache)"
        [ "$use_docker" = no ] && reject "--save must run in the pinned container (its cache is prover-version specific); drop --no-docker."
        ;;
    test)
        [ -n "$requested_names" ] && reject "--test does not accept proof names."
        [ "$debug" = yes ] && incompatible "--debug" "--test"
        [ -n "$timeout_opt" ] && incompatible "--timeout" "--test"
        [ "$use_docker" = no ] && incompatible "--no-docker" "--test"
        [ "$build_image" = no ] && incompatible "--no-build" "--test"
        [ -n "$report_file" ] && incompatible "--report-file" "--test"
        ;;
    esac
    return 0
}

# incompatible <option> <workflow-selector> -- Reject an inapplicable option.
incompatible() {
    reject "$1 does not apply to $2"
}

# reject <message> -- Print a usage error and exit.
reject() {
    echo "$0: $1" >&2
    exit 2
}

# Disallow script caller to set FRAMAC_WP_* environment variables that this
# script unconditionally overrides, to make it less confusing why setting such
# variables has no effect.
#
# Environment variables notably NOT rejected:
# - FRAMAC_WP_TIMEOUT (also settable via --timeout)
# - FRAMAC_WP_MODEL
# - FRAMAC_WP_PROVERS
reject_overridden_env() {
    local var
    for var in FRAMAC_WP_CACHE FRAMAC_WP_CACHEDIR FRAMAC_WP_PAR; do
        # NOTE: POSIX indirect expansion. Cannot use ${!var} because it is a bashism.
        if eval "[ -n \"\${$var:-}\" ]"; then
            echo "$0: $var is set, but this script overrides it per workflow" >&2
            echo "$0: unset it, or invoke proof/shared/run_wp_proof.sh directly" >&2
            exit 2
        fi
    done
}

# Returns the space-separated proofs to run, either:
# - those proofs named on the command line, or
# - all proofs when none were named.
select_proofs() {
    # Locate WP proofs: any proof/<name>/wp_config.sh
    local available_names=''
    local wp_config
    for wp_config in "$PROOF_DIR"/*/wp_config.sh; do
        if [ ! -f "$wp_config" ]; then
            continue
        fi
        available_names="$available_names $(basename "$(dirname "$wp_config")")"
    done
    if [ -z "$available_names" ]; then
        echo "$0: no proofs found under $PROOF_DIR/*/wp_config.sh" >&2
        return 1
    fi

    if [ -z "$requested_names" ]; then
        # Select all available proofs
        echo "$available_names"
    else
        # Ensure all requested proofs actually exist
        local requested
        for requested in $requested_names; do
            if [ "$requested" = "$GLOBAL_NAME" ]; then
                echo "$0: $GLOBAL_NAME is not a proof" >&2
                return 2
            fi
            if ! contains_word "$available_names" "$requested"; then
                echo "$0: no such proof: $requested" >&2
                echo "$0: available proofs: $available_names" >&2
                return 2
            fi
        done

        # Select requested proofs
        echo "$requested_names"
    fi
}

# Exits if the global trust base is missing.
require_global_trust_base() {
    if [ ! -f "$GLOBAL_TRUST_BASE" ]; then
        echo "$0: missing $GLOBAL_TRUST_BASE" >&2
        exit 1
    fi
}

# ------------------------------------------------------------------------------
# --test

run_proof_helper_tests() {
    local failures=''
    local t
    for t in "$PROOF_DIR"/shared/test/*.t; do
        if [ ! -f "$t" ]; then
            continue
        fi
        echo
        echo "=== test: $(basename "$t") ==="
        if ! run perl "$t"; then
            failures="$failures $(basename "$t")"
        fi
    done
    if [ -n "$failures" ]; then
        echo
        echo "FAILED tests:$failures" >&2
        return 1
    fi
    echo
    echo "All tests passed."
    return 0
}

# ------------------------------------------------------------------------------
# Build & Run

build_generated_headers() {
    # proof/punycode: Needs these headers which are included by crypto/punycode.c
    local NEEDED_HEADERS="configuration.h opensslv.h crypto.h"
    
    # Skip if needed headers already generated
    local missing=no
    local h
    for h in $NEEDED_HEADERS; do
        if [ ! -f "$REPO_ROOT/include/openssl/$h" ]; then
            missing=yes
        fi
    done
    if [ "$missing" = no ]; then
        return 0
    fi

    # Generate needed headers
    echo "=== generating OpenSSL headers ==="
    if [ ! -f "$REPO_ROOT/configdata.pm" ]; then
        if ! (cd "$REPO_ROOT" && run ./Configure); then
            echo "$0: ./Configure failed" >&2
            exit 1
        fi
    fi
    if ! (cd "$REPO_ROOT" && run make -s build_generated); then
        echo "$0: 'make build_generated' failed" >&2
        exit 1
    fi

    # Ensure needed headers generated
    for h in $NEEDED_HEADERS; do
        if [ ! -f "$REPO_ROOT/include/openssl/$h" ]; then
            echo "$0: generated header missing after configure: include/openssl/$h" >&2
            exit 1
        fi
    done
}

build_toolchain_image() {
    # Skip if not using Docker
    if [ "$use_docker" != yes ]; then
        return 0
    fi
    
    if [ "$build_image" = yes ]; then
        echo "=== building proof toolchain ($IMAGE) ==="
        if run_quietly docker build -t "$IMAGE" \
               -f "$PROOF_DIR/shared/docker/Dockerfile" \
               "$PROOF_DIR/shared/docker"; then
            return 0
        fi
        echo "$0: Docker build failed: Ensure Docker is installed and running." >&2
        exit 1
    else
        echo "=== using pre-built proof toolchain ($IMAGE) ==="
        if [ -n "$(docker images -q "$IMAGE" 2>/dev/null)" ]; then
            return 0
        fi
        echo "$0: --no-build: image '$IMAGE' not found" >&2
        exit 1
    fi
}

run() {
    echo "+ $*"
    "$@"
}

# Like run(), but suppresses the command's output unless it fails.
# Prints "Success" instead when it succeeds.
run_quietly() {
    local out status
    out=$(mktemp "${TMPDIR:-/tmp}/openssl-proof.XXXXXX") || return 1

    "$@" >"$out" 2>&1
    status=$?

    if [ "$status" -eq 0 ]; then
        echo "Success"
    else
        echo "+ $*" >&2
        cat "$out" >&2
    fi

    rm -f "$out"
    return "$status"
}

contains_word() {
    local haystack="$1"  # space-separated-list
    local needle="$2"  # word
    
    local word
    for word in $haystack; do
        if [ "$word" = "$needle" ]; then
            return 0
        fi
    done
    return 1
}

# ------------------------------------------------------------------------------
# Reporting
#
# The report is light Markdown. It renders in both the GitHub job summary and
# as plain text in a terminal.

# Prints the final report to stdout, and to $report_file when one was asked for.
# Under GitHub Actions, also emits workflow annotations.
print_report() {
    local ok_fail="$1"
    local passes="$2"  # space-separated list of proofs that passed
    local failures="$3"  # space-separated list of "<proof>/<step>" items
    local stale="$4"  # space-separated list of proofs with stale cache

    {
        if [ "$debug" = yes ]; then
            # Suppress long trailing output
            :
        else
            if [ "$ok_fail" = OK ]; then
                print_success "$passes"
                if [ -n "$stale" ]; then
                    print_stale "$stale"
                fi
            else
                print_failure "$passes" "$failures"
            fi
        fi
        print_bottom_line "$ok_fail" "$passes" "$failures" "$stale"
    } | tee "${report_file:-/dev/null}"

    if [ "$gha" = yes ]; then
        print_github_annotations "$ok_fail" "$stale"
    fi
}

print_success() {
    local passes="$1"  # space-separated list of proofs that passed

    cat <<EOF

## ☑️ Proofs passed (pass=$(count_words "$passes"))

Proofs:$passes

What this means, and what it does NOT mean:

Frama-C's WP plugin discharged every verification obligation, symbolically and
for all inputs, for the functions in scope. In particular all memory accesses
are safe, all functions in scope terminate, and there is no undefined behavior.
However the result holds only MODULO each proof's explicit trust base and
caller obligations, reproduced below.
EOF
    # Report global trust base once, ahead of the per-proof trust bases,
    # since it is assumed by every proof
    echo
    echo "### $GLOBAL_NAME (assumed by every proof)"
    echo
    print_fence
    if [ -f "$GLOBAL_TRUST_BASE" ]; then
        # Echo file, always with a trailing newline
        awk 1 "$GLOBAL_TRUST_BASE"
    else
        # Should never get here because require_global_trust_base()
        # would have exited earlier
        echo "$0: missing $GLOBAL_TRUST_BASE" >&2
        exit 1
    fi
    print_fence

    local name
    for name in $passes; do
        echo
        echo "### $name"
        echo
        print_fence
        if [ -f "$PROOF_DIR/$name/trust_base.txt" ]; then
            # Echo file, always with a trailing newline
            awk 1 "$PROOF_DIR/$name/trust_base.txt"
        else
            echo "(no trust_base.txt)"
        fi
        print_fence
    done
}

print_failure() {
    local passes="$1"  # space-separated list of proofs that passed
    local failures="$2"  # space-separated list of "<proof>/<step>" items

    cat <<EOF

## ❌ Proofs FAILED (pass=$(count_words "$passes"), fail=$(count_words "$failures"))

Failures:$failures

A verification obligation could not be discharged, or the proved function scope
drifted. This does NOT block merge, but the proved property (e.g. memory
safety) is no longer verified.

### For \`<name>/prove\` failures

- Likely cause: The proved .c code changed and an ACSL annotation
  (in a \`/*@ ... */\` comment) no longer matches it.
- Remedy: Re-run the failing proof in --debug mode for a
  source-located list of every unproven obligation:
  \`proof/run_proofs.sh <name> --debug\`

### For \`<name>/check-scope\` failures

- Likely cause: A new function became reachable from the proof entry point but
  was not added to the proof's SCOPE_FUNCTIONS.
- Remedy: Review "check-scope" output above to see which functions are missing
  from SCOPE_FUNCTIONS.

If you cannot work out how to repair a proof,
contact $CONTACT for assistance.
EOF
}

print_stale() {
    local stale="$1"  # space-separated list of proofs with stale cache

    cat <<EOF

## ⚠️ Committed cache stale (stale=$(count_words "$stale"))

Proofs:$stale

The proofs PASS, but the committed proof cache (\`proof/*/wp-cache/\`) no
longer matches the current goals, so the solvers had to re-derive the missed
goals live instead of replaying them from the cache. That is slower and more
prone to a false timeout on slow CI runners. It is NOT a proof failure.

To refresh the proof cache, run the following, and commit the result:

    proof/run_proofs.sh --save

If you cannot work out how to resolve this staleness issue,
contact $CONTACT for assistance.
EOF
}

print_bottom_line() {
    local ok_fail="$1"
    local passes="$2"  # space-separated list of proofs that passed
    local failures="$3"  # space-separated list of "<proof>/<step>" items
    local stale="$4"  # space-separated list of proofs with stale cache

    local fail_count
    fail_count=$(count_words "$failures")
    local stale_count
    stale_count=$(count_words "$stale")

    local bottom
    bottom="$ok_fail (pass=$(count_words "$passes")"
    if [ "$fail_count" -gt 0 ]; then
        bottom="$bottom, fail=$fail_count"
    fi
    if [ "$stale_count" -gt 0 ]; then
        bottom="$bottom, stale=$stale_count"
    fi
    bottom="$bottom)"
    
    echo
    echo "$bottom"
}

# Report machine-readable notice on the CI job itself.
print_github_annotations() {
    local ok_fail="$1"
    local stale="$2"  # space-separated list of proofs with stale cache

    if [ "$ok_fail" = OK ]; then
        if [ -n "$stale" ]; then
            echo "::warning title=WP proof cache stale::The Proofs PASS, but proof/*/wp-cache/ is out of date. Regenerate with proof/run_proofs.sh --save and commit."
        fi
    else
        # NOTE: Only a warning even for a failure,
        #       because the proofs job is non-blocking by design.
        echo "::warning title=WP proof failed::A WP proof under proof/ did not pass. This does NOT block merge, but the proved property (e.g. memory safety) is no longer verified. See the job summary."
    fi
}

print_fence() {
    if [ "$gha" = yes ]; then
        echo '```'
    fi
}

count_words() {
    echo "$1" | wc -w | tr -d ' '
}

# ------------------------------------------------------------------------------
# Top-Level

main "$@"
