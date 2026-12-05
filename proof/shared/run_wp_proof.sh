#! /bin/sh
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Runs a single WP proof under proof/<name>/.
#
# Normally invoked via ./run_proofs.sh (which supplies a pinned Docker toolchain).
# Can be run standalone against a local Frama-C installation.
#
# ----------------------------------------------------------------------------
#
# Usage:
#   ./run_wp_proof.sh <name> [prove+report|prove|report|check-scope]
#
#   <name> --
#       Names the proof to run: proof/<name>/, which must contain a wp_config.sh.
#
#   prove+report --
#       (default) Same as running "prove" and "report" in sequence,
#       but faster. Exits with the same code as "prove".
#   prove --
#       Runs Frama-C WP to prove the ACSL-annotated contracts
#       in source files are valid.
#       - Outputs any unprovable per-VC goals with their WP-internal
#         names as [Timeout] lines, streaming live.
#       - Exits 0 if and only if all goals are proven,
#         which is stricter than Frama-C's default behavior.
#   report --
#       Runs Frama-C WP to prove the ACSL-annotated contracts
#       in source files are valid.
#       - Outputs a human-readable report of each UNPROVEN obligation
#         with its corresponding file:line location and [status].
#         Aggregates multiple goals together in the same row,
#         in the same way as Frama-C's Report plugin.
#       - Always exits 0, even when the bottom line says FAILED.
#   check-scope --
#       1. Verifies that SCOPE_FUNCTIONS remains equal to the full set of
#          functions reachable from SCOPE_ENTRYPOINTS, so that the contracts of all
#          functions reachable from the entrypoints are actually checked by WP
#          rather than being only assumed to be true.
#       2. Verifies that SCOPE_FUNCTIONS remains a superset of SCOPE_MUST_COVER.
#
# Environment Inputs:
# - FRAMAC_WP_CACHE (optional)
# - FRAMAC_WP_CACHEDIR (optional)
# - FRAMAC_WP_MODEL (optional)
# - FRAMAC_WP_PAR (optional)
# - FRAMAC_WP_PROVERS (optional)
# - FRAMAC_WP_TIMEOUT (optional)
# 
# Supported shells:
# - bash/zsh (developer hosts)
# - dash (in container)
# ----------------------------------------------------------------------------

# Allow use of 'local', which is non-POSIX, but recognized by every supported shell
# shellcheck disable=SC3043

set -eu

# zsh: Enable field splitting of unquoted expansions, which this script depends on
if [ -n "${ZSH_VERSION:-}" ]; then
    setopt shwordsplit
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(dirname "$(dirname "$SCRIPT_DIR")")

# Forward ^C to any running frama-c process.
#
# Under Docker this script is PID 1 in the container and Docker forwards
# SIGINT to PID 1 only. Without this trap the signal is ignored.
on_interrupt() {
    trap '' INT TERM      # ignore, so the kill below does not fell us first
    kill 0 2>/dev/null    # SIGTERM our whole process group, including frama-c
    exit 130
}
trap on_interrupt INT TERM

main() {
    # Parse arguments
    local NAME=""
    local MODE=""
    local arg
    for arg in "$@"; do
        case "$arg" in
            prove+report|prove|report|check-scope) MODE="$arg" ;;
            -*) usage_error "unknown option: $arg" ;;
            *)
                if [ -n "$NAME" ]; then
                    usage_error "unexpected argument: $arg"
                fi
                NAME="$arg"
                ;;
        esac
    done
    if [ -z "$NAME" ]; then
        usage_error "missing proof name"
    fi
    MODE="${MODE:-prove+report}"

    load_config "$NAME"
    
    # Build the WP argv (for prove/report).
    # Kept in "$@" so a path with separators stays one properly-quoted argument.
    set --
    set -- "$@" "$TARGET_CPP_FLAGS"
    # -wp: Use WP to prove ACSL-annotated functions
    set -- "$@" -wp
    # -wp-model: Define how WP models memory
    set -- "$@" -wp-model "$MEMORY_MODEL"
    # -wp-rte: Emit obligations to prove memory-safety (array-index validity),
    #          no divide-by-zero, no signed integer overflow. However does NOT emit
    #          obligations for unsigned integer overflow. 
    set -- "$@" -wp-rte
    # -wp-smoke-tests: Emit obligations that try to prove \false from a function's
    #                  preconditions, behavior assumptions, and loop invariants.
    #                  A proved obligation means those are self-contradictory, which
    #                  would prove every other goal of the function vacuously.
    # -wp-no-smoke-dead-code, -wp-no-smoke-dead-call:
    #                  Do NOT report code made unreachable by a precondition.
    #                  Preconditions deliberately exclude inputs that defensive
    #                  branches (e.g. ossl_assert(buf != NULL)) test for, so such
    #                  branches are provably dead by design, not by mistake.
    set -- "$@" -wp-smoke-tests -wp-no-smoke-dead-code -wp-no-smoke-dead-call
    # -wp-prover: Define provers to use when WP's built-in Qed prover isn't sufficient
    set -- "$@" -wp-prover "$PROVERS" -wp-timeout "$PROVER_TIMEOUT" -wp-par "$PROVER_PAR"
    # -wp-cache: Define whether to cache any proved goals to disk, to speed up re-proving
    # and to allow deterministic replay when running run-proofs.sh --load .
    set -- "$@" -wp-cache "$CACHE_MODE" -wp-cache-dir "$CACHE_DIR"
    # Proof-specific flags from wp_config.sh (e.g. -instantiate), if any
    # shellcheck disable=SC2086
    set -- "$@" $WP_EXTRA_FLAGS
    # Proof-specific warning suppressions from wp_config.sh, if any
    # shellcheck disable=SC2086
    set -- "$@" $WP_WARNINGS
    # -wp-fct: Define functions to prove
    set -- "$@" -wp-fct "$SCOPE_FUNCTIONS_CSV"

    case "$MODE" in
        prove+report) prove_and_report /dev/stdout /dev/stdout on  "$@" ;;
        prove)        prove_and_report /dev/stdout /dev/null  on  "$@" ;;
        report)       prove_and_report /dev/null   /dev/stdout off "$@" ;;
        check-scope)
            # Generate callgraph and metrics
            # NOTE: Deliberately omits WP_EXTRA_FLAGS.
            #       Flags like -instantiate can rewrite/distort the call graph.
            # NOTE: Frama-C writes errors/warnings to STDOUT, not stderr.
            DOT="$(mktemp)"; MET="$(mktemp)"; WARN="$(mktemp)"
            trap 'rm -f "$DOT" "$MET" "$WARN"' EXIT
            # shellcheck disable=SC2086
            if ! frama-c "$TARGET_CPP_FLAGS" $WP_WARNINGS "$TARGET_FILE" -cg "$DOT" -metrics \
                    >"$MET" 2>/dev/null; then
                echo "$0: frama-c failed generating callgraph/metrics for $PROOF_NAME:" >&2
                cat "$MET" >&2
                exit 1
            fi

            # Generate/capture any annot:missing-spec warnings
            # NOTE: Frama-C writes errors/warnings to STDOUT, not stderr.
            # shellcheck disable=SC2086
            if ! frama-c "$TARGET_CPP_FLAGS" $WP_WARNINGS "$TARGET_FILE" \
                    -wp -wp-rte -wp-fct "$SCOPE_FUNCTIONS_CSV" -wp-prover none \
                    >"$WARN" 2>/dev/null; then
                echo "$0: frama-c failed generating missing-spec warnings for $PROOF_NAME:" >&2
                cat "$WARN" >&2
                exit 1
            fi

            # Check reachability constraints
            perl "$SCRIPT_DIR/check-scope.pl" \
                --callgraph "$DOT" --metrics "$MET" --warnings "$WARN" \
                --entry "$SCOPE_ENTRYPOINTS" \
                --scope "$SCOPE_FUNCTIONS" \
                --must-cover "$SCOPE_MUST_COVER" \
                --trust-base "$SCOPE_TRUST_BASE" \
                --allow-missing-spec "$SCOPE_ALLOW_MISSING_SPEC"
            ;;
    esac
}

usage_error() {
    echo "$0: $1" >&2
    echo "usage: $0 <name> [prove+report|prove|report|check-scope]" >&2
    exit 2
}

# load_config <name> -- Source proof/<name>/wp_config.sh and resolve every setting.
#
# Precedence, highest first:
# 1. FRAMAC_WP_* environment variables
# 2. proof/<name>/wp_config.sh, plain variable assignments
# 3. default values, in this function
load_config() {
    PROOF_NAME=$1

    local PROOF_DIR="$REPO_ROOT/proof/$PROOF_NAME"
    if [ ! -f "$PROOF_DIR/wp_config.sh" ]; then
        echo "$0: no such proof: $PROOF_NAME (expected $PROOF_DIR/wp_config.sh)" >&2
        exit 2
    fi
    
    # --- Proof Configuration Settings ---
    
    # Load configuration from wp_config.sh
    # 
    # Inputs:
    # - REPO_ROOT
    # - PROOF_DIR -- $REPO_ROOT/proof/<name>
    # 
    # Outputs:
    # - Assignments to settings referenced below in this section:
    #     - Required setting --
    #         : "${VAR:?wp_config.sh must set VAR}"
    #     - Optional setting --
    #         VAR="${FRAMAC_WP_VAR:-${VAR:-default}}"
    #         VAR="${VAR:-default}"
    #     - Environment-only setting --
    #         VAR="${FRAMAC_WP_VAR:-default}"
    # 
    # Shellcheck cannot predict value of $PROOF_DIR
    # shellcheck source=/dev/null
    . "$PROOF_DIR/wp_config.sh"

    # The source file (.c) under proof
    : "${TARGET_FILE:?wp_config.sh must set TARGET_FILE}"
    # Force-included ACSL contracts for callees whose bodies lie outside the
    # translation unit, so WP ASSUMES them rather than proving them.
    TARGET_SPEC_HEADERS="${TARGET_SPEC_HEADERS:-}"
    
    # All public functions in $TARGET_FILE (usually)
    : "${SCOPE_MUST_COVER:?wp_config.sh must set SCOPE_MUST_COVER}"
    # Entrypoints in $TARGET_FILE from which all public functions are reachable (usually)
    : "${SCOPE_ENTRYPOINTS:?wp_config.sh must set SCOPE_ENTRYPOINTS}"
    # Functions reachable from entrypoints.
    # Contains ACSL contracts which will be proven.
    # Verified as correct/up-to-date by "check-scope".
    : "${SCOPE_FUNCTIONS:?wp_config.sh must set SCOPE_FUNCTIONS}"
    # External callees, whose bodies are outside the translation unit.
    # WP ASSUMES their contracts.
    # Verified as correct/up-to-date by "check-scope".
    SCOPE_TRUST_BASE="${SCOPE_TRUST_BASE:-}"
    # External callees, with no contract at all.
    # WP treats them as NO-OPS.
    # Verified as correct/up-to-date by "check-scope".
    SCOPE_ALLOW_MISSING_SPEC="${SCOPE_ALLOW_MISSING_SPEC:-}"
    
    # Memory model to use
    # - Typed: Partitions memory by pointer type, strictly.
    # - Typed+cast: Similar to Typed, but can reason through certain casts.
    MEMORY_MODEL="${FRAMAC_WP_MODEL:-${MEMORY_MODEL:-Typed}}"
    
    # Provers to use
    # NOTE: Alt-Ergo alone often closes every goal.
    # NOTE: Override with FRAMAC_WP_PROVERS to race a fuller portfolio,
    #       (e.g. "alt-ergo,z3,cvc5") if you have additional provers available.
    PROVERS="${FRAMAC_WP_PROVERS:-${PROVERS:-alt-ergo}}"
    # Per-goal timeout, generous by default (~15x the time any goal needs on a developer box)
    # NOTE: Sufficient to close every goal when running run-proofs.sh --save .
    # NOTE: Does not affect a cached run-proofs.sh --load run.
    # NOTE: Consider decreasing when proving interactively.
    PROVER_TIMEOUT="${FRAMAC_WP_TIMEOUT:-30}"
    # Number of concurrent prover processes, or "max" to use CPU count.
    # Use 1 when regenerating the committed cache (run_proofs.sh --save)
    # and there are multiple provers enabled to force provers to be tried in
    # list order so that which prover solves a goal first is deterministic.
    # Cache entry keys encode the solving prover type, so par=1 is needed to
    # generate deterministic cache keys.
    PROVER_PAR="${FRAMAC_WP_PAR:-max}"
    
    # Extra Frama-C flags this proof needs, applied to the prove/report passes only.
    # Each flag documented in proof/<name>/wp_config.sh, since they can change the trust base.
    WP_EXTRA_FLAGS="${WP_EXTRA_FLAGS:-}"
    # Warning-suppression flags this proof needs, applied to the prove/report passes only.
    # Unlike WP_EXTRA_FLAGS, these never change the trust base.
    # Each flag documented in proof/<name>/wp_config.sh with why it's safe to silence.
    WP_WARNINGS="${WP_WARNINGS:-}"

    # Caching behavior:
    # - update (default): read & write to cache; run provers if unproven goal not in cache
    # - rebuild: write to cache; always run provers
    # - replay: read from cache (never write); run provers if unproven goal not in cache
    # - offline: read from cache (never write); fail if unproven goal not in cache
    CACHE_MODE="${FRAMAC_WP_CACHE:-update}"
    # Cache directories:
    # - .wp-cache-local (default) -- Local-only cache. Non-deterministic key names.
    # - wp-cache -- Committed. Deterministic key names, although values vary.
    CACHE_DIR="${FRAMAC_WP_CACHEDIR:-$PROOF_DIR/.wp-cache-local}"
    
    # --- Derived Configuration ---

    SCOPE_FUNCTIONS_CSV="$(printf '%s' "$SCOPE_FUNCTIONS" | tr -s ' \n\t' ',' \
        | sed 's/^,//; s/,$//')"

    if [ "$PROVER_PAR" = "max" ]; then
        PROVER_PAR=$(cpu_count)
    fi

    # Compiler flags the source needs
    # -I$REPO_ROOT/include:
    #     Locate OpenSSL headers
    # -include $header:
    #     Spec header with ACSL contracts
    TARGET_CPP_FLAGS="-cpp-extra-args=-I$REPO_ROOT/include"
    local header
    for header in $TARGET_SPEC_HEADERS; do
        TARGET_CPP_FLAGS="$TARGET_CPP_FLAGS -include $header"
    done
}

cpu_count() {
    if command -v nproc >/dev/null 2>&1; then
        # Linux
        nproc
    elif command -v sysctl >/dev/null 2>&1 && sysctl -n hw.ncpu >/dev/null 2>&1; then
        # macOS
        sysctl -n hw.ncpu
    else
        # Fallback: Assume 1 CPU
        echo 1
    fi
}

# prove_and_report <prove_out> <report_out> <gate:on|off> <frama-c args...>
#
# A destination of /dev/null discards that view; /dev/stdout shows it.
#
# Gate diagnostics always go to <prove_out>.
prove_and_report() {
    local prove_out="$1"
    local report_out="$2"
    local gate="$3"
    shift 3

    OUT="$(mktemp)"
    RC_FILE="$(mktemp)"
    CSV="$(mktemp)"
    trap 'rm -f "$OUT" "$RC_FILE" "$CSV"' EXIT

    # Extend frama-c arguments, with source file and optional reporting mode
    set -- "$@" "$TARGET_FILE"
    if [ "$report_out" != /dev/null ]; then
        # NOTE: -then -report-csv must be AFTER "$TARGET_FILE"
        set -- "$@" -then -report-csv "$CSV"
    fi

    # Prove: Run frama-c, capturing its exit status to temporary RC_FILE,
    # streaming output live to $prove_out and to temporary OUT
    # TODO: Suggest introducing "set -o pipefile" to simplify capturing exit status
    # NOTE: Backgrounded and waited on so that this script receives signals
    #       like ^C immediately, rather than waiting on frama-c to return.
    local rc
    { rc=0; frama-c "$@" 2>&1 || rc=$?; echo "$rc" >"$RC_FILE"; } \
        | tee "$OUT" > "$prove_out" &
    wait $! || true
    rc=$(cat "$RC_FILE")
    [ "${rc:-1}" -eq 0 ] || exit "${rc:-1}"   # parse/user error etc. -- propagate
    
    if [ "$prove_out" != /dev/null ] && [ "$report_out" != /dev/null ]; then
        echo >> "$prove_out"
    fi
    
    # Report: Transform temporary CSV to $report_out format:
    # 
    # CSV input format, tab delimited:
    #   directory file line function kind status property
    # 
    # Transformations:
    # - Keep unproven properties (status != Valid)
    # - Reduce full file path to basename only
    # - Emit a tab-delimited line
    # - Sort by file:line
    # - Pretty print
    if [ "$report_out" != /dev/null ]; then
        local TAB
        TAB="$(printf '\t')"
        awk -F"$TAB" 'NR>1 && $6!="Valid" && $3!="" {
                 n = split($2, p, "/"); f = p[n];
                 printf "%s\t%s\t[%s] %s: %s\n", f, $3, $6, $5, $7
             }' "$CSV" \
          | sort -t"$TAB" -k1,1 -k2,2n \
          | awk -F"$TAB" '{ printf "%-12s:%-5s %s\n", $1, $2, $3 }' \
          > "$report_out"
        echo >> "$report_out"
    fi

    # Summary line
    local line n m ok
    line=$(grep -E 'Proved goals:' "$OUT" | tail -1)
    n=$(printf '%s' "$line" | sed -n 's/.*Proved goals: *\([0-9][0-9]*\) *\/ *\([0-9][0-9]*\).*/\1/p')
    m=$(printf '%s' "$line" | sed -n 's/.*Proved goals: *\([0-9][0-9]*\) *\/ *\([0-9][0-9]*\).*/\2/p')
    if [ -z "$m" ]; then
        echo "proof FAILED: $PROOF_NAME: WP emitted no 'Proved goals' summary" >> "$prove_out"
        ok=no
    elif [ "$n" = "$m" ]; then
        echo "proof OK: $PROOF_NAME: all $m goals proved" >> "$prove_out"
        ok=yes
    else
        echo "proof FAILED: $PROOF_NAME: $n/$m goals proved ($((m - n)) unproven)" >> "$prove_out"
        ok=no
    fi

    # Gate: Fail the run unless every goal was proved
    if [ "$gate" = on ] && [ "$ok" = no ]; then
        exit 1
    fi
}

main "$@"
