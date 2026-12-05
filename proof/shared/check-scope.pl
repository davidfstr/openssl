#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Ensures that a proof's declared scope (in SCOPE_* variables) is 
# complete and self-consistent.
# 
# Specifically:
# - Ensures that SCOPE_MUST_COVER is actually reachable from the
#   SCOPE_ENTRYPOINTS.
# - Ensures that all functions reachable from SCOPE_ENTRYPOINTS
#   are declared in either the SCOPE_FUNCTIONS (for internal callees)
#   or in the SCOPE_TRUST_BASE (for external callees).
# - Ensures that all external callees actually have a defined contract
#   unless specially excluded by SCOPE_ALLOW_MISSING_SPEC.
#
# Usage:
#   check-scope.pl --callgraph <cg.dot>
#                  --metrics <metrics.txt>
#                  --warnings <frama-c-output.txt>
#                  --entry <fn> [--entry <fn> ...]
#                  --scope <fns> [--scope <fns> ...]
#                  --must-cover <fns> ...
#                  --trust-base <fns> ...
#                  --allow-missing-spec <fns> ...
# 
# List options each take ONE whitespace-separated string:
#   --entry       SCOPE_ENTRYPOINTS
#   --scope       SCOPE_FUNCTIONS
#   --trust-base  SCOPE_TRUST_BASE
#   --allow-missing-spec
#                 SCOPE_ALLOW_MISSING_SPEC
#   --must-cover  SCOPE_MUST_COVER
#
# Exit status:
#   0 = scope matches
#   1 = drift or a breached must-cover floor
#   2 = usage error or unparsable Frama-C output

use strict;
use warnings;
use Getopt::Long;

# ------------------------------------------------------------------------------
# Main

sub main {
    my ($callgraph_file, $metrics_file, $warnings_file);
    my ($entry_str, $scope_str, $must_cover_str, $trust_base_str, $allow_missing_spec_str);

    GetOptions(
        'callgraph=s'  => \$callgraph_file,
        'metrics=s'    => \$metrics_file,
        'warnings=s'   => \$warnings_file,
        'entry=s'      => \$entry_str,
        'scope=s'      => \$scope_str,
        'must-cover=s' => \$must_cover_str,
        'trust-base=s' => \$trust_base_str,
        'allow-missing-spec=s' => \$allow_missing_spec_str,
    ) or usage_error('bad options');

    usage_error('--callgraph is required')  unless defined $callgraph_file;
    usage_error('--metrics is required')    unless defined $metrics_file;
    usage_error('--warnings is required')   unless defined $warnings_file;
    usage_error('--entry is required')      unless defined $entry_str;
    usage_error('--scope is required')      unless defined $scope_str;
    usage_error('--must-cover is required') unless defined $must_cover_str;
    usage_error('--trust-base is required') unless defined $trust_base_str;
    usage_error('--allow-missing-spec is required') unless defined $allow_missing_spec_str;

    my @entrypoints = split ' ', $entry_str;
    my @scope       = split ' ', $scope_str;
    my @must_cover  = split ' ', $must_cover_str;
    my @trust_base  = split ' ', $trust_base_str;
    my @allow_missing_spec = split ' ', $allow_missing_spec_str;

    usage_error('at least one --entry is required') unless @entrypoints;
    usage_error('--scope is required')     unless @scope;

    my ($nodes, $adj) = parse_callgraph($callgraph_file);
    my $defined       = parse_defined($metrics_file);
    my $unspecified   = parse_unspecified($warnings_file);

    check_entrypoints_exist(\@entrypoints, $nodes);
    my $reachable_callees = reachable_from(\@entrypoints, $adj);

    # The two halves of the call tree:
    # - what this TU calls and defines (and so must prove)
    # - what this TU calls but does not define (and so must trust)
    my $internal_callees = set_and($reachable_callees, $defined);
    my $external_callees = set_minus($reachable_callees, $defined);

    my $declared_scope = set_of(@scope);
    my $declared_tb    = set_of(@trust_base);
    my $entrypoint_list = join ', ', @entrypoints;

    # Run checks. Exit 1 on failure.
    # NOTE: check_must_cover BEFORE check_scope_drift
    check_must_cover($internal_callees, set_of(@must_cover), $entrypoint_list);
    check_scope_drift($internal_callees, $declared_scope, $entrypoint_list);
    check_trust_base_drift($external_callees, $declared_tb, $entrypoint_list);
    check_missing_specs($external_callees, $unspecified, set_of(@allow_missing_spec));

    # OK
    print "check-scope OK: verified scope matches the in-tree functions\n";
    print "  reachable from $entrypoint_list.\n";
    print '  SCOPE_FUNCTIONS = { ' . join(' ', set_values($declared_scope)) . " }\n";
    print '  SCOPE_TRUST_BASE = { ' . join(' ', set_values($declared_tb)) . " }\n";
    return;
}

sub format_error {
    my ($file, $what) = @_;
    print STDERR <<"EOF";
check-scope.pl: cannot parse $file
  $what
  This usually means the Frama-C output format changed. The parsers here are
  pinned to the version in proof/shared/docker/Dockerfile; re-check them against the
  '-cg' / '-metrics' output of the version actually in use.
EOF
    exit 2;
}

sub usage_error {
    my ($msg) = @_;
    print STDERR "check-scope.pl: $msg\n";
    print STDERR "usage: check-scope.pl --callgraph <cg.dot> --metrics <metrics.txt>\n";
    print STDERR "                      --warnings <frama-c-output.txt>\n";
    print STDERR "                      --entry <fn> --scope <fns> --must-cover <fns>\n";
    print STDERR "                      --trust-base <fns> --allow-missing-spec <fns>\n";
    exit 2;
}

sub slurp {
    my ($path) = @_;
    open my $fh, '<', $path or usage_error("cannot open $path: $!");
    local $/ = undef;  # set $/ = undef until end of function
    my $text = <$fh>;  # read $fh until $/ (undef means EOF)
    close $fh; ## no critic (RequireCheckedClose)
    return $text;
}

# ------------------------------------------------------------------------------
# Parsing: Frama-C's -cg callgraph and -metrics output

my $UV_NODE = qr/"UV ([A-Za-z_]\w*) \(\d+\)"/;

# Parse nodes and call edges from the -cg DOT callgraph.
sub parse_callgraph {
    my ($path) = @_;
    my $text = slurp($path);

    # Parse nodes, which look like:
    #   "UV name (id)"
    my $node = set_of($text =~ /$UV_NODE\s*\[/g);
    %{$node} or format_error($path, 'no "UV <name> (<id>)" node declarations found.');

    # Parse edges, which look like:
    #   "UV ossl_a2ulabel (7955)" -> "UV ossl_punycode_decode (7944)" [color=..., ];
    # NOTE: The edge may wrap before its attribute list,
    #       so do not anchor to a line end
    my %adj;
    while ($text =~ /$UV_NODE\s*->\s*$UV_NODE/g) {
        push @{ $adj{$1} }, $2;
    }

    return ($node, \%adj);
}

# Parse the defined function names from the -metrics "Defined functions" block.
#
# Example input:
#   [metrics] Defined functions (7)
#     =====================
#      adapt (1 call); codepoint2utf8 (1 call); digit_decoded (1 call);
#      is_basic (1 call); ossl_a2ulabel (0 call); ossl_assert_int (1 call);
#      ossl_punycode_decode (1 call); 
#     
#     Specified-only functions (4)
#     ============================
#      ...
# 
# Example output:
#   set_of("adapt", "codepoint2utf8", "digit_decoded", "is_basic", ...)
sub parse_defined {
    my ($path) = @_;
    my $text = slurp($path);

    # Locate/capture the "Defined functions" section
    # (plus the line naming the next section)
    my @lines = split /\n/, $text;
    my ($declared, @body);
    for my $line (@lines) {
        # 1. Look for "Defined functions" line. Start capturing lines.
        if (!defined $declared) {
            $declared = $1 if $line =~ /Defined functions \((\d+)\)/;
            next;
        }
        # 3. Stop capturing lines at next === divider line
        if (@body && $line =~ /^\s*=+\s*$/) {
            last;
        }
        # 2. Capture lines
        push @body, $line;
    }
    defined $declared
        or format_error($path, "no 'Defined functions (N)' block found.");
    my $body = join "\n", @body;

    # Extract the "FUNC_NAME (N calls)" items
    my @names = $body =~ /([A-Za-z_]\w*)\s*\(\d+ calls?\)/g;

    @names == $declared
        or format_error($path,
              "'Defined functions' declares $declared entries but "
            . scalar(@names) . ' were parsed.');

    return set_of(@names);
}

# Parse the set of functions reported as having no specification. 
# 
# Example input:
#   [wp] [annot:missing-spec] crypto/punycode.c:214: Warning:
#     Neither code nor specification for function OPENSSL_die,
#      generating default assigns from the prototype
#   [wp] [annot:missing-spec] crypto/punycode.c:214: Warning:
#     Neither code nor specification for function BN_ucmp,
#      generating default assigns from the prototype
#   ...
#
# Example output:
#   set_of("OPENSSL_die", "BN_ucmp", ...)
sub parse_unspecified {
    my ($path) = @_;
    my $text = slurp($path);

    return set_of(
        $text =~ /Neither code nor specification for function ([A-Za-z_]\w*)/g);
}

# ------------------------------------------------------------------------------
# Reachability

# Ensure every declared SCOPE_ENTRYPOINTS is reachable from the callgraph.
# 
# If an entrypoint was not reachable then reachable_from() would report an empty
# scope and misleadingly report the whole declared list as STALE.
sub check_entrypoints_exist {
    my ($entrypoints, $nodes) = @_;
    for my $e (@{$entrypoints}) {
        next if set_has($nodes, $e);
        print STDERR <<"EOF";
check-scope FAILED: entry function '$e' does not appear in the callgraph.
  The proof is rooted at a function this translation unit no longer has --
  renamed, removed, or never present. Fix: correct SCOPE_ENTRYPOINTS in
  proof/<name>/wp_config.sh, or restore the function.
EOF
        exit 1;
    }
    return;
}

sub reachable_from {
    my ($entrypoints, $adj) = @_;
    my $reachable = set_of(@{$entrypoints});
    my @queue = @{$entrypoints};
    while (my $fn = shift @queue) {
        for my $callee (@{ $adj->{$fn} || [] }) {
            next if $reachable->{$callee}++;
            push @queue, $callee;
        }
    }
    return $reachable;
}

# ------------------------------------------------------------------------------
# MUST-COVER FLOOR

# Ensures that SCOPE_MUST_COVER is a subset of the SCOPE_FUNCTIONS reachable
# from the SCOPE_ENTRYPOINTS.
#
# - If a SCOPE_MUST_COVER becomes unreachable,
#   report it as needing to be covered again,
#   rather than as regular STALE entry in SCOPE_FUNCTIONS to be pruned.
sub check_must_cover {
    my ($internal_callees, $must_cover, $entrypoint_list) = @_;

    my @uncovered = set_values(set_minus($must_cover, $internal_callees));
    return unless @uncovered;

    print STDERR "check-scope FAILED: a MUST-COVER entrypoint fell out of the proof scope.\n\n";
    for my $fn (@uncovered) {
        print STDERR <<"EOF";
  [!] $fn  is a committed entrypoint but is NO LONGER reachable from
      $entrypoint_list and defined in-tree, so it is no longer proved.
      This proof PROMISES to keep '$fn' verified. Do NOT drop it from
      the scope list. Fix: restore the call path from $entrypoint_list, or give
      '$fn' its own proof root (a separate proof/<name>/).

EOF
    }
    print STDERR '  SCOPE_MUST_COVER = { ' . join(' ', set_values($must_cover)) . " }\n";
    exit 1;
}

# ------------------------------------------------------------------------------
# SCOPE DRIFT -- SCOPE_FUNCTIONS must equal the internal callees.

# Ensures that SCOPE_FUNCTIONS is exactly those functions inside the
# translation unit reachable from the SCOPE_ENTRYPOINTS.
#
# - If a reachable function is NOT declared in SCOPE_FUNCTIONS,
#   report it as needing to be added.
# - If a SCOPE_FUNCTIONS becomes unreachable,
#   report it as a STALE entry to be pruned.
sub check_scope_drift {
    my ($internal_callees, $declared, $entrypoint_list) = @_;

    my @missing = set_values(set_minus($internal_callees, $declared));
    my @stale   = set_values(set_minus($declared, $internal_callees));
    return unless @missing || @stale;

    print STDERR "check-scope FAILED: the -wp-fct scope is out of date.\n\n";

    for my $fn (@missing) {
        print STDERR <<"EOF";
  [+] $fn  is reachable from $entrypoint_list and DEFINED in-tree, but is
      NOT in the verified scope. WP would ASSUME its contract without
      checking it -- a potential soundness gap. Fix: add '$fn' to
      SCOPE_FUNCTIONS in proof/<name>/wp_config.sh AND annotate it so WP can discharge it.

EOF
    }

    for my $fn (@stale) {
        print STDERR <<"EOF";
  [-] $fn  is in the verified scope but is NO LONGER reachable from
      $entrypoint_list (renamed, removed, or its call site was deleted).
      Fix: drop '$fn' from SCOPE_FUNCTIONS, or restore the call.

EOF
    }

    exit 1;
}

# ------------------------------------------------------------------------------
# TRUST-BASE DRIFT -- SCOPE_TRUST_BASE must equal the external callees.

# Ensures that SCOPE_TRUST_BASE is exactly those functions outside the
# translation unit reachable from the SCOPE_ENTRYPOINTS.
#
# - If a reachable function is NOT declared in SCOPE_TRUST_BASE,
#   report it as needing to be added.
# - If a SCOPE_TRUST_BASE becomes unreachable,
#   report it as a STALE entry to be pruned.
sub check_trust_base_drift {
    my ($external_callees, $declared, $entrypoint_list) = @_;

    my @missing = set_values(set_minus($external_callees, $declared));
    my @stale   = set_values(set_minus($declared, $external_callees));
    return unless @missing || @stale;

    print STDERR "check-scope FAILED: the declared trust base is out of date.\n\n";
    for my $fn (@missing) {
        print STDERR <<"EOF";
  [+] $fn  is reachable from $entrypoint_list but is NOT defined in this
      translation unit and NOT in the declared trust base. WP assumes whatever
      contract it has -- or, with no contract, assumes the call away entirely.
      Fix: add '$fn' to SCOPE_TRUST_BASE in proof/<name>/wp_config.sh, give it an
      audited contract, and justify it in the proof's trust_base.txt.

EOF
    }
    for my $fn (@stale) {
        print STDERR <<"EOF";
  [-] $fn  is in the declared trust base but is no longer an external callee
      reachable from $entrypoint_list. Fix: drop '$fn' from SCOPE_TRUST_BASE.

EOF
    }
    exit 1;
}

# ------------------------------------------------------------------------------
# MISSING SPECS -- every external callee needs a contract.

# Ensure every SCOPE_TRUST_BASE function has a contract.
#
# When there is no declared contract, WP generates a default contract with NO
# preconditions, so the call site is never checked at all.
sub check_missing_specs {
    my ($external_callees, $unspecified, $allowed) = @_;

    my @holes = set_values(set_minus(set_and($unspecified, $external_callees), $allowed));

    if (@holes) {
        print STDERR "check-scope FAILED: external callees with NO specification.\n\n";
        for my $fn (@holes) {
            print STDERR <<"EOF";
  [!] $fn  is called from the proof scope but has neither a body in this
      translation unit nor an ACSL contract. WP generates a default contract
      with NO preconditions, so the call site is never checked: any
      out-of-bounds pointer or length this proof hands '$fn' goes unnoticed,
      and the proof's memory-safety claim does not cover it.
      Fix: write an audited contract (a requires clause is the point of it) in
      the proof's spec header, or -- if the function genuinely needs none --
      add '$fn' to SCOPE_ALLOW_MISSING_SPEC and justify it in trust_base.txt.

EOF
        }
        exit 1;
    }

    # A stale allowance is worth reporting: it means a contract was written (or
    # the callee vanished) and the exemption outlived its reason.
    for my $fn (set_values(set_minus($allowed, $unspecified))) {
        print STDERR "check-scope: note -- '$fn' is in SCOPE_ALLOW_MISSING_SPEC "
                   . "but now has a spec; drop the exemption.\n";
    }
    return;
}

# ------------------------------------------------------------------------------
# Utility: Sets

sub set_of {
    my @values = @_;
    return { map { $_ => 1 } @values };
}

sub set_has {
    my ($aset, $x) = @_;
    return exists $aset->{$x};
}

sub set_and {
    my ($a, $b) = @_;
    return set_of(grep { set_has($b, $_) } keys %{$a});
}

sub set_or {
    my ($a, $b) = @_;
    return set_of(keys %{$a}, keys %{$b});
}

sub set_minus {
    my ($a, $b) = @_;
    return set_of(grep { !set_has($b, $_) } keys %{$a});
}

sub set_values {
    my ($aset) = @_;
    my @values = sort keys %{$aset};
    return @values;
}

# ------------------------------------------------------------------------------
# Top-Level

main();
