#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Unit tests for proof/shared/check-scope.pl.

use strict;
use warnings;
use File::Basename qw(dirname);
use File::Spec;
# Don't use OpenSSL::Test here because it pulls in configdata.pm and
# the build system, which proof/ is independent of
use Test::More tests => 40;

my $TEST_DIR = dirname(File::Spec->rel2abs(__FILE__));
my $FIXTURES = File::Spec->catdir($TEST_DIR, 'fixtures');
my $SCRIPT   = File::Spec->catfile(dirname($TEST_DIR), 'check-scope.pl');

# ---------------------------------------------------------------------------
# Utility

my $CG       = fixture('punycode-cg.dot');
my $METRICS  = fixture('punycode-metrics.txt');
my $WARNINGS = fixture('warnings-clean.txt');

# All functions reachable from ossl_a2ulabel in the fixture.
# Analogous to SCOPE_FUNCTIONS in proof/punycode/wp_config.sh.
my $FULL_SCOPE = 'ossl_a2ulabel codepoint2utf8 ossl_punycode_decode adapt '
               . 'is_basic digit_decoded ossl_assert_int';
# Analogous to SCOPE_MUST_COVER in proof/punycode/wp_config.sh.
my $FULL_MUST_COVER = 'ossl_punycode_decode ossl_a2ulabel';
# All external trust base functions reachable from ossl_a2ulabel in the fixture.
# Analogous to SCOPE_TRUST_BASE in proof/punycode/wp_config.sh.
my $FULL_TRUST_BASE = 'memmove strchr strlen OPENSSL_die '
                     . 'WPACKET_cleanup WPACKET_init_static_len '
                     . 'WPACKET_memcpy WPACKET_put_bytes__';

# Run check-scope.pl, using default values for anything unspecified.
sub check_scope {
    my (%opt) = @_;
    return check_scope_raw(
        '--callgraph',   $opt{cg}          // $CG,
        '--metrics',     $opt{metrics}     // $METRICS,
        '--warnings',    $opt{warnings}    // $WARNINGS,
        '--entry',       $opt{entry}       // 'ossl_a2ulabel',
        '--scope',       $opt{scope}       // $FULL_SCOPE,
        '--must-cover',  $opt{must_cover}  // $FULL_MUST_COVER,
        '--trust-base',  $opt{trust_base}  // $FULL_TRUST_BASE,
        '--allow-missing-spec', $opt{allow_missing_spec} // '',
    );
}

# Run check-scope.pl, capturing stdout+stderr together and the exit status.
sub check_scope_raw {
    my (@args) = @_;
    my $cmd = join ' ', map { "'$_'" } ($^X, $SCRIPT, @args);
    my $output = `$cmd 2>&1`; ## no critic (ProhibitBacktickOperators)
    return ($? >> 8, $output); ## no critic (ProhibitMagicNumbers)
}

# Return the specified fixture file's contents.
sub fixture {
    my ($name) = @_;
    return File::Spec->catfile($FIXTURES, $name);
}

# ---------------------------------------------------------------------------
# Happy path

{
    # Ensure default values produces an OK result
    my ($rc, $out) = check_scope();
    is($rc, 0, 'matching scope exits 0');
    like($out, qr/check-scope OK/, 'matching scope reports OK');
    like($out, qr/ossl_a2ulabel/, 'OK message names the entry');
    
    # Reachable-but-undefined libc leaves and the specified-only WPACKET stubs
    # must NOT be demanded of SCOPE_FUNCTIONS. They belong in SCOPE_TRUST_BASE instead.
    my ($scope_line) = $out =~ /^\s*SCOPE_FUNCTIONS = \{ ([^}]*) \}/m;
    unlike($scope_line, qr/\bmemmove\b|\bstrlen\b|\bstrchr\b/, 'no libc leaf in SCOPE_FUNCTIONS');
    unlike($scope_line, qr/WPACKET_/, 'no specified-only WPACKET stub in SCOPE_FUNCTIONS');
    unlike($scope_line, qr/OPENSSL_die/, 'no undefined-and-unspecified leaf in SCOPE_FUNCTIONS');
}

# ---------------------------------------------------------------------------
# Missing-spec check

{
    # If OPENSSL_die is reachable from entrypoints but has no defined contract,
    # should fail when OPENSSL_die is not in --allow-missing-spec.
    my ($rc, $out) = check_scope(
        warnings           => fixture('warnings-openssl-die-unspecified.txt'),
        allow_missing_spec => '');
    is($rc, 1, 'an external callee with no spec and no exemption fails');
    like($out, qr/\[!\] OPENSSL_die/, 'names the unspecified callee');
    like($out, qr/NO preconditions/, 'explains the soundness hole');
}

{
    # If OPENSSL_die is reachable from entrypoints but has no defined contract,
    # should succeed when OPENSSL_die is in --allow-missing-spec.
    my ($rc, $out) = check_scope(
        warnings           => fixture('warnings-openssl-die-unspecified.txt'),
        allow_missing_spec => 'OPENSSL_die');
    is($rc, 0, 'an exempted unspecified callee passes');
}

{
    # If OPENSSL_die is reachable from entrypoints, is spec-exempted,
    # but now actually has a spec, succeed but with a warning.
    my ($rc, $out) = check_scope(
        warnings           => $WARNINGS,
        allow_missing_spec => 'OPENSSL_die');
    is($rc, 0, 'a stale exemption for a now-specified callee still passes');
    like($out, qr/'OPENSSL_die' is in SCOPE_ALLOW_MISSING_SPEC but now has a spec/, ## no critic (ProhibitComplexRegexes)
         'flags the exemption as stale so it gets dropped');
}

# ---------------------------------------------------------------------------
# SCOPE_FUNCTIONS drift check

{
    # Fail if a function reachable from the entrypoints is not listed in --scope,
    # reporting it as MISSING.
    my ($rc, $out) = check_scope(
        scope => ($FULL_SCOPE =~ s/\bdigit_decoded\s*//r));
    is($rc, 1, 'a reachable-but-undeclared function fails');
    like($out, qr/\[\+\] digit_decoded/, 'reports it as MISSING');
    like($out, qr/soundness gap/, 'MISSING explains why it matters');
}

{
    # Fail if --scope declares a function that is not reachable from the entrypoints,
    # reporting it as STALE.
    my ($rc, $out) = check_scope(scope => "$FULL_SCOPE removed_helper");
    is($rc, 1, 'an unreachable declared function fails');
    like($out, qr/\[-\] removed_helper/, 'reports it as STALE');
}

{
    # Fail if there are MISSING and STALE functions in --scope simultaneously.
    my ($rc, $out) = check_scope(scope => 'ossl_a2ulabel adapt gone_fn');
    is($rc, 1, 'MISSING and STALE together fail');
    like($out, qr/\[\+\] is_basic/,  'reports the MISSING entry');
    like($out, qr/\[-\] gone_fn/,    'reports the STALE entry');
}

# ---------------------------------------------------------------------------
# SCOPE_MUST_COVER floor

{
    my ($rc, $out) = check_scope(
        # Root at ossl_punycode_decode rather than ossl_a2ulabel,
        # making its CALLER ossl_a2ulabel unreachable
        entry => 'ossl_punycode_decode',
        scope => 'ossl_punycode_decode adapt is_basic digit_decoded');
    is($rc, 1, 'a dropped must-cover entrypoint fails');
    like($out, qr/MUST-COVER/, 'names the floor');
    like($out, qr/\[!\] ossl_a2ulabel/, 'names the dropped entrypoint');
    like($out, qr/Do NOT drop it/, 'steers away from the wrong remedy');

    # A concurrent SCOPE_FUNCTIONS diff must stay silent,
    # so the reader is not asked to "drop it from SCOPE_FUNCTIONS"
    # alongside "do not drop it".
    unlike($out, qr/out of date/, 'suppresses the drift diff');
    unlike($out, qr/\[\+\]|\[-\]/, 'emits no MISSING/STALE lines');
}

{
    # A must-cover function that is reachable but NOT defined in-tree cannot be
    # proved, so the floor must reject it rather than silently pass.
    my ($rc, $out) = check_scope(must_cover => 'memmove');
    is($rc, 1, 'a must-cover function that is undefined in-tree fails');
    like($out, qr/\[!\] memmove/, 'names it');
}

# ---------------------------------------------------------------------------
# Entrypoint handling

{
    # An entrypoint that doesn't exist fails as a scoping error.
    my ($rc, $out) = check_scope(entry => 'ossl_a2ulabel_typo');
    is($rc, 1, 'an entry absent from the callgraph fails as drift, not usage');
    like($out, qr/does not appear in the callgraph/, 'diagnoses the real cause');
    unlike($out, qr/format changed/, 'does not misblame the Frama-C format');
}

{
    # An entrypoint that is a leaf: Success.
    my ($rc, $out) = check_scope(
        # A leaf-ish root: ossl_assert_int reaches only external OPENSSL_die.
        entry => 'ossl_assert_int',
        scope => 'ossl_assert_int',
        must_cover => '',
        trust_base => 'OPENSSL_die',
        allow_missing_spec => '',
    );
    is($rc, 0, 'a root whose only callee is external yields just the root');
}

{
    # Multiple entrypoints union their reachable functions together.
    my ($rc, $out) = check_scope(
        entry => 'ossl_punycode_decode codepoint2utf8',
        # adapt and codepoint2utf8 are not reachable from --entry ossl_punycode_decode alone.
        # They are only reachable from --entry codepoint2utf8.
        scope => 'ossl_punycode_decode adapt is_basic digit_decoded codepoint2utf8',
        must_cover => '',
        # --entry ossl_punycode_decode calls external memmove.
        # --entry codepoint2utf8 calls nothing external.
        trust_base => 'memmove',
        allow_missing_spec => '',
    );
    is($rc, 0, 'multiple --entry roots union their reachable scope');
}

# ---------------------------------------------------------------------------
# Format-drift detection (exit 2)
# 
# Distinct from drift (exit 1) so a Frama-C upgrade never masquerades as
# "the whole scope went stale".

{
    my ($rc, $out) = check_scope(metrics => fixture('miscounted-metrics.txt'));
    is($rc, 2, 'a declared/parsed count mismatch is a format error');
    like($out, qr/declares 7 entries but 2 were parsed/, 'reports both counts');
    like($out, qr/format changed/, 'points at the likely cause');
}

{
    my ($rc, $out) = check_scope(metrics => fixture('no-defined-block-metrics.txt'));
    is($rc, 2, 'a missing Defined-functions block is a format error');
    like($out, qr/no 'Defined functions/, 'says which block is missing');
}

# ---------------------------------------------------------------------------
# Usage errors (exit 2) - non-trivial

{
    my ($rc, $out) = check_scope(cg => fixture('no-such-file.dot'));
    is($rc, 2, 'an unreadable input file is a usage error');
    like($out, qr/cannot open/, 'says it could not open the file');
}

# ---------------------------------------------------------------------------
