# check-scope.pl test fixtures

If an upgraded Frama-C changes its output format significantly,
the following test fixtures should be regenerated.

## Verbatim fixtures

Fixtures `punycode-cg.dot` and `punycode-metrics.txt` are **verbatim**
Frama-C output, captured so the parsers in `../../check-scope.pl` can be
tested without a Frama-C install. Regenerate them with:

```sh
frama-c "-cpp-extra-args=-I$PWD/include -include $PWD/proof/punycode_packet/packet_spec.h" \
    crypto/punycode.c \
    -cg  proof/shared/test/fixtures/punycode-cg.dot \
    -metrics > proof/shared/test/fixtures/punycode-metrics.txt 2>/dev/null
```

## Crafted fixtures

The remaining fixtures are hand-written minimal cases,
deliberately *not* regenerated, each isolating one parser edge:

* `warnings-clean.txt` -- a `-cg`/`-metrics` run's stderr with no `annot:missing-spec` warnings
* `warnings-openssl-die-unspecified.txt` -- a `-cg`/`-metrics` run's stderr carrying an `annot:missing-spec` warning for `OPENSSL_die`
* `miscounted-metrics.txt` -- declared count disagrees with the entries present (format-drift detection)
* `no-defined-block-metrics.txt` -- the `Defined functions (N)` header is absent entirely (format-drift detection)
