Documents the trust base assumptions that apply to EVERY proof under proof/,
rather than to one proof in particular. 

Every result reported by run_proofs.sh holds modulo the assumptions in
trust_base.txt here, PLUS those in the trust_base.txt of the individual proof.
So run_proofs.sh prints this trust base alongside the per-proof ones whenever
it reports a passing run.

Code admitting an assumption from here should say so, so that the admission can
be traced back to the assumption that licenses it:

    /* Admitted by proof/global/trust_base.txt */
    /*@ admit zalloc_zeroes_sub: pkt->subs->parent == \null; */
