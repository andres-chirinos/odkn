"""Property Suite 6: SecurityClassification join-semilattice laws & Finding sort order."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from odkn.domain.models import Finding, Severity, sort_findings
from odkn.domain.tlp import tlp_rank
from odkn.domain.value_objects import SecurityClassification

_TLP_STRATEGY = st.sampled_from(["", "TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT"])


@st.composite
def _sec_strategy(draw: st.DrawFn) -> SecurityClassification:
    return SecurityClassification(
        effective_tlp=draw(_TLP_STRATEGY),
        restricted=draw(st.booleans()),
        allow_external_llm_context=draw(st.booleans()),
    )


@st.composite
def _finding_strategy(draw: st.DrawFn) -> Finding:
    return Finding(
        code=draw(st.sampled_from(["ODKN-E001", "ODKN-E007", "ODKN-W006", "ODKN-W014"])),
        subcode=draw(st.sampled_from(["", "SIG_EXPIRED", "IPI_DETECTED", "DRIFT_TOO_LARGE"])),
        severity=draw(st.sampled_from([Severity.ERROR, Severity.WARNING, Severity.INFO])),
        concept_id=draw(st.sampled_from(["", "datasets/a", "datasets/b"])),
        path=draw(st.sampled_from(["", "index.md", "datasets/a.md", "datasets/b.md"])),
        message=draw(st.sampled_from(["msg1", "msg2", "msg3"])),
    )


@given(a=_sec_strategy(), b=_sec_strategy(), c=_sec_strategy())
def test_security_classification_join_semilattice_laws(
    a: SecurityClassification,
    b: SecurityClassification,
    c: SecurityClassification,
) -> None:
    # Idempotence
    assert a.join(a) == a
    # Commutativity
    assert a.join(b) == b.join(a)
    # Associativity
    assert a.join(b).join(c) == a.join(b.join(c))
    # Monotonicity (least upper bound)
    ab = a.join(b)
    assert tlp_rank(ab.effective_tlp) >= max(tlp_rank(a.effective_tlp), tlp_rank(b.effective_tlp))
    if a.restricted or b.restricted:
        assert ab.restricted is True
    if not a.allow_external_llm_context or not b.allow_external_llm_context:
        assert ab.allow_external_llm_context is False


@given(
    items=st.lists(_finding_strategy(), min_size=0, max_size=15),
    perm=st.permutations(range(15)),
)
def test_sort_findings_permutation_invariance_and_idempotence(
    items: list[Finding],
    perm: list[int],
) -> None:
    canonical = sort_findings(list(items))
    assert sort_findings(list(canonical)) == canonical

    permuted = [items[i] for i in perm if i < len(items)]
    assert sort_findings(permuted) == canonical
