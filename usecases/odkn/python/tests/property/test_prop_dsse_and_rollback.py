"""Property Suite 4: DSSE PAE framing injectivity & stateful anti-rollback state machine."""

from __future__ import annotations

from datetime import UTC, datetime

from hypothesis import assume, given
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from odkn.domain.okf_rules import dsse_pae
from tests.fakes.in_memory_ports import InMemorySnapshotStateStore

_NOW = datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)


@given(
    pt1=st.text(alphabet="abcd /:123\n", min_size=0, max_size=25),
    p1=st.binary(min_size=0, max_size=40),
    pt2=st.text(alphabet="abcd /:123\n", min_size=0, max_size=25),
    p2=st.binary(min_size=0, max_size=40),
)
def test_dsse_pae_is_strictly_injective(pt1: str, p1: bytes, pt2: str, p2: bytes) -> None:
    assume((pt1, p1) != (pt2, p2))
    assert dsse_pae(pt1, p1) != dsse_pae(pt2, p2)


class SnapshotAntiRollbackStateMachine(RuleBasedStateMachine):
    """Stateful model verifying monotonic generation, replay, rollback, equivocation, and strip rules."""

    def __init__(self) -> None:
        super().__init__()
        self.store = InMemorySnapshotStateStore()
        self.model: dict[tuple[str, str], tuple[int, str]] = {}

    @rule(
        signer=st.sampled_from(["ed25519:" + "aa" * 32, "ed25519:" + "bb" * 32]),
        bundle_id=st.sampled_from(["did:web:a", "did:web:b"]),
        generation=st.integers(min_value=1, max_value=8),
        sha_byte=st.sampled_from(["11", "22", "33"]),
    )
    def submit_snapshot(self, signer: str, bundle_id: str, generation: int, sha_byte: str) -> None:
        sha = sha_byte * 32
        key = (signer, bundle_id)
        khash = self.store.key_hash(signer, bundle_id)
        res = self.store.verify_and_record(signer, bundle_id, (generation, sha, _NOW))

        if khash in self.store.corrupted_keys:
            assert res.ok is False and res.subcode == "SIG_ROLLBACK_DETECTED"
            return

        if key not in self.model:
            assert res.ok is True
            self.model[key] = (generation, sha)
        else:
            prev_gen, prev_sha = self.model[key]
            if generation > prev_gen or (generation == prev_gen and sha == prev_sha):
                assert res.ok is True
                self.model[key] = (generation, sha)
            else:
                assert res.ok is False
                assert res.subcode == "SIG_ROLLBACK_DETECTED"

    @rule(
        signer=st.sampled_from(["ed25519:" + "aa" * 32, "ed25519:" + "bb" * 32]),
        bundle_id=st.sampled_from(["did:web:a", "did:web:b"]),
    )
    def submit_unsigned_strip(self, signer: str, bundle_id: str) -> None:
        key = (signer, bundle_id)
        khash = self.store.key_hash(signer, bundle_id)
        res = self.store.verify_and_record(signer, bundle_id, None)
        if khash in self.store.corrupted_keys or key in self.model:
            assert res.ok is False
            assert res.subcode == "SIG_ROLLBACK_DETECTED"
        else:
            assert res.ok is True

    @rule(
        signer=st.sampled_from(["ed25519:" + "aa" * 32, "ed25519:" + "bb" * 32]),
        bundle_id=st.sampled_from(["did:web:a", "did:web:b"]),
    )
    def inject_corruption(self, signer: str, bundle_id: str) -> None:
        self.store.corrupted_keys.add(self.store.key_hash(signer, bundle_id))

    @invariant()
    def stored_generations_match_model(self) -> None:
        for (signer, bundle_id), (gen, sha) in self.model.items():
            khash = self.store.key_hash(signer, bundle_id)
            if khash not in self.store.corrupted_keys:
                rec = self.store.records[khash]
                assert rec["generation"] == gen
                assert rec["snapshot_sha256"] == sha


TestSnapshotRollbackMachine = SnapshotAntiRollbackStateMachine.TestCase
