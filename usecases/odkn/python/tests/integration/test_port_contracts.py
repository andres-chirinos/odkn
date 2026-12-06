"""Shared Port Contract suites verifying behavioral parity between in-memory fakes and OS adapters."""

from __future__ import annotations

import tarfile
import zipfile
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path

import pytest

from odkn.adapters.fs_bundle import BundleFS, open_bundle
from odkn.adapters.snapshot_state import FileLockSnapshotStateStore
from odkn.domain.memory_bundle import MemoryBundle
from odkn.domain.models import BundleSizeLimitError
from odkn.domain.ports import ReadableBundlePort, SnapshotStateStorePort
from tests.fakes.in_memory_ports import InMemorySnapshotStateStore


def _build_bundle_variant(kind: str, tmp_path: Path, sample_files: dict[str, bytes]) -> ReadableBundlePort:
    if kind == "memory":
        return MemoryBundle(sample_files)
    if kind == "dir":
        bdir = tmp_path / "dir_bundle"
        for rel, data in sample_files.items():
            p = bdir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        return BundleFS(root_dir=bdir)
    if kind == "targz":
        tp = tmp_path / "bundle.tar.gz"
        with tarfile.open(tp, "w:gz") as tf:
            for rel, data in sample_files.items():
                ti = tarfile.TarInfo(name=rel)
                ti.size = len(data)
                tf.addfile(ti, BytesIO(data))
        return open_bundle(tp)
    if kind == "zip":
        zp = tmp_path / "bundle.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            for rel, data in sample_files.items():
                zf.writestr(rel, data)
        return open_bundle(zp)
    raise ValueError(kind)


@pytest.mark.parametrize("kind", ["memory", "dir", "targz", "zip"])
def test_readable_bundle_port_contract_parity(kind: str, tmp_path: Path) -> None:
    sample_files = {
        "index.md": b"---\ntitle: Test\n---\n",
        "datasets/a.csv": b"id,val\n1,100\n2,200\n",
        ".odkn/policy/datasets/a.policy.json": b'{"authoritative": false}',
    }
    bundle = _build_bundle_variant(kind, tmp_path, sample_files)
    assert bundle.is_immutable is (kind != "dir")
    assert bundle.exists("index.md") is True
    assert bundle.exists("missing.md") is False
    assert bundle.list_files() == [
        ".odkn/policy/datasets/a.policy.json",
        "datasets/a.csv",
        "index.md",
    ]
    assert bundle.list_files(".odkn/policy") == [".odkn/policy/datasets/a.policy.json"]

    raw, sha = bundle.read_verified_blob("datasets/a.csv", max_bytes=1024)
    assert raw == sample_files["datasets/a.csv"]
    assert sha == bundle.sha256_file("datasets/a.csv")

    with pytest.raises(BundleSizeLimitError, match="max_bytes"):
        bundle.read_bytes("datasets/a.csv", max_bytes=4)
    with pytest.raises(BundleSizeLimitError, match="max_bytes"):
        bundle.read_verified_blob("datasets/a.csv", max_bytes=4)
    with pytest.raises(FileNotFoundError):
        bundle.read_bytes("does/not/exist.txt")

    # open_bounded_stream never raises on truncation; reports exact total_size and truncated=True
    with bundle.open_bounded_stream("datasets/a.csv", max_bytes=6) as bs:
        chunk = bs.stream.read()
        assert chunk == b"id,val"
        assert bs.total_size == len(sample_files["datasets/a.csv"])
        assert bs.truncated is True

    with bundle.open_bounded_stream("datasets/a.csv", max_bytes=1024) as bs_full:
        assert bs_full.stream.read() == sample_files["datasets/a.csv"]
        assert bs_full.truncated is False


@pytest.mark.parametrize("store_kind", ["in_memory", "file_lock"])
def test_snapshot_state_store_port_contract_parity(store_kind: str, tmp_path: Path) -> None:
    now = datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)
    signer = "ed25519:" + "ab" * 32
    bundle_id = "did:web:example.org:contract"

    store: SnapshotStateStorePort
    if store_kind == "in_memory":
        store = InMemorySnapshotStateStore()
    else:
        store = FileLockSnapshotStateStore(state_dir=tmp_path / "state")

    # 1. Unsigned bundle before any state recorded -> ok=True, prior_exists=False
    r0 = store.verify_and_record(signer, bundle_id, None)
    assert r0.ok is True and r0.prior_exists is False

    # 2. Record generation 2 -> ok=True
    r1 = store.verify_and_record(signer, bundle_id, (2, "11" * 32, now))
    assert r1.ok is True

    # 3. Idempotent replay of exact generation 2 + same sha -> ok=True
    r_replay = store.verify_and_record(signer, bundle_id, (2, "11" * 32, now))
    assert r_replay.ok is True and r_replay.prior_exists is True

    # 4. Equivocation at generation 2 with different sha -> SIG_ROLLBACK_DETECTED
    r_eq = store.verify_and_record(signer, bundle_id, (2, "22" * 32, now))
    assert r_eq.ok is False and r_eq.subcode == "SIG_ROLLBACK_DETECTED"

    # 5. Rollback to generation 1 -> SIG_ROLLBACK_DETECTED
    r_rb = store.verify_and_record(signer, bundle_id, (1, "11" * 32, now))
    assert r_rb.ok is False and r_rb.subcode == "SIG_ROLLBACK_DETECTED"

    # 6. Stripping snapshot after state recorded -> SIG_ROLLBACK_DETECTED
    r_strip = store.verify_and_record(signer, bundle_id, None)
    assert r_strip.ok is False and r_strip.subcode == "SIG_ROLLBACK_DETECTED"

    # 7. Monotonic advance to generation 3 -> ok=True
    r_adv = store.verify_and_record(signer, bundle_id, (3, "33" * 32, now))
    assert r_adv.ok is True


def test_file_lock_snapshot_store_corrupted_json_and_disabled_mode(tmp_path: Path) -> None:
    now = datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)
    signer = "ed25519:" + "cd" * 32
    bundle_id = "did:web:example.org:corrupt"

    # Disabled store (state_dir=None) returns ok=True without creating files
    disabled = FileLockSnapshotStateStore(state_dir=None)
    assert disabled.verify_and_record(signer, bundle_id, (1, "aa" * 32, now)).ok is True

    sdir = tmp_path / "corrupt_state"
    store = FileLockSnapshotStateStore(state_dir=sdir)
    assert store.verify_and_record(signer, bundle_id, (1, "aa" * 32, now)).ok is True

    # Corrupt persisted JSON file -> must fail closed with SIG_ROLLBACK_DETECTED
    for jf in sdir.glob("*.json"):
        jf.write_text("{corrupt-json", encoding="utf-8")

    bad = store.verify_and_record(signer, bundle_id, (2, "bb" * 32, now))
    assert bad.ok is False
    assert bad.subcode == "SIG_ROLLBACK_DETECTED"
