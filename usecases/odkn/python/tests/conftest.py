"""Root pytest fixtures: upward spec-root discovery, deterministic Ed25519 keyring, and Hypothesis profiles."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

_PYTHON_PROJECT_ROOT = str(Path(__file__).resolve().parents[1])
if _PYTHON_PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_PROJECT_ROOT)

_HAS_HYPOTHESIS = importlib.util.find_spec("hypothesis") is not None


def pytest_configure(config: pytest.Config) -> None:
    _ = config
    if os.environ.get("ODKN_REQUIRE_HYPOTHESIS") == "1" and not _HAS_HYPOTHESIS:
        raise pytest.UsageError(
            "ODKN_REQUIRE_HYPOTHESIS=1 is set, but 'hypothesis' is not installed. "
            "Install dev extras (`pip install -e '.[dev]'`) to run property-based suites."
        )


if _HAS_HYPOTHESIS:
    from hypothesis import HealthCheck, settings
    from hypothesis.configuration import StorageDirectory

    def _disable_hypothesis_disk_storage(_self: StorageDirectory) -> None:
        raise OSError("Hypothesis disk storage disabled; running strictly in memory.")

    StorageDirectory.create_if_missing = _disable_hypothesis_disk_storage  # type: ignore[method-assign]

    settings.register_profile(
        "ci",
        max_examples=100,
        derandomize=True,
        database=None,
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow],
    )
    settings.register_profile(
        "fuzz",
        max_examples=5_000,
        derandomize=False,
        database=None,
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow],
    )
    settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))


def _discover_odkn_spec_root(start: Path) -> Path:
    cur = start.resolve()
    for candidate in (cur, *cur.parents):
        if (candidate / "schema" / "odkn-frontmatter.schema.json").is_file() and (
            candidate / "conformance" / "suite.json"
        ).is_file():
            return candidate
    raise RuntimeError(f"Unable to locate usecases/odkn root from {start}")


@dataclass(frozen=True, slots=True)
class DeterministicKeyMaterial:
    name: str
    private_key: Ed25519PrivateKey
    private_pem: bytes
    public_pem: bytes
    key_id: str


def _derive_ed25519_key(label: str) -> DeterministicKeyMaterial:
    seed = hashlib.sha256(f"odkn-test-seed-v1:{label}".encode()).digest()
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key()
    raw_pub = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pub_pem = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return DeterministicKeyMaterial(
        name=label,
        private_key=priv,
        private_pem=priv_pem,
        public_pem=pub_pem,
        key_id=f"ed25519:{raw_pub.hex()}",
    )


_PRECOMPUTED_KEYRING: dict[str, DeterministicKeyMaterial] = {
    role_name: _derive_ed25519_key(role_name)
    for role_name in (
        "concept_signer",
        "bundle_maintainer",
        "ops_signer",
        "governance_signer",
        "cli_executor_signer",
        "rogue_signer",
    )
}


@pytest.fixture(scope="session")
def odkn_spec_root() -> Path:
    return _discover_odkn_spec_root(Path(__file__))


@pytest.fixture(scope="session")
def conformance_dir(odkn_spec_root: Path) -> Path:
    return odkn_spec_root / "conformance"


@pytest.fixture(scope="session")
def samples_dir(odkn_spec_root: Path) -> Path:
    return odkn_spec_root / "samples"


@pytest.fixture(scope="session")
def ed25519_keyring() -> dict[str, DeterministicKeyMaterial]:
    return _PRECOMPUTED_KEYRING
