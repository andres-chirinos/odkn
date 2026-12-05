"""Pluggable offline local distribution profiler emitting .odkn/drift/ artifacts."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .attestation import format_rfc3339_utc
from .contracts import (
    ContractAdapterRegistry,
    ContractField,
    _atomic_write_text,
    default_contract_registry,
    extract_concept_contract_fields,
)
from .crosswalk import validate_crosswalk_csv
from .models import SEVERITY_ERROR, SEVERITY_WARNING
from .okf import (
    BundleFS,
    parse_timestamp,
    resolve_bundle_path,
    validate_concept_id,
    walk_concepts,
)
from .schemas import load_def_validator
from .verifier import DRIFT_PROFILE_MAX_BYTES, _validate_observed_profile

DEFAULT_PROFILE_MAX_ROWS = 500_000
DEFAULT_PROFILE_MAX_BYTES = 50 << 20
_HEX_40_64_RE = re.compile(r"^[a-fA-F0-9]{40,64}$")
_DATE_ONLY_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


@dataclass(frozen=True)
class ProfileResult:
    observed_profile: dict[str, Any]
    target_sha256: str | None


@runtime_checkable
class DistributionProfiler(Protocol):
    name: str

    def supports(self, media_type: str, path: str) -> bool: ...

    def profile(
        self,
        bundle: BundleFS,
        rel_path: str,
        *,
        fields: Sequence[ContractField],
        max_rows: int,
        max_bytes: int,
        now: datetime,
    ) -> ProfileResult: ...


def _shed_observed_profile(profile_obj: dict[str, Any], max_bytes: int = DRIFT_PROFILE_MAX_BYTES) -> dict[str, Any]:
    """Deterministically shed checks[] tail then gap_intervals tail to fit <= 16 KiB."""
    out = json.loads(json.dumps(profile_obj))

    def _size(obj: dict[str, Any]) -> int:
        return len(json.dumps(obj, separators=(",", ":")).encode("utf-8"))

    if _size(out) <= max_bytes:
        return out

    checks = out.get("checks")
    if isinstance(checks, list):
        while checks and _size(out) > max_bytes:
            checks.pop()
        if not checks:
            out.pop("checks", None)

    if _size(out) <= max_bytes:
        return out

    gaps = out.get("gap_intervals")
    if isinstance(gaps, list):
        shed_any = False
        while gaps and _size(out) > max_bytes:
            gaps.pop()
            shed_any = True
        if shed_any:
            out["gaps_truncated"] = True
        if not gaps:
            out.pop("gap_intervals", None)

    if _size(out) > max_bytes:
        raise ValueError(
            f"observed_profile still exceeds {max_bytes} bytes after progressive shedding"
        )
    return out


class CSVDistributionProfiler:
    """Built-in O(1)-memory streaming CSV profiler using Python stdlib only."""

    name = "csv"

    def supports(self, media_type: str, path: str) -> bool:
        if media_type.lower().strip() == "text/csv":
            return True
        return path.lower().strip().endswith(".csv")

    def profile(
        self,
        bundle: BundleFS,
        rel_path: str,
        *,
        fields: Sequence[ContractField],
        max_rows: int = DEFAULT_PROFILE_MAX_ROWS,
        max_bytes: int = DEFAULT_PROFILE_MAX_BYTES,
        now: datetime | None = None,
    ) -> ProfileResult:
        now_dt = now or datetime.now(UTC)
        # Stream bounded bytes while incrementally computing SHA-256
        hasher = hashlib.sha256()
        chunks: list[bytes] = []
        bytes_read = 0
        byte_truncated = False

        if bundle._root is not None:
            target = bundle._safe_path(rel_path)
            if not target.is_file():
                raise FileNotFoundError(rel_path)
            total_file_size = target.stat().st_size
            with target.open("rb") as fh:
                while True:
                    remaining = max_bytes - bytes_read
                    if remaining <= 0:
                        extra = fh.read(1)
                        if extra:
                            byte_truncated = True
                        break
                    chunk = fh.read(min(65536, remaining))
                    if not chunk:
                        break
                    hasher.update(chunk)
                    chunks.append(chunk)
                    bytes_read += len(chunk)
        else:
            raw_all = bundle.read_bytes(rel_path)
            total_file_size = len(raw_all)
            if total_file_size > max_bytes:
                byte_truncated = True
                bounded = raw_all[:max_bytes]
            else:
                bounded = raw_all
            hasher.update(bounded)
            chunks.append(bounded)
            bytes_read = len(bounded)

        target_sha256 = None if byte_truncated else hasher.hexdigest()
        raw_bytes = b"".join(chunks)
        if byte_truncated:
            # Drop potentially incomplete trailing line on byte truncation
            last_nl = raw_bytes.rfind(b"\n")
            if last_nl >= 0:
                raw_bytes = raw_bytes[: last_nl + 1]

        text = raw_bytes.decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(text, newline=""))
        header = reader.fieldnames or []

        # Single unambiguous temporal column rule (avoid mixing PII dates with event dates)
        temporal_candidates = [
            f.field
            for f in fields
            if f.field in header
            and (
                f.field_format.lower() in ("date", "date-time")
                or f.raw_type.lower() in ("date", "datetime")
            )
        ]
        unique_temporal_cols = list(dict.fromkeys(temporal_candidates))
        date_col = unique_temporal_cols[0] if len(unique_temporal_cols) == 1 else None

        row_count = 0
        row_truncated = False
        min_dt: datetime | None = None
        max_dt: datetime | None = None
        min_raw: str = ""
        max_raw: str = ""

        for row in reader:
            if row_count >= max_rows:
                row_truncated = True
                break
            row_count += 1
            if date_col is not None:
                raw_val = (row.get(date_col) or "").strip()
                if raw_val:
                    try:
                        parsed_dt = parse_timestamp(raw_val)
                    except ValueError:
                        continue
                    norm_str = raw_val if _DATE_ONLY_RE.match(raw_val) else format_rfc3339_utc(parsed_dt)
                    if min_dt is None or parsed_dt < min_dt:
                        min_dt = parsed_dt
                        min_raw = norm_str
                    if max_dt is None or parsed_dt > max_dt:
                        max_dt = parsed_dt
                        max_raw = norm_str

        checks: list[dict[str, Any]] = []
        if row_truncated:
            checks.append(
                {
                    "rule_id": "row-cap-reached",
                    "status": "warn",
                    "severity": "warning",
                    "observed_num": max_rows,
                }
            )
        if byte_truncated:
            checks.append(
                {
                    "rule_id": "byte-cap-reached",
                    "status": "warn",
                    "severity": "warning",
                    "observed_num": bytes_read,
                }
            )

        observed: dict[str, Any] = {
            "profiled_at": format_rfc3339_utc(now_dt),
            "row_count": None if (row_truncated or byte_truncated) else row_count,
            "byte_size": total_file_size,
        }
        if min_dt is not None and max_dt is not None:
            observed["observed_temporal"] = {"start": min_raw, "end": max_raw}
        if checks:
            observed["checks"] = checks

        observed = _shed_observed_profile(observed)
        return ProfileResult(observed_profile=observed, target_sha256=target_sha256)


class ProfilerRegistry:
    """Registry of pluggable DistributionProfiler instances with non-shadowing guarantees."""

    def __init__(self) -> None:
        self._profilers: dict[str, DistributionProfiler] = {}
        self._order: list[str] = []

    def register(self, profiler: DistributionProfiler) -> None:
        if not isinstance(profiler, DistributionProfiler):
            raise TypeError("profiler must implement DistributionProfiler protocol")
        name = getattr(profiler, "name", "")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("profiler.name must be a non-empty string")
        if name in self._profilers:
            raise ValueError(f"profiler {name!r} is already registered")
        self._profilers[name] = profiler
        self._order.append(name)

    def get(self, name: str) -> DistributionProfiler | None:
        return self._profilers.get(name)

    def resolve(self, media_type: str, path: str) -> DistributionProfiler | None:
        for name in self._order:
            profiler = self._profilers[name]
            if profiler.supports(media_type, path):
                return profiler
        return None


def default_profiler_registry() -> ProfilerRegistry:
    """Zero-argument factory returning a new registry with the built-in CSV profiler."""
    reg = ProfilerRegistry()
    reg.register(CSVDistributionProfiler())
    return reg


def _compute_bundle_tree_hash(bundle_root: Path) -> str:
    """Compute deterministic 64-hex SHA-256 over regular non-symlink files excluding dotdirs."""
    root_resolved = bundle_root.resolve()
    entries: list[tuple[str, str]] = []
    for p in sorted(root_resolved.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            rel = p.relative_to(root_resolved).as_posix()
        except ValueError:
            continue
        if any(part.startswith(".") for part in rel.split("/")):
            continue
        h = hashlib.sha256()
        with p.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        entries.append((rel, h.hexdigest()))

    entries.sort(key=lambda pair: pair[0])
    tree_hasher = hashlib.sha256()
    for rel, digest in entries:
        tree_hasher.update(f"{rel}\0{digest}\n".encode())
    return tree_hasher.hexdigest()


def resolve_git_main_sha(bundle_root: Path) -> str:
    """Return HEAD SHA when bundle_root is a clean git checkout, else deterministic 64-hex tree hash."""
    try:
        status_proc = subprocess.run(
            ["git", "-C", str(bundle_root), "status", "--porcelain", "--", "."],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if status_proc.returncode == 0 and status_proc.stdout.strip() == "":
            head_proc = subprocess.run(
                ["git", "-C", str(bundle_root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            sha = head_proc.stdout.strip()
            if head_proc.returncode == 0 and _HEX_40_64_RE.match(sha):
                return sha
    except (OSError, subprocess.SubprocessError):
        pass
    return _compute_bundle_tree_hash(bundle_root)


def _iter_concept_distributions(frontmatter: dict[str, Any]) -> list[dict[str, Any]]:
    xodkn = frontmatter.get("x-odkn")
    if not isinstance(xodkn, dict):
        return []
    raw_dists = xodkn.get("distributions")
    if isinstance(raw_dists, dict):
        return [raw_dists]
    if isinstance(raw_dists, list):
        return [d for d in raw_dists if isinstance(d, dict)]
    return []


def profile_bundle_dir(
    bundle_root: str | Path,
    *,
    concept_id: str | None = None,
    now: datetime | None = None,
    max_rows: int = DEFAULT_PROFILE_MAX_ROWS,
    max_bytes: int = DEFAULT_PROFILE_MAX_BYTES,
    strict: bool = False,
    registry: ProfilerRegistry | None = None,
    contract_registry: ContractAdapterRegistry | None = None,
) -> dict[str, Any]:
    """Profile local distributions in a mutable bundle directory and write .odkn/drift/ atomically."""
    root = Path(bundle_root)
    if not root.is_dir():
        raise ValueError("profile requires a mutable bundle directory (archives are immutable)")

    now_dt = now or datetime.now(UTC)
    now_iso = format_rfc3339_utc(now_dt)
    prof_reg = registry or default_profiler_registry()
    c_reg = contract_registry or default_contract_registry()

    bundle = BundleFS(root_dir=root)
    concepts = walk_concepts(bundle)
    if concept_id is not None:
        matched = [c for c in concepts if c.concept_id == concept_id]
        if not matched:
            raise KeyError(f"concept {concept_id!r} not found in bundle")
        concepts = matched

    concept_drift_validator = load_def_validator("odkn-drift", "conceptDrift")
    heartbeat_validator = load_def_validator("odkn-drift", "runHeartbeat")

    pending_writes: list[tuple[str, dict[str, Any]]] = []
    profiled_ids: list[str] = []
    skipped: list[dict[str, str]] = []
    warnings: list[str] = []
    drifted_count = 0
    error_count = 0

    for c in concepts:
        dists = _iter_concept_distributions(c.doc.frontmatter)
        if not dists:
            continue

        c_fields, _ = extract_concept_contract_fields(bundle, c, c_reg)
        ctype = str(c.doc.frontmatter.get("type") or "").strip().lower()
        dist_drifts: list[dict[str, Any]] = []
        concept_drifted = False

        for dist in dists:
            raw_path = dist.get("path")
            raw_ref = dist.get("ref")
            media_type = str(dist.get("media_type") or "")

            if not isinstance(raw_path, str) or not raw_path.strip() or raw_path.strip().startswith(("http://", "https://")):
                skipped.append(
                    {
                        "concept_id": c.concept_id,
                        "target": str(raw_ref or raw_path or ""),
                        "reason": "remote-only distribution",
                    }
                )
                continue

            local_path = raw_path.strip()
            rel = resolve_bundle_path(c.rel_path, local_path)
            if not rel or not bundle.exists(rel):
                skipped.append(
                    {
                        "concept_id": c.concept_id,
                        "target": local_path,
                        "reason": "local distribution file not found",
                    }
                )
                if strict:
                    raise ValueError(f"local distribution {local_path!r} not found for {c.concept_id}")
                continue

            profiler = prof_reg.resolve(media_type, rel)
            if profiler is None:
                skipped.append(
                    {
                        "concept_id": c.concept_id,
                        "target": rel,
                        "reason": f"no profiler registered for media_type={media_type!r}",
                    }
                )
                if strict:
                    raise ValueError(
                        f"unsupported local distribution {rel!r} (media_type={media_type!r}) under --strict"
                    )
                continue

            result = profiler.profile(
                bundle,
                rel,
                fields=c_fields,
                max_rows=max_rows,
                max_bytes=max_bytes,
                now=now_dt,
            )
            obs = dict(result.observed_profile)

            if ctype == "crosswalk":
                cw_findings = validate_crosswalk_csv(
                    bundle, c, rel, max_rows=max_rows, max_bytes=max_bytes
                )
                has_err = any(f.severity == SEVERITY_ERROR for f in cw_findings)
                has_warn = any(f.severity == SEVERITY_WARNING for f in cw_findings)
                cw_status = "fail" if has_err else ("warn" if has_warn else "pass")
                cw_sev = "error" if has_err else ("warning" if has_warn else "info")
                checks = list(obs.get("checks") or [])
                checks.append(
                    {
                        "rule_id": "crosswalk-integrity",
                        "status": cw_status,
                        "severity": cw_sev,
                        "affected_count": len(cw_findings),
                    }
                )
                obs["checks"] = checks
                obs = _shed_observed_profile(obs)

            drift_rel = f".odkn/drift/{c.concept_id}.json"
            validated_obs, obs_findings = _validate_observed_profile(obs, drift_rel, c.concept_id)
            if obs_findings:
                error_count += 1
                raise ValueError(
                    f"observed_profile validation failed for {c.concept_id}: {obs_findings[0].message}"
                )

            declared_sha = str(dist.get("sha256") or "").strip().lower()
            if declared_sha and result.target_sha256 and result.target_sha256.lower() != declared_sha:
                concept_drifted = True

            target_ref = str(raw_ref).strip() if isinstance(raw_ref, str) and raw_ref.strip() else rel
            dist_entry: dict[str, Any] = {
                "target_ref": target_ref,
                "target_sha256": result.target_sha256,
                "observed_profile": validated_obs,
            }
            dist_drifts.append(dist_entry)

        if not dist_drifts:
            continue

        validate_concept_id(c.concept_id)
        if concept_drifted:
            drifted_count += 1

        concept_doc: dict[str, Any] = {
            "concept_id": c.concept_id,
            "checked_at": now_iso,
            "status": "drifted" if concept_drifted else "ok",
            "evidence_class": "observed_attestation",
            "distributions": dist_drifts,
        }
        errs = sorted(concept_drift_validator.iter_errors(concept_doc), key=lambda e: list(e.absolute_path))
        if errs:
            raise ValueError(f"conceptDrift schema validation failed for {c.concept_id}: {errs[0].message}")

        pending_writes.append((f".odkn/drift/{c.concept_id}.json", concept_doc))
        profiled_ids.append(c.concept_id)

    git_sha = resolve_git_main_sha(root)
    heartbeat_doc: dict[str, Any] = {
        "run_at": now_iso,
        "git_main_sha": git_sha,
        "concepts_checked": len(profiled_ids),
        "drifted_count": drifted_count,
        "error_count": error_count,
    }
    hb_errs = sorted(heartbeat_validator.iter_errors(heartbeat_doc), key=lambda e: list(e.absolute_path))
    if hb_errs:
        raise ValueError(f"runHeartbeat schema validation failed: {hb_errs[0].message}")

    for rel_out, payload in pending_writes:
        _atomic_write_text(root, rel_out, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    _atomic_write_text(root, ".odkn/drift/_run.json", json.dumps(heartbeat_doc, indent=2, sort_keys=True) + "\n")

    return {
        "run_heartbeat": heartbeat_doc,
        "profiled": profiled_ids,
        "skipped": skipped,
        "warnings": warnings,
    }
