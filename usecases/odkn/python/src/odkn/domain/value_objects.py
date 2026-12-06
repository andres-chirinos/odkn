"""Self-validating frozen Domain-Driven Design Value Objects for ODKN."""

from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime

from .tlp import parse_tlp, tlp_rank

_CONCEPT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DATE_ONLY_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_RFC3339_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2}))?$"
)


@dataclass(frozen=True, slots=True, order=True)
class ConceptId:
    """Validated OKF concept identifier (root-relative POSIX path without .md or dot segments)."""

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str) or not self.value:
            raise ValueError(f"invalid concept_id {self.value!r}")
        parts = self.value.split("/")
        if any(part in ("", ".", "..") or part.startswith(".") for part in parts) or not _CONCEPT_ID_RE.match(
            self.value
        ):
            raise ValueError(f"invalid concept_id {self.value!r}")

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True, order=True)
class BundleRelPath:
    """Normalized root-confined POSIX relative path within an OKF/ODKN bundle."""

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str) or not self.value:
            raise ValueError("empty bundle relative path")
        if any(ch in self.value for ch in " \t\r\n\\"):
            raise ValueError("invalid whitespace or backslash in path")
        norm = posixpath.normpath(self.value.lstrip("/")) if self.value.startswith("/") else posixpath.normpath(self.value)
        if norm in ("", ".", "..") or norm.startswith("../"):
            raise ValueError("path escapes bundle root")
        object.__setattr__(self, "value", norm)

    @classmethod
    def resolve(cls, base_rel_path: str, ref: str) -> BundleRelPath:
        if not isinstance(ref, str) or not ref or any(ch in ref for ch in " \t\r\n\\"):
            raise ValueError("invalid whitespace or backslash in path")
        if ref.startswith("/"):
            joined = posixpath.normpath(ref.lstrip("/"))
        else:
            base_dir = posixpath.dirname(base_rel_path)
            joined = posixpath.normpath(posixpath.join(base_dir, ref))
        if joined in ("", ".", "..") or joined.startswith("../"):
            raise ValueError("path escapes bundle root")
        return cls(joined)

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True, order=True)
class Sha256Digest:
    """Normalized 64-character lowercase hexadecimal SHA-256 digest."""

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str) or not _SHA256_HEX_RE.match(self.value):
            raise ValueError(f"invalid sha256 hex digest {self.value!r}")
        object.__setattr__(self, "value", self.value.lower())

    @classmethod
    def from_bytes(cls, data: bytes) -> Sha256Digest:
        return cls(hashlib.sha256(data).hexdigest())

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True, order=True)
class Timestamp:
    """UTC instant enforcing SPEC.md §5 RFC 3339 date/date-time grammar."""

    dt: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.dt, datetime) or self.dt.tzinfo is None:
            raise ValueError("Timestamp.dt must be a timezone-aware datetime")
        object.__setattr__(self, "dt", self.dt.astimezone(UTC))

    @classmethod
    def parse(cls, val: str | datetime | date, *, allow_naive_utc: bool = False) -> Timestamp:
        if isinstance(val, datetime):
            if val.tzinfo is None:
                if not allow_naive_utc:
                    raise ValueError("timezone-naive datetime is invalid under RFC 3339")
                return cls(val.replace(tzinfo=UTC))
            return cls(val.astimezone(UTC))
        if isinstance(val, date):
            return cls(datetime(val.year, val.month, val.day, tzinfo=UTC))
        if not isinstance(val, str):
            raise ValueError(f"unsupported timestamp type: {type(val).__name__}")

        s = val.strip()
        if not s:
            raise ValueError("empty timestamp string")
        if _DATE_ONLY_RE.match(s):
            dt_only = date.fromisoformat(s)
            return cls(datetime(dt_only.year, dt_only.month, dt_only.day, tzinfo=UTC))

        if not allow_naive_utc and not _RFC3339_RE.match(s):
            raise ValueError(f"invalid RFC 3339 timestamp {val!r}")

        norm = s[:-1] + "+00:00" if s[-1] in ("Z", "z") else s
        parsed = datetime.fromisoformat(norm)
        if parsed.tzinfo is None:
            if not allow_naive_utc:
                raise ValueError(f"date-time without offset is invalid under RFC 3339: {val!r}")
            return cls(parsed.replace(tzinfo=UTC))
        return cls(parsed.astimezone(UTC))

    def to_rfc3339(self) -> str:
        utc_dt = self.dt.astimezone(UTC)
        if utc_dt.microsecond == 0:
            return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return f"{utc_dt.strftime('%Y-%m-%dT%H:%M:%S')}.{frac}Z"

    def __str__(self) -> str:
        return self.to_rfc3339()


@dataclass(frozen=True, slots=True)
class HalfOpenInterval:
    """Half-open temporal validity interval [start, end) where end=None denotes +infinity."""

    start: Timestamp
    end: Timestamp | None = None

    def __post_init__(self) -> None:
        if self.end is not None and self.end <= self.start:
            raise ValueError(f"invalid half-open interval: end ({self.end}) <= start ({self.start})")

    def overlaps(self, other: HalfOpenInterval) -> bool:
        if self.end is not None and self.end <= other.start:
            return False
        if other.end is not None and other.end <= self.start:
            return False
        return True

    def contains(self, instant: Timestamp) -> bool:
        if instant < self.start:
            return False
        if self.end is not None and instant >= self.end:
            return False
        return True


@dataclass(frozen=True, slots=True)
class SecurityClassification:
    """Join-semilattice element for FIRST TLP 2.0, restriction, and external-LLM guardrails."""

    effective_tlp: str = ""
    restricted: bool = False
    allow_external_llm_context: bool = True

    def __post_init__(self) -> None:
        raw = str(self.effective_tlp) if self.effective_tlp else ""
        if raw:
            canon, _, ok = parse_tlp(raw)
            if not ok:
                raise ValueError(f"invalid effective_tlp {raw!r}")
            object.__setattr__(self, "effective_tlp", canon)
        else:
            object.__setattr__(self, "effective_tlp", "")

    def join(self, other: SecurityClassification) -> SecurityClassification:
        high_tlp = max(self.effective_tlp, other.effective_tlp, key=lambda s: (tlp_rank(s), s))
        return SecurityClassification(
            effective_tlp=high_tlp,
            restricted=self.restricted or other.restricted,
            allow_external_llm_context=self.allow_external_llm_context and other.allow_external_llm_context,
        )
