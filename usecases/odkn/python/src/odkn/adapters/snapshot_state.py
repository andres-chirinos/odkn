"""Cross-platform locked anti-rollback snapshot generation state store adapter."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from datetime import datetime
from pathlib import Path

from ..domain.okf_rules import format_rfc3339_utc
from ..domain.ports import SnapshotCheckResult


def _state_key_hash(signer_subject_id: str, bundle_id: str) -> str:
    return hashlib.sha256(f"{signer_subject_id}|{bundle_id}".encode()).hexdigest()


def _acquire_platform_lock(fd: int) -> None:
    if os.name == "posix":
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX)
        return
    import msvcrt

    for attempt in range(50):
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
            return
        except OSError:
            if attempt == 49:
                raise
            time.sleep(0.02)


def _release_platform_lock(fd: int) -> None:
    if os.name == "posix":
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)
        return
    import msvcrt

    os.lseek(fd, 0, os.SEEK_SET)
    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]


class FileLockSnapshotStateStore:
    """File-locked monotonic snapshot generation store implementing SnapshotStateStorePort."""

    def __init__(self, state_dir: str | Path | None = None) -> None:
        self._state_dir = Path(state_dir) if state_dir is not None else None

    def verify_and_record(
        self,
        signer_subject_id: str,
        bundle_id: str,
        snapshot: tuple[int, str, datetime] | None,
    ) -> SnapshotCheckResult:
        if self._state_dir is None or not signer_subject_id or not bundle_id:
            return SnapshotCheckResult(ok=True, subcode="", message="", prior_exists=False)

        key_hash = _state_key_hash(signer_subject_id, bundle_id)
        try:
            self._state_dir.mkdir(parents=True, exist_ok=True)
            lock_path = self._state_dir / f"{key_hash}.lock"
            state_path = self._state_dir / f"{key_hash}.json"
            lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError as exc:
            return SnapshotCheckResult(
                ok=False,
                subcode="SIG_ROLLBACK_DETECTED",
                message=f"snapshot state lock open failed: {exc}",
                prior_exists=True,
            )

        locked = False
        try:
            try:
                _acquire_platform_lock(lock_fd)
                locked = True
            except OSError as exc:
                return SnapshotCheckResult(
                    ok=False,
                    subcode="SIG_ROLLBACK_DETECTED",
                    message=f"snapshot state lock contention: {exc}",
                    prior_exists=True,
                )

            prior_exists = state_path.is_file()
            if snapshot is None:
                if prior_exists:
                    return SnapshotCheckResult(
                        ok=False,
                        subcode="SIG_ROLLBACK_DETECTED",
                        message="missing required snapshot.sig.json",
                        prior_exists=True,
                    )
                return SnapshotCheckResult(ok=True, subcode="", message="", prior_exists=False)

            generation, snapshot_sha256, now = snapshot
            if prior_exists:
                try:
                    prev = json.loads(state_path.read_text(encoding="utf-8"))
                    if not isinstance(prev, dict):
                        raise ValueError("state file is not a JSON object")
                    prev_gen = int(prev.get("generation", 0))
                    prev_sha = str(prev.get("snapshot_sha256") or "")
                except (OSError, ValueError, TypeError) as exc:
                    return SnapshotCheckResult(
                        ok=False,
                        subcode="SIG_ROLLBACK_DETECTED",
                        message=f"corrupted snapshot state store: {exc}",
                        prior_exists=True,
                    )
                if generation < prev_gen:
                    return SnapshotCheckResult(
                        ok=False,
                        subcode="SIG_ROLLBACK_DETECTED",
                        message=f"snapshot rollback detected: generation {generation} < {prev_gen}",
                        prior_exists=True,
                    )
                if generation == prev_gen and prev_sha and prev_sha != snapshot_sha256:
                    return SnapshotCheckResult(
                        ok=False,
                        subcode="SIG_ROLLBACK_DETECTED",
                        message=f"snapshot equivocation detected at generation {generation}",
                        prior_exists=True,
                    )

            payload = {
                "bundle_id": bundle_id,
                "signer_subject_id": signer_subject_id,
                "generation": generation,
                "snapshot_sha256": snapshot_sha256,
                "updated_at": format_rfc3339_utc(now),
            }
            tmp_fd, tmp_name = tempfile.mkstemp(dir=str(self._state_dir), prefix=f".{key_hash}.", suffix=".tmp")
            try:
                if os.name == "posix":
                    os.fchmod(tmp_fd, 0o600)
                with os.fdopen(tmp_fd, "w", encoding="utf-8") as tmp_fh:
                    json.dump(payload, tmp_fh, indent=2)
                    tmp_fh.write("\n")
                    tmp_fh.flush()
                    os.fsync(tmp_fh.fileno())
                os.replace(tmp_name, state_path)
            except Exception as exc:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                return SnapshotCheckResult(
                    ok=False,
                    subcode="SIG_ROLLBACK_DETECTED",
                    message=f"snapshot state persistence failed: {exc}",
                    prior_exists=prior_exists,
                )

            return SnapshotCheckResult(ok=True, subcode="", message="", prior_exists=prior_exists)
        finally:
            try:
                if locked:
                    _release_platform_lock(lock_fd)
            finally:
                os.close(lock_fd)
