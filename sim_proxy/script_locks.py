"""Script execution locks: one lock file per running script run, and the task that abandons a run that overstays its timeout.

A run of a script (simulator UDID, script, generation) holds `<data root>/<executionLock>` (the manifest's `executionLock`) while it is in
progress. The lock is a JSON object:

    {"udid": "<UDID>", "script": "<script name>", "generation": 0, "startedAt": <epoch seconds>, "timeoutMs": 300000}

The proxy creates it when the run starts and removes it when the run finishes or is abandoned. A background task (the addon calls
`reconcile_all` about once a second) clears a lock whose age exceeds its `executionTimeoutMs` (the manifest's value, else
SIM_SCRIPT_EXECUTION_TIMEOUT_MS, else 300000 ms) and writes the abandoned report through the normal report machinery, logging
`script-lock-timeout`. On proxy start a lock that is already older than its timeout is handled the same way; a fresh one is adopted until
it ages out.

Pure Python on top of the engine, the session store and the configuration log: no mitmproxy import, so the tests drive it directly.
"""

import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .config_log import EVENT_SCRIPT_LOCK_CLEARED, EVENT_SCRIPT_LOCK_CREATED, EVENT_SCRIPT_LOCK_TIMEOUT, write_config_line
from .engine import Engine
from .library import ActiveScript, Arming, default_script_execution_timeout_ms
from .reports import ABANDONED, ScriptReport
from .session import SessionStore

logger = logging.getLogger("sim_proxy.script_locks")

LOCK_FILE_MODE = 0o600


@dataclass(frozen=True)
class ScriptLockRecord:
    path: Path
    simulator_udid: str
    script: str
    generation: int
    started_at: float  # epoch seconds
    timeout_ms: int

    def age_seconds(self, now: float) -> float:
        return now - self.started_at

    def is_expired(self, now: float) -> bool:
        return self.age_seconds(now) * 1000 > self.timeout_ms


def lock_document(simulator_udid: str, script_name: str, generation: int, started_at: float, timeout_ms: int) -> Dict[str, Any]:
    return {
        "udid": simulator_udid,
        "script": script_name,
        "generation": generation,
        "startedAt": started_at,
        "timeoutMs": timeout_ms,
    }


def read_lock_document(path: Path) -> Optional[Dict[str, Any]]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


class ScriptLockManager:
    """Creates, adopts and clears script locks and abandons runs whose lock outlived its timeout."""

    def __init__(
        self,
        engine: Engine,
        session_store: SessionStore,
        data_root: Optional[Path] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.engine = engine
        self.session_store = session_store
        self.data_root = Path(data_root) if data_root is not None else engine.library.data_root
        self.clock = clock

    # ---- the lock file --------------------------------------------------------------------------------------------------

    def lock_path(self, execution_lock: str) -> Path:
        return self.data_root / execution_lock

    def read_lock(self, path: Path) -> Optional[ScriptLockRecord]:
        if not path.is_file():
            return None
        document = read_lock_document(path)
        if document is None:
            return None
        started_at = document.get("startedAt")
        timeout_ms = document.get("timeoutMs")
        if not isinstance(started_at, (int, float)) or isinstance(started_at, bool):
            return None
        if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool):
            timeout_ms = default_script_execution_timeout_ms()
        return ScriptLockRecord(
            path=path,
            simulator_udid=str(document.get("udid", "")),
            script=str(document.get("script", "")),
            generation=document.get("generation") if isinstance(document.get("generation"), int) else 0,
            started_at=float(started_at),
            timeout_ms=timeout_ms,
        )

    def _write_lock(self, record: ScriptLockRecord) -> None:
        record.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = record.path.with_name(f".{record.path.name}.{os.getpid()}.tmp")
        document = lock_document(record.simulator_udid, record.script, record.generation, record.started_at, record.timeout_ms)
        descriptor = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, LOCK_FILE_MODE)
        with os.fdopen(descriptor, "w", encoding="utf-8") as lock_file:
            os.fchmod(lock_file.fileno(), LOCK_FILE_MODE)
            lock_file.write(json.dumps(document) + "\n")
        os.replace(temporary, record.path)

    def _remove_lock(self, path: Path) -> bool:
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        except OSError:
            logger.exception("removing the script lock %s failed", path)
            return False
        return True

    # ---- reconcile ------------------------------------------------------------------------------------------------------

    def reconcile_all(self) -> None:
        """Reconcile every simulator that has a manifest; one bad simulator never stops the others."""
        udid_root = self.data_root / "udid"
        if not udid_root.is_dir():
            return
        for manifest_path in sorted(udid_root.glob("*/manifest.json")):
            try:
                self.reconcile(manifest_path.parent.name)
            except Exception:  # noqa: BLE001 - the lock task must outlive any one bad manifest
                logger.exception("reconciling the script locks of %s failed", manifest_path.parent.name)

    def reconcile(self, simulator_udid: str) -> None:
        """Make the locks of one simulator match its in-memory runs, adopt fresh leftovers and time out stale ones."""
        arming = self.engine.arming_for(simulator_udid)
        generation = arming.manifest.generation
        for active_script in arming.scripts:
            try:
                self._reconcile_script(simulator_udid, arming, active_script, generation)
            except Exception:  # noqa: BLE001 - one bad lock must not stop the others
                logger.exception("reconciling the script lock of %s on %s failed", active_script.reference, simulator_udid)

    def _reconcile_script(self, simulator_udid: str, arming: Arming, active_script: ActiveScript, generation: int) -> None:
        settings = active_script.settings
        if settings is None:
            return
        lock_path = self.lock_path(settings.execution_lock)
        lock = self.read_lock(lock_path)
        now = self.clock()
        cursor = self.engine.cursors.cursor_for(simulator_udid, active_script.reference, active_script.definition, generation)
        if cursor.progress.abandoned or cursor.finished:
            self._clear_lock(lock_path, simulator_udid, active_script.reference)
            return
        running = arming.manifest.mode == "mock" and cursor.progress.started_at is not None
        if running:
            started_at = cursor.progress.started_at
            timeout_ms = settings.execution_timeout_ms or default_script_execution_timeout_ms()
            if lock is None or lock.generation != generation:
                record = ScriptLockRecord(lock_path, simulator_udid, active_script.definition.name, generation, float(started_at), timeout_ms)
                self._write_lock(record)
                write_config_line(
                    self.data_root, EVENT_SCRIPT_LOCK_CREATED, simulator_udid=simulator_udid, reference=active_script.reference,
                    generation=generation, message=f"{active_script.definition.name} holds {settings.execution_lock}",
                )
                lock = record
            if lock.is_expired(now):
                self._abandon_expired(simulator_udid, active_script, generation, lock, now)
            return
        if lock is None:
            return
        # No in-memory run: adopt a fresh leftover (a run from before this proxy started) until it ages out.
        if lock.is_expired(now):
            self._abandon_expired(simulator_udid, active_script, generation, lock, now)

    def _clear_lock(self, lock_path: Path, simulator_udid: str, reference: str) -> None:
        if self._remove_lock(lock_path):
            write_config_line(
                self.data_root, EVENT_SCRIPT_LOCK_CLEARED, simulator_udid=simulator_udid, reference=reference,
                message=f"released {lock_path.name}",
            )

    def _abandon_expired(
        self, simulator_udid: str, active_script: ActiveScript, generation: int, lock: ScriptLockRecord, now: float
    ) -> None:
        """Abandon the run the lock names (or synthesize the abandoned report when it is a leftover), write the report, drop the lock."""
        write_config_line(
            self.data_root, EVENT_SCRIPT_LOCK_TIMEOUT, level="warning", simulator_udid=simulator_udid,
            reference=active_script.reference, generation=generation,
            message=f"{active_script.definition.name} held its lock for {lock.age_seconds(now):.1f}s (timeout {lock.timeout_ms} ms): abandoning the run",
        )
        report = self.engine.abandon_script(simulator_udid, active_script, generation)
        if report is None:
            report = ScriptReport(
                script_name=active_script.definition.name,
                simulator_udid=simulator_udid,
                generation=lock.generation,
                started_at=lock.started_at,
                finished_at=now,
                answered_calls=0,
                violations=(),
                status=ABANDONED,
            )
        try:
            self.session_store.append_report(report)
        except Exception:  # noqa: BLE001 - a failing report write must not keep the expired lock alive
            logger.exception("writing the abandoned report of %s on %s failed", active_script.reference, simulator_udid)
        self._clear_lock(lock.path, simulator_udid, active_script.reference)
