"""Script runs: the state `sim.run.*` reports, and ending a run early.

A run is (simulator UDID, script, generation) and lives in memory only. Its data is the script cursor's progress (position, violations,
answered calls); this module reads it, derives the state, and owns the one lifecycle operation that is not a request: abandoning.

    running     the script is listed, the simulator is in `mock` mode, and the script has not reached its last step
    finished    it reached its last step (its report was written)
    abandoned   it was ended early (`abandon`, or a re-arm with a bumped generation): it owns and answers nothing any more
    not-armed   the simulator is not in `mock` mode, or the script is not listed in its manifest

No mitmproxy import: pure Python on top of the engine and the session store.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .engine import Engine
from .errors import ConfigurationError
from .library import ActiveScript, Arming
from .session import SessionStore

RUNNING = "running"
FINISHED = "finished"
ABANDONED = "abandoned"
NOT_ARMED = "not-armed"


@dataclass(frozen=True)
class RunState:
    simulator_udid: str
    script_name: Optional[str]
    script_reference: Optional[str]
    state: str
    generation: int
    position: Optional[Dict[str, int]]
    violations: Tuple[Dict[str, Any], ...]
    answered_call_count: int
    report_name: Optional[str] = None  # finished or abandoned, once the report line is in the simulator log

    def to_json(self) -> Dict[str, Any]:
        serialized: Dict[str, Any] = {
            "script": self.script_name,
            "reference": self.script_reference,
            "state": self.state,
            "generation": self.generation,
            "position": self.position,
            "violations": list(self.violations),
            "answeredCallCount": self.answered_call_count,
        }
        if self.report_name is not None:
            serialized["reportName"] = self.report_name
        return serialized


class RunTracker:
    def __init__(self, engine: Engine, session_store: SessionStore) -> None:
        self.engine = engine
        self.session_store = session_store

    @staticmethod
    def find_script(arming: Arming, script: str) -> Optional[ActiveScript]:
        """The listed script a name or a library reference points at (a reference wins over a name)."""
        for active_script in arming.scripts:
            if active_script.reference == script:
                return active_script
        for active_script in arming.scripts:
            if active_script.definition.name == script:
                return active_script
        return None

    def state_of(self, simulator_udid: str, script: str) -> RunState:
        arming = self.engine.arming_for(simulator_udid)
        active_script = self.find_script(arming, script)
        if arming.manifest.mode != "mock" or active_script is None:
            return RunState(
                simulator_udid,
                active_script.definition.name if active_script is not None else None,
                active_script.reference if active_script is not None else None,
                NOT_ARMED,
                arming.manifest.generation,
                None,
                (),
                0,
            )
        return self._state_of_active(simulator_udid, active_script, arming.manifest.generation)

    def states_for(self, simulator_udid: str) -> List[RunState]:
        """The run state of every script the simulator's manifest lists and that loaded."""
        arming = self.engine.arming_for(simulator_udid)
        return [self.state_of(simulator_udid, active_script.reference) for active_script in arming.scripts]

    def _state_of_active(self, simulator_udid: str, active_script: ActiveScript, generation: int) -> RunState:
        cursor = self.engine.cursors.cursor_for(simulator_udid, active_script.reference, active_script.definition, generation)
        progress = cursor.progress
        if progress.abandoned:
            state = ABANDONED
        elif cursor.finished:
            state = FINISHED
        else:
            state = RUNNING
        position = {"step": len(active_script.definition.steps)} if cursor.finished else cursor.position()
        report_name = None
        if state in (FINISHED, ABANDONED):
            report_name = self.session_store.report_name_for(
                simulator_udid, active_script.definition.name, generation, state, progress.started_at
            )
        return RunState(
            simulator_udid,
            active_script.definition.name,
            active_script.reference,
            state,
            generation,
            position,
            tuple(violation.to_json() for violation in progress.violations),
            progress.answered_calls,
            report_name,
        )

    def abandon(self, simulator_udid: str, script: str) -> Dict[str, Any]:
        """End a running run (the report line goes to the simulator log); for a run that is already finished
        or abandoned return its existing report unchanged. A script that is not armed is an error."""
        run_state = self.state_of(simulator_udid, script)
        if run_state.state == NOT_ARMED:
            raise ConfigurationError(
                "script", f"{script!r} is not armed on {simulator_udid}: the simulator is not in mock mode or its manifest does not list the script"
            )
        if run_state.state in (FINISHED, ABANDONED):
            existing = (
                self.session_store.report_line(simulator_udid, run_state.report_name) if run_state.report_name is not None else None
            )
            if existing is None:
                raise ConfigurationError(
                    "script",
                    f"the {run_state.state} run of {script!r} has no report in the session store (not written yet, or the store was cleared)",
                )
            return existing
        arming = self.engine.arming_for(simulator_udid)
        active_script = self.find_script(arming, script)
        report = self.engine.abandon_script(simulator_udid, active_script, arming.manifest.generation)  # type: ignore[arg-type]
        return self.session_store.append_report(report)  # type: ignore[arg-type]

    def abandon_open_runs(self, simulator_udid: str, arming: Arming) -> List[Dict[str, Any]]:
        """Abandon every run that is still running under `arming` (the arming BEFORE a re-arm); returns the abandoned report lines.
        Only a simulator in `mock` mode has runs."""
        if arming.manifest.mode != "mock":
            return []
        lines = []
        for active_script in arming.scripts:
            report = self.engine.abandon_script(simulator_udid, active_script, arming.manifest.generation)
            if report is not None:
                lines.append(self.session_store.append_report(report))
        return lines
