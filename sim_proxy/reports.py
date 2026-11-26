"""The report a script produces when it finishes or is abandoned (DESIGN.md section 5).

Both kinds are written as a `kind: "report"` line to the simulator log (`session.py`, DESIGN.md "The simulator log"); there is no reports
directory any more. The tester reads the report lines from that file and decides what a finished or an abandoned report means (an
abandoned one has `status: "abandoned"` and `passed: false`).
"""

import time
from collections import Counter
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple

from .scripts import AnsweredCallReference
from .violations import Violation

FINISHED = "finished"
ABANDONED = "abandoned"


@dataclass(frozen=True)
class ScriptReport:
    script_name: str
    simulator_udid: str
    generation: int
    started_at: float  # first call the script answered or flagged
    finished_at: float  # when the run ended (finished or abandoned)
    answered_calls: int  # calls the script answered (mocked) over the whole run
    violations: Tuple[Violation, ...]
    answered_call_references: Tuple[AnsweredCallReference, ...] = ()
    status: str = FINISHED  # FINISHED | ABANDONED
    position: Optional[Dict[str, int]] = None  # abandoned only: where the pointer stood (step, iteration, inner)
    expected_next: Tuple[str, ...] = ()  # abandoned only: the endpoint labels the pointer would have answered next

    @property
    def passed(self) -> bool:
        """An abandoned run never completed, so it has not passed, whatever it saw before it was ended."""
        return self.status == FINISHED and not self.violations

    @property
    def name(self) -> str:
        return f"{self.script_name}.g{self.generation}.{int(self.finished_at * 1000)}"

    def _common_fields(self) -> Dict[str, Any]:
        return {
            "script": self.script_name,
            "udid": self.simulator_udid,
            "generation": self.generation,
            "status": self.status,
            "passed": self.passed,
            "startedAt": self.started_at,
        }

    def to_session_line(self, sequence_number: int, sequence_for_flow: Callable[[str], Optional[int]]) -> Dict[str, Any]:
        """The `kind: "report"` line of the simulator log. Calls are references `{seq, flowId, step, rule}` (seq is None when that call's
        line is not written, `sequence_for_flow` maps a flow id to the latest seq of its exchange line)."""
        answered = []
        for reference in self.answered_call_references:
            answered_call: Dict[str, Any] = {
                "seq": sequence_for_flow(reference.flow_id) if reference.flow_id is not None else None,
                "flowId": reference.flow_id,
                "step": reference.position.get("step"),
                "rule": reference.rule_name,
            }
            for key in ("iteration", "inner"):
                if key in reference.position:
                    answered_call[key] = reference.position[key]
            answered.append(answered_call)
        line: Dict[str, Any] = {"kind": "report", "seq": sequence_number, "name": self.name}
        line.update(self._common_fields())
        line.update(
            {
                "endedAt": self.finished_at,
                "finishedAt": self.finished_at,  # the name the tester's report type uses; always equal to endedAt
                "answeredCalls": answered,
                "violationCounts": dict(Counter(violation.kind for violation in self.violations)),
                "violations": [violation.to_json() for violation in self.violations],
            }
        )
        if self.status == ABANDONED:
            line["position"] = dict(self.position or {})
            line["expectedNext"] = list(self.expected_next)
        return line


def now() -> float:
    return time.time()
