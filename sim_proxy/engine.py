"""The decision engine: which rule answers this request from this simulator (DESIGN.md section 5)."""

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .library import ActiveScript, Arming, GlobalTier, Library
from .reports import ABANDONED, FINISHED, ScriptReport, now
from .request_view import RequestView
from .rules import FilterFactory, Rule
from .scripts import CursorBook, ScriptCursor, all_rules, endpoint_label
from .violations import Violation

logger = logging.getLogger("sim_proxy")


@dataclass(frozen=True)
class Decision:
    """What the proxy does with a request. `rule` is None for a violation: the request goes to the real server, unmocked."""

    rule: Optional[Rule]
    origin: str  # "script" | "rule" | "global" | "violation"
    origin_name: str  # the script name, or the rule name
    position: Dict[str, int] = field(default_factory=dict)  # script only: step, plus iteration and inner inside a loop
    violation: Optional[Violation] = None

    @property
    def step_index(self) -> Optional[int]:
        return self.position.get("step")


ReportSink = Callable[[ScriptReport, Optional[str]], None]  # (finished report, id of the flow whose answer finished the script)


class Engine:
    def __init__(self, data_root: Path, filter_factory: Optional[FilterFactory] = None, report_sink: Optional[ReportSink] = None) -> None:
        """`filter_factory` turns a rule's `filter` string into a test on the live flow (the addon injects mitmproxy's `flowfilter`;
        tests inject a fake). Without one, a rule that has a `filter` fails to load. `report_sink` receives every FINISHED report together
        with the id of the flow that finished the script (the addon writes it into the simulator log); an abandoned report is returned
        by `abandon_script` instead. Nothing is written to disk by the engine itself."""
        self.library = Library(data_root, filter_factory)
        self.cursors = CursorBook()
        self.report_sink = report_sink

    def arming_for(self, simulator_udid: str) -> Arming:
        return self.library.load_arming(simulator_udid)

    def mode_for(self, simulator_udid: str) -> str:
        return self.arming_for(simulator_udid).manifest.mode

    def loaded_generation(self, simulator_udid: str) -> int:
        """The manifest generation the engine has loaded in memory (not a file read: this is the arming it answers from)."""
        return self.arming_for(simulator_udid).manifest.generation

    def load_errors(self, simulator_udid: str) -> Tuple[Tuple[str, str], ...]:
        """What failed to load in the current in-memory arming: (reference or file, message); empty when everything loaded."""
        return self.arming_for(simulator_udid).errors

    def global_tier(self) -> GlobalTier:
        return self.library.load_global()

    def global_report(self) -> Dict[str, Any]:
        return self.global_tier().report()

    def read_global(self) -> Dict[str, Any]:
        return self.library.read_global()

    def write_global(self, raw: Any) -> Tuple[Tuple[str, str], ...]:
        """Validate and atomically write global.json; returns the load errors (empty = written)."""
        return self.library.write_global(raw)

    def decide(self, simulator_udid: str, request: RequestView) -> Optional[Decision]:
        """What to do with `request` from this simulator, or None to pass it through. Only a simulator in `mock` mode is answered.

        Layers: first the scripts (manifest order), then the standalone rules (manifest order, first match wins), then the global tier
        (data/global.json, first match wins, no scripts, no state).
        A script answers only a hit that matches what its pointer expects, and that hit advances the pointer. A hit to an endpoint
        that appears in a script but is not expected right now is a violation: not mocked, pointer stays, and no standalone rule
        answers it either (the script owns that endpoint). A finished script owns nothing. Matching and the pointer move happen in
        one synchronous call (no await), so concurrent requests cannot advance a step twice.
        """
        arming = self.arming_for(simulator_udid)
        if arming.manifest.mode != "mock":
            return None
        generation = arming.manifest.generation
        self.cursors.retain_only(simulator_udid, (active.reference for active in arming.scripts))
        violations: List[Tuple[ScriptCursor, Violation]] = []
        for active_script in arming.scripts:
            cursor = self.cursors.cursor_for(simulator_udid, active_script.reference, active_script.definition, generation)
            if cursor.closed:
                continue
            for expectation in cursor.expectations():
                if expectation.rule.matches(request):
                    position = cursor.position()
                    observed_at = now()
                    if cursor.progress.started_at is None:
                        cursor.progress.started_at = observed_at
                    cursor.consume(expectation, request.flow_id)
                    if cursor.finished:
                        self._finish(simulator_udid, generation, cursor, observed_at, request.flow_id)
                    return Decision(expectation.rule, "script", active_script.definition.name, position)
            violation = cursor.violation_for(request, now())
            if violation is not None:
                violations.append((cursor, violation))
        if violations:  # no script answered: every script that owns the endpoint logs the violation in its own run
            for cursor, violation in violations:
                if cursor.progress.started_at is None:
                    cursor.progress.started_at = violation.observed_at
                cursor.progress.violations.append(violation)
            first_violation = violations[0][1]
            return Decision(None, "violation", first_violation.script_name, first_violation.position, first_violation)
        for active_rule in arming.enabled_rules():  # a rule disabled in the manifest is loaded but never answers
            if active_rule.rule.response.kind == "refuse":
                continue  # acts at CONNECT time, see refusing_rule_for_host
            if active_rule.rule.matches(request):
                return Decision(active_rule.rule, "rule", active_rule.rule.name)
        for global_rule in self.global_tier().rules:
            if global_rule.rule.matches(request):
                return Decision(global_rule.rule, "global", global_rule.rule.name)
        return None

    def _build_report(
        self,
        simulator_udid: str,
        generation: int,
        cursor: ScriptCursor,
        ended_at: float,
        status: str,
        position: Optional[Dict[str, int]] = None,
        expected_next: Tuple[str, ...] = (),
    ) -> ScriptReport:
        progress = cursor.progress
        return ScriptReport(
            script_name=cursor.definition.name,
            simulator_udid=simulator_udid,
            generation=generation,
            started_at=progress.started_at if progress.started_at is not None else ended_at,
            finished_at=ended_at,
            answered_calls=progress.answered_calls,
            violations=tuple(progress.violations),
            answered_call_references=tuple(progress.answered_call_references),
            status=status,
            position=position,
            expected_next=expected_next,
        )

    def _finish(self, simulator_udid: str, generation: int, cursor: ScriptCursor, finished_at: float, finishing_flow_id: Optional[str]) -> None:
        report = self._build_report(simulator_udid, generation, cursor, finished_at, FINISHED)
        if self.report_sink is not None:
            try:
                self.report_sink(report, finishing_flow_id)
            except Exception:  # noqa: BLE001 - a failing report sink must never break answering requests
                logger.exception("handing over the report of script %s failed", report.script_name)

    def abandon_script(self, simulator_udid: str, active_script: ActiveScript, generation: int) -> Optional[ScriptReport]:
        """End the run of one script early: from now on the script owns, answers and watches nothing. Returns the abandoned report
        (the caller writes it into the simulator log), or None when the run was already closed (finished or abandoned)."""
        cursor = self.cursors.cursor_for(simulator_udid, active_script.reference, active_script.definition, generation)
        if cursor.closed:
            return None
        position = cursor.position()
        expected_next = tuple(endpoint_label(expectation.rule) for expectation in cursor.expectations())
        cursor.progress.abandoned = True
        return self._build_report(simulator_udid, generation, cursor, now(), ABANDONED, position, expected_next)

    def watch_hits(self, simulator_udid: str, request: RequestView) -> Tuple[Dict[str, str], ...]:
        """The script watches this request satisfies: `{"script": name, "rule": watch name}` each. Pure observation: it never changes
        the answer. Only scripts that are listed and not finished watch, and only for a simulator in `mock` mode."""
        arming = self.arming_for(simulator_udid)
        if arming.manifest.mode != "mock":
            return ()
        generation = arming.manifest.generation
        hits = []
        for active_script in arming.scripts:
            if not active_script.definition.watches:
                continue
            if self.cursors.cursor_for(simulator_udid, active_script.reference, active_script.definition, generation).closed:
                continue
            if any(rule.matches(request) for rule in all_rules(active_script.definition)):
                continue  # a step's endpoint is never a watched one (watch and steps are exclusive)
            for watch in active_script.definition.watches:
                if watch.matches(request):
                    hits.append({"script": active_script.definition.name, "rule": watch.name})
        return tuple(hits)

    def refusing_rule_for_host(self, simulator_udid: str, host: str) -> Optional[Rule]:
        """The standalone `refuse` rule that fails the CONNECT to `host`, if the simulator is in mock mode."""
        arming = self.arming_for(simulator_udid)
        if arming.manifest.mode != "mock":
            return None
        lowered_host = host.lower()
        for active_rule in arming.enabled_rules():
            if active_rule.rule.response.kind == "refuse" and active_rule.rule.endpoint.host == lowered_host:
                return active_rule.rule
        return None
