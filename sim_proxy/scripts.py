"""Scripts: an ordered progression over rules, layered on top of static rules (DESIGN.md sections 4 and 5).

A script is a list of steps plus any number of watches. Each step is one of
  * a rule step      - one mock; a hit that matches it answers and moves the pointer on,
  * a set step       - a group of rules the app may call in any order, each up to its own `times`; done when every rule is used up,
  * a loop step      - repeats rule and set steps `times` times, or forever when `times` is omitted.
Only a hit that matches what the pointer expects answers and advances. A hit to an endpoint that is in the script but not expected
right now is a violation (not mocked, pointer stays): out of order, or - for a set rule that is already used up - a set count exceeded
(see violations.py). After the last step the script is finished, owns nothing, and its report is written (reports.py).

A script may also carry a top-level `"watch": [<rule>, ...]` list, next to `steps`. A watch is not a step: it has no place in the order and
never advances the pointer. It names an endpoint that may be called at any time while the script runs; the proxy only tags such traffic
(`sim.watched`), never answers, blocks or flags it, so it still reaches the next layer. The tester reads the log and asserts. Watches and
steps are exclusive: an endpoint watched by a script cannot also be used by one of its steps (load error).
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple, Union

from .errors import ConfigurationError, reject_unknown_keys
from .request_view import RequestView
from .rules import FilterFactory, Rule, parse_rule
from .violations import OutOfOrderViolation, SetCountViolation, Violation, call_label

RuleResolver = Callable[[str, str], Rule]  # (library reference, location) -> Rule


@dataclass(frozen=True)
class RuleStep:
    rule: Rule


@dataclass(frozen=True)
class SetEntry:
    rule: Rule
    times: int


@dataclass(frozen=True)
class SetStep:
    entries: Tuple[SetEntry, ...]


@dataclass(frozen=True)
class LoopStep:
    steps: Tuple[Union[RuleStep, SetStep], ...]
    times: Optional[int]  # None = forever


Step = Union[RuleStep, SetStep, LoopStep]


@dataclass(frozen=True)
class ScriptDefinition:
    name: str
    steps: Tuple[Step, ...]
    content_fingerprint: str  # hash of the script file's JSON content, not of the rules it references
    watches: Tuple[Rule, ...] = ()


# ---- parsing ---------------------------------------------------------------------------------------------------------------


def _positive_integer(raw: Any, location: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        raise ConfigurationError(location, "must be a positive integer")
    return raw


def _parse_rule_value(raw: Any, location: str, default_name: str, resolve_rule: RuleResolver, bodies_root, filter_factory: Optional[FilterFactory]) -> Rule:
    """A library reference (string) or an inline rule (object)."""
    if isinstance(raw, str):
        if not raw:
            raise ConfigurationError(location, "must be a library path like 'rules/home-500.json'")
        rule = resolve_rule(raw, location)
    else:
        rule = parse_rule(raw, location, default_name, bodies_root, filter_factory=filter_factory)
    if rule.response.kind == "refuse":
        raise ConfigurationError(location, "a 'refuse' rule works at CONNECT time and cannot be a script step")
    return rule


def _parse_rule_step(raw_step: Any, location: str, default_name: str, resolve_rule: RuleResolver, bodies_root, filter_factory: Optional[FilterFactory]) -> RuleStep:
    if isinstance(raw_step, dict) and "rule" in raw_step:
        reject_unknown_keys(raw_step, {"rule"}, location)
        return RuleStep(_parse_rule_value(raw_step["rule"], f"{location}.rule", default_name, resolve_rule, bodies_root, filter_factory))
    return RuleStep(_parse_rule_value(raw_step, location, default_name, resolve_rule, bodies_root, filter_factory))


def _parse_set_step(raw_set: Any, location: str, default_name: str, resolve_rule: RuleResolver, bodies_root, filter_factory: Optional[FilterFactory]) -> SetStep:
    if not isinstance(raw_set, dict):
        raise ConfigurationError(location, "a set must be an object like {\"rules\": [...]}")
    reject_unknown_keys(raw_set, {"rules"}, location)
    raw_entries = raw_set.get("rules")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise ConfigurationError(f"{location}.rules", "must be a non-empty list")
    entries: List[SetEntry] = []
    seen_signatures: Dict[str, int] = {}
    for entry_index, raw_entry in enumerate(raw_entries):
        entry_location = f"{location}.rules[{entry_index}]"
        if not isinstance(raw_entry, dict) or "rule" not in raw_entry:
            raise ConfigurationError(entry_location, "expected {\"rule\": <library path or inline rule>, \"times\": n}")
        reject_unknown_keys(raw_entry, {"rule", "times"}, entry_location)
        rule = _parse_rule_value(raw_entry["rule"], f"{entry_location}.rule", f"{default_name}.{entry_index + 1}", resolve_rule, bodies_root, filter_factory)
        times = _positive_integer(raw_entry["times"], f"{entry_location}.times") if "times" in raw_entry else 1
        if rule.signature in seen_signatures:
            raise ConfigurationError(
                entry_location, f"duplicate rule in the set: same endpoint and filter as rules[{seen_signatures[rule.signature]}]"
            )
        seen_signatures[rule.signature] = entry_index
        entries.append(SetEntry(rule, times))
    return SetStep(tuple(entries))


def _parse_loop_step(raw_loop: Any, location: str, default_name: str, resolve_rule: RuleResolver, bodies_root, filter_factory: Optional[FilterFactory]) -> LoopStep:
    if not isinstance(raw_loop, dict):
        raise ConfigurationError(location, "a loop must be an object like {\"times\": 3, \"steps\": [...]}")
    reject_unknown_keys(raw_loop, {"times", "steps"}, location)
    times = _positive_integer(raw_loop["times"], f"{location}.times") if "times" in raw_loop else None
    raw_steps = raw_loop.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ConfigurationError(f"{location}.steps", "must be a non-empty list")
    inner: List[Union[RuleStep, SetStep]] = []
    for inner_index, raw_step in enumerate(raw_steps):
        inner_location = f"{location}.steps[{inner_index}]"
        inner_name = f"{default_name}.{inner_index + 1}"
        if isinstance(raw_step, dict) and "loop" in raw_step:
            raise ConfigurationError(inner_location, "loops cannot be nested")
        if isinstance(raw_step, dict) and "set" in raw_step:
            reject_unknown_keys(raw_step, {"set"}, inner_location)
            inner.append(_parse_set_step(raw_step["set"], f"{inner_location}.set", inner_name, resolve_rule, bodies_root, filter_factory))
        else:
            inner.append(_parse_rule_step(raw_step, inner_location, inner_name, resolve_rule, bodies_root, filter_factory))
    return LoopStep(tuple(inner), times)


def _parse_watches(raw_watches: Any, location: str, script_name: str, resolve_rule: RuleResolver, bodies_root, filter_factory: Optional[FilterFactory]) -> List[Rule]:
    """The top-level `watch` list: library references or inline rules without a response. Duplicates (same endpoint and filter) fail."""
    if raw_watches is None:
        return []
    if not isinstance(raw_watches, list) or not raw_watches:
        raise ConfigurationError(location, "must be a non-empty list of library paths or inline {endpoint, filter?} rules")
    watches: List[Rule] = []
    watch_signatures: Dict[str, int] = {}
    for watch_index, raw_watch in enumerate(raw_watches):
        watch_location = f"{location}[{watch_index}]"
        if isinstance(raw_watch, str):
            if not raw_watch:
                raise ConfigurationError(watch_location, "must be a library path like 'rules/profile.json'")
            watch = resolve_rule(raw_watch, watch_location)
        else:
            watch = parse_rule(raw_watch, watch_location, f"{script_name}#watch{watch_index + 1}", bodies_root, require_response=False, filter_factory=filter_factory)
        if watch.signature in watch_signatures:
            raise ConfigurationError(watch_location, f"duplicate watch: same endpoint and filter as watch[{watch_signatures[watch.signature]}]")
        watch_signatures[watch.signature] = watch_index
        watches.append(watch)
    return watches


def _rules_of_step(step: Step) -> Iterator[Rule]:
    for inner in (step.steps if isinstance(step, LoopStep) else (step,)):
        if isinstance(inner, RuleStep):
            yield inner.rule
        else:
            for entry in inner.entries:
                yield entry.rule


def parse_script(
    raw: Any,
    location: str,
    default_name: str,
    content_fingerprint: str,
    resolve_rule: RuleResolver,
    bodies_root,
    filter_factory: Optional[FilterFactory] = None,
) -> ScriptDefinition:
    if not isinstance(raw, dict):
        raise ConfigurationError(location, "a script must be an object")
    if "kind" in raw:
        raise ConfigurationError(f"{location}.kind", "scripts have no 'kind' any more: use a {\"loop\": {...}} step to repeat")
    reject_unknown_keys(raw, {"name", "steps", "watch"}, location)
    name = raw.get("name", default_name)
    if not isinstance(name, str) or not name:
        raise ConfigurationError(f"{location}.name", "must be a non-empty string")
    raw_steps = raw.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ConfigurationError(f"{location}.steps", "must be a non-empty list")
    steps: List[Step] = []
    for step_index, raw_step in enumerate(raw_steps):
        step_location = f"{location}.steps[{step_index}]"
        step_name = f"{name}#{step_index + 1}"
        if isinstance(raw_step, dict) and "watch" in raw_step:
            raise ConfigurationError(step_location, "a watch is not a step: list it under the script's top-level \"watch\" key")
        if isinstance(raw_step, dict) and "loop" in raw_step:
            reject_unknown_keys(raw_step, {"loop"}, step_location)
            steps.append(_parse_loop_step(raw_step["loop"], f"{step_location}.loop", step_name, resolve_rule, bodies_root, filter_factory))
        elif isinstance(raw_step, dict) and "set" in raw_step:
            reject_unknown_keys(raw_step, {"set"}, step_location)
            steps.append(_parse_set_step(raw_step["set"], f"{step_location}.set", step_name, resolve_rule, bodies_root, filter_factory))
        else:
            steps.append(_parse_rule_step(raw_step, step_location, step_name, resolve_rule, bodies_root, filter_factory))
    watches = _parse_watches(raw.get("watch"), f"{location}.watch", name, resolve_rule, bodies_root, filter_factory)
    step_endpoints = {rule.endpoint_signature for step in steps for rule in _rules_of_step(step)}
    for watch_index, watch in enumerate(watches):
        if watch.endpoint_signature in step_endpoints:
            raise ConfigurationError(
                f"{location}.watch[{watch_index}]",
                "this endpoint is also used by a step: a watched endpoint cannot be part of the steps (watch and steps are exclusive)",
            )
    return ScriptDefinition(name=name, steps=tuple(steps), content_fingerprint=content_fingerprint, watches=tuple(watches))


# ---- progress --------------------------------------------------------------------------------------------------------------


def endpoint_label(rule: Rule) -> str:
    """`GET /home` (or the path regex): the shape of a traffic endpointKey, what a violation reports as expected."""
    endpoint = rule.endpoint
    path = endpoint.path if endpoint.path is not None else (endpoint.path_pattern.pattern if endpoint.path_pattern is not None else "*")
    return f"{endpoint.method or '*'} {path}"


@dataclass(frozen=True)
class AnsweredCallReference:
    """One call a script answered, kept as a reference (never a copy of the request or response): which flow, at which position."""

    flow_id: Optional[str]
    position: Dict[str, int]  # step, plus iteration and inner inside a loop
    rule_name: str


@dataclass
class Progress:
    """Where one (simulator, script) pointer is. `remaining` holds what is left of the current set step, per entry."""

    fingerprint: str
    outer: int = 0
    iteration: int = 0  # zero-based pass of the loop step at `outer`
    inner: int = 0  # index inside the loop body
    remaining: Optional[List[int]] = None
    # the run's own log, for the report
    violations: List[Violation] = field(default_factory=list)
    answered_calls: int = 0
    answered_call_references: List[AnsweredCallReference] = field(default_factory=list)
    abandoned: bool = False  # the run was ended early (sim.run.abandon or a re-arm): the script owns and answers nothing any more
    started_at: Optional[float] = None
    closed_set: Optional[Tuple[Dict[str, int], SetStep]] = None  # the set step completed most recently, until the next step is answered


@dataclass(frozen=True)
class Expectation:
    """A rule that would be answered at the pointer right now. `entry_index` is set for set-step entries."""

    rule: Rule
    entry_index: Optional[int]


class ScriptCursor:
    """The progression of one script for one simulator."""

    def __init__(self, definition: ScriptDefinition, progress: Progress) -> None:
        self.definition = definition
        self.progress = progress

    # -- reading --

    @property
    def finished(self) -> bool:
        return self.progress.outer >= len(self.definition.steps)

    @property
    def closed(self) -> bool:
        """Finished or abandoned: the script owns nothing, answers nothing and watches nothing."""
        return self.finished or self.progress.abandoned

    def current_step(self) -> Optional[Union[RuleStep, SetStep]]:
        if self.finished:
            return None
        top = self.definition.steps[self.progress.outer]
        return top.steps[self.progress.inner] if isinstance(top, LoopStep) else top

    def expectations(self) -> List[Expectation]:
        step = self.current_step()
        if step is None:
            return []
        if isinstance(step, RuleStep):
            return [Expectation(step.rule, None)]
        remaining = self._remaining_of(step)
        return [Expectation(entry.rule, index) for index, entry in enumerate(step.entries) if remaining[index] > 0]

    def position(self) -> Dict[str, int]:
        """Annotation for the traffic record: step (top level index), plus iteration and inner inside a loop."""
        position = {"step": self.progress.outer}
        if isinstance(self.definition.steps[self.progress.outer], LoopStep):
            position["iteration"] = self.progress.iteration
            position["inner"] = self.progress.inner
        return position

    # -- moving --

    def consume(self, expectation: Expectation, flow_id: Optional[str] = None) -> None:
        """The expected rule was hit: use up one of a set entry's times, or move past a rule step; leave the step when done."""
        step = self.current_step()
        self.progress.closed_set = None
        self.progress.answered_calls += 1
        self.progress.answered_call_references.append(AnsweredCallReference(flow_id, self.position(), expectation.rule.name))
        if isinstance(step, SetStep):
            remaining = self._remaining_of(step)
            remaining[expectation.entry_index] -= 1
            if any(count > 0 for count in remaining):
                return
            self.progress.closed_set = (self.position(), step)
        self._complete_step()

    def violation_for(self, request: RequestView, observed_at: float) -> Optional[Violation]:
        """What is wrong with `request`, which the pointer did not expect: a set rule called more often than its `times`, a call to
        something else the script owns (out of order), or None when the script does not own the endpoint at all."""
        if self.closed:
            return None
        call = call_label(request)
        current = self.current_step()
        if isinstance(current, SetStep):
            remaining = self._remaining_of(current)
            for entry, entry_remaining in zip(current.entries, remaining):
                if entry_remaining == 0 and entry.rule.matches(request):
                    return self._set_count_violation(request, call, self.position(), entry, observed_at)
        if self.progress.closed_set is not None:
            closed_position, closed_step = self.progress.closed_set
            for entry in closed_step.entries:
                if entry.rule.matches(request):
                    return self._set_count_violation(request, call, closed_position, entry, observed_at)
        if any(rule.matches(request) for rule in all_rules(self.definition)):
            expected = tuple(endpoint_label(expectation.rule) for expectation in self.expectations())
            return OutOfOrderViolation(self.definition.name, self.position(), call, request.host, expected, observed_at, request.flow_id)
        return None

    def _set_count_violation(self, request: RequestView, call: str, position: Dict[str, int], entry: SetEntry, observed_at: float) -> SetCountViolation:
        earlier_excess = sum(
            1
            for violation in self.progress.violations
            if isinstance(violation, SetCountViolation) and violation.position == position and violation.rule_name == entry.rule.name
        )
        return SetCountViolation(
            self.definition.name, position, call, request.host, entry.rule.name, entry.times, entry.times + earlier_excess + 1, observed_at,
            request.flow_id,
        )

    def _remaining_of(self, step: SetStep) -> List[int]:
        if self.progress.remaining is None:
            self.progress.remaining = [entry.times for entry in step.entries]
        return self.progress.remaining

    def _complete_step(self) -> None:
        progress = self.progress
        progress.remaining = None
        top = self.definition.steps[progress.outer]
        if not isinstance(top, LoopStep):
            progress.outer += 1
            return
        progress.inner += 1
        if progress.inner < len(top.steps):
            return
        progress.inner = 0
        progress.iteration += 1
        if top.times is not None and progress.iteration >= top.times:
            progress.outer += 1
            progress.iteration = 0


def all_rules(definition: ScriptDefinition) -> Iterator[Rule]:
    """Every rule anywhere in the script's steps: what the script 'owns' (watches are not owned)."""
    for step in definition.steps:
        yield from _rules_of_step(step)


class CursorBook:
    """Where each (simulator, script) currently is. In memory only; a new fingerprint (changed script content or a new manifest
    generation) or a script that was not listed before starts again at step 1."""

    def __init__(self) -> None:
        self._progress: Dict[Tuple[str, str], Progress] = {}

    @staticmethod
    def fingerprint_of(definition: ScriptDefinition, generation: int) -> str:
        return f"{definition.content_fingerprint}:{generation}"

    def cursor_for(self, simulator_udid: str, reference: str, definition: ScriptDefinition, generation: int) -> ScriptCursor:
        fingerprint = self.fingerprint_of(definition, generation)
        key = (simulator_udid, reference)
        progress = self._progress.get(key)
        if progress is None or progress.fingerprint != fingerprint:
            progress = Progress(fingerprint=fingerprint)
            self._progress[key] = progress
        return ScriptCursor(definition, progress)

    def retain_only(self, simulator_udid: str, active_references: Iterable[str]) -> None:
        """Forget scripts that are no longer listed, so listing one again later starts it from step 1."""
        keep = set(active_references)
        for key in [key for key in self._progress if key[0] == simulator_udid and key[1] not in keep]:
            del self._progress[key]
