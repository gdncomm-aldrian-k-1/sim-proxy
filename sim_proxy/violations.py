"""The kinds of script violation, each its own data type (DESIGN.md section 5).

Only two things can be told wrong about a run, because only they are decidable from the traffic:
  * out of order      - a call to an endpoint the script owns, while the pointer expected something else. Inside a loop only the order of
                        the body can be enforced (a different API called there is just an out-of-order call); how many passes happen
                        cannot be judged, because the same endpoint may legitimately appear in and out of the loop.
  * set count exceeded - a rule of a set step called more often than its `times`.
Missing calls are not a violation: a script that has not finished is not over yet, and a finished script has had all of its calls.
"""

from dataclasses import dataclass
from typing import Any, ClassVar, Dict, Optional, Tuple, Union

from .request_view import RequestView

OUT_OF_ORDER = "out_of_order"
SET_COUNT_EXCEEDED = "set_count_exceeded"


def call_label(request: RequestView) -> str:
    """`GET /pay`: the shape of a traffic endpointKey."""
    return f"{request.method} {request.path}"


@dataclass(frozen=True)
class OutOfOrderViolation:
    kind: ClassVar[str] = OUT_OF_ORDER

    script_name: str
    position: Dict[str, int]  # step (top-level index), plus iteration and inner inside a loop: where the pointer was
    call: str  # what was called, e.g. "GET /pay"
    host: str
    expected: Tuple[str, ...]  # what the pointer would have answered, e.g. ("GET /cart",)
    observed_at: float  # epoch seconds
    flow_id: Optional[str] = None  # mitmproxy's flow id of the offending call (None when the request had no flow id)

    def to_json(self) -> Dict[str, Any]:
        serialized = {
            "kind": self.kind,
            "position": dict(self.position),
            "call": self.call,
            "host": self.host,
            "expected": list(self.expected),
            "observedAt": self.observed_at,
        }
        if self.flow_id is not None:
            serialized["flowId"] = self.flow_id
        return serialized

    def to_annotation(self) -> Dict[str, Any]:
        return {"script": self.script_name, "kind": self.kind, "expected": list(self.expected)}


@dataclass(frozen=True)
class SetCountViolation:
    kind: ClassVar[str] = SET_COUNT_EXCEEDED

    script_name: str
    position: Dict[str, int]  # where the set step is (step, plus iteration and inner inside a loop)
    call: str
    host: str
    rule_name: str  # the set entry that was called too often
    allowed: int  # the entry's `times`
    observed: int  # how many calls the entry has had, this one included (always more than `allowed`)
    observed_at: float
    flow_id: Optional[str] = None  # mitmproxy's flow id of the offending call (None when the request had no flow id)

    def to_json(self) -> Dict[str, Any]:
        serialized = {
            "kind": self.kind,
            "position": dict(self.position),
            "call": self.call,
            "host": self.host,
            "rule": self.rule_name,
            "allowed": self.allowed,
            "observed": self.observed,
            "observedAt": self.observed_at,
        }
        if self.flow_id is not None:
            serialized["flowId"] = self.flow_id
        return serialized

    def to_annotation(self) -> Dict[str, Any]:
        return {"script": self.script_name, "kind": self.kind, "rule": self.rule_name, "allowed": self.allowed, "observed": self.observed}


Violation = Union[OutOfOrderViolation, SetCountViolation]
