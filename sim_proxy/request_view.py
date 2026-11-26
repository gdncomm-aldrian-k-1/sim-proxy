"""The only view of an HTTP request the engine sees (the addon builds one from a mitmproxy flow)."""

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(frozen=True)
class RequestView:
    method: str
    host: str
    path: str  # as received, without the query string and fragment
    # The live flow the request came from, opaque to the engine (no mitmproxy import here): only a rule's `filter` test reads it.
    # None when there is no flow (a rule with a `filter` never matches then, it cannot be evaluated).
    flow: Any = field(default=None, compare=False, repr=False)
    # mitmproxy's id of that flow (the link from a run's answered calls and violations to a session line); None when unknown.
    flow_id: Optional[str] = field(default=None, compare=False)

    @classmethod
    def build(cls, method: str, host: str, path_and_query: str, flow: Any = None, flow_id: Optional[str] = None) -> "RequestView":
        without_fragment = path_and_query.partition("#")[0]
        path = without_fragment.partition("?")[0]
        return cls(method=method.upper(), host=host.lower(), path=path, flow=flow, flow_id=flow_id)
