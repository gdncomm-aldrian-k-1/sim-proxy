"""The `exchange` line of the simulator log (DESIGN.md section 6, "The simulator log"): the flat record of one completed
flow, WITH bodies, plus the line's `kind`, `flowId` and the sim annotation. Pure functions, so the format is testable without mitmproxy.
`session.py` writes the line (it adds `seq`).
"""

from typing import Any, Dict, Iterable, Optional, Tuple

REDACTED_HEADER_NAMES = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}
)
REDACTED_VALUE = "<redacted>"
MAXIMUM_RECORDED_BODY_BYTES = 256 * 1024


def redact_headers(header_pairs: Iterable[Tuple[str, str]]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for name, value in header_pairs:
        shown = REDACTED_VALUE if name.lower() in REDACTED_HEADER_NAMES else value
        headers[name] = f"{headers[name]}, {shown}" if name in headers else shown
    return headers


def body_text(content: Optional[bytes]) -> Tuple[Optional[str], bool]:
    """(text or None when it is not UTF-8 or empty, whether it was cut at the size cap)."""
    if not content:
        return None, False
    truncated = len(content) > MAXIMUM_RECORDED_BODY_BYTES
    try:
        return content[:MAXIMUM_RECORDED_BODY_BYTES].decode("utf-8", errors="strict"), truncated
    except UnicodeDecodeError:
        return None, truncated


def classify_failure(message: str) -> str:
    lowered = message.lower()
    if "killed" in lowered:
        return "killed"
    if "client disconnected" in lowered:
        return "clientDisconnected"
    return "error"


def build_exchange(
    *,
    flow_id: str,
    method: str,
    url: str,
    path: str,
    started_at: float,
    ended_at: Optional[float],
    request_header_pairs: Iterable[Tuple[str, str]],
    request_content: Optional[bytes],
    response_status: Optional[int],
    response_header_pairs: Iterable[Tuple[str, str]],
    response_content: Optional[bytes],
    failure_message: Optional[str],
    is_mock_served: bool,
    is_replay: bool,
    simulator: Dict[str, Any],
) -> Dict[str, Any]:
    """An exchange line without `seq` (the store adds it). `path` is without the query string. `simulator` is the `sim` annotation:
    mode, generation, and rule / script / step / iteration / inner / violation / watched when they apply."""
    request_text, request_truncated = body_text(request_content)
    exchange: Dict[str, Any] = {
        "kind": "exchange",
        "flowId": flow_id,
        "id": flow_id,  # an alias of flowId (always equal), for readers that look for `id`
        "endpointKey": f"{method.upper()} {path}",
        "startedAt": started_at,
    }
    if ended_at is not None:
        exchange["endedAt"] = ended_at
        exchange["durationMs"] = round(max(ended_at - started_at, 0.0) * 1000, 1)
    exchange["request"] = {
        "method": method,
        "url": url,
        "headers": redact_headers(request_header_pairs),
        "bodyText": request_text,
        "bodyTruncated": request_truncated,
    }
    if response_status is not None:
        response_text, response_truncated = body_text(response_content)
        exchange["response"] = {
            "status": response_status,
            "headers": redact_headers(response_header_pairs),
            "bodyText": response_text,
            "bodyTruncated": response_truncated,
        }
    if failure_message is not None:
        exchange["failure"] = {"kind": classify_failure(failure_message), "message": failure_message}
    exchange["isMockServed"] = is_mock_served
    exchange["isReplay"] = is_replay
    exchange["sim"] = simulator
    return exchange


def summarize_exchange(exchange: Dict[str, Any]) -> Dict[str, Any]:
    """The lean form `sim.traffic` returns to the LLM: no headers and no bodies (`bodyText`, `bodyTruncated`, `headers` dropped)."""
    summary = dict(exchange)
    for side in ("request", "response"):
        if side in summary:
            summary[side] = {key: value for key, value in summary[side].items() if key in ("method", "url", "status")}
    return summary
