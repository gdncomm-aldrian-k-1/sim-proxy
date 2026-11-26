"""Rule = endpoint + optional filter + mock response (DESIGN.md section 4)."""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Tuple

from .errors import ConfigurationError, reject_unknown_keys
from .request_view import RequestView

FilterTest = Callable[[Any], bool]  # live flow -> does the filter hold
FilterFactory = Callable[[str], FilterTest]  # filter string -> test; raises ValueError for an invalid filter

RESPONSE_KINDS = ("respond", "passthrough", "hang", "drop", "refuse")
DEFAULT_MAX_HOLD_MILLISECONDS = 120_000
MAXIMUM_HOLD_MILLISECONDS = 600_000


@dataclass(frozen=True)
class Endpoint:
    method: Optional[str]
    host: Optional[str]
    path: Optional[str]
    path_pattern: Optional["re.Pattern[str]"]

    def matches(self, request: RequestView) -> bool:
        if self.method is not None and request.method != self.method:
            return False
        if self.host is not None and request.host != self.host:
            return False
        if self.path is not None and request.path != self.path:
            return False
        if self.path_pattern is not None and self.path_pattern.fullmatch(request.path) is None:
            return False
        return True


@dataclass(frozen=True)
class ResponseBody:
    kind: str  # json | text | file
    json_value: Any = None
    text: Optional[str] = None
    file_path: Optional[Path] = None


@dataclass(frozen=True)
class ResponseSpec:
    kind: str
    status: Optional[int]
    headers: Tuple[Tuple[str, str], ...]
    body: Optional[ResponseBody]
    delay_milliseconds: int
    max_hold_milliseconds: Optional[int]


@dataclass(frozen=True)
class Rule:
    name: str
    endpoint: Endpoint
    filter_expression: Optional[str]  # the raw mitmproxy filter string, None = no filter
    filter_test: Optional[FilterTest]  # parsed once at load through the injected factory
    response: ResponseSpec
    signature: str = ""  # canonical JSON of [raw endpoint, filter string]: two rules with the same signature claim the same requests

    @property
    def endpoint_signature(self) -> str:
        """The endpoint part of `signature` alone (filter ignored): two rules with the same one address the same endpoint."""
        return json.dumps(json.loads(self.signature)[0], sort_keys=True, separators=(",", ":"))

    @property
    def signature_description(self) -> str:
        """The shared endpoint and filter of `signature` in words, for messages: `GET api.example.com/cart, filter 'query.page=2'`."""
        raw_endpoint, filter_expression = json.loads(self.signature)
        path_text = raw_endpoint["path"] if "path" in raw_endpoint else (f" (path matches {raw_endpoint['path_regex']})" if "path_regex" in raw_endpoint else "")
        endpoint_text = f"{raw_endpoint.get('method', '*').upper()} {raw_endpoint.get('host', '*')}{path_text}"
        return endpoint_text if filter_expression is None else f"{endpoint_text}, filter {filter_expression!r}"

    def matches(self, request: RequestView) -> bool:
        """Endpoint match AND filter match. The filter is evaluated on the live flow carried by the request view."""
        if not self.endpoint.matches(request):
            return False
        if self.filter_test is None:
            return True
        if request.flow is None:
            return False
        return bool(self.filter_test(request.flow))


def parse_endpoint(raw: Any, location: str) -> Endpoint:
    if not isinstance(raw, dict):
        raise ConfigurationError(location, "expected an object with host, method, path or path_regex")
    reject_unknown_keys(raw, {"method", "host", "path", "path_regex"}, location)
    for key in ("method", "host", "path", "path_regex"):
        if key in raw and (not isinstance(raw[key], str) or not raw[key]):
            raise ConfigurationError(f"{location}.{key}", "must be a non-empty string")
    if "path" in raw and "path_regex" in raw:
        raise ConfigurationError(location, "'path' and 'path_regex' are mutually exclusive")
    if not any(key in raw for key in ("host", "path", "path_regex")):
        raise ConfigurationError(location, "needs at least one of host, path, path_regex (no accidental catch-all)")
    if "path" in raw and not raw["path"].startswith("/"):
        raise ConfigurationError(f"{location}.path", "must start with '/'")
    path_pattern = None
    if "path_regex" in raw:
        try:
            path_pattern = re.compile(raw["path_regex"])
        except re.error as error:
            raise ConfigurationError(f"{location}.path_regex", f"invalid regular expression: {error}") from error
    return Endpoint(
        method=raw["method"].upper() if "method" in raw else None,
        host=raw["host"].lower() if "host" in raw else None,
        path=raw.get("path"),
        path_pattern=path_pattern,
    )


def _non_negative_integer(raw: Mapping[str, Any], key: str, location: str, default: int) -> int:
    value = raw.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConfigurationError(f"{location}.{key}", "must be a non-negative integer")
    return value


def _parse_response_body(raw: Any, location: str, bodies_root: Optional[Path]) -> ResponseBody:
    if not isinstance(raw, dict):
        raise ConfigurationError(location, "expected an object with exactly one of json, text, file")
    reject_unknown_keys(raw, {"json", "text", "file"}, location)
    if len(raw) != 1:
        raise ConfigurationError(location, "needs exactly one of json, text, file")
    if "json" in raw:
        return ResponseBody(kind="json", json_value=raw["json"])
    if "text" in raw:
        if not isinstance(raw["text"], str):
            raise ConfigurationError(f"{location}.text", "must be a string")
        return ResponseBody(kind="text", text=raw["text"])
    relative = raw["file"]
    if not isinstance(relative, str) or not relative:
        raise ConfigurationError(f"{location}.file", "must be a non-empty relative path under library/bodies")
    if bodies_root is None:
        return ResponseBody(kind="file", file_path=Path(relative))
    resolved = (bodies_root / relative).resolve()
    if not resolved.is_relative_to(bodies_root.resolve()):
        raise ConfigurationError(f"{location}.file", "must stay inside library/bodies")
    if not resolved.is_file():
        raise ConfigurationError(f"{location}.file", f"file not found: {resolved}")
    return ResponseBody(kind="file", file_path=resolved)


def parse_response(raw: Any, location: str, bodies_root: Optional[Path]) -> ResponseSpec:
    if not isinstance(raw, dict):
        raise ConfigurationError(location, "expected an object with 'kind' and its fields")
    reject_unknown_keys(raw, {"kind", "status", "headers", "body", "delay_ms", "max_hold_ms"}, location)
    kind = raw.get("kind", "respond")
    if kind not in RESPONSE_KINDS:
        raise ConfigurationError(f"{location}.kind", f"must be one of {', '.join(RESPONSE_KINDS)}, got {kind!r}")
    if kind != "respond":
        for key in ("status", "headers", "body"):
            if key in raw:
                raise ConfigurationError(f"{location}.{key}", f"only valid for kind 'respond', not '{kind}'")
    if kind != "hang" and "max_hold_ms" in raw:
        raise ConfigurationError(f"{location}.max_hold_ms", "only valid for kind 'hang'")
    delay_milliseconds = _non_negative_integer(raw, "delay_ms", location, 0)
    status: Optional[int] = None
    headers: Tuple[Tuple[str, str], ...] = ()
    body: Optional[ResponseBody] = None
    max_hold_milliseconds: Optional[int] = None
    if kind == "respond":
        status = raw.get("status", 200)
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise ConfigurationError(f"{location}.status", "must be an integer from 100 to 599")
        raw_headers = raw.get("headers", {})
        if not isinstance(raw_headers, dict) or not all(
            isinstance(name, str) and isinstance(value, str) for name, value in raw_headers.items()
        ):
            raise ConfigurationError(f"{location}.headers", "must be an object of string to string")
        headers = tuple(raw_headers.items())
        if "body" in raw:
            body = _parse_response_body(raw["body"], f"{location}.body", bodies_root)
    if kind == "hang":
        max_hold_milliseconds = _non_negative_integer(raw, "max_hold_ms", location, DEFAULT_MAX_HOLD_MILLISECONDS)
        if not 1 <= max_hold_milliseconds <= MAXIMUM_HOLD_MILLISECONDS:
            raise ConfigurationError(f"{location}.max_hold_ms", f"must be from 1 to {MAXIMUM_HOLD_MILLISECONDS}")
    return ResponseSpec(
        kind=kind,
        status=status,
        headers=headers,
        body=body,
        delay_milliseconds=delay_milliseconds,
        max_hold_milliseconds=max_hold_milliseconds,
    )


def _compile_filter(raw: Any, location: str, filter_factory: Optional[FilterFactory]) -> Tuple[Optional[str], Optional[FilterTest]]:
    if raw is None:
        return None, None
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigurationError(location, "must be a non-empty mitmproxy filter string")
    if filter_factory is None:
        raise ConfigurationError(location, "this proxy has no filter support configured (no filter factory was supplied)")
    try:
        return raw, filter_factory(raw)
    except ConfigurationError:
        raise
    except ValueError as error:
        raise ConfigurationError(location, f"invalid filter {raw!r}: {error}") from error


def parse_rule(
    raw: Any,
    location: str,
    default_name: str,
    bodies_root: Optional[Path],
    require_response: bool = True,
    filter_factory: Optional[FilterFactory] = None,
) -> Rule:
    """`require_response=False` is for rules that only describe traffic (script watches): a missing response means passthrough.
    `filter_factory` turns a rule's `filter` string into a test on the live flow; without one, a rule with a `filter` fails to load."""
    if not isinstance(raw, dict):
        raise ConfigurationError(location, "a rule must be an object")
    reject_unknown_keys(raw, {"name", "endpoint", "filter", "response"}, location)
    name = raw.get("name", default_name)
    if not isinstance(name, str) or not name:
        raise ConfigurationError(f"{location}.name", "must be a non-empty string")
    if "endpoint" not in raw:
        raise ConfigurationError(location, "missing 'endpoint'")
    if "response" not in raw and require_response:
        raise ConfigurationError(location, "missing 'response'")
    endpoint = parse_endpoint(raw["endpoint"], f"{location}.endpoint")
    response = (
        parse_response(raw["response"], f"{location}.response", bodies_root)
        if "response" in raw
        else ResponseSpec(kind="passthrough", status=None, headers=(), body=None, delay_milliseconds=0, max_hold_milliseconds=None)
    )

    if response.kind == "refuse":
        if "filter" in raw:
            raise ConfigurationError(f"{location}.filter", "a 'refuse' rule acts at CONNECT time and cannot have a filter")
        if any(value is not None for value in (endpoint.method, endpoint.path, endpoint.path_pattern)):
            raise ConfigurationError(f"{location}.endpoint", "a 'refuse' rule can only set 'host'")
        if endpoint.host is None:
            raise ConfigurationError(f"{location}.endpoint", "a 'refuse' rule needs a 'host'")
    filter_expression, filter_test = _compile_filter(raw.get("filter"), f"{location}.filter", filter_factory)
    return Rule(
        name=name,
        endpoint=endpoint,
        filter_expression=filter_expression,
        filter_test=filter_test,
        response=response,
        signature=json.dumps([raw["endpoint"], filter_expression], sort_keys=True, separators=(",", ":")),
    )
