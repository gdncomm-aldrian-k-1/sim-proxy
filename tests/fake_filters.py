"""A stand-in for mitmproxy's `flowfilter` so the suite needs no mitmproxy.

A filter string is tokens joined by ` & `, each `name=value`:
    host=api.example.com      the flow's host equals the value
    query.page=2              the query parameter `page` equals the value
    header.x-channel=ios      the request header (case-insensitive name) equals the value
    body=GetCart              the request body contains the value
Anything else is an invalid filter (ValueError), like `flowfilter.parse` on a bad expression.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, Optional
from urllib.parse import parse_qsl

from sim_proxy.request_view import RequestView


@dataclass(frozen=True)
class FakeFlow:
    host: str
    query: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""


def fake_filter_factory(filter_expression: str) -> Callable[[FakeFlow], bool]:
    tests = []
    for token in filter_expression.split(" & "):
        name, separator, wanted = token.strip().partition("=")
        if not separator or not wanted:
            raise ValueError(f"cannot parse filter token {token!r}")
        if name == "host":
            tests.append(lambda flow, wanted=wanted: flow.host == wanted)
        elif name == "body":
            tests.append(lambda flow, wanted=wanted: wanted in flow.body)
        elif name.startswith("query."):
            tests.append(lambda flow, key=name[len("query."):], wanted=wanted: flow.query.get(key) == wanted)
        elif name.startswith("header."):
            tests.append(
                lambda flow, key=name[len("header."):].lower(), wanted=wanted: {
                    header_name.lower(): value for header_name, value in flow.headers.items()
                }.get(key) == wanted
            )
        else:
            raise ValueError(f"unknown filter token {token!r}")
    return lambda flow: all(test(flow) for test in tests)


def make_request(
    method: str,
    path_and_query: str,
    host: str = "api.example.com",
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
    with_flow: bool = True,
) -> RequestView:
    """A request view carrying a fake flow (what the addon does with the real one)."""
    query_text = path_and_query.partition("#")[0].partition("?")[2]
    flow = FakeFlow(host.lower(), dict(parse_qsl(query_text, keep_blank_values=True)), dict(headers or {}), body) if with_flow else None
    return RequestView.build(method, host, path_and_query, flow=flow)
