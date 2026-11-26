"""Shared test helpers for the Phase 3 suites: a data root on disk, the shared state the addons use, and fake mitmproxy flows."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Mapping, Optional

from sim_proxy.engine import Engine
from sim_proxy.recording import build_exchange
from sim_proxy.runs import RunTracker
from sim_proxy.script_locks import ScriptLockManager
from sim_proxy.session import SessionStore
from tests.fake_filters import fake_filter_factory, make_request

SIMULATOR_ONE = "11111111-1111-1111-1111-111111111111"
SIMULATOR_TWO = "22222222-2222-2222-2222-222222222222"


def rule_definition(name: str, path: str, status: int = 200, method: str = "GET", host: str = "api.example.com") -> Dict[str, Any]:
    return {"name": name, "endpoint": {"method": method, "host": host, "path": path}, "response": {"kind": "respond", "status": status, "body": {"text": name}}}


class FakeState:
    """What SimProxyState provides to the addons, built on a given data root (no mitmproxy)."""

    def __init__(self, data_root: Path, environment: Optional[Mapping[str, str]] = None) -> None:
        """`environment` is what the log location is resolved from; the default is an EMPTY one, so a test never sees the real SIM_LOG_*."""
        self.data_root = data_root
        self.session_store_instance = SessionStore(data_root, {} if environment is None else environment)
        self.engine_instance = Engine(data_root, fake_filter_factory, report_sink=self.session_store_instance.queue_report)
        self.run_tracker_instance = RunTracker(self.engine_instance, self.session_store_instance)
        self.script_locks_instance = ScriptLockManager(self.engine_instance, self.session_store_instance, data_root)

    def engine(self) -> Engine:
        return self.engine_instance

    def session_store(self) -> SessionStore:
        return self.session_store_instance

    def run_tracker(self) -> RunTracker:
        return self.run_tracker_instance

    def locks(self) -> ScriptLockManager:
        return self.script_locks_instance


class DataRootTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.data_root = Path(self.temporary_directory.name)
        self.modification_counter = 1_700_000_000_000_000_000
        self.state = FakeState(self.data_root)
        self.engine = self.state.engine()
        self.session_store = self.state.session_store()
        self.run_tracker = self.state.run_tracker()

    def write(self, relative_path: str, content: Any) -> None:
        path = self.data_root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(content))
        self.modification_counter += 1_000_000
        os.utime(path, ns=(self.modification_counter, self.modification_counter))

    def arm(self, simulator_udid: str, mode: str = "mock", generation: int = 0, scripts=(), rules=()) -> None:
        """Write a keyed manifest. `scripts` and `rules` are library references; each script gets the default `locks/<stem>.lock`."""
        self.write(
            f"udid/{simulator_udid}/manifest.json",
            {
                "mode": mode,
                "generation": generation,
                "rules": {reference: {"enabled": True} for reference in rules},
                "scripts": {reference: {"executionLock": f"locks/{Path(reference).stem}.lock"} for reference in scripts},
            },
        )

    def write_two_step_script(self, name: str = "home") -> None:
        self.write("library/rules/first.json", rule_definition("first", "/home", 500))
        self.write("library/rules/second.json", rule_definition("second", "/home", 200))
        self.write(f"library/scripts/{name}.json", {"name": name, "steps": ["rules/first.json", "rules/second.json"]})

    def call(self, simulator_udid: str, path: str, flow_id: Optional[str], method: str = "GET"):
        """Decide one request the way Mock does, carrying a flow id."""
        request = make_request(method, path)
        request = type(request).build(method, "api.example.com", path, flow=request.flow, flow_id=flow_id)
        return self.engine.decide(simulator_udid, request)

    def reports_directory_files(self, simulator_udid: str):
        """Report files in the old `udid/<UDID>/reports/` directory: nothing writes there any more (reports are lines of the log)."""
        directory = self.data_root / "udid" / simulator_udid / "reports"
        return sorted(directory.glob("*.json")) if directory.is_dir() else []


def exchange_fields(flow_id: str, **overrides: Any) -> Dict[str, Any]:
    """The arguments of `recording.build_exchange` for a minimal GET, as the fields `SessionStore.append_exchange` takes."""
    fields: Dict[str, Any] = dict(
        flow_id=flow_id, method="GET", url="https://api.example.com/home?x=1", path="/home", started_at=1700000000.5, ended_at=1700000000.75,
        request_header_pairs=[], request_content=None, response_status=200, response_header_pairs=[], response_content=b"{}",
        failure_message=None, is_mock_served=False, is_replay=False, simulator={"mode": "mock"},
    )
    fields.update(overrides)
    return build_exchange(**fields)


class FakeHeaders:
    def __init__(self, pairs):
        self.pairs = list(pairs)

    def items(self, multi=False):
        return list(self.pairs)


def fake_flow(
    flow_id: str,
    simulator_udid: Optional[str] = SIMULATOR_ONE,
    mode: str = "mock",
    path: str = "/home",
    status: Optional[int] = 200,
    error_message: Optional[str] = None,
    is_replay: Optional[str] = None,
    decision: Optional[Dict[str, Any]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    request_body: Optional[bytes] = None,
    response_body: Optional[bytes] = b'{"ok":true}',
):
    flow_metadata: Dict[str, Any] = {} if simulator_udid is None else {"simulator_udid": simulator_udid, "sim_mode": mode}
    if decision is not None:
        flow_metadata["sim_decision"] = decision
    flow_metadata.update(metadata or {})
    return SimpleNamespace(
        id=flow_id,
        metadata=flow_metadata,
        is_replay=is_replay,
        request=SimpleNamespace(
            method="GET",
            pretty_url=f"https://api.example.com{path}?x=1",
            pretty_host="api.example.com",
            path=f"{path}?x=1",
            timestamp_start=1700000000.5,
            headers=FakeHeaders([("Accept", "*/*"), ("Authorization", "Bearer secret")]),
            get_content=lambda strict=True: request_body,
        ),
        response=SimpleNamespace(
            status_code=status,
            headers=FakeHeaders([("Content-Type", "application/json")]),
            get_content=lambda strict=True: response_body,
            timestamp_end=1700000000.75,
        )
        if status is not None
        else None,
        error=SimpleNamespace(msg=error_message, timestamp=1700000000.9) if error_message is not None else None,
    )
