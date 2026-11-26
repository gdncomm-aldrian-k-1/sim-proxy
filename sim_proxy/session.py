"""The simulator log: ONE transient ndjson file per simulator (DESIGN.md section 6b).

    <SIM_LOG_PARENT_DIR>/<UDID>/<SIM_LOG_FILENAME>.ndjson        (defaults: <data root>/session/<UDID>/session.ndjson; `log_location.py`)

One JSON object per line, newline-terminated, append-only; every line has a `kind`, a `schemaVersion` and a `seq`
(`schemaVersion` is the version of the LINE FORMAT, SESSION_LOG_SCHEMA_VERSION):

    {"kind": "exchange", "schemaVersion", "seq", "flowId", "id", "endpointKey", "startedAt", "endedAt"?, "durationMs"?, "request", "response"? | "failure"?,
                         "isMockServed", "isReplay", "sim": {mode, generation?, rule?, script?, step?, iteration?, inner?, violation?, watched?}}
    {"kind": "report",   "schemaVersion", "seq", "name", "script", "udid", "generation", "status", "passed", "startedAt", "endedAt", "finishedAt",
                         "answeredCalls": [{seq, flowId, step, rule}], "violationCounts", "violations", "position"?, "expectedNext"?}

An exchange line is the flat record of one completed flow, headers redacted and bodies included (`recording.py`); a report
line is a finished or abandoned script report. `seq` is one counter per UDID per process, starting at 1, shared by both kinds and assigned
when the line is WRITTEN, so a file is always in ascending seq order. Each line is one `write` of the complete line plus newline, so a
reader that tails the file may meet a trailing partial line only while a write is in progress: it ignores everything after the last
newline. The file lives until the proxy restarts, the flow store is cleared or `sim.session.clear` runs; it is never rotated.

`SessionStore` is pure Python (no mitmproxy); `SessionLog` is the addon that feeds it.
"""

import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

# The version of the simulator log line format. Bump it only for a change an old reader would misread (a field removed or re-typed, a new
# meaning); new optional fields do not need a bump. A reader should fail with a clear message for a version it does not know.
SESSION_LOG_SCHEMA_VERSION = 1

try:
    from mitmproxy import ctx
except ImportError:  # pragma: no cover - unit tests patch `ctx`; a real run always has mitmproxy
    ctx = None  # type: ignore[assignment]

from .errors import ConfigurationError
from .library import UDID_PATTERN
from .log_location import describe_log_location, log_filename, log_parent_directory, simulator_log_path
from .recording import build_exchange
from .reports import ScriptReport

logger = logging.getLogger(__name__)

SESSION_LOGGED_KEY = "sim_session_logged"  # flow.metadata flag: this flow's exchange line is written (reset when the flow is replayed)


@dataclass
class _SimulatorSession:
    last_sequence: int = 0
    line_offsets: List[int] = field(default_factory=list)  # line_offsets[seq - 1] = byte offset of that line in the file
    size: int = 0
    flow_sequences: Dict[str, int] = field(default_factory=dict)  # flow id -> seq of its latest exchange line
    report_lines: List[Dict[str, Any]] = field(default_factory=list)  # the report lines, oldest first


class SessionStore:
    def __init__(self, data_root: Path, environment: Optional[Mapping[str, str]] = None) -> None:
        """`environment` is the mapping the log location is resolved from (default: the process environment, read at every call)."""
        self.data_root = Path(data_root)
        self.environment = environment
        self._simulators: Dict[str, _SimulatorSession] = {}
        self._pending_reports: Dict[str, List[ScriptReport]] = {}  # finishing flow id -> reports to write after that flow's exchange line

    @property
    def log_parent(self) -> Path:
        return log_parent_directory(self.data_root, self.environment)

    def log_path(self, simulator_udid: str) -> Path:
        return simulator_log_path(self.data_root, simulator_udid, self.environment)

    def describe_location(self) -> str:
        return describe_log_location(self.data_root, self.environment)

    def known_udids(self) -> List[str]:
        return sorted(self._simulators)

    # ---- writing --------------------------------------------------------------------------------------------------------

    def _append_line(self, simulator_udid: str, line: Dict[str, Any]) -> None:
        """Append one line (one `write` of the whole line, nothing buffered) and only then commit the counters and the offset index."""
        session = self._simulators.setdefault(simulator_udid, _SimulatorSession())
        encoded = (json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        path = self.log_path(simulator_udid)
        path.parent.mkdir(parents=True, exist_ok=True)
        file_descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)  # bodies are in it: owner only
        try:
            pending = memoryview(encoded)
            while pending:  # a regular file takes the whole line in one write; the loop only covers a short write after a signal
                pending = pending[os.write(file_descriptor, pending):]
        finally:
            os.close(file_descriptor)
        session.line_offsets.append(session.size)
        session.size += len(encoded)
        session.last_sequence = line["seq"]

    def append_exchange(self, simulator_udid: str, fields: Dict[str, Any]) -> Dict[str, Any]:
        """Write the exchange line built by `recording.build_exchange` (its `kind` stays first, then `seq`)."""
        session = self._simulators.setdefault(simulator_udid, _SimulatorSession())
        line = {"kind": "exchange", "schemaVersion": SESSION_LOG_SCHEMA_VERSION, "seq": session.last_sequence + 1, **{key: value for key, value in fields.items() if key != "kind"}}
        self._append_line(simulator_udid, line)
        session.flow_sequences[line["flowId"]] = line["seq"]
        return line

    def append_report(self, report: ScriptReport) -> Dict[str, Any]:
        """Write a report line now (an abandon); the finishing exchange of a finished script goes through `queue_report`."""
        session = self._simulators.setdefault(report.simulator_udid, _SimulatorSession())
        report_line = report.to_session_line(session.last_sequence + 1, session.flow_sequences.get)
        line = {"kind": report_line["kind"], "schemaVersion": SESSION_LOG_SCHEMA_VERSION, **{key: value for key, value in report_line.items() if key != "kind"}}
        self._append_line(report.simulator_udid, line)
        session.report_lines.append(line)
        return line

    def queue_report(self, report: ScriptReport, finishing_flow_id: Optional[str]) -> None:
        """A script finished while its last call was being decided: that call's exchange line does not exist yet, so the report waits for it
        (`flush_reports`). Without a flow id there is nothing to wait for."""
        if finishing_flow_id is None:
            self.append_report(report)
            return
        self._pending_reports.setdefault(finishing_flow_id, []).append(report)

    def flush_reports(self, flow_id: str) -> List[Dict[str, Any]]:
        """Write the reports that waited for this flow's exchange line (call it right after writing that line, or after the flow errored)."""
        return [self.append_report(report) for report in self._pending_reports.pop(flow_id, [])]

    # ---- reading --------------------------------------------------------------------------------------------------------

    def read_exchanges(self, simulator_udid: str, since_sequence: int, limit: int) -> Tuple[List[Dict[str, Any]], int]:
        """The exchange lines (full, with bodies) with seq greater than `since_sequence`, ascending, at most `limit`, and the seq to
        continue from. Seeks to the first wanted line through the offset index and reads only from there. A file that was removed or
        shortened behind the proxy's back reads as empty."""
        session = self._simulators.get(simulator_udid)
        if session is None or since_sequence >= session.last_sequence:
            return [], (session.last_sequence if session is not None else 0)
        exchanges: List[Dict[str, Any]] = []
        last_scanned = since_sequence
        try:
            path = self.log_path(simulator_udid)
            if path.stat().st_size < session.size:
                return [], session.last_sequence
            with open(path, "rb") as file_handle:
                file_handle.seek(session.line_offsets[since_sequence])
                for raw_line in file_handle:
                    if not raw_line.endswith(b"\n"):
                        break  # a write in progress
                    line = json.loads(raw_line)
                    last_scanned = line["seq"]
                    if line["kind"] == "exchange":
                        exchanges.append(line)
                        if len(exchanges) >= limit:
                            break
        except FileNotFoundError:
            return [], session.last_sequence
        return exchanges, last_scanned

    def report_lines(self, simulator_udid: str) -> List[Dict[str, Any]]:
        """The report lines of one simulator, newest first."""
        session = self._simulators.get(simulator_udid)
        return list(reversed(session.report_lines)) if session is not None else []

    def report_line(self, simulator_udid: str, name: str) -> Optional[Dict[str, Any]]:
        for line in self.report_lines(simulator_udid):
            if line["name"] == name:
                return line
        return None

    def report_name_for(
        self, simulator_udid: str, script_name: str, generation: int, status: str, started_at: Optional[float]
    ) -> Optional[str]:
        """The newest report of this run: same script, generation and status, and not older than the run's first call."""
        for line in self.report_lines(simulator_udid):
            if line["script"] != script_name or line["generation"] != generation or line["status"] != status:
                continue
            if started_at is not None and line["endedAt"] < started_at:
                continue
            return line["name"]
        return None

    # ---- lifetime -------------------------------------------------------------------------------------------------------

    def remove_all(self) -> List[str]:
        """Delete every simulator log file (also one left by an earlier process) and reset the counters, the index and the pending
        reports. Only `<parent>/<UDID>/<filename>.ndjson` is touched (a directory whose name is not a UDID is left alone, and a UDID
        directory is removed only when it is empty afterwards). Returns the UDIDs that had log state."""
        cleared = set(self._simulators)
        try:
            parent = self.log_parent
            file_name = log_filename(self.environment)
        except ConfigurationError:
            logger.exception("the log location is misconfigured: nothing was removed from disk")
            parent = None
        if parent is not None and parent.is_dir():
            for simulator_directory in parent.iterdir():
                log_file = simulator_directory / file_name
                if UDID_PATTERN.fullmatch(simulator_directory.name) and simulator_directory.is_dir() and log_file.is_file():
                    try:
                        log_file.unlink()
                    except OSError:
                        logger.warning("could not remove %s", log_file)
                        continue
                    cleared.add(simulator_directory.name)
                    try:
                        simulator_directory.rmdir()
                    except OSError:
                        pass  # something else lives in it: not ours to remove
        self._simulators.clear()
        self._pending_reports.clear()
        return sorted(cleared)


class SessionLog:
    """Writes one exchange line per completed flow of a simulator that is not `off` (response or error), then the report lines that
    waited for that flow. Load it LAST, so it sees the response as the other addons left it."""

    def __init__(self, state: Any) -> None:
        self.state = state  # needs `session_store()` (SimProxyState)

    def running(self) -> None:
        store = self.state.session_store()
        try:
            logger.info("simulator log: %s", store.describe_location())
        except ConfigurationError as error:
            logger.error("simulator log not usable, nothing will be logged: %s", error)
        store.remove_all()  # a file left by an earlier process or a crash is not ours
        view = ctx.master.addons.get("view")
        if view is not None:  # under mitmdump there is no view: `sim.session.clear` is the fallback
            view.sig_store_refresh.connect(self._on_store_refresh)

    def _on_store_refresh(self, *_ignored: Any) -> None:
        view = ctx.master.addons.get("view")
        if view is not None and view.store_count() == 0:  # store_count, not len(view): the view is filtered
            self.state.session_store().remove_all()

    def requestheaders(self, flow: Any) -> None:
        """A replay re-sends the SAME flow object: forget what the first run of it decided, so it is decided and logged as a new call."""
        if flow.is_replay == "request":
            for key in (SESSION_LOGGED_KEY, "sim_decision", "sim_watched", "sim_mock_served"):
                flow.metadata.pop(key, None)

    def response(self, flow: Any) -> None:
        self._log(flow)

    def error(self, flow: Any) -> None:
        self._log(flow)

    def _log(self, flow: Any) -> None:
        try:
            store = self.state.session_store()
            simulator_udid = flow.metadata.get("simulator_udid")
            if simulator_udid and flow.metadata.get("sim_mode") != "off" and not flow.metadata.get(SESSION_LOGGED_KEY):
                flow.metadata[SESSION_LOGGED_KEY] = True
                store.append_exchange(simulator_udid, self._exchange_of(flow))
            store.flush_reports(flow.id)
        except Exception:  # noqa: BLE001 - logging must never break the proxy
            logger.exception("writing the simulator log line failed")

    @staticmethod
    def _exchange_of(flow: Any) -> Dict[str, Any]:
        response = flow.response
        error = flow.error
        decision = flow.metadata.get("sim_decision") or {}
        annotation: Dict[str, Any] = {"mode": flow.metadata.get("sim_mode")}
        if flow.metadata.get("sim_generation") is not None:
            annotation["generation"] = flow.metadata["sim_generation"]
        annotation.update({key: value for key, value in decision.items() if value is not None})
        if flow.metadata.get("sim_watched"):
            annotation["watched"] = list(flow.metadata["sim_watched"])
        ended_at = response.timestamp_end if response is not None else None
        if ended_at is None and error is not None:
            ended_at = error.timestamp
        return build_exchange(
            flow_id=flow.id,
            method=flow.request.method,
            url=flow.request.pretty_url,
            path=flow.request.path.partition("?")[0],
            started_at=flow.request.timestamp_start,
            ended_at=ended_at,
            request_header_pairs=flow.request.headers.items(multi=True),
            request_content=flow.request.get_content(strict=False),
            response_status=response.status_code if response is not None else None,
            response_header_pairs=response.headers.items(multi=True) if response is not None else (),
            response_content=response.get_content(strict=False) if response is not None else None,
            failure_message=error.msg if error is not None else None,
            is_mock_served=bool(flow.metadata.get("sim_mock_served")),
            is_replay=flow.is_replay == "request",
            simulator=annotation,
        )
