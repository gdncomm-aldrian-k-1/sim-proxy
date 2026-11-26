"""The configuration log: what the proxy armed and what went wrong while arming it (stdlib only, safe on the addon path).

    <data root>/logs/<UDID>/log.ndjson   per simulator
    <data root>/logs/proxy.ndjson        proxy-global events (global.json problems, for example)

Every line is one JSON object (fields below). The file is created on first write (directories included) with
mode 0600 and is appended to atomically per line. This is NOT the traffic log (SIM_LOG_PARENT_DIR/<UDID>/<SIM_LOG_FILENAME>.ndjson): it holds
no exchanges and no reports.

Writing never raises into the caller: a failure is reported to the module logger instead, so a read-only data root cannot break the proxy.
"""

import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, List, Mapping, Optional

logger = logging.getLogger("sim_proxy.config_log")

CONFIG_LOG_DIRECTORY_NAME = "logs"
CONFIG_LOG_FILENAME = "log.ndjson"
PROXY_CONFIG_LOG_FILENAME = "proxy.ndjson"
_CONFIG_LOG_FILE_MODE = 0o600
_UDID_PATTERN = re.compile(r"[0-9A-Fa-f-]{36}")

EVENT_MANIFEST_LOADED = "manifest-loaded"
EVENT_MANIFEST_INVALID = "manifest-invalid"
EVENT_RULE_LOAD_FAILED = "rule-load-failed"
EVENT_SCRIPT_LOAD_FAILED = "script-load-failed"
EVENT_SCRIPT_LOCK_CREATED = "script-lock-created"
EVENT_SCRIPT_LOCK_CLEARED = "script-lock-cleared"
EVENT_SCRIPT_LOCK_TIMEOUT = "script-lock-timeout"
EVENT_GLOBAL_LOAD_FAILED = "global-load-failed"

LEVELS = ("info", "warning", "error")


def config_log_path(data_root: Path, simulator_udid: Optional[str] = None) -> Path:
    """The configuration log file of one simulator, or the proxy-global one when `simulator_udid` is None."""
    logs_root = Path(data_root) / CONFIG_LOG_DIRECTORY_NAME
    if simulator_udid is None:
        return logs_root / PROXY_CONFIG_LOG_FILENAME
    if _UDID_PATTERN.fullmatch(simulator_udid) is None:
        raise ValueError(f"not a simulator UDID: {simulator_udid!r}")
    return logs_root / simulator_udid / CONFIG_LOG_FILENAME


def utc_timestamp(epoch_seconds: Optional[float] = None) -> str:
    """ISO 8601 in UTC with a trailing Z, millisecond precision."""
    moment = datetime.now(timezone.utc) if epoch_seconds is None else datetime.fromtimestamp(epoch_seconds, timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def config_log_line(
    event: str,
    *,
    level: str = "info",
    simulator_udid: Optional[str] = None,
    reference: Optional[str] = None,
    message: Optional[str] = None,
    generation: Optional[int] = None,
    errors: Optional[Iterable[Mapping[str, Any]]] = None,
    when: Optional[float] = None,
) -> dict:
    """The JSON object of one configuration log line; optional fields are omitted when they are None."""
    line: dict = {"time": utc_timestamp(when), "level": level, "event": event}
    if simulator_udid is not None:
        line["udid"] = simulator_udid
    if reference is not None:
        line["reference"] = reference
    if message is not None:
        line["message"] = message
    if generation is not None:
        line["generation"] = generation
    if errors is not None:
        line["errors"] = [{"reference": error["reference"], "message": error["message"]} for error in errors]
    return line


def append_config_line(data_root: Path, line: Mapping[str, Any], simulator_udid: Optional[str] = None) -> Optional[Path]:
    """Append one already-built line to the configuration log and return its path, or None when the write failed (never raises)."""
    try:
        path = config_log_path(data_root, simulator_udid)
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, _CONFIG_LOG_FILE_MODE)
        with os.fdopen(descriptor, "a", encoding="utf-8") as log_file:
            os.fchmod(log_file.fileno(), _CONFIG_LOG_FILE_MODE)
            log_file.write(json.dumps(dict(line), ensure_ascii=False) + "\n")
        return path
    except Exception:  # noqa: BLE001 - configuration logging must never break the proxy or the CLI
        logger.exception("writing the configuration log for %s failed", simulator_udid or "proxy")
        return None


def write_config_line(
    data_root: Path,
    event: str,
    *,
    level: str = "info",
    simulator_udid: Optional[str] = None,
    reference: Optional[str] = None,
    message: Optional[str] = None,
    generation: Optional[int] = None,
    errors: Optional[Iterable[Mapping[str, Any]]] = None,
    when: Optional[float] = None,
) -> Optional[Path]:
    """Build and append one line; returns the log path or None when it could not be written (never raises)."""
    line = config_log_line(
        event,
        level=level,
        simulator_udid=simulator_udid,
        reference=reference,
        message=message,
        generation=generation,
        errors=errors,
        when=when,
    )
    return append_config_line(data_root, line, simulator_udid)


def read_config_lines(path: Path) -> List[dict]:
    """Every line of a configuration log, parsed (a test and diagnostic helper; unreadable files give an empty list)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return []
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def script_run_timestamp() -> float:
    """The clock a script lock's startedAt uses."""
    return time.time()
