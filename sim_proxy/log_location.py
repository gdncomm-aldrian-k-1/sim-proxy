"""Where the per-simulator log file lives: the ONE place that resolves it (writers, readers, `sim.*` commands, tests).

    <SIM_LOG_PARENT_DIR>/<UDID>/<SIM_LOG_FILENAME>.ndjson

    SIM_LOG_PARENT_DIR   absolute directory; default `<data root>/session`
    SIM_LOG_FILENAME     base name without extension, [A-Za-z0-9._-]+; default `session`  (the extension is always `.ndjson`)

An unset variable and an empty one mean the same: the default. The variables are read from the process environment at every call.
The module has no mitmproxy import and no sibling imports besides the error type.
"""

import os
import re
from pathlib import Path
from typing import Mapping, Optional

from .errors import ConfigurationError

LOG_PARENT_DIRECTORY_VARIABLE = "SIM_LOG_PARENT_DIR"
LOG_FILENAME_VARIABLE = "SIM_LOG_FILENAME"
DEFAULT_LOG_PARENT_DIRECTORY_NAME = "session"  # under the data root
DEFAULT_LOG_FILENAME = "session"
LOG_EXTENSION = ".ndjson"
_SAFE_FILENAME = re.compile(r"[A-Za-z0-9._-]+")


def _setting(variable: str, environment: Optional[Mapping[str, str]]) -> Optional[str]:
    value = (os.environ if environment is None else environment).get(variable)
    return value if value else None


def log_parent_directory(data_root: Path, environment: Optional[Mapping[str, str]] = None) -> Path:
    configured = _setting(LOG_PARENT_DIRECTORY_VARIABLE, environment)
    if configured is None:
        return Path(data_root) / DEFAULT_LOG_PARENT_DIRECTORY_NAME
    parent = Path(configured)
    if not parent.is_absolute():
        raise ConfigurationError(
            LOG_PARENT_DIRECTORY_VARIABLE,
            f"must be an absolute path (the proxy and the tester run from different directories), got {configured!r}",
        )
    return parent


def log_filename(environment: Optional[Mapping[str, str]] = None) -> str:
    """The file name with its `.ndjson` extension."""
    configured = _setting(LOG_FILENAME_VARIABLE, environment)
    if configured is None:
        return DEFAULT_LOG_FILENAME + LOG_EXTENSION
    if _SAFE_FILENAME.fullmatch(configured) is None or set(configured) == {"."}:
        raise ConfigurationError(
            LOG_FILENAME_VARIABLE, f"must match [A-Za-z0-9._-]+ and not be only dots (no slash, no extension added by you), got {configured!r}"
        )
    return configured + LOG_EXTENSION


def simulator_log_path(data_root: Path, simulator_udid: str, environment: Optional[Mapping[str, str]] = None) -> Path:
    """`<parent>/<UDID>/<filename>.ndjson`. The caller has validated the UDID (`library.validate_udid`)."""
    return log_parent_directory(data_root, environment) / simulator_udid / log_filename(environment)


def describe_log_location(data_root: Path, environment: Optional[Mapping[str, str]] = None) -> str:
    """The pattern for messages, `/the/parent/<UDID>/<filename>.ndjson`."""
    return str(log_parent_directory(data_root, environment) / "<UDID>" / log_filename(environment))
