"""Which simulator a client connection belongs to.

client source port -> owning PID (lsof) -> walk up the process tree to the simulator's launchd_sim -> its UDID
"""

import re
import subprocess
from typing import List, Optional

SIMULATOR_UDID_PATTERN = re.compile(r"\bSIMULATOR_UDID=([0-9A-Fa-f-]{36})")
SIMULATOR_PATH_PATTERN = re.compile(r"CoreSimulator/Devices/([0-9A-Fa-f-]{36})/")
SIMULATOR_SERVICE_PATTERN = re.compile(r"SimDevice\.([0-9A-Fa-f-]{36})")
SUBPROCESS_TIMEOUT_SECONDS = 3
MAXIMUM_ANCESTOR_HOPS = 12


def run_command(arguments: List[str]) -> str:
    try:
        completed = subprocess.run(
            arguments, capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT_SECONDS, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return completed.stdout


def find_client_process_id(client_port: int, proxy_port: int) -> Optional[int]:
    """The PID that owns the CLIENT end of a connection to the proxy (local port == the client's source port)."""
    output = run_command(["lsof", "-nP", "-Fpn", f"-iTCP:{client_port}"])
    current_process_id: Optional[int] = None
    for line in output.splitlines():
        if line.startswith("p"):
            current_process_id = int(line[1:])
        elif line.startswith("n") and current_process_id is not None:
            # "n127.0.0.1:54321->127.0.0.1:8989": the client side is the one whose local port is the source port.
            local_endpoint, _, remote_endpoint = line[1:].partition("->")
            if local_endpoint.endswith(f":{client_port}") and remote_endpoint.endswith(f":{proxy_port}"):
                return current_process_id
    return None


def udid_in_text(text: str) -> Optional[str]:
    for pattern in (SIMULATOR_UDID_PATTERN, SIMULATOR_PATH_PATTERN, SIMULATOR_SERVICE_PATTERN):
        match = pattern.search(text)
        if match:
            return match.group(1).upper()
    return None


def find_simulator_udid(process_id: int) -> Optional[str]:
    """Which simulator a process belongs to, or None when it isn't a simulator process.

    Apps started with `simctl launch` carry SIMULATOR_UDID, but processes started otherwise (and many system daemons)
    don't. Every simulator process descends from that simulator's `launchd_sim`, whose command line contains
    `.../CoreSimulator/Devices/<udid>/...` and whose environment has XPC_SERVICE_NAME=...SimDevice.<udid>, so the
    process tree is walked upwards until one of those shows up.
    """
    current_process_id = process_id
    for _ in range(MAXIMUM_ANCESTOR_HOPS):
        # `ps eww` appends the environment to the command line.
        output = run_command(["ps", "eww", "-o", "command=", "-p", str(current_process_id)])
        simulator_udid = udid_in_text(output)
        if simulator_udid:
            return simulator_udid
        parent_output = run_command(["ps", "-o", "ppid=", "-p", str(current_process_id)]).strip()
        if not parent_output.isdigit() or int(parent_output) <= 1:
            return None
        current_process_id = int(parent_output)
    return None
