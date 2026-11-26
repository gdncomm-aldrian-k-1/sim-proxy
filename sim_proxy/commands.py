"""The `sim.*` commands: the sim mock's engine and library exposed to mitmproxy's command registry.

They appear in `GET /commands` and are called with `POST /commands/<name>` (mitmweb) or from the mitmproxy console. Rules that come from
mitmproxy's command system (verified on 12.3.1):
  * names use only letters and dots (the REST route is `[a-z.]+`);
  * every parameter is a `str`, and an omitted optional argument is passed as `""`;
  * every return is a `str`: `json.dumps(...)` of an object or list;
  * a failure raises `CommandError`, which mitmweb answers as `{"error": "<text>"}` (HTTP 200 either way).
Commands run synchronously on the proxy's event loop, in the same thread as the hooks, so none of them locks, sleeps, waits or touches the
network: small file reads, atomic writes and in-memory lookups only. Waiting for a run is polling `sim.run.status`.

The class is thin: it parses arguments, calls the engine, the library, the run tracker and the session store, and serializes the result.
"""

import json
import re
from contextlib import contextmanager
from dataclasses import replace
from typing import Any, Dict, Iterator, List, Optional

try:
    from mitmproxy import command
    from mitmproxy.exceptions import CommandError
except ImportError:  # pragma: no cover - the unit tests run without mitmproxy: a stand-in with the same names
    class CommandError(Exception):  # type: ignore[no-redef]
        pass

    class command:  # type: ignore[no-redef]  # noqa: N801
        @staticmethod
        def command(name: str):
            return lambda function: function

from .errors import ConfigurationError
from .library import MODES, manifest_to_json, validate_udid
from .recording import summarize_exchange

DEFAULT_TRAFFIC_LIMIT = 50
MAXIMUM_TRAFFIC_LIMIT = 500


@contextmanager
def command_errors() -> Iterator[None]:
    """Whatever a command body rejects (a bad argument, a failed validation, an unreadable file) becomes a CommandError with its text."""
    try:
        yield
    except CommandError:
        raise
    except ConfigurationError as error:
        raise CommandError(str(error)) from error
    except OSError as error:
        raise CommandError(f"file system error: {error}") from error


def parse_json_argument(text: str, label: str) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError) as error:
        raise CommandError(f"{label} is not valid JSON: {error}") from error


def parse_integer_argument(text: str, label: str, default: int, minimum: int, maximum: Optional[int] = None) -> int:
    if text.strip() == "":
        return default
    try:
        value = int(text.strip())
    except ValueError as error:
        raise CommandError(f"{label} must be an integer, got {text!r}") from error
    if value < minimum or (maximum is not None and value > maximum):
        bounds = f"at least {minimum}" if maximum is None else f"from {minimum} to {maximum}"
        raise CommandError(f"{label} must be {bounds}, got {value}")
    return value


class SimCommands:
    def __init__(self, state: Any) -> None:
        self.state = state  # needs engine(), session_store(), run_tracker() (SimProxyState)

    # ---- simulators -----------------------------------------------------------------------------------------------------

    def _known_udids(self) -> List[str]:
        udid_root = self.state.engine().library.data_root / "udid"
        udids = set(self.state.session_store().known_udids())
        if udid_root.is_dir():
            for manifest_path in udid_root.glob("*/manifest.json"):
                try:
                    udids.add(validate_udid(manifest_path.parent.name))
                except ConfigurationError:
                    continue  # not a simulator directory
        return sorted(udids)

    def _simulator_status(self, simulator_udid: str) -> Dict[str, Any]:
        arming = self.state.engine().arming_for(simulator_udid)
        return {
            "udid": simulator_udid,
            "mode": arming.manifest.mode,
            "generation": arming.manifest.generation,
            "loadedGeneration": arming.generation,
            "scripts": [active.definition.name for active in arming.scripts],
            "rules": [active.rule.name for active in arming.rules],
            "ruleStates": [{"reference": active.reference, "name": active.rule.name, "enabled": active.enabled} for active in arming.rules],
            "errors": [{"reference": reference, "message": message} for reference, message in arming.errors],
            "runs": [run_state.to_json() for run_state in self.state.run_tracker().states_for(simulator_udid)],
        }

    @command.command("sim.status")
    def status(self, udid: str) -> str:
        with command_errors():
            udids = [validate_udid(udid)] if udid else self._known_udids()
            return json.dumps(
                {"simulators": [self._simulator_status(simulator_udid) for simulator_udid in udids], "global": self.state.engine().global_report()}
            )

    @command.command("sim.simulators")
    def simulators(self) -> str:
        with command_errors():
            return json.dumps([{"udid": simulator_udid, "mode": self.state.engine().mode_for(simulator_udid)} for simulator_udid in self._known_udids()])

    # ---- rules and scripts ----------------------------------------------------------------------------------------------

    def _list(self, kind: str) -> str:
        with command_errors():
            return json.dumps(self.state.engine().library.list_references(kind))

    def _read(self, kind: str, reference: str) -> str:
        with command_errors():
            return json.dumps(self.state.engine().library.read_reference(kind, reference))

    def _write(self, kind: str, reference: str, json_text: str) -> str:
        raw = parse_json_argument(json_text, "json")
        with command_errors():
            self.state.engine().library.write_reference(kind, reference, raw)
            return json.dumps({"written": reference})

    def _delete(self, kind: str, reference: str) -> str:
        with command_errors():
            self.state.engine().library.delete_reference(kind, reference)
            return json.dumps({"deleted": reference})

    @command.command("sim.rule.list")
    def rule_list(self) -> str:
        return self._list("rules")

    @command.command("sim.rule.read")
    def rule_read(self, reference: str) -> str:
        return self._read("rules", reference)

    @command.command("sim.rule.write")
    def rule_write(self, reference: str, json_text: str) -> str:
        return self._write("rules", reference, json_text)

    @command.command("sim.rule.delete")
    def rule_delete(self, reference: str) -> str:
        return self._delete("rules", reference)

    @command.command("sim.script.list")
    def script_list(self) -> str:
        return self._list("scripts")

    @command.command("sim.script.read")
    def script_read(self, reference: str) -> str:
        return self._read("scripts", reference)

    @command.command("sim.script.write")
    def script_write(self, reference: str, json_text: str) -> str:
        return self._write("scripts", reference, json_text)

    @command.command("sim.script.delete")
    def script_delete(self, reference: str) -> str:
        return self._delete("scripts", reference)

    # ---- arming and mode ------------------------------------------------------------------------------------------------

    @command.command("sim.arm")
    def arm(self, udid: str, manifest_json: str) -> str:
        raw = parse_json_argument(manifest_json, "manifest_json")
        with command_errors():
            simulator_udid = validate_udid(udid)
            engine = self.state.engine()
            manifest, errors = engine.library.check_manifest(raw)
            if errors:
                raise CommandError("; ".join(f"{reference}: {message}" for reference, message in errors) + " (nothing was written)")
            previous_arming = engine.arming_for(simulator_udid)
            new_generation = previous_arming.manifest.generation + 1  # a `generation` in the input is ignored
            written_manifest = replace(manifest, generation=new_generation)
            engine.library.write_manifest(simulator_udid, written_manifest)
            abandoned = self.state.run_tracker().abandon_open_runs(simulator_udid, previous_arming)
            loaded_arming = engine.arming_for(simulator_udid)
            return json.dumps(
                {
                    "generation": new_generation,
                    "manifest": manifest_to_json(written_manifest),
                    "loadedGeneration": loaded_arming.generation,
                    "errors": [{"reference": reference, "message": message} for reference, message in loaded_arming.errors],
                    "abandoned": [line["name"] for line in abandoned],
                }
            )

    @command.command("sim.mode")
    def mode(self, udid: str, mode: str) -> str:
        with command_errors():
            simulator_udid = validate_udid(udid)
            if mode not in MODES:
                raise CommandError(f"mode must be one of {', '.join(MODES)}, got {mode!r}")
            engine = self.state.engine()
            manifest_path = engine.library.manifest_path(simulator_udid)
            arming = engine.arming_for(simulator_udid)
            if manifest_path.exists() and any(reference == "manifest.json" for reference, _ in arming.errors):
                raise CommandError(f"the manifest of {simulator_udid} is unreadable: fix it with sim.arm first")
            current = arming.manifest
            engine.library.write_manifest(simulator_udid, replace(current, mode=mode))
            return json.dumps({"udid": simulator_udid, "mode": mode, "generation": current.generation})

    # ---- the global tier ------------------------------------------------------------------------------------------------

    @command.command("sim.global.read")
    def global_read(self) -> str:
        with command_errors():
            return json.dumps(self.state.engine().read_global())

    @command.command("sim.global.write")
    def global_write(self, json_text: str) -> str:
        raw = parse_json_argument(json_text, "json")
        with command_errors():
            engine = self.state.engine()
            errors = engine.write_global(raw)
            if errors:
                raise CommandError("; ".join(f"{reference}: {message}" for reference, message in errors) + " (nothing was written)")
            return json.dumps({"written": "global.json", "rules": engine.global_report()["rules"]})

    # ---- traffic, reports and runs --------------------------------------------------------------------------------------

    @command.command("sim.traffic")
    def traffic(self, udid: str, since_seq: str, limit: str) -> str:
        with command_errors():
            simulator_udid = validate_udid(udid)
            since_sequence = parse_integer_argument(since_seq, "since_seq", 0, 0)
            line_limit = parse_integer_argument(limit, "limit", DEFAULT_TRAFFIC_LIMIT, 1, MAXIMUM_TRAFFIC_LIMIT)
            exchanges, last_sequence = self.state.session_store().read_exchanges(simulator_udid, since_sequence, line_limit)
            # the LLM gets the lean form (no headers, no bodies): `proxy_flow_body(flowId)` has the bodies; the tester reads the full file
            return json.dumps({"lines": [summarize_exchange(exchange) for exchange in exchanges], "lastSeq": last_sequence})

    @command.command("sim.report.list")
    def report_list(self, udid: str, script: str) -> str:
        with command_errors():
            simulator_udid = validate_udid(udid)
            script_name = script
            if script:
                active_script = self.state.run_tracker().find_script(self.state.engine().arming_for(simulator_udid), script)
                script_name = active_script.definition.name if active_script is not None else script
            summaries = [
                {key: line[key] for key in ("name", "script", "generation", "status", "passed", "endedAt")}
                for line in self.state.session_store().report_lines(simulator_udid)
                if not script or line["script"] == script_name
            ]
            return json.dumps(summaries)

    @command.command("sim.report.read")
    def report_read(self, udid: str, name: str) -> str:
        with command_errors():
            simulator_udid = validate_udid(udid)
            line = self.state.session_store().report_line(simulator_udid, name)
            if line is None:
                raise CommandError(f"no report named {name!r} for {simulator_udid} in the simulator log")
            return json.dumps(line)

    @command.command("sim.run.status")
    def run_status(self, udid: str, script: str) -> str:
        with command_errors():
            simulator_udid = validate_udid(udid)
            return json.dumps(self.state.run_tracker().state_of(simulator_udid, script).to_json())

    @command.command("sim.run.abandon")
    def run_abandon(self, udid: str, script: str) -> str:
        with command_errors():
            simulator_udid = validate_udid(udid)
            return json.dumps(self.state.run_tracker().abandon(simulator_udid, script))

    @command.command("sim.session.clear")
    def session_clear(self) -> str:
        with command_errors():
            return json.dumps({"cleared": self.state.session_store().remove_all()})
