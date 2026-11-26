"""The mitmproxy side of sim_proxy: Identity, Mock, the `sim.*` commands and the SessionLog addon (DESIGN.md section 6).

Two entry scripts load them so the SessionLog (the log writer) runs LAST, after any other addon has
modified the response:

    mitmdump -s sim_proxy_front.py [-s other addons...] -s sim_proxy_recorder.py
"""

import asyncio
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from mitmproxy import connection, ctx, http, tls

from .block_list_respect import matching_block_spec
from .commands import SimCommands
from .config_log import (
    EVENT_GLOBAL_LOAD_FAILED,
    EVENT_MANIFEST_INVALID,
    EVENT_MANIFEST_LOADED,
    EVENT_RULE_LOAD_FAILED,
    EVENT_SCRIPT_LOAD_FAILED,
    write_config_line,
)
from .engine import Decision, Engine
from .errors import ConfigurationError
from .identification import find_client_process_id, find_simulator_udid
from .request_view import RequestView
from .rules import FilterTest
from .responses import materialize_response
from .runs import RunTracker
from .script_locks import ScriptLockManager
from .session import SessionLog, SessionStore

logger = logging.getLogger(__name__)

DEFAULT_DATA_ROOT = Path(__file__).resolve().parent.parent / "data"
MANIFEST_WATCH_INTERVAL_SECONDS = 0.25
SCRIPT_LOCK_INTERVAL_SECONDS = 1.0
MANIFEST_LOCATION = "manifest.json"
MOCK_HEADER = "X-Sim-Mock"


def build_filter_test(filter_expression: str) -> FilterTest:
    """The filter factory handed to the engine: mitmproxy's own filter grammar, parsed once at rule load. `flowfilter` is imported here
    (not at module level) so that the engine and its tests never need mitmproxy."""
    from mitmproxy import flowfilter

    try:
        parsed_filter = flowfilter.parse(filter_expression)
    except ValueError as error:
        raise ConfigurationError("filter", f"invalid mitmproxy filter {filter_expression!r}: {error}") from error
    if not callable(parsed_filter):
        raise ConfigurationError("filter", f"invalid mitmproxy filter {filter_expression!r}")
    return parsed_filter


class SimProxyState:
    """What the addons share: the engine, the session store and run tracker (all rebuilt together when the data root changes), the
    connection -> simulator cache, and per-client disconnect events."""

    def __init__(self) -> None:
        self._engine: Optional[Engine] = None
        self._session_store: Optional[SessionStore] = None
        self._run_tracker: Optional[RunTracker] = None
        self._script_locks: Optional[ScriptLockManager] = None
        self._engine_data_root: Optional[Path] = None
        self._simulator_by_connection: Dict[str, Optional[str]] = {}
        self._disconnect_events: Dict[str, asyncio.Event] = {}

    @staticmethod
    def data_root() -> Path:
        return Path(ctx.options.sim_proxy_data_root)

    def _services(self) -> None:
        data_root = self.data_root()
        if self._engine is None or self._engine_data_root != data_root:
            self._session_store = SessionStore(data_root)
            # a finished script's report waits in the store for its finishing call's line (SessionLog writes it right after)
            self._engine = Engine(data_root, build_filter_test, report_sink=self._session_store.queue_report)
            self._run_tracker = RunTracker(self._engine, self._session_store)
            self._script_locks = ScriptLockManager(self._engine, self._session_store, data_root)
            self._engine_data_root = data_root

    def engine(self) -> Engine:
        self._services()
        return self._engine  # type: ignore[return-value]

    def session_store(self) -> SessionStore:
        self._services()
        return self._session_store  # type: ignore[return-value]

    def run_tracker(self) -> RunTracker:
        self._services()
        return self._run_tracker  # type: ignore[return-value]

    def locks(self) -> ScriptLockManager:
        self._services()
        return self._script_locks  # type: ignore[return-value]

    async def simulator_for(self, client: connection.Client) -> Optional[str]:
        if client.id in self._simulator_by_connection:
            return self._simulator_by_connection[client.id]
        peername = client.peername
        proxy_port = client.sockname[1] if client.sockname else None
        simulator_udid: Optional[str] = None
        if peername and proxy_port:
            process_id = await asyncio.to_thread(find_client_process_id, peername[1], proxy_port)
            if process_id is not None:
                simulator_udid = await asyncio.to_thread(find_simulator_udid, process_id)
                logger.info("client port %s -> pid %s -> simulator %s", peername[1], process_id, simulator_udid)
        self._simulator_by_connection[client.id] = simulator_udid
        return simulator_udid

    def disconnect_event(self, client_id: str) -> asyncio.Event:
        return self._disconnect_events.setdefault(client_id, asyncio.Event())

    def client_gone(self, client_id: str) -> None:
        self._simulator_by_connection.pop(client_id, None)
        event = self._disconnect_events.pop(client_id, None)
        if event is not None:
            event.set()


def request_view_from_flow(flow: http.HTTPFlow) -> RequestView:
    return RequestView.build(
        method=flow.request.method,
        host=flow.request.pretty_host,
        path_and_query=flow.request.path,
        flow=flow,
        flow_id=flow.id,
    )


class Identity:
    """Tags every flow with its simulator, mode and generation; decides which TLS connections are decrypted at all; writes the
    configuration log when a loaded arming changes; enforces script execution locks; fails CONNECTs for hosts a `refuse` rule names."""

    def __init__(self, state: SimProxyState) -> None:
        self.state = state
        self._manifest_watcher: Optional["asyncio.Task[None]"] = None
        self._script_lock_task: Optional["asyncio.Task[None]"] = None

    def load(self, loader) -> None:
        try:
            sys.stdout.reconfigure(line_buffering=True)  # mitmproxy logs without flushing; keep a tail -f usable
        except (AttributeError, ValueError):
            pass
        loader.add_option("sim_proxy_data_root", str, str(DEFAULT_DATA_ROOT), "Directory with library/, udid/ and the default simulator log directory session/.")
        loader.add_option(
            "sim_proxy_unknown_policy",
            str,
            "passthrough",
            "What to do with traffic that does not come from a simulator: passthrough (raw tunnel) or block (403).",
            choices=["passthrough", "block"],
        )
        loader.add_option(
            "sim_proxy_respect_block_list",
            bool,
            True,
            "Leave a request that mitmproxy's own block_list matches to the BlockList addon instead of answering it. The list lives "
            "only in mitmproxy's block_list option (and allow_hosts/ignore_hosts act earlier still); sim_proxy keeps no host allow "
            "or block list of its own, so the proxy's configuration cannot drift.",
        )

    async def running(self) -> None:
        self._manifest_watcher = asyncio.get_running_loop().create_task(self._watch_loaded_armings())
        self._script_lock_task = asyncio.get_running_loop().create_task(self._reconcile_script_locks())

    def done(self) -> None:
        for task in (self._manifest_watcher, self._script_lock_task):
            if task is not None:
                task.cancel()

    def client_disconnected(self, client: connection.Client) -> None:
        self.state.client_gone(client.id)

    async def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Only decrypt what the proxy is asked to handle: a simulator that is not `off`. Everything else is tunnelled raw,
        so no certificate is forged for it and it can't break."""
        if ctx.options.sim_proxy_unknown_policy == "block":
            return  # decrypted on purpose, so the request hook can answer 403
        simulator_udid = await self.state.simulator_for(data.context.client)
        if simulator_udid is None or self.state.engine().mode_for(simulator_udid) == "off":
            data.ignore_connection = True

    async def http_connect(self, flow: http.HTTPFlow) -> None:
        simulator_udid = await self.state.simulator_for(flow.client_conn)
        if simulator_udid is None:
            return
        rule = self.state.engine().refusing_rule_for_host(simulator_udid, flow.request.host)
        if rule is None:
            return
        if rule.response.delay_milliseconds:
            await asyncio.sleep(rule.response.delay_milliseconds / 1000)
        logger.info("REFUSE CONNECT %s [%s] for %s", flow.request.host, rule.name, simulator_udid)
        flow.kill()

    async def requestheaders(self, flow: http.HTTPFlow) -> None:
        """Tag the flow before every `request` hook, so built-in rule options and `~meta` filters can already see the simulator."""
        await self._tag(flow)

    async def request(self, flow: http.HTTPFlow) -> None:
        if "simulator_udid" not in flow.metadata:  # fallback: `requestheaders` did not tag it (for example a flow built without it)
            await self._tag(flow)
        if "simulator_udid" not in flow.metadata:
            if ctx.options.sim_proxy_unknown_policy == "block":
                flow.response = http.Response.make(403, b"sim_proxy: not a simulator client", {})

    async def _tag(self, flow: http.HTTPFlow) -> None:
        simulator_udid = await self.state.simulator_for(flow.client_conn)
        if simulator_udid is None:
            return
        flow.metadata["simulator_udid"] = simulator_udid
        manifest = self.state.engine().arming_for(simulator_udid).manifest
        flow.metadata["sim_mode"] = manifest.mode
        flow.metadata["sim_generation"] = manifest.generation

    async def _watch_loaded_armings(self) -> None:
        """Write the configuration log whenever a simulator's loaded arming changes, and whenever the global tier's errors change."""
        data_root = self.state.data_root()
        last_seen: Dict[str, Tuple[str, int, Tuple[Tuple[str, str], ...]]] = {}
        last_global_errors: Optional[Tuple[Tuple[str, str], ...]] = None
        while True:
            try:
                udid_root = data_root / "udid"
                directory_names = sorted(path.name for path in udid_root.iterdir() if path.is_dir()) if udid_root.is_dir() else []
                for stale_name in set(last_seen) - set(directory_names):
                    del last_seen[stale_name]
                for directory_name in directory_names:
                    self._log_arming_if_changed(data_root, directory_name, last_seen)
                global_errors = self.state.engine().global_tier().errors
                if global_errors != last_global_errors:
                    last_global_errors = global_errors
                    for reference, message in global_errors:
                        write_config_line(data_root, EVENT_GLOBAL_LOAD_FAILED, level="error", reference=reference, message=message)
                        logger.warning("global load failed: %s: %s", reference, message)
            except Exception:  # noqa: BLE001 - the watcher must outlive any one bad file
                logger.exception("watching the loaded armings failed")
            await asyncio.sleep(MANIFEST_WATCH_INTERVAL_SECONDS)

    def _log_arming_if_changed(
        self, data_root: Path, simulator_udid: str, last_seen: Dict[str, Tuple[str, int, Tuple[Tuple[str, str], ...]]]
    ) -> None:
        """One simulator: when its loaded (mode, generation, errors) changed, log `manifest-loaded` plus a line per load error."""
        arming = self.state.engine().arming_for(simulator_udid)
        signature = (arming.manifest.mode, arming.manifest.generation, arming.errors)
        if last_seen.get(simulator_udid) == signature:
            return
        last_seen[simulator_udid] = signature
        load_errors = [{"reference": reference, "message": message} for reference, message in arming.errors]
        write_config_line(
            data_root,
            EVENT_MANIFEST_LOADED,
            simulator_udid=simulator_udid,
            generation=arming.manifest.generation,
            message=f"mode {arming.manifest.mode}",
            errors=load_errors,
        )
        logger.info(
            "manifest loaded %s generation=%s mode=%s errors=%d",
            simulator_udid, arming.manifest.generation, arming.manifest.mode, len(arming.errors),
        )
        for reference, message in arming.errors:
            if reference == MANIFEST_LOCATION:
                write_config_line(
                    data_root, EVENT_MANIFEST_INVALID, level="error", simulator_udid=simulator_udid, reference=reference, message=message
                )
                continue
            event = EVENT_SCRIPT_LOAD_FAILED if reference.startswith("scripts/") else EVENT_RULE_LOAD_FAILED
            write_config_line(
                data_root, event, level="error", simulator_udid=simulator_udid, reference=reference, message=message,
                generation=arming.manifest.generation,
            )

    async def _reconcile_script_locks(self) -> None:
        """About once a second: create the locks of running scripts, clear the finished ones, time out the stale ones."""
        while True:
            try:
                self.state.locks().reconcile_all()
            except Exception:  # noqa: BLE001 - the lock task must outlive any one bad simulator
                logger.exception("reconciling the script locks failed")
            await asyncio.sleep(SCRIPT_LOCK_INTERVAL_SECONDS)


class Mock:
    """Answers requests from simulators in `mock` mode according to their scripts and rules, leaving a request that mitmproxy's
    own `block_list` matches to mitmproxy (the proxy configuration wins, so the two cannot drift)."""

    def __init__(self, state: SimProxyState) -> None:
        self.state = state

    async def request(self, flow: http.HTTPFlow) -> None:
        simulator_udid = flow.metadata.get("simulator_udid")
        if simulator_udid is None or flow.response is not None:
            return
        if ctx.options.sim_proxy_respect_block_list:
            # mitmproxy's configuration is authoritative: a mock never overrides an explicit block_list entry
            block_spec = matching_block_spec(ctx.master.addons.get("blocklist"), flow)
            if block_spec is not None:
                logger.info(
                    "BLOCK_LIST %s %s left to mitmproxy (status %s) for %s",
                    flow.request.method, flow.request.pretty_url, block_spec.status_code, simulator_udid,
                )
                return
        view = request_view_from_flow(flow)
        watch_hits = self.state.engine().watch_hits(simulator_udid, view)
        if watch_hits:
            flow.metadata["sim_watched"] = list(watch_hits)
        decision = self.state.engine().decide(simulator_udid, view)
        if decision is None:
            return
        annotation: Dict[str, Any] = {}
        if decision.origin == "script":
            annotation = {"rule": decision.rule.name, "script": decision.origin_name, **decision.position}
        elif decision.origin == "violation":
            violation = decision.violation
            annotation = {"script": violation.script_name, "step": decision.step_index, "violation": violation.to_annotation()}
            logger.warning(
                "SCRIPT VIOLATION %s %s for %s: %s", flow.request.method, flow.request.pretty_url, simulator_udid, violation.to_annotation()
            )
        else:
            annotation = {"rule": decision.rule.name}
        flow.metadata["sim_decision"] = annotation
        try:
            if decision.rule is not None:
                await self._apply(flow, decision, simulator_udid)
        finally:
            if decision.origin in ("script", "violation"):
                # a run may have started or finished inside this request: create or clear its lock without waiting for the task
                try:
                    self.state.locks().reconcile(simulator_udid)
                except Exception:  # noqa: BLE001 - the request's answer must not depend on the lock bookkeeping
                    logger.exception("reconciling the script locks of %s failed", simulator_udid)

    async def _apply(self, flow: http.HTTPFlow, decision: Decision, simulator_udid: str) -> None:
        spec = decision.rule.response
        if spec.delay_milliseconds:
            await asyncio.sleep(spec.delay_milliseconds / 1000)
        logger.info(
            "MOCK %s %s [%s/%s] kind=%s for %s",
            flow.request.method, flow.request.pretty_url, decision.origin, decision.rule.name, spec.kind, simulator_udid,
        )
        if spec.kind == "respond":
            status, headers, body = materialize_response(spec)
            flow.response = http.Response.make(status, body, dict(headers))
            flow.response.headers[MOCK_HEADER] = f"{simulator_udid}:{decision.rule.name}"
            flow.metadata["sim_mock_served"] = True
        elif spec.kind == "drop":
            flow.kill()
        elif spec.kind == "hang":
            # Phase 0: a sleeping hook is NOT cancelled when the client leaves, so wake on client_disconnected or cap.
            event = self.state.disconnect_event(flow.client_conn.id)
            try:
                await asyncio.wait_for(event.wait(), timeout=(spec.max_hold_milliseconds or 0) / 1000)
            except asyncio.TimeoutError:
                pass
            flow.kill()
        # "passthrough": nothing to do, the flow continues to the real server.


_SHARED_STATE = SimProxyState()


def front_addons() -> List[object]:
    return [Identity(_SHARED_STATE), Mock(_SHARED_STATE), SimCommands(_SHARED_STATE)]


def recorder_addons() -> List[object]:
    return [SessionLog(_SHARED_STATE)]
