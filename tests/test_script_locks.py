"""sim_proxy.script_locks: lock files, adoption of leftovers, timeout abandonment and the configuration-log events (no mitmproxy)."""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sim_proxy import config_log
from sim_proxy.script_locks import ScriptLockManager
from tests.support import SIMULATOR_ONE, DataRootTestCase


class ScriptLockTestCase(DataRootTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.now = time.time()
        self.lock_manager = ScriptLockManager(self.engine, self.session_store, self.data_root, clock=lambda: self.now)
        self.lock_path = self.data_root / "locks" / "home.lock"

    def arm_script(self, execution_lock: str = "locks/home.lock", execution_timeout_ms=None) -> None:
        entry = {"executionLock": execution_lock}
        if execution_timeout_ms is not None:
            entry["executionTimeoutMs"] = execution_timeout_ms
        self.write(
            f"udid/{SIMULATOR_ONE}/manifest.json",
            {"mode": "mock", "generation": 0, "rules": {}, "scripts": {"scripts/home.json": entry}},
        )

    def start_run(self) -> None:
        self.write_two_step_script()
        self.arm_script()
        decision = self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.assertEqual("script", decision.origin)

    def finish_run(self) -> None:
        decision = self.call(SIMULATOR_ONE, "/home", "flow-b")
        self.assertEqual("script", decision.origin)

    def lock_document(self) -> dict:
        return json.loads(self.lock_path.read_text(encoding="utf-8"))

    def write_lock_by_hand(self, started_at: float, timeout_ms: int = 300000) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path.write_text(
            json.dumps(
                {"udid": SIMULATOR_ONE, "script": "home", "generation": 0, "startedAt": started_at, "timeoutMs": timeout_ms}
            ),
            encoding="utf-8",
        )

    def report_lines(self) -> list:
        path = self.session_store.log_path(SIMULATOR_ONE)
        if not path.is_file():
            return []
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and json.loads(line)["kind"] == "report"
        ]

    def config_events(self) -> list:
        path = config_log.config_log_path(self.data_root, SIMULATOR_ONE)
        return [line["event"] for line in config_log.read_config_lines(path)]


class LockCreationTests(ScriptLockTestCase):
    def test_a_started_run_creates_a_lock(self) -> None:
        self.start_run()
        self.assertFalse(self.lock_path.exists())
        self.lock_manager.reconcile(SIMULATOR_ONE)
        self.assertTrue(self.lock_path.is_file())
        self.assertEqual(self.lock_path.stat().st_mode & 0o777, 0o600)
        document = self.lock_document()
        self.assertEqual(
            {"udid": SIMULATOR_ONE, "script": "home", "generation": 0},
            {"udid": document["udid"], "script": document["script"], "generation": document["generation"]},
        )
        self.assertIsInstance(document["startedAt"], (int, float))
        self.assertEqual(300000, document["timeoutMs"])
        self.assertEqual([config_log.EVENT_SCRIPT_LOCK_CREATED], self.config_events())

    def test_the_manifest_lock_path_is_the_one_used(self) -> None:
        self.write_two_step_script()
        self.arm_script(execution_lock="locks/custom-name.lock")
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.lock_manager.reconcile(SIMULATOR_ONE)
        self.assertTrue((self.data_root / "locks" / "custom-name.lock").is_file())
        self.assertFalse(self.lock_path.exists())

    def test_finishing_the_run_clears_the_lock(self) -> None:
        self.start_run()
        self.lock_manager.reconcile(SIMULATOR_ONE)
        self.assertTrue(self.lock_path.is_file())
        self.finish_run()
        self.lock_manager.reconcile(SIMULATOR_ONE)
        self.assertFalse(self.lock_path.exists())
        self.assertEqual(
            [config_log.EVENT_SCRIPT_LOCK_CREATED, config_log.EVENT_SCRIPT_LOCK_CLEARED], self.config_events()
        )


class LeftoverLockTests(ScriptLockTestCase):
    def test_a_fresh_leftover_lock_is_adopted_not_removed(self) -> None:
        self.write_two_step_script()
        self.arm_script()
        self.write_lock_by_hand(self.now - 5)
        self.lock_manager.reconcile(SIMULATOR_ONE)
        self.assertTrue(self.lock_path.is_file())
        self.assertEqual([], self.config_events())

    def test_a_stale_leftover_lock_is_cleared_and_reported_abandoned(self) -> None:
        self.write_two_step_script()
        self.arm_script()
        self.write_lock_by_hand(self.now - 400)
        self.lock_manager.reconcile(SIMULATOR_ONE)
        self.assertFalse(self.lock_path.exists())
        (report,) = self.report_lines()
        self.assertEqual(("report", "abandoned", "home"), (report["kind"], report["status"], report["script"]))
        self.assertIn(config_log.EVENT_SCRIPT_LOCK_TIMEOUT, self.config_events())
        self.assertIn(config_log.EVENT_SCRIPT_LOCK_CLEARED, self.config_events())

    def test_the_manifest_timeout_is_used(self) -> None:
        self.write_two_step_script()
        self.arm_script(execution_timeout_ms=1000)
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.lock_manager.reconcile(SIMULATOR_ONE)
        self.assertEqual(1000, self.lock_document()["timeoutMs"])
        self.now = self.lock_document()["startedAt"] + 2.0
        self.lock_manager.reconcile(SIMULATOR_ONE)
        self.assertFalse(self.lock_path.exists())
        (report,) = self.report_lines()
        self.assertEqual("abandoned", report["status"])
        self.assertIn(config_log.EVENT_SCRIPT_LOCK_TIMEOUT, self.config_events())

    def test_the_environment_timeout_is_the_fallback(self) -> None:
        self.write_two_step_script()
        self.arm_script()
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        with mock.patch.dict(os.environ, {"SIM_SCRIPT_EXECUTION_TIMEOUT_MS": "1500"}):
            self.lock_manager.reconcile(SIMULATOR_ONE)
            self.assertEqual(1500, self.lock_document()["timeoutMs"])
            self.now = self.lock_document()["startedAt"] + 2.0
            self.lock_manager.reconcile(SIMULATOR_ONE)
        self.assertFalse(self.lock_path.exists())
        (report,) = self.report_lines()
        self.assertEqual("abandoned", report["status"])


class TimeoutTaskTests(ScriptLockTestCase):
    def test_reconcile_all_walks_every_armed_simulator(self) -> None:
        self.start_run()
        self.lock_manager.reconcile_all()
        self.assertTrue(self.lock_path.is_file())

    def test_an_unreadable_lock_file_is_rewritten_for_a_running_script(self) -> None:
        self.start_run()
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path.write_text("not json", encoding="utf-8")
        self.lock_manager.reconcile_all()
        self.assertEqual("home", self.lock_document()["script"])
