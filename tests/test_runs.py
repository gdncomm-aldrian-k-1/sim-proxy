import json
import unittest

from sim_proxy.errors import ConfigurationError
from sim_proxy.session import SessionLog
from tests.fake_filters import make_request
from tests.support import SIMULATOR_ONE, SIMULATOR_TWO, DataRootTestCase, fake_flow, rule_definition


class RunStateTests(DataRootTestCase):
    def run_state(self, script="home", simulator_udid=SIMULATOR_ONE):
        return self.run_tracker.state_of(simulator_udid, script)

    def test_not_armed_when_the_simulator_is_not_in_mock_mode_or_the_script_is_not_listed(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, mode="observe", scripts=["scripts/home.json"])
        self.assertEqual(self.run_state().state, "not-armed")
        self.arm(SIMULATOR_ONE, mode="mock", scripts=[])
        self.assertEqual(self.run_state().state, "not-armed")
        self.assertEqual(self.run_state("no-such-script").state, "not-armed")

    def test_running_then_finished_with_the_report_name_once_the_report_is_written(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, generation=3, scripts=["scripts/home.json"])
        running = self.run_state()
        self.assertEqual((running.state, running.generation, running.position, running.answered_call_count), ("running", 3, {"step": 0}, 0))
        self.call(SIMULATOR_ONE, "/home", "flow-1")
        self.assertEqual(self.run_state().position, {"step": 1})
        self.call(SIMULATOR_ONE, "/home", "flow-2")
        finished = self.run_state()
        self.assertEqual((finished.state, finished.answered_call_count, finished.position), ("finished", 2, {"step": 2}))
        self.assertIsNone(finished.report_name)  # the report waits for the finishing call's line
        self.session_store.flush_reports("flow-2")
        self.assertRegex(self.run_state().report_name, r"^home\.g3\.\d+$")

    def test_a_script_is_found_by_name_or_by_library_reference(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.assertEqual(self.run_state("home").script_reference, "scripts/home.json")
        self.assertEqual(self.run_state("scripts/home.json").script_name, "home")

    def test_a_violation_keeps_the_flow_id_of_the_offending_call(self):
        self.write("library/rules/pay.json", rule_definition("pay", "/pay"))
        self.write("library/rules/cart.json", rule_definition("cart", "/cart"))
        self.write("library/scripts/shop.json", {"name": "shop", "steps": ["rules/cart.json", "rules/pay.json"]})
        self.arm(SIMULATOR_ONE, scripts=["scripts/shop.json"])
        self.call(SIMULATOR_ONE, "/pay", "flow-early")
        (violation,) = self.run_state("shop").violations
        self.assertEqual((violation["kind"], violation["flowId"]), ("out_of_order", "flow-early"))

    def test_answered_calls_are_references_to_flows(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.call(SIMULATOR_ONE, "/home", "flow-b")
        (pending,) = self.session_store._pending_reports["flow-b"]
        self.assertEqual(
            [(reference.flow_id, reference.position, reference.rule_name) for reference in pending.answered_call_references],
            [("flow-a", {"step": 0}, "first"), ("flow-b", {"step": 1}, "second")],
        )

    def test_the_finished_report_line_keeps_its_keys_and_lists_the_answered_calls_as_references(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        session_log = SessionLog(self.state)
        for flow_id in ("flow-a", "flow-b"):
            decision = self.call(SIMULATOR_ONE, "/home", flow_id)
            session_log.response(fake_flow(flow_id, decision={"rule": decision.rule.name, "script": "home"}))
        self.assertEqual(self.reports_directory_files(SIMULATOR_ONE), [])
        report = json.loads(self.session_store.log_path(SIMULATOR_ONE).read_text().splitlines()[-1])
        self.assertEqual(
            sorted(report),
            ["answeredCalls", "endedAt", "finishedAt", "generation", "kind", "name", "passed", "schemaVersion", "script", "seq", "startedAt", "status", "udid", "violationCounts", "violations"],
        )
        self.assertEqual((report["kind"], report["status"], report["passed"], report["finishedAt"] == report["endedAt"]), ("report", "finished", True, True))
        self.assertEqual(list(report)[:3], ["kind", "schemaVersion", "seq"])
        self.assertEqual(report["schemaVersion"], 1)
        self.assertEqual([(call["seq"], call["flowId"], call["step"], call["rule"]) for call in report["answeredCalls"]], [(1, "flow-a", 0, "first"), (2, "flow-b", 1, "second")])


class AbandonTests(DataRootTestCase):
    def setUp(self):
        super().setUp()
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json"])

    def test_abandon_writes_a_session_report_with_position_and_expected_next_and_no_report_file(self):
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        report_line = self.run_tracker.abandon(SIMULATOR_ONE, "home")
        self.assertEqual((report_line["kind"], report_line["status"], report_line["passed"]), ("report", "abandoned", False))
        self.assertEqual(report_line["position"], {"step": 1})
        self.assertEqual(report_line["expectedNext"], ["GET /home"])
        self.assertEqual([call["flowId"] for call in report_line["answeredCalls"]], ["flow-a"])
        self.assertEqual(self.reports_directory_files(SIMULATOR_ONE), [])  # never in the directory expectScriptPassed reads
        self.assertEqual(self.run_state_name(), "abandoned")

    def run_state_name(self):
        return self.run_tracker.state_of(SIMULATOR_ONE, "home").state

    def test_abandon_is_idempotent_and_returns_the_existing_report(self):
        first = self.run_tracker.abandon(SIMULATOR_ONE, "home")
        self.assertEqual(self.run_tracker.abandon(SIMULATOR_ONE, "home"), first)
        self.assertEqual(len(self.session_store.report_lines(SIMULATOR_ONE)), 1)
        self.assertEqual(self.run_tracker.state_of(SIMULATOR_ONE, "home").report_name, first["name"])

    def test_abandon_of_a_finished_run_returns_the_finished_report(self):
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.call(SIMULATOR_ONE, "/home", "flow-b")
        self.session_store.flush_reports("flow-b")
        report_line = self.run_tracker.abandon(SIMULATOR_ONE, "home")
        self.assertEqual(report_line["status"], "finished")
        self.assertEqual(len(self.session_store.report_lines(SIMULATOR_ONE)), 1)

    def test_abandon_of_a_script_that_is_not_armed_is_an_error(self):
        with self.assertRaises(ConfigurationError):
            self.run_tracker.abandon(SIMULATOR_ONE, "unknown")
        self.arm(SIMULATOR_ONE, mode="observe", scripts=["scripts/home.json"])
        with self.assertRaises(ConfigurationError):
            self.run_tracker.abandon(SIMULATOR_ONE, "home")

    def test_an_abandoned_script_answers_nothing_owns_nothing_and_watches_nothing(self):
        self.write("library/scripts/watching.json", {"name": "watching", "steps": [rule_definition("a", "/a")], "watch": [{"name": "w", "endpoint": {"path": "/seen"}}]})
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json", "scripts/watching.json"])
        self.assertEqual(len(self.engine.watch_hits(SIMULATOR_ONE, make_request("GET", "/seen"))), 1)
        self.run_tracker.abandon(SIMULATOR_ONE, "home")
        self.run_tracker.abandon(SIMULATOR_ONE, "watching")
        self.assertIsNone(self.call(SIMULATOR_ONE, "/home", "flow-a"))  # not answered, and not a violation either
        self.assertIsNone(self.call(SIMULATOR_ONE, "/a", "flow-b"))
        self.assertEqual(self.engine.watch_hits(SIMULATOR_ONE, make_request("GET", "/seen")), ())

    def test_abandon_open_runs_ends_only_runs_that_are_still_running(self):
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.call(SIMULATOR_ONE, "/home", "flow-b")  # finished
        self.write("library/scripts/other.json", {"name": "other", "steps": [rule_definition("o", "/o")]})
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json", "scripts/other.json"])
        lines = self.run_tracker.abandon_open_runs(SIMULATOR_ONE, self.engine.arming_for(SIMULATOR_ONE))
        self.assertEqual([line["script"] for line in lines], ["other"])

    def test_abandon_open_runs_does_nothing_for_a_simulator_that_is_not_in_mock_mode(self):
        self.arm(SIMULATOR_ONE, mode="observe", scripts=["scripts/home.json"])
        self.assertEqual(self.run_tracker.abandon_open_runs(SIMULATOR_ONE, self.engine.arming_for(SIMULATOR_ONE)), [])


class FinishingCallOrderTests(DataRootTestCase):
    def test_the_report_line_follows_the_call_line_of_the_finishing_flow(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        session_log = SessionLog(self.state)
        for flow_id in ("flow-a", "flow-b"):
            decision = self.call(SIMULATOR_ONE, "/home", flow_id)
            self.assertEqual(self.session_store.report_lines(SIMULATOR_ONE), [])  # the report waits for the finishing flow's line
            session_log.response(fake_flow(flow_id, decision={"rule": decision.rule.name, "script": "home"}))
        lines, _ = self.session_store.read_exchanges(SIMULATOR_ONE, 0, 50)
        self.assertEqual([line["seq"] for line in lines], [1, 2])
        (report_line,) = self.session_store.report_lines(SIMULATOR_ONE)
        self.assertEqual(report_line["seq"], 3)
        self.assertEqual([(call["seq"], call["flowId"]) for call in report_line["answeredCalls"]], [(1, "flow-a"), (2, "flow-b")])

    def test_the_report_is_flushed_when_the_finishing_flow_ends_in_an_error(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.call(SIMULATOR_ONE, "/home", "flow-b")
        SessionLog(self.state).error(fake_flow("flow-b", status=None, error_message="Client disconnected."))
        (report_line,) = self.session_store.report_lines(SIMULATOR_ONE)
        self.assertEqual(report_line["answeredCalls"][1]["seq"], 1)  # flow-b's own line was written (seq 1) right before the report (seq 2)
        self.assertEqual(report_line["seq"], 2)


if __name__ == "__main__":
    unittest.main()
