import json
import re
import unittest
from pathlib import Path
from unittest import mock

from sim_proxy.commands import CommandError, SimCommands
from sim_proxy.session import SessionLog
from tests.support import SIMULATOR_ONE, SIMULATOR_TWO, DataRootTestCase, exchange_fields, fake_flow, rule_definition


def keyed_manifest(mode="mock", generation=0, rules=(), scripts=(), disabled=()):
    """A keyed manifest document: every script gets its default lock, `disabled` marks `{"enabled": false}` rules."""
    return {
        "mode": mode,
        "generation": generation,
        "rules": {reference: {"enabled": reference not in disabled} for reference in rules},
        "scripts": {reference: {"executionLock": f"locks/{Path(reference).stem}.lock"} for reference in scripts},
    }


class CommandTestCase(DataRootTestCase):
    def setUp(self):
        super().setUp()
        self.commands = SimCommands(self.state)

    def assertCommandError(self, function, *arguments, containing=""):
        with self.assertRaises(CommandError) as context:
            function(*arguments)
        self.assertIn(containing, str(context.exception))

    def temporary_files(self):
        return sorted(path.name for path in self.data_root.rglob("*") if ".tmp" in path.name or path.name.startswith("."))


class LibraryCommandTests(CommandTestCase):
    def test_rule_write_read_list_delete_round_trip(self):
        definition = rule_definition("home", "/home")
        self.assertEqual(json.loads(self.commands.rule_write("rules/home.json", json.dumps(definition))), {"written": "rules/home.json"})
        self.assertEqual(json.loads(self.commands.rule_read("rules/home.json")), definition)
        self.assertEqual(json.loads(self.commands.rule_list()), ["rules/home.json"])
        self.assertEqual(json.loads(self.commands.rule_delete("rules/home.json")), {"deleted": "rules/home.json"})
        self.assertEqual(json.loads(self.commands.rule_list()), [])

    def test_script_write_read_list_delete_round_trip(self):
        self.write("library/rules/first.json", rule_definition("first", "/home"))
        definition = {"name": "home", "steps": ["rules/first.json"]}
        self.commands.script_write("scripts/home.json", json.dumps(definition))
        self.assertEqual(json.loads(self.commands.script_read("scripts/home.json")), definition)
        self.assertEqual(json.loads(self.commands.script_list()), ["scripts/home.json"])
        self.assertEqual(json.loads(self.commands.script_delete("scripts/home.json")), {"deleted": "scripts/home.json"})

    def test_bad_json_is_a_command_error(self):
        self.assertCommandError(self.commands.rule_write, "rules/a.json", "{not json", containing="not valid JSON")
        self.assertCommandError(self.commands.script_write, "scripts/a.json", "", containing="not valid JSON")
        self.assertCommandError(self.commands.global_write, "[", containing="not valid JSON")
        self.assertCommandError(self.commands.arm, SIMULATOR_ONE, "oops", containing="not valid JSON")

    def test_bad_references_are_refused_for_every_library_command(self):
        for bad_reference, expected in (
            ("/etc/passwd.json", "relative"),
            ("rules/../../x.json", "inside the library"),
            ("scripts/a.json", "under rules/"),
            ("rules/a.txt", ".json"),
            ("rules/.hidden.json", "hidden"),
            ("rules", "under rules/"),
            ("", "library path"),
        ):
            with self.subTest(reference=bad_reference):
                self.assertCommandError(self.commands.rule_read, bad_reference, containing=expected)
                self.assertCommandError(self.commands.rule_write, bad_reference, json.dumps(rule_definition("a", "/a")), containing=expected)
                self.assertCommandError(self.commands.rule_delete, bad_reference, containing=expected)
        self.assertCommandError(self.commands.script_read, "rules/a.json", containing="under scripts/")
        self.assertEqual(list(self.data_root.rglob("*.json")), [])

    def test_an_unknown_reference_is_a_command_error(self):
        self.assertCommandError(self.commands.rule_read, "rules/missing.json", containing="missing.json")
        self.assertCommandError(self.commands.rule_delete, "rules/missing.json", containing="not found")
        self.assertCommandError(self.commands.script_read, "scripts/missing.json", containing="missing.json")
        self.assertCommandError(self.commands.script_delete, "scripts/missing.json", containing="not found")

    def test_an_invalid_rule_writes_nothing_and_leaves_the_old_file_untouched(self):
        original = rule_definition("home", "/home")
        self.write("library/rules/home.json", original)
        invalid = dict(rule_definition("home", "/home"), response={"kind": "nonsense"})
        self.assertCommandError(self.commands.rule_write, "rules/home.json", json.dumps(invalid))
        self.assertEqual(json.loads((self.data_root / "library/rules/home.json").read_text()), original)
        self.assertCommandError(self.commands.rule_write, "rules/new.json", json.dumps({"name": "new"}))
        self.assertFalse((self.data_root / "library/rules/new.json").exists())
        self.assertEqual(self.temporary_files(), [])

    def test_a_rule_with_an_invalid_filter_is_refused_through_the_filter_factory(self):
        definition = dict(rule_definition("home", "/home"), filter="nonsense")
        self.assertCommandError(self.commands.rule_write, "rules/home.json", json.dumps(definition), containing="filter")
        self.assertFalse((self.data_root / "library/rules/home.json").exists())
        definition["filter"] = "header.x-channel=ios"
        self.commands.rule_write("rules/home.json", json.dumps(definition))
        self.assertTrue((self.data_root / "library/rules/home.json").exists())

    def test_a_script_whose_rule_does_not_load_is_refused(self):
        self.assertCommandError(self.commands.script_write, "scripts/home.json", json.dumps({"name": "home", "steps": ["rules/missing.json"]}))
        self.assertFalse((self.data_root / "library/scripts/home.json").exists())

    def test_a_write_is_atomic_so_a_crash_during_replace_keeps_the_old_content(self):
        self.write("library/rules/home.json", rule_definition("home", "/home", 500))
        with mock.patch("os.replace", side_effect=OSError("disk full")):
            self.assertCommandError(self.commands.rule_write, "rules/home.json", json.dumps(rule_definition("home", "/home", 200)), containing="file system")
        self.assertEqual(json.loads((self.data_root / "library/rules/home.json").read_text())["response"]["status"], 500)

    def test_a_rewrite_is_seen_by_the_engine_even_when_size_and_mtime_would_match(self):
        self.commands.rule_write("rules/home.json", json.dumps(rule_definition("home", "/home", 500)))
        self.arm(SIMULATOR_ONE, rules=["rules/home.json"])
        self.assertEqual(self.call(SIMULATOR_ONE, "/home", "flow-a").rule.response.status, 500)
        self.commands.rule_write("rules/home.json", json.dumps(rule_definition("home", "/home", 404)))  # same size as the file before
        self.assertEqual(self.call(SIMULATOR_ONE, "/home", "flow-b").rule.response.status, 404)

    def test_delete_is_refused_naming_the_manifest_global_and_script_referrers(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"], rules=["rules/first.json"])
        self.write("global.json", {"rules": ["rules/first.json"]})
        message = ""
        try:
            self.commands.rule_delete("rules/first.json")
        except CommandError as error:
            message = str(error)
        for referrer in (f"udid/{SIMULATOR_ONE}/manifest.json", "global.json", "scripts/home.json"):
            self.assertIn(referrer, message)
        self.assertTrue((self.data_root / "library/rules/first.json").exists())
        self.assertCommandError(self.commands.script_delete, "scripts/home.json", containing=f"udid/{SIMULATOR_ONE}/manifest.json")
        self.assertTrue((self.data_root / "library/scripts/home.json").exists())

    def test_delete_works_again_once_the_referrer_is_gone(self):
        self.write("library/rules/home.json", rule_definition("home", "/home"))
        self.arm(SIMULATOR_ONE, rules=["rules/home.json"])
        self.assertCommandError(self.commands.rule_delete, "rules/home.json")
        self.arm(SIMULATOR_ONE, rules=[])
        self.commands.rule_delete("rules/home.json")


class ArmAndModeTests(CommandTestCase):
    def setUp(self):
        super().setUp()
        self.write_two_step_script()
        self.manifest = {"mode": "mock", "scripts": {"scripts/home.json": {"executionLock": "locks/home.lock"}}, "rules": {}}

    def arm_now(self, **overrides):
        return json.loads(self.commands.arm(SIMULATOR_ONE, json.dumps({**self.manifest, **overrides})))

    def written_manifest(self):
        return json.loads((self.data_root / "udid" / SIMULATOR_ONE / "manifest.json").read_text())

    def test_arm_bumps_the_generation_and_ignores_the_generation_in_the_input(self):
        self.assertEqual(self.arm_now()["generation"], 1)
        self.assertEqual(self.arm_now(generation=99)["generation"], 2)
        result = self.arm_now()
        self.assertEqual((result["generation"], self.written_manifest()["generation"]), (3, 3))
        self.assertEqual(len(result["abandoned"]), 1)  # the untouched run of generation 2
        self.assertEqual(result["manifest"]["mode"], "mock")
        self.assertEqual(result["loadedGeneration"], 3)
        self.assertEqual(result["errors"], [])
        self.assertEqual(self.temporary_files(), [])

    def test_mode_and_arm_keep_the_enabled_flags_and_status_shows_rule_states(self):
        self.write("library/rules/a.json", rule_definition("a", "/a"))
        self.write("library/rules/b.json", rule_definition("b", "/b"))
        self.write(
            f"udid/{SIMULATOR_ONE}/manifest.json",
            keyed_manifest(generation=2, rules=["rules/a.json", "rules/b.json"], disabled=["rules/b.json"]),
        )
        simulator = json.loads(self.commands.status(SIMULATOR_ONE))["simulators"][0]
        self.assertEqual(
            simulator["ruleStates"],
            [{"reference": "rules/a.json", "name": "a", "enabled": True}, {"reference": "rules/b.json", "name": "b", "enabled": False}],
        )
        self.commands.mode(SIMULATOR_ONE, "observe")
        self.assertEqual(self.written_manifest()["rules"]["rules/b.json"], {"enabled": False})
        self.assertEqual(self.written_manifest()["generation"], 2)
        self.arm_now(rules={"rules/a.json": {"enabled": True}, "rules/b.json": {"enabled": False}})
        self.assertEqual(self.written_manifest()["rules"]["rules/b.json"], {"enabled": False})
        self.assertEqual(self.written_manifest()["generation"], 3)
        self.assertCommandError(
            self.commands.arm, SIMULATOR_ONE, json.dumps({"mode": "mock", "rules": [], "disabled": ["rules/b.json"]}),
            containing="legacy manifest format",
        )

    def test_arm_after_a_hand_written_manifest_continues_from_its_generation(self):
        self.arm(SIMULATOR_ONE, generation=7, scripts=["scripts/home.json"])
        self.assertEqual(self.arm_now()["generation"], 8)

    def test_arm_refuses_an_invalid_manifest_and_writes_nothing(self):
        self.assertCommandError(self.commands.arm, SIMULATOR_ONE, json.dumps({"mode": "mock", "scripts": ["scripts/missing.json"]}), containing="nothing was written")
        self.assertCommandError(self.commands.arm, SIMULATOR_ONE, json.dumps({"mode": "weird"}))
        self.assertFalse((self.data_root / "udid").exists())
        self.arm_now()
        before = self.written_manifest()
        self.assertCommandError(self.commands.arm, SIMULATOR_ONE, json.dumps({"mode": "mock", "rules": ["rules/missing.json"]}))
        self.assertEqual(self.written_manifest(), before)

    def test_arm_refuses_a_bad_udid(self):
        self.assertCommandError(self.commands.arm, "not-a-udid", json.dumps(self.manifest), containing="udid")

    def test_re_arming_mid_run_abandons_the_old_run_into_the_session_store_only(self):
        self.arm_now()
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        result = self.arm_now()
        (name,) = result["abandoned"]
        self.assertRegex(name, r"^home\.g1\.\d+$")
        report = json.loads(self.commands.report_read(SIMULATOR_ONE, name))
        self.assertEqual((report["status"], report["generation"], report["position"]), ("abandoned", 1, {"step": 1}))
        self.assertEqual(self.reports_directory_files(SIMULATOR_ONE), [])
        status = json.loads(self.commands.run_status(SIMULATOR_ONE, "home"))
        self.assertEqual((status["state"], status["generation"], status["answeredCallCount"]), ("running", 2, 0))  # a new run began

    def test_re_arming_without_a_driven_call_still_abandons_the_untouched_running_run(self):
        self.arm_now()
        self.assertEqual(len(self.arm_now()["abandoned"]), 1)

    def test_re_arming_abandons_a_script_that_is_dropped_from_the_manifest(self):
        self.arm_now()
        self.assertEqual(len(self.arm_now(scripts={})["abandoned"]), 1)

    def test_re_arming_does_not_abandon_a_finished_run(self):
        self.arm_now()
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.call(SIMULATOR_ONE, "/home", "flow-b")
        self.assertEqual(self.arm_now()["abandoned"], [])

    def test_a_manifest_rewritten_by_hand_with_the_same_generation_starts_no_new_run(self):
        self.arm_now()
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.write(f"udid/{SIMULATOR_ONE}/manifest.json", self.written_manifest())
        status = json.loads(self.commands.run_status(SIMULATOR_ONE, "home"))
        self.assertEqual((status["state"], status["position"], status["answeredCallCount"]), ("running", {"step": 1}, 1))

    def test_mode_keeps_everything_else_and_does_not_restart_scripts(self):
        self.arm_now()
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        result = json.loads(self.commands.mode(SIMULATOR_ONE, "observe"))
        self.assertEqual(result, {"udid": SIMULATOR_ONE, "mode": "observe", "generation": 1})
        self.assertEqual(self.written_manifest(), keyed_manifest(mode="observe", generation=1, scripts=["scripts/home.json"]))
        self.commands.mode(SIMULATOR_ONE, "mock")
        status = json.loads(self.commands.run_status(SIMULATOR_ONE, "home"))
        self.assertEqual((status["state"], status["answeredCallCount"]), ("running", 1))

    def test_mode_rejects_a_bad_mode_and_a_bad_udid(self):
        self.assertCommandError(self.commands.mode, SIMULATOR_ONE, "mocking", containing="mode must be one of")
        self.assertCommandError(self.commands.mode, "nope", "mock", containing="udid")

    def test_mode_on_a_simulator_without_a_manifest_creates_one(self):
        result = json.loads(self.commands.mode(SIMULATOR_TWO, "off"))
        self.assertEqual((result["mode"], result["generation"]), ("off", 0))

    def test_mode_refuses_an_unreadable_manifest_instead_of_overwriting_it(self):
        path = self.data_root / "udid" / SIMULATOR_ONE / "manifest.json"
        path.parent.mkdir(parents=True)
        path.write_text("{broken")
        self.assertCommandError(self.commands.mode, SIMULATOR_ONE, "mock", containing="unreadable")
        self.assertEqual(path.read_text(), "{broken")


class GlobalCommandTests(CommandTestCase):
    def test_global_write_then_read(self):
        self.write("library/rules/home.json", rule_definition("home", "/home"))
        result = json.loads(self.commands.global_write(json.dumps({"rules": ["rules/home.json"]})))
        self.assertEqual(result["written"], "global.json")
        self.assertEqual(len(result["rules"]), 1)
        self.assertEqual(json.loads(self.commands.global_read()), {"rules": ["rules/home.json"]})

    def test_global_write_errors_become_a_command_error_and_write_nothing(self):
        self.assertCommandError(self.commands.global_write, json.dumps({"rules": ["rules/missing.json"]}), containing="nothing was written")
        self.assertFalse((self.data_root / "global.json").exists())


class ReadCommandTests(CommandTestCase):
    def finish_a_run(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json"])
        session_log = SessionLog(self.state)
        for flow_id in ("flow-a", "flow-b"):
            decision = self.call(SIMULATOR_ONE, "/home", flow_id)
            session_log.response(fake_flow(flow_id, decision={"rule": decision.rule.name, "script": "home"}))

    def test_every_command_validates_the_udid(self):
        for function, arguments in (
            (self.commands.status, ("zzz",)),
            (self.commands.traffic, ("zzz", "", "")),
            (self.commands.report_list, ("zzz", "")),
            (self.commands.report_read, ("zzz", "x")),
            (self.commands.run_status, ("zzz", "home")),
            (self.commands.run_abandon, ("zzz", "home")),
        ):
            with self.subTest(function=function.__name__):
                self.assertCommandError(function, *arguments, containing="udid")

    def test_traffic_defaults_since_seq_and_limit_and_reports_the_last_seq(self):
        self.finish_a_run()
        result = json.loads(self.commands.traffic(SIMULATOR_ONE, "", ""))
        self.assertEqual(([line["seq"] for line in result["lines"]], result["lastSeq"]), ([1, 2], 3))
        self.assertTrue(all(line["kind"] == "exchange" for line in result["lines"]))
        for line in result["lines"]:  # lean: no headers, no bodies
            self.assertEqual(sorted(line["request"]), ["method", "url"])
            self.assertEqual(sorted(line["response"]), ["status"])
        result = json.loads(self.commands.traffic(SIMULATOR_ONE, "1", "1"))
        self.assertEqual(([line["seq"] for line in result["lines"]], result["lastSeq"]), ([2], 2))
        self.assertEqual(json.loads(self.commands.traffic(SIMULATOR_ONE, "3", "")), {"lines": [], "lastSeq": 3})
        self.assertEqual(json.loads(self.commands.traffic(SIMULATOR_TWO, "", "")), {"lines": [], "lastSeq": 0})

    def test_traffic_rejects_a_limit_above_500_and_non_integer_or_negative_arguments(self):
        self.assertCommandError(self.commands.traffic, SIMULATOR_ONE, "", "501", containing="limit")
        self.assertCommandError(self.commands.traffic, SIMULATOR_ONE, "", "0", containing="limit")
        self.assertCommandError(self.commands.traffic, SIMULATOR_ONE, "", "many", containing="integer")
        self.assertCommandError(self.commands.traffic, SIMULATOR_ONE, "soon", "", containing="integer")
        self.assertCommandError(self.commands.traffic, SIMULATOR_ONE, "-1", "", containing="since_seq")
        self.commands.traffic(SIMULATOR_ONE, "", "500")

    def test_report_list_and_read(self):
        self.finish_a_run()
        (summary,) = json.loads(self.commands.report_list(SIMULATOR_ONE, ""))
        self.assertEqual(sorted(summary), ["endedAt", "generation", "name", "passed", "script", "status"])
        self.assertEqual((summary["script"], summary["status"], summary["passed"], summary["generation"]), ("home", "finished", True, 1))
        self.assertEqual(json.loads(self.commands.report_list(SIMULATOR_ONE, "home")), [summary])
        self.assertEqual(json.loads(self.commands.report_list(SIMULATOR_ONE, "scripts/home.json")), [summary])
        self.assertEqual(json.loads(self.commands.report_list(SIMULATOR_ONE, "other")), [])
        report = json.loads(self.commands.report_read(SIMULATOR_ONE, summary["name"]))
        self.assertEqual((report["kind"], report["name"], report["udid"]), ("report", summary["name"], SIMULATOR_ONE))
        self.assertEqual([call["flowId"] for call in report["answeredCalls"]], ["flow-a", "flow-b"])
        self.assertCommandError(self.commands.report_read, SIMULATOR_ONE, "nope", containing="no report named")
        self.assertCommandError(self.commands.report_read, SIMULATOR_TWO, summary["name"], containing="no report named")

    def test_report_list_is_newest_first(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json"])
        self.commands.run_abandon(SIMULATOR_ONE, "home")
        self.arm(SIMULATOR_ONE, generation=2, scripts=["scripts/home.json"])
        self.commands.run_abandon(SIMULATOR_ONE, "home")
        self.assertEqual([summary["generation"] for summary in json.loads(self.commands.report_list(SIMULATOR_ONE, ""))], [2, 1])

    def test_run_status_in_each_of_the_four_states(self):
        self.write_two_step_script()
        self.assertEqual(json.loads(self.commands.run_status(SIMULATOR_ONE, "home"))["state"], "not-armed")
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json"])
        running = json.loads(self.commands.run_status(SIMULATOR_ONE, "home"))
        self.assertEqual((running["state"], running["position"], running["violations"], running["answeredCallCount"]), ("running", {"step": 0}, [], 0))
        self.assertNotIn("reportName", running)
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.call(SIMULATOR_ONE, "/home", "flow-b")
        self.state.session_store().flush_reports("flow-b")
        finished = json.loads(self.commands.run_status(SIMULATOR_ONE, "scripts/home.json"))
        self.assertEqual((finished["state"], finished["answeredCallCount"]), ("finished", 2))
        self.assertIn("reportName", finished)
        self.arm(SIMULATOR_ONE, generation=2, scripts=["scripts/home.json"])
        self.commands.run_abandon(SIMULATOR_ONE, "home")
        self.assertEqual(json.loads(self.commands.run_status(SIMULATOR_ONE, "home"))["state"], "abandoned")

    def test_run_abandon_is_idempotent_and_an_error_when_not_armed(self):
        self.write_two_step_script()
        self.assertCommandError(self.commands.run_abandon, SIMULATOR_ONE, "home", containing="not armed")
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json"])
        first = json.loads(self.commands.run_abandon(SIMULATOR_ONE, "home"))
        self.assertEqual((first["status"], first["passed"]), ("abandoned", False))
        self.assertEqual(json.loads(self.commands.run_abandon(SIMULATOR_ONE, "home")), first)
        self.assertEqual(len(json.loads(self.commands.report_list(SIMULATOR_ONE, ""))), 1)

    def test_run_abandon_of_a_finished_run_whose_report_is_not_written_yet_is_an_error(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json"])
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.call(SIMULATOR_ONE, "/home", "flow-b")  # finished, the report waits for flow-b's call line
        self.assertCommandError(self.commands.run_abandon, SIMULATOR_ONE, "home", containing="not written yet")

    def test_status_shapes_for_one_simulator_and_for_all(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, generation=4, scripts=["scripts/home.json"])
        self.arm(SIMULATOR_TWO, mode="observe")
        one = json.loads(self.commands.status(SIMULATOR_ONE))
        self.assertEqual([simulator["udid"] for simulator in one["simulators"]], [SIMULATOR_ONE])
        simulator = one["simulators"][0]
        self.assertEqual((simulator["mode"], simulator["generation"], simulator["errors"]), ("mock", 4, []))
        self.assertEqual([run["state"] for run in simulator["runs"]], ["running"])
        self.assertIn("rules", one["global"])
        everything = json.loads(self.commands.status(""))
        self.assertEqual([simulator["udid"] for simulator in everything["simulators"]], [SIMULATOR_ONE, SIMULATOR_TWO])

    def test_status_of_a_simulator_without_a_manifest_is_observe(self):
        (simulator,) = json.loads(self.commands.status(SIMULATOR_ONE))["simulators"]
        self.assertEqual((simulator["mode"], simulator["runs"]), ("observe", []))

    def test_simulators_lists_manifests_and_simulators_seen_in_the_session(self):
        self.arm(SIMULATOR_ONE, mode="mock")
        self.write("udid/not-a-simulator/manifest.json", {"mode": "mock"})
        self.state.session_store().append_exchange(SIMULATOR_TWO, exchange_fields("x"))
        self.assertEqual(
            json.loads(self.commands.simulators()),
            [{"udid": SIMULATOR_ONE, "mode": "mock"}, {"udid": SIMULATOR_TWO, "mode": "observe"}],
        )

    def test_session_clear_removes_every_session_file_and_resets_the_counters(self):
        self.finish_a_run()
        self.assertEqual(json.loads(self.commands.session_clear()), {"cleared": [SIMULATOR_ONE]})
        self.assertEqual(json.loads(self.commands.traffic(SIMULATOR_ONE, "", "")), {"lines": [], "lastSeq": 0})
        self.assertEqual(json.loads(self.commands.report_list(SIMULATOR_ONE, "")), [])
        self.assertEqual(json.loads(self.commands.session_clear()), {"cleared": []})


class ConfiguredLogLocationCommandTests(DataRootTestCase):
    def setUp(self):
        super().setUp()
        self.logs = self.data_root / "custom-logs"
        self.state = type(self.state)(self.data_root, {"SIM_LOG_PARENT_DIR": str(self.logs), "SIM_LOG_FILENAME": "test"})
        self.engine = self.state.engine()
        self.commands = SimCommands(self.state)

    def test_traffic_reads_and_session_clear_deletes_the_configured_file(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json"])
        session_log = SessionLog(self.state)
        for flow_id in ("flow-a", "flow-b"):
            decision = self.call(SIMULATOR_ONE, "/home", flow_id)
            session_log.response(fake_flow(flow_id, decision={"rule": decision.rule.name, "script": "home"}))
        log_file = self.logs / SIMULATOR_ONE / "test.ndjson"
        self.assertEqual([json.loads(text)["kind"] for text in log_file.read_text().splitlines()], ["exchange", "exchange", "report"])
        self.assertEqual(len(json.loads(self.commands.traffic(SIMULATOR_ONE, "", ""))["lines"]), 2)
        self.assertEqual(json.loads(self.commands.session_clear()), {"cleared": [SIMULATOR_ONE]})
        self.assertFalse(log_file.exists())
        self.assertEqual(json.loads(self.commands.traffic(SIMULATOR_ONE, "", "")), {"lines": [], "lastSeq": 0})
        self.assertFalse((self.data_root / "session").exists())


class RegistrationTests(unittest.TestCase):
    def test_every_command_is_a_method_with_a_dotted_letters_only_name(self):
        expected = {
            "sim.status", "sim.simulators", "sim.rule.list", "sim.rule.read", "sim.rule.write", "sim.rule.delete", "sim.script.list",
            "sim.script.read", "sim.script.write", "sim.script.delete", "sim.arm", "sim.mode", "sim.global.read", "sim.global.write",
            "sim.traffic", "sim.report.list", "sim.report.read", "sim.run.status", "sim.run.abandon", "sim.session.clear",
        }
        source = (Path(__file__).parent.parent / "sim_proxy" / "commands.py").read_text()
        declared = set(re.findall(r'@command\.command\("([^"]+)"\)', source))
        self.assertEqual(declared, expected)
        for name in declared:
            self.assertRegex(name, r"^[a-z.]+$")


if __name__ == "__main__":
    unittest.main()
