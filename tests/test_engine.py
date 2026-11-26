import json
import os
import tempfile
import unittest
from pathlib import Path

from sim_proxy.engine import Engine
from sim_proxy.violations import OutOfOrderViolation, SetCountViolation
from tests.fake_filters import fake_filter_factory, make_request

SIMULATOR_ONE = "11111111-1111-1111-1111-111111111111"
SIMULATOR_TWO = "22222222-2222-2222-2222-222222222222"


def request(method, path_and_query, host="api.example.com", headers=None, body=""):
    return make_request(method, path_and_query, host=host, headers=headers, body=body)


def rule(name, path, status=200, method="GET", filter=None, kind="respond", host="api.example.com"):  # noqa: A002
    raw = {"name": name, "endpoint": {"method": method, "host": host, "path": path}, "response": {"kind": kind}}
    if kind == "respond":
        raw["response"]["status"] = status
        raw["response"]["body"] = {"text": name}
    if filter:
        raw["filter"] = filter
    return raw


def manifest_document(mode="mock", generation=0, scripts=(), rules=(), disabled=()):
    """A keyed manifest: every rule enabled unless it is in `disabled`; every script uses its default lock."""
    return {
        "mode": mode,
        "generation": generation,
        "rules": {reference: {"enabled": reference not in disabled} for reference in rules},
        "scripts": {reference: {"executionLock": f"locks/{Path(reference).stem}.lock"} for reference in scripts},
    }


def load_report(engine, simulator_udid):
    """The arming the engine loaded in memory, shaped like the retired applied report: names, rule states and load errors."""
    arming = engine.arming_for(simulator_udid)
    return {
        "mode": arming.manifest.mode,
        "generation": arming.manifest.generation,
        "scripts": [active.definition.name for active in arming.scripts],
        "rules": [active.rule.name for active in arming.rules],
        "ruleStates": [
            {"reference": active.reference, "name": active.rule.name, "enabled": active.enabled} for active in arming.rules
        ],
        "errors": [{"reference": reference, "message": message} for reference, message in arming.errors],
    }


class EngineTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.data_root = Path(self.temporary_directory.name)
        self.modification_counter = 1_700_000_000_000_000_000
        self.finished_reports = []  # what the engine hands the report sink: (report, finishing flow id)
        self.engine = Engine(self.data_root, fake_filter_factory, report_sink=lambda report, flow_id: self.finished_reports.append((report, flow_id)))

    def write(self, relative_path, content):
        """Write JSON and give the file a fresh mtime, so a same-size rewrite is still noticed."""
        path = self.data_root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(content))
        self.modification_counter += 1_000_000
        os.utime(path, ns=(self.modification_counter, self.modification_counter))

    def arm(self, simulator_udid, mode="mock", generation=0, scripts=(), rules=()):
        self.write(f"udid/{simulator_udid}/manifest.json", manifest_document(mode, generation, scripts, rules))

    def served(self, simulator_udid, method, path_and_query, **keyword_arguments):
        decision = self.engine.decide(simulator_udid, request(method, path_and_query, **keyword_arguments))
        return None if decision is None or decision.rule is None else decision.rule.name

    def violation(self, simulator_udid, method, path_and_query, **keyword_arguments):
        decision = self.engine.decide(simulator_udid, request(method, path_and_query, **keyword_arguments))
        if decision is None or not isinstance(decision.violation, OutOfOrderViolation):
            return None
        return decision.violation.expected

    def violation_of(self, simulator_udid, method, path_and_query, **keyword_arguments):
        decision = self.engine.decide(simulator_udid, request(method, path_and_query, **keyword_arguments))
        return None if decision is None else decision.violation


class ModeTests(EngineTestCase):
    def test_no_manifest_defaults_to_observe_and_never_mocks(self):
        self.assertEqual(self.engine.mode_for(SIMULATOR_ONE), "observe")
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/a"))

    def test_only_mock_mode_serves(self):
        self.write("library/rules/a.json", rule("a", "/a"))
        for mode, expected in (("observe", None), ("off", None), ("mock", "a")):
            with self.subTest(mode=mode):
                self.arm(SIMULATOR_ONE, mode=mode, rules=["rules/a.json"])
                self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), expected)


class StandaloneRuleTests(EngineTestCase):
    def test_always_the_same_first_match_in_manifest_order(self):
        self.write("library/rules/specific.json", rule("specific", "/a", filter="query.x=1"))
        self.write("library/rules/general.json", rule("general", "/a", status=404))
        self.arm(SIMULATOR_ONE, rules=["rules/specific.json", "rules/general.json"])
        for _ in range(3):
            self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a?x=1"), "specific")
            self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a?x=2"), "general")
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/unlisted"))

    def test_rules_are_shared_but_each_simulator_has_its_own_manifest(self):
        self.write("library/rules/a.json", rule("a", "/a"))
        self.arm(SIMULATOR_ONE, rules=["rules/a.json"])
        self.arm(SIMULATOR_TWO, mode="observe", rules=["rules/a.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), "a")
        self.assertIsNone(self.served(SIMULATOR_TWO, "GET", "/a"))

    def test_refuse_rules_act_at_connect_time_only(self):
        self.write("library/rules/down.json", rule("down", "/", kind="refuse", host="down.example.com") | {"endpoint": {"host": "down.example.com"}})
        self.arm(SIMULATOR_ONE, rules=["rules/down.json"])
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/anything", host="down.example.com"))
        self.assertEqual(self.engine.refusing_rule_for_host(SIMULATOR_ONE, "Down.Example.com").name, "down")
        self.assertIsNone(self.engine.refusing_rule_for_host(SIMULATOR_ONE, "up.example.com"))
        self.arm(SIMULATOR_ONE, mode="observe", rules=["rules/down.json"])
        self.assertIsNone(self.engine.refusing_rule_for_host(SIMULATOR_ONE, "down.example.com"))


class DisabledRuleTests(EngineTestCase):
    """A rule whose manifest entry says `{"enabled": false}` is loaded and reported, but never matched or answered."""

    def arm_with_disabled(self, disabled, rules=("rules/specific.json", "rules/general.json"), generation=1, mode="mock"):
        self.write(
            f"udid/{SIMULATOR_ONE}/manifest.json",
            manifest_document(mode=mode, generation=generation, rules=rules, disabled=disabled),
        )

    def setUp(self):
        super().setUp()
        self.write("library/rules/specific.json", rule("specific", "/a", filter="query.x=1"))
        self.write("library/rules/general.json", rule("general", "/a", status=404))

    def test_a_disabled_rule_does_not_answer_and_the_next_matching_rule_does(self):
        self.arm_with_disabled([])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a?x=1"), "specific")
        self.arm_with_disabled(["rules/specific.json"], generation=2)
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a?x=1"), "general")
        self.arm_with_disabled(["rules/specific.json", "rules/general.json"], generation=3)
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/a?x=1"))

    def test_enabling_again_answers_again(self):
        self.arm_with_disabled(["rules/general.json"])
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/a"))
        self.arm_with_disabled([], generation=2)
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), "general")

    def test_the_disabled_state_belongs_to_the_simulator_not_the_shared_rule(self):
        self.arm_with_disabled(["rules/general.json"])
        self.arm(SIMULATOR_TWO, rules=["rules/general.json"])
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/a"))
        self.assertEqual(self.served(SIMULATOR_TWO, "GET", "/a"), "general")

    def test_a_disabled_rule_is_still_loaded_and_reported_with_its_state(self):
        self.arm_with_disabled(["rules/general.json"])
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["rules"], ["specific", "general"])
        self.assertEqual(
            report["ruleStates"],
            [
                {"reference": "rules/specific.json", "name": "specific", "enabled": True},
                {"reference": "rules/general.json", "name": "general", "enabled": False},
            ],
        )
        self.assertEqual(report["errors"], [])

    def test_a_disabled_rule_that_fails_to_load_is_still_reported_as_an_error(self):
        self.write("library/rules/broken.json", {"name": "broken"})
        self.arm_with_disabled(["rules/broken.json"], rules=("rules/broken.json", "rules/general.json"))
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual([error["reference"] for error in report["errors"]], ["rules/broken.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), "general")

    def test_a_disabled_refuse_rule_does_not_refuse_the_connection(self):
        self.write("library/rules/down.json", {"name": "down", "endpoint": {"host": "down.example.com"}, "response": {"kind": "refuse"}})
        self.arm_with_disabled([], rules=("rules/down.json",))
        self.assertEqual(self.engine.refusing_rule_for_host(SIMULATOR_ONE, "down.example.com").name, "down")
        self.arm_with_disabled(["rules/down.json"], rules=("rules/down.json",), generation=2)
        self.assertIsNone(self.engine.refusing_rule_for_host(SIMULATOR_ONE, "down.example.com"))

    def test_a_disabled_standalone_rule_takes_no_part_in_script_ownership_or_violations(self):
        self.write_script_with_one_step()
        self.write("library/rules/home.json", rule("home", "/home", status=204))
        self.write(
            f"udid/{SIMULATOR_ONE}/manifest.json",
            manifest_document(mode="mock", generation=1, scripts=["scripts/one.json"], rules=["rules/home.json"], disabled=["rules/home.json"]),
        )
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "step")  # the script answers; the disabled rule never competes
        decision = self.engine.decide(SIMULATOR_ONE, request("GET", "/home"))  # the script is finished: it owns nothing, the rule is off
        self.assertIsNone(decision)
        self.assertEqual(self.finished_reports[0][0].violations, ())

    def write_script_with_one_step(self):
        self.write("library/rules/step.json", rule("step", "/home", status=200))
        self.write("library/scripts/one.json", {"name": "one", "steps": ["rules/step.json"]})

    def test_a_legacy_manifest_falls_back_to_observe_with_an_error(self):
        self.write(
            f"udid/{SIMULATOR_ONE}/manifest.json",
            {"mode": "mock", "generation": 1, "rules": ["rules/specific.json"], "disabled": ["rules/general.json"]},
        )
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["mode"], "observe")
        self.assertEqual([error["reference"] for error in report["errors"]], ["manifest.json"])
        self.assertIn("legacy manifest format", report["errors"][0]["message"])


class ScriptTests(EngineTestCase):
    def write_script(self, name, steps):
        self.write(f"library/scripts/{name}.json", {"name": name, "steps": steps})

    def test_flow_script_serves_each_step_once_in_order_then_passes_through(self):
        self.write_script("home", [rule("first", "/home", 500), rule("second", "/home", 200)])
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.assertEqual(
            [self.served(SIMULATOR_ONE, "GET", "/home") for _ in range(4)], ["first", "second", None, None]
        )

    def test_loop_step_wraps(self):
        self.write_script("poll", [{"loop": {"steps": [rule("a", "/poll"), rule("b", "/poll"), rule("c", "/poll")]}}])
        self.arm(SIMULATOR_ONE, scripts=["scripts/poll.json"])
        self.assertEqual([self.served(SIMULATOR_ONE, "GET", "/poll") for _ in range(7)], list("abcabca"))

    def test_ordered_state_machine_the_same_endpoint_twice_and_unlisted_apis_untouched(self):
        self.write_script("pay", [rule("cart", "/cart"), rule("pay-one", "/pay"), rule("cart-two", "/cart"), rule("pay-two", "/pay", 500)])
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"])
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/pay"))  # cursor waits on /cart, so /pay is not served
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/unlisted"))  # does not move the cursor
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/cart"), "cart")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/cart"), None)  # waits on /pay now
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/pay"), "pay-one")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/cart"), "cart-two")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/pay"), "pay-two")
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/pay"))  # flow finished

    def test_occurrence_list_with_filters_on_one_endpoint(self):
        self.write_script(
            "paging", [rule("page1", "/list", filter="query.page=1"), rule("page2", "/list", filter="query.page=2")]
        )
        self.arm(SIMULATOR_ONE, scripts=["scripts/paging.json"])
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/list?page=2"))  # out of order
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/list?page=1"), "page1")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/list?page=2"), "page2")

    def test_passthrough_step_is_an_ordering_gate(self):
        self.write_script("gate", [rule("login", "/login", kind="passthrough"), rule("profile", "/profile")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/gate.json"])
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/profile"))
        decision = self.engine.decide(SIMULATOR_ONE, request("GET", "/login"))
        self.assertEqual(decision.rule.response.kind, "passthrough")
        self.assertEqual(decision.step_index, 0)
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/profile"), "profile")

    def test_inline_steps_and_references_can_be_mixed(self):
        self.write("library/rules/shared.json", rule("shared", "/shared"))
        self.write_script("mixed", [{"rule": "rules/shared.json"}, rule("inline", "/inline")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/mixed.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/shared"), "shared")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/inline"), "inline")

    def test_script_beats_standalone_rule_and_a_finished_script_hands_over_to_static_rules(self):
        self.write_script("first-once", [rule("A", "/x", 500)])
        self.write("library/rules/b.json", rule("B", "/x", 200))
        self.arm(SIMULATOR_ONE, scripts=["scripts/first-once.json"], rules=["rules/b.json"])
        self.assertEqual([self.served(SIMULATOR_ONE, "GET", "/x") for _ in range(4)], ["A", "B", "B", "B"])

    def test_cursors_are_per_simulator(self):
        self.write_script("home", [rule("one", "/home"), rule("two", "/home")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.arm(SIMULATOR_TWO, scripts=["scripts/home.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "one")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "two")
        self.assertEqual(self.served(SIMULATOR_TWO, "GET", "/home"), "one")

    def test_two_scripts_on_one_simulator_each_keep_their_own_cursor(self):
        self.write_script("a", [rule("a1", "/a"), rule("a2", "/a")])
        self.write_script("b", [rule("b1", "/b"), rule("b2", "/b")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/a.json", "scripts/b.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/b"), "b1")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), "a1")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/b"), "b2")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), "a2")


class ScriptProgressionTests(EngineTestCase):
    def write_script(self, name, steps):
        self.write(f"library/scripts/{name}.json", {"name": name, "steps": steps})

    def test_an_unexpected_but_listed_endpoint_is_a_violation_that_does_not_move_the_pointer(self):
        self.write_script("pay", [rule("cart", "/cart"), rule("pay", "/pay")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"])
        self.assertEqual(self.violation(SIMULATOR_ONE, "GET", "/pay"), ("GET /cart",))
        self.assertIsNone(self.violation(SIMULATOR_ONE, "GET", "/unlisted"))  # not in the script: ignored, no violation
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/cart"), "cart")
        self.assertEqual(self.violation(SIMULATOR_ONE, "GET", "/cart"), ("GET /pay",))
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/pay"), "pay")
        self.assertIsNone(self.violation(SIMULATOR_ONE, "GET", "/pay"))  # finished: owns nothing

    def test_a_script_owned_endpoint_is_not_answered_by_a_static_rule_while_violated(self):
        self.write_script("pay", [rule("cart", "/cart"), rule("pay", "/pay")])
        self.write("library/rules/static-pay.json", rule("static-pay", "/pay"))
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"], rules=["rules/static-pay.json"])
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/pay"))
        self.assertIsNotNone(self.violation(SIMULATOR_ONE, "GET", "/pay"))
        self.served(SIMULATOR_ONE, "GET", "/cart")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/pay"), "pay")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/pay"), "static-pay")  # finished: the static layer answers

    def test_loop_with_times_repeats_then_the_script_moves_on_and_finishes(self):
        self.write_script("poll", [{"loop": {"times": 2, "steps": [rule("a", "/poll"), rule("b", "/poll")]}}, rule("done", "/done")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/poll.json"])
        self.assertEqual([self.served(SIMULATOR_ONE, "GET", "/poll") for _ in range(4)], ["a", "b", "a", "b"])
        self.assertIsNotNone(self.violation(SIMULATOR_ONE, "GET", "/poll"))  # the loop is over; /done is expected
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/done"), "done")

    def test_decisions_report_step_iteration_and_inner_position(self):
        self.write_script("poll", [rule("first", "/first"), {"loop": {"steps": [rule("a", "/poll"), rule("b", "/poll")]}}])
        self.arm(SIMULATOR_ONE, scripts=["scripts/poll.json"])
        positions = [self.engine.decide(SIMULATOR_ONE, request("GET", path)).position for path in ("/first", "/poll", "/poll", "/poll")]
        self.assertEqual(
            positions,
            [{"step": 0}, {"step": 1, "iteration": 0, "inner": 0}, {"step": 1, "iteration": 0, "inner": 1}, {"step": 1, "iteration": 1, "inner": 0}],
        )

    def test_set_step_allows_any_order_each_rule_up_to_its_times_then_moves_on(self):
        self.write_script(
            "screen",
            [
                {"set": {"rules": [{"rule": rule("banner", "/banner"), "times": 2}, {"rule": rule("feed", "/feed")}]}},
                rule("done", "/done"),
            ],
        )
        self.arm(SIMULATOR_ONE, scripts=["scripts/screen.json"])
        self.assertEqual(self.violation(SIMULATOR_ONE, "GET", "/done"), ("GET /banner", "GET /feed"))
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/banner"), "banner")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/feed"), "feed")
        feed_violation = self.violation_of(SIMULATOR_ONE, "GET", "/feed")  # feed is used up while one banner is left
        self.assertIsInstance(feed_violation, SetCountViolation)
        self.assertEqual((feed_violation.rule_name, feed_violation.allowed, feed_violation.observed), ("feed", 1, 2))
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/banner"), "banner")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/done"), "done")

    def test_set_inside_a_loop_resets_its_counts_every_pass(self):
        self.write_script(
            "tick",
            [{"loop": {"times": 2, "steps": [{"set": {"rules": [{"rule": rule("a", "/a")}, {"rule": rule("b", "/b")}]}}, rule("end", "/end")]}}],
        )
        self.arm(SIMULATOR_ONE, scripts=["scripts/tick.json"])
        order = [("/b", "b"), ("/a", "a"), ("/end", "end"), ("/a", "a"), ("/b", "b"), ("/end", "end")]
        self.assertEqual([self.served(SIMULATOR_ONE, "GET", path) for path, _ in order], [name for _, name in order])
        self.assertIsNone(self.violation(SIMULATOR_ONE, "GET", "/a"))  # finished after two passes

    def test_duplicate_rules_in_a_set_are_a_load_error_even_through_references(self):
        self.write("library/rules/a.json", rule("a", "/a"))
        self.write_script("dupes", [{"set": {"rules": [{"rule": "rules/a.json"}, {"rule": rule("a-again", "/a")}]}}])
        self.arm(SIMULATOR_ONE, scripts=["scripts/dupes.json"])
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["scripts"], [])
        self.assertIn("duplicate rule in the set", report["errors"][0]["message"])
        self.assertIn("steps[0].set.rules[1]", report["errors"][0]["message"])

    def test_same_endpoint_with_different_filters_is_unique_in_a_set_but_the_same_filter_is_a_duplicate(self):
        self.write_script(
            "distinct",
            [{"set": {"rules": [{"rule": rule("page1", "/list", filter="query.page=1")}, {"rule": rule("page2", "/list", filter="query.page=2")}]}}],
        )
        self.write_script(
            "same",
            [{"set": {"rules": [{"rule": rule("page1", "/list", filter="query.page=1")}, {"rule": rule("again", "/list", filter="query.page=1")}]}}],
        )
        self.arm(SIMULATOR_ONE, scripts=["scripts/distinct.json", "scripts/same.json"])
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["scripts"], ["distinct"])
        self.assertEqual([error["reference"] for error in report["errors"]], ["scripts/same.json"])
        self.assertIn("duplicate rule in the set", report["errors"][0]["message"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/list?page=2"), "page2")  # any order
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/list?page=1"), "page1")

    def test_bad_script_shapes_are_load_errors(self):
        bad_scripts = {
            "kind": {"kind": "flow", "steps": [rule("a", "/a")]},
            "nested": {"steps": [{"loop": {"steps": [{"loop": {"steps": [rule("a", "/a")]}}]}}]},
            "empty-loop": {"steps": [{"loop": {"steps": []}}]},
            "empty-set": {"steps": [{"set": {"rules": []}}]},
            "zero-times": {"steps": [{"set": {"rules": [{"rule": rule("a", "/a"), "times": 0}]}}]},
            "loop-times": {"steps": [{"loop": {"times": 1.5, "steps": [rule("a", "/a")]}}]},
            "refuse": {"steps": [rule("down", "/", kind="refuse") | {"endpoint": {"host": "down.example.com"}}]},
        }
        for name, content in bad_scripts.items():
            self.write(f"library/scripts/{name}.json", content)
        self.arm(SIMULATOR_ONE, scripts=[f"scripts/{name}.json" for name in bad_scripts])
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["scripts"], [])
        self.assertEqual({error["reference"] for error in report["errors"]}, {f"scripts/{name}.json" for name in bad_scripts})

    def test_two_scripts_a_violation_in_one_is_overridden_by_an_answer_from_the_other(self):
        self.write_script("a", [rule("a1", "/x"), rule("a2", "/y")])
        self.write_script("b", [rule("b1", "/y")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/a.json", "scripts/b.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/y"), "b1")  # script a would violate, script b answers



class WatchTests(EngineTestCase):
    """A script's top-level `watch` list: tagging only, exclusive with the steps."""

    def write_script(self, name, steps, watch=None):
        content = {"name": name, "steps": steps}
        if watch is not None:
            content["watch"] = watch
        self.write(f"library/scripts/{name}.json", content)

    @staticmethod
    def watch(name, path, method="GET", filter=None):  # noqa: A002
        raw = {"name": name, "endpoint": {"method": method, "host": "api.example.com", "path": path}}
        if filter:
            raw["filter"] = filter
        return raw

    def watched(self, simulator_udid, method, path_and_query):
        return list(self.engine.watch_hits(simulator_udid, request(method, path_and_query)))

    def test_a_watch_tags_traffic_but_never_answers_advances_or_violates(self):
        self.write_script("pay", [rule("cart", "/cart"), rule("pay", "/pay")], watch=[self.watch("profile-seen", "/profile")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"])
        for _ in range(3):  # at any time, any number of times
            self.assertEqual(self.watched(SIMULATOR_ONE, "GET", "/profile"), [{"script": "pay", "rule": "profile-seen"}])
            self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/profile"))
            self.assertIsNone(self.violation(SIMULATOR_ONE, "GET", "/profile"))
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/cart"), "cart")  # the pointer never moved
        self.assertEqual(self.watched(SIMULATOR_ONE, "GET", "/profile"), [{"script": "pay", "rule": "profile-seen"}])
        self.assertEqual(self.engine.decide(SIMULATOR_ONE, request("GET", "/pay")).position, {"step": 1})
        self.assertEqual(self.watched(SIMULATOR_ONE, "GET", "/cart"), [])

    def test_a_watched_endpoint_falls_through_to_a_static_rule(self):
        self.write_script("pay", [rule("cart", "/cart")], watch=[self.watch("profile-seen", "/profile")])
        self.write("library/rules/profile.json", rule("static-profile", "/profile"))
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"], rules=["rules/profile.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/profile"), "static-profile")
        self.assertEqual(len(self.watched(SIMULATOR_ONE, "GET", "/profile")), 1)

    def test_no_tag_once_the_script_is_finished_or_when_not_in_mock_mode(self):
        self.write_script("pay", [rule("cart", "/cart")], watch=[self.watch("profile-seen", "/profile")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"])
        self.assertEqual(len(self.watched(SIMULATOR_ONE, "GET", "/profile")), 1)
        self.served(SIMULATOR_ONE, "GET", "/cart")  # last step done: finished
        self.assertEqual(self.watched(SIMULATOR_ONE, "GET", "/profile"), [])
        for mode in ("observe", "off"):
            with self.subTest(mode=mode):
                self.arm(SIMULATOR_TWO, mode=mode, scripts=["scripts/pay.json"])
                self.assertEqual(self.watched(SIMULATOR_TWO, "GET", "/profile"), [])

    def test_watch_by_reference_and_inline_without_a_response(self):
        self.write("library/rules/profile.json", rule("profile-rule", "/profile"))
        self.write_script("pay", [rule("cart", "/cart")], watch=["rules/profile.json", self.watch("inline", "/other")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"])
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["errors"], [])
        self.assertEqual(self.watched(SIMULATOR_ONE, "GET", "/profile"), [{"script": "pay", "rule": "profile-rule"}])
        self.assertEqual(self.watched(SIMULATOR_ONE, "GET", "/other"), [{"script": "pay", "rule": "inline"}])

    def test_a_watch_honours_its_filter(self):
        self.write_script(
            "pay", [rule("cart", "/cart")], watch=[self.watch("only-one", "/profile", filter="query.id=1")]
        )
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"])
        self.assertEqual(len(self.watched(SIMULATOR_ONE, "GET", "/profile?id=1")), 1)
        self.assertEqual(self.watched(SIMULATOR_ONE, "GET", "/profile?id=2"), [])

    def test_a_watched_endpoint_cannot_also_be_a_step_anywhere(self):
        shapes = {
            "rule-step": [rule("cart", "/cart"), rule("again", "/profile")],
            "set-entry": [rule("cart", "/cart"), {"set": {"rules": [{"rule": rule("again", "/profile")}]}}],
            "loop-body": [{"loop": {"steps": [rule("again", "/profile")]}}],
            "different-filter": [rule("again", "/profile", filter="query.id=1")],
        }
        for name, steps in shapes.items():
            self.write_script(name, steps, watch=[self.watch("profile-seen", "/profile")])
        self.arm(SIMULATOR_ONE, scripts=[f"scripts/{name}.json" for name in shapes])
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["scripts"], [])
        self.assertEqual({error["reference"] for error in report["errors"]}, {f"scripts/{name}.json" for name in shapes})
        self.assertIn("exclusive", report["errors"][0]["message"])

    def test_two_watches_with_the_same_endpoint_but_different_filters_are_fine(self):
        self.write_script(
            "pay",
            [rule("cart", "/cart")],
            watch=[self.watch("one", "/profile", filter="query.id=1"), self.watch("two", "/profile", filter="query.id=2")],
        )
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"])
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["errors"], [])
        self.assertEqual(self.watched(SIMULATOR_ONE, "GET", "/profile?id=2"), [{"script": "pay", "rule": "two"}])

    def test_bad_watches_are_load_errors(self):
        bad_scripts = {
            "duplicate": {"steps": [rule("a", "/a")], "watch": [self.watch("w1", "/w"), self.watch("w2", "/w")]},
            "duplicate-with-filter": {
                "steps": [rule("a", "/a")],
                "watch": [self.watch("w1", "/w", filter="query.id=1"), self.watch("w2", "/w", filter="query.id=1")],
            },
            "empty": {"steps": [rule("a", "/a")], "watch": []},
            "not-a-list": {"steps": [rule("a", "/a")], "watch": self.watch("w", "/w")},
            "watch-in-steps": {"steps": [rule("a", "/a"), {"watch": self.watch("w", "/w")}]},
        }
        for name, content in bad_scripts.items():
            self.write(f"library/scripts/{name}.json", content)
        self.arm(SIMULATOR_ONE, scripts=[f"scripts/{name}.json" for name in bad_scripts])
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["scripts"], [])
        self.assertEqual({error["reference"] for error in report["errors"]}, {f"scripts/{name}.json" for name in bad_scripts})


class ViolationReportTests(EngineTestCase):
    """Two kinds of violation, each its own data, and the report written when a script finishes."""

    def write_script(self, name, steps):
        self.write(f"library/scripts/{name}.json", {"name": name, "steps": steps})

    def reports(self, simulator_udid=SIMULATOR_ONE):
        """The `report` lines of the reports the engine finished for one simulator (seq is the order of finishing)."""
        finished = [report for report, _flow_id in self.finished_reports if report.simulator_udid == simulator_udid]
        return [report.to_session_line(index + 1, lambda flow_id: None) for index, report in enumerate(finished)]

    def test_out_of_order_is_its_own_kind_with_position_and_expectation(self):
        self.write_script("pay", [rule("cart", "/cart"), rule("pay", "/pay")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"])
        found = self.violation_of(SIMULATOR_ONE, "GET", "/pay")
        self.assertIsInstance(found, OutOfOrderViolation)
        self.assertEqual((found.call, found.position, found.expected), ("GET /pay", {"step": 0}, ("GET /cart",)))
        self.assertEqual(found.to_annotation(), {"script": "pay", "kind": "out_of_order", "expected": ["GET /cart"]})

    def test_set_count_exceeded_is_its_own_kind_and_keeps_counting(self):
        self.write_script("screen", [{"set": {"rules": [{"rule": rule("banner", "/banner"), "times": 2}, {"rule": rule("feed", "/feed")}]}}, rule("done", "/done")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/screen.json"])
        self.served(SIMULATOR_ONE, "GET", "/feed")
        found = [self.violation_of(SIMULATOR_ONE, "GET", "/feed") for _ in range(2)]
        self.assertTrue(all(isinstance(item, SetCountViolation) for item in found))
        self.assertEqual([(item.allowed, item.observed) for item in found], [(1, 2), (1, 3)])
        self.assertEqual(found[0].to_annotation(), {"script": "screen", "kind": "set_count_exceeded", "rule": "feed", "allowed": 1, "observed": 2})

    def test_calling_a_set_rule_again_after_its_set_completed_is_still_a_set_count_violation(self):
        self.write_script("screen", [{"set": {"rules": [{"rule": rule("banner", "/banner"), "times": 2}]}}, rule("done", "/done")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/screen.json"])
        self.served(SIMULATOR_ONE, "GET", "/banner")
        self.served(SIMULATOR_ONE, "GET", "/banner")  # the set is complete, the pointer expects /done
        found = self.violation_of(SIMULATOR_ONE, "GET", "/banner")
        self.assertIsInstance(found, SetCountViolation)
        self.assertEqual((found.position, found.allowed, found.observed), ({"step": 0}, 2, 3))
        self.assertIsInstance(self.violation_of(SIMULATOR_ONE, "GET", "/banner"), SetCountViolation)
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/done"), "done")
        self.assertIsNone(self.violation_of(SIMULATOR_ONE, "GET", "/banner"))  # finished: owns nothing

    def test_a_different_endpoint_inside_a_loop_is_just_out_of_order_and_pass_counts_are_not_judged(self):
        self.write_script("poll", [{"loop": {"times": 2, "steps": [rule("a", "/a"), rule("b", "/b")]}}, rule("end", "/end")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/poll.json"])
        self.served(SIMULATOR_ONE, "GET", "/a")
        found = self.violation_of(SIMULATOR_ONE, "GET", "/end")
        self.assertIsInstance(found, OutOfOrderViolation)
        self.assertEqual((found.position, found.expected), ({"step": 0, "iteration": 0, "inner": 1}, ("GET /b",)))

    def test_a_finished_script_writes_a_report_with_every_violation(self):
        self.write_script("pay", [rule("cart", "/cart"), {"set": {"rules": [{"rule": rule("pay", "/pay"), "times": 2}]}}])
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"], generation=3)
        self.violation_of(SIMULATOR_ONE, "GET", "/pay")  # out of order
        self.served(SIMULATOR_ONE, "GET", "/cart")
        self.assertEqual(self.reports(), [])  # not finished yet: no report
        self.served(SIMULATOR_ONE, "GET", "/pay")
        self.served(SIMULATOR_ONE, "GET", "/pay")  # finished here
        (report,) = self.reports()
        self.assertEqual((report["script"], report["udid"], report["generation"], report["status"]), ("pay", SIMULATOR_ONE, 3, "finished"))
        self.assertFalse(report["passed"])
        self.assertEqual(len(report["answeredCalls"]), 3)
        self.assertEqual([violation["kind"] for violation in report["violations"]], ["out_of_order"])
        self.assertEqual(report["violationCounts"], {"out_of_order": 1})
        self.assertEqual(report["violations"][0]["expected"], ["GET /cart"])
        self.assertLessEqual(report["startedAt"], report["finishedAt"])
        self.violation_of(SIMULATOR_ONE, "GET", "/pay")  # after the end: no new report, nothing logged
        self.assertEqual(len(self.reports()), 1)

    def test_a_clean_run_reports_passed_and_a_restart_writes_a_second_report(self):
        self.write_script("one", [rule("a", "/a")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/one.json"], generation=1)
        self.served(SIMULATOR_ONE, "GET", "/a")
        self.arm(SIMULATOR_ONE, scripts=["scripts/one.json"], generation=2)
        self.served(SIMULATOR_ONE, "GET", "/a")
        first, second = sorted(self.reports(), key=lambda report: report["generation"])
        self.assertTrue(first["passed"] and second["passed"])
        self.assertEqual((first["violations"], first["violationCounts"], second["generation"]), ([], {}, 2))

    def test_a_violation_another_script_answers_is_not_logged_but_each_owning_script_logs_its_own(self):
        self.write_script("a", [rule("a1", "/x"), rule("a2", "/y")])
        self.write_script("b", [rule("b1", "/y")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/a.json", "scripts/b.json"])
        self.served(SIMULATOR_ONE, "GET", "/y")  # b answers, a's would-be violation is not logged
        self.served(SIMULATOR_ONE, "GET", "/x")
        self.served(SIMULATOR_ONE, "GET", "/y")  # a finishes
        (report_a,) = [report for report in self.reports() if report["script"] == "a"]
        self.assertTrue(report_a["passed"])


class ReArmingTests(EngineTestCase):
    def setUp(self):
        super().setUp()
        self.write("library/scripts/home.json", {"name": "home", "steps": [rule("one", "/home"), rule("two", "/home")]})
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])

    def test_generation_bump_restarts_the_cursor(self):
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "one")
        self.arm(SIMULATOR_ONE, generation=1, scripts=["scripts/home.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "one")

    def test_rewriting_the_manifest_without_a_new_generation_keeps_the_cursor(self):
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "one")
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "two")

    def test_changing_the_script_definition_restarts_the_cursor(self):
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "one")
        self.write("library/scripts/home.json", {"name": "home", "steps": [rule("uno", "/home"), rule("dos", "/home")]})
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "uno")

    def test_whitespace_only_rewrite_of_the_script_does_not_restart(self):
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "one")
        path = self.data_root / "library/scripts/home.json"
        path.write_text(json.dumps(json.loads(path.read_text()), indent=4))
        os.utime(path, ns=(self.modification_counter + 5_000_000, self.modification_counter + 5_000_000))
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "two")

    def test_editing_a_referenced_rule_file_applies_next_hit_without_a_reset(self):
        self.write("library/rules/step-one.json", rule("step-one", "/home"))
        self.write("library/rules/step-two.json", rule("step-two", "/home", 200))
        self.write("library/scripts/referenced.json", {"name": "referenced", "steps": [{"rule": "rules/step-one.json"}, {"rule": "rules/step-two.json"}]})
        self.arm(SIMULATOR_ONE, scripts=["scripts/referenced.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "step-one")
        self.write("library/rules/step-two.json", rule("step-two-edited", "/home", 503))
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "step-two-edited")

    def test_unlisting_then_relisting_a_script_starts_it_again(self):
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "one")
        self.arm(SIMULATOR_ONE, scripts=[])
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/home"))
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/home"), "one")

    def test_pointing_a_standalone_rule_at_another_file_switches_the_response(self):
        self.write("library/rules/ok.json", rule("ok", "/profile"))
        self.write("library/rules/broken.json", rule("broken", "/profile", 500))
        self.arm(SIMULATOR_ONE, rules=["rules/ok.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/profile"), "ok")
        self.arm(SIMULATOR_ONE, rules=["rules/broken.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/profile"), "broken")


class LoadErrorTests(EngineTestCase):
    def test_a_bad_file_is_reported_and_left_out_but_the_rest_still_loads(self):
        self.write("library/rules/good.json", rule("good", "/good"))
        self.write("library/rules/bad-regex.json", rule("bad", "/x", filter="nonsense"))
        (self.data_root / "library/rules/not-json.json").write_text("{nope")
        self.write("library/scripts/bad-step.json", {"steps": [rule("fine", "/fine"), {"rule": "rules/missing.json"}]})
        self.arm(
            SIMULATOR_ONE,
            scripts=["scripts/bad-step.json", "scripts/missing.json"],
            rules=["rules/bad-regex.json", "rules/not-json.json", "rules/good.json"],
        )
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["rules"], ["good"])
        self.assertEqual(report["scripts"], [])
        failed_references = {error["reference"] for error in report["errors"]}
        self.assertEqual(
            failed_references,
            {"scripts/bad-step.json", "scripts/missing.json", "rules/bad-regex.json", "rules/not-json.json"},
        )
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/good"), "good")
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/fine"))

    def test_an_invalid_reference_in_the_manifest_invalidates_the_whole_manifest(self):
        self.write("library/rules/good.json", rule("good", "/good"))
        self.arm(SIMULATOR_ONE, rules=["rules/good.json", "../outside.json"])
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["mode"], "observe")
        self.assertEqual(report["rules"], [])
        self.assertEqual([error["reference"] for error in report["errors"]], ["manifest.json"])
        self.assertIn("manifest.json.rules['../outside.json']", report["errors"][0]["message"])

    def test_error_messages_name_the_json_location(self):
        self.write("library/rules/bad.json", rule("bad", "/x", filter="nonsense"))
        self.arm(SIMULATOR_ONE, rules=["rules/bad.json"])
        message = load_report(self.engine, SIMULATOR_ONE)["errors"][0]["message"]
        self.assertIn("bad.json.filter", message)
        self.assertIn("invalid filter", message)

    def test_invalid_manifest_falls_back_to_observe_with_an_error(self):
        (self.data_root / "udid" / SIMULATOR_ONE).mkdir(parents=True)
        (self.data_root / "udid" / SIMULATOR_ONE / "manifest.json").write_text(json.dumps({"mode": "chaos"}))
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["mode"], "observe")
        self.assertEqual(len(report["errors"]), 1)
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/a"))

    def test_fixing_a_broken_file_activates_it_on_the_next_request(self):
        self.write("library/rules/a.json", {"name": "a"})  # missing endpoint and response
        self.arm(SIMULATOR_ONE, rules=["rules/a.json"])
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/a"))
        self.assertEqual(len(load_report(self.engine, SIMULATOR_ONE)["errors"]), 1)
        self.write("library/rules/a.json", rule("a", "/a"))
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), "a")
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["errors"], [])

    def test_a_manifest_created_later_is_noticed(self):
        self.assertEqual(self.engine.mode_for(SIMULATOR_ONE), "observe")
        self.write("library/rules/a.json", rule("a", "/a"))
        self.arm(SIMULATOR_ONE, rules=["rules/a.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), "a")

    def test_response_body_file_must_exist_and_stay_inside_bodies(self):
        raw = rule("file", "/file")
        raw["response"]["body"] = {"file": "page.json"}
        self.write("library/rules/file.json", raw)
        self.arm(SIMULATOR_ONE, rules=["rules/file.json"])
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["rules"], [])
        self.write("library/bodies/page.json", {"ok": True})
        self.write("library/rules/file.json", raw)  # touch so the rule file is re-read
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["rules"], ["file"])
        raw["response"]["body"] = {"file": "../rules/file.json"}
        self.write("library/rules/file.json", raw)
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["rules"], [])


class FilterTests(EngineTestCase):
    def test_a_rule_needs_its_endpoint_and_its_filter(self):
        self.write("library/rules/a.json", rule("a", "/a", filter="header.x-channel=ios & query.page=2"))
        self.arm(SIMULATOR_ONE, rules=["rules/a.json"])
        decide = lambda method, path, headers: self.engine.decide(SIMULATOR_ONE, request(method, path, headers=headers))  # noqa: E731
        self.assertEqual(decide("GET", "/a?page=2", {"X-Channel": "ios"}).rule.name, "a")
        self.assertIsNone(decide("GET", "/a?page=2", {"X-Channel": "android"}))
        self.assertIsNone(decide("GET", "/b?page=2", {"X-Channel": "ios"}))  # right filter, wrong endpoint
        self.assertIsNone(decide("POST", "/a?page=2", {"X-Channel": "ios"}))

    def test_an_invalid_filter_fails_only_its_own_rule(self):
        self.write("library/rules/bad.json", rule("bad", "/a", filter="nonsense"))
        self.write("library/rules/good.json", rule("good", "/b", filter="query.x=1"))
        self.arm(SIMULATOR_ONE, rules=["rules/bad.json", "rules/good.json"])
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["rules"], ["good"])
        self.assertEqual([error["reference"] for error in report["errors"]], ["rules/bad.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/b?x=1"), "good")

    def test_without_a_filter_factory_a_rule_with_a_filter_fails_to_load(self):
        engine = Engine(self.data_root)
        self.write("library/rules/filtered.json", rule("filtered", "/a", filter="query.x=1"))
        self.write("library/rules/plain.json", rule("plain", "/b"))
        self.arm(SIMULATOR_ONE, rules=["rules/filtered.json", "rules/plain.json"])
        report = load_report(engine, SIMULATOR_ONE)
        self.assertEqual(report["rules"], ["plain"])
        self.assertIn("no filter factory", report["errors"][0]["message"])

    def test_a_request_to_a_script_owned_endpoint_that_fails_the_steps_filter_is_not_owned(self):
        self.write_script_file("pay", [rule("cart-ios", "/cart", filter="header.x-channel=ios"), rule("pay", "/pay")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/pay.json"])
        # /cart without the header is not what the step owns: no violation, and nothing answers it
        decision = self.engine.decide(SIMULATOR_ONE, request("GET", "/cart", headers={"X-Channel": "android"}))
        self.assertIsNone(decision)
        # while /pay out of turn IS owned (the pointer is still on step 0)
        self.assertIsInstance(self.violation_of(SIMULATOR_ONE, "GET", "/pay"), OutOfOrderViolation)
        self.assertEqual(self.engine.decide(SIMULATOR_ONE, request("GET", "/cart", headers={"X-Channel": "ios"})).rule.name, "cart-ios")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/pay"), "pay")

    def test_set_counting_uses_the_filter(self):
        self.write_script_file(
            "paging",
            [{"set": {"rules": [{"rule": rule("page1", "/list", filter="query.page=1")}, {"rule": rule("page2", "/list", filter="query.page=2")}]}}],
        )
        self.arm(SIMULATOR_ONE, scripts=["scripts/paging.json"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/list?page=1"), "page1")
        self.assertIsInstance(self.violation_of(SIMULATOR_ONE, "GET", "/list?page=1"), SetCountViolation)  # page1 is used up
        self.assertIsNone(self.violation_of(SIMULATOR_ONE, "GET", "/list?page=3"))  # no step claims page 3: not owned
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/list?page=2"), "page2")

    def write_script_file(self, name, steps):
        self.write(f"library/scripts/{name}.json", {"name": name, "steps": steps})


class DuplicateRuleTests(EngineTestCase):
    """One tier lists no two rules with the same endpoint AND filter (the first match would always win): the later one is a load error."""

    def setUp(self):
        super().setUp()
        self.write("library/rules/first.json", rule("first", "/a"))
        self.write("library/rules/second.json", rule("second", "/a", status=404))

    def test_a_manifest_with_two_references_for_the_same_address_reports_the_later_one(self):
        self.arm(SIMULATOR_ONE, rules=["rules/first.json", "rules/second.json"])
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual([error["reference"] for error in report["errors"]], ["rules/second.json"])
        message = report["errors"][0]["message"]
        self.assertIn("duplicate rule: same endpoint and filter as rules/first.json", message)
        self.assertIn("GET api.example.com/a", message)
        self.assertEqual(report["rules"], ["first"])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), "first")

    def test_the_same_reference_listed_twice_is_a_duplicate(self):
        # A keyed manifest cannot list one reference twice: the later entry wins, and there is no duplicate to report.
        self.write(
            f"udid/{SIMULATOR_ONE}/manifest.json",
            json.loads(
                '{"mode": "mock", "generation": 1, "scripts": {},'
                ' "rules": {"rules/first.json": {"enabled": true}, "rules/first.json": {"enabled": false}}}'
            ),
        )
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["ruleStates"], [{"reference": "rules/first.json", "name": "first", "enabled": False}])

    def test_the_message_names_the_filter(self):
        self.write("library/rules/filtered-one.json", rule("one", "/a", filter="query.x=1"))
        self.write("library/rules/filtered-two.json", rule("two", "/a", filter="query.x=1"))
        self.arm(SIMULATOR_ONE, rules=["rules/filtered-one.json", "rules/filtered-two.json"])
        self.assertIn("filter 'query.x=1'", load_report(self.engine, SIMULATOR_ONE)["errors"][0]["message"])

    def test_the_same_endpoint_with_different_filters_or_one_without_is_allowed(self):
        self.write("library/rules/page1.json", rule("page1", "/a", filter="query.page=1"))
        self.write("library/rules/page2.json", rule("page2", "/a", filter="query.page=2"))
        self.arm(SIMULATOR_ONE, rules=["rules/page1.json", "rules/page2.json", "rules/first.json"])
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["errors"], [])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a?page=2"), "page2")
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), "first")

    def test_a_different_method_host_or_path_is_not_a_duplicate(self):
        self.write("library/rules/post.json", rule("post", "/a", method="POST"))
        self.write("library/rules/host.json", rule("host", "/a", host="other.example.com"))
        self.write("library/rules/path.json", rule("path", "/b"))
        self.arm(SIMULATOR_ONE, rules=["rules/first.json", "rules/post.json", "rules/host.json", "rules/path.json"])
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["errors"], [])

    def test_a_disabled_rule_still_counts_for_the_duplicate_check(self):
        self.write(
            f"udid/{SIMULATOR_ONE}/manifest.json",
            manifest_document(
                mode="mock", generation=1, rules=("rules/first.json", "rules/second.json"), disabled=("rules/first.json",)
            ),
        )
        report = load_report(self.engine, SIMULATOR_ONE)
        self.assertEqual([error["reference"] for error in report["errors"]], ["rules/second.json"])
        self.assertEqual(report["ruleStates"], [{"reference": "rules/first.json", "name": "first", "enabled": False}])

    def test_a_scripts_rules_and_the_standalone_rules_are_separate_tiers(self):
        self.write("library/scripts/s.json", {"name": "s", "steps": ["rules/first.json"]})
        self.arm(SIMULATOR_ONE, scripts=["scripts/s.json"], rules=["rules/second.json"])
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["errors"], [])

    def test_the_global_tier_reports_a_duplicate_reference_or_inline_rule(self):
        self.write("global.json", {"rules": ["rules/first.json", "rules/second.json", rule("inline", "/a"), rule("other", "/other")]})
        report = self.engine.global_report()
        self.assertEqual(report["rules"], ["first", "other"])
        self.assertEqual([error["reference"] for error in report["errors"]], ["rules/second.json", "global.json.rules[2]"])
        self.assertIn("same endpoint and filter as rules/first.json", report["errors"][0]["message"])
        self.assertIn("same endpoint and filter as rules/first.json", report["errors"][1]["message"])

    def test_the_global_tier_allows_the_same_endpoint_with_a_different_filter_and_a_standalone_twin(self):
        self.write("global.json", {"rules": [rule("a1", "/a", filter="query.x=1"), rule("a2", "/a", filter="query.x=2"), rule("a3", "/a")]})
        self.arm(SIMULATOR_ONE, rules=["rules/first.json"])  # the same address as global a3: different tiers, no conflict
        self.assertEqual(self.engine.global_report()["errors"], [])
        self.assertEqual(load_report(self.engine, SIMULATOR_ONE)["errors"], [])

    def test_a_check_manifest_and_write_global_refuse_duplicates(self):
        library = self.engine.library
        manifest, errors = library.check_manifest(manifest_document(rules=("rules/first.json", "rules/second.json")))
        self.assertIsNotNone(manifest)
        self.assertEqual([reference for reference, _ in errors], ["rules/second.json"])
        errors = library.write_global({"rules": ["rules/first.json", "rules/second.json"]})
        self.assertEqual([reference for reference, _ in errors], ["rules/second.json"])
        self.assertFalse((self.data_root / "global.json").exists())


class GlobalTierTests(EngineTestCase):
    def write_global(self, rules):
        self.write("global.json", {"rules": rules})

    def test_order_script_then_rule_then_global_then_passthrough(self):
        self.write("library/scripts/s.json", {"name": "s", "steps": [rule("script-answer", "/x")]})
        self.write("library/rules/standalone.json", rule("standalone-answer", "/x"))
        self.write_global([rule("global-answer", "/x")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/s.json"], rules=["rules/standalone.json"])
        self.assertEqual(
            [self.served(SIMULATOR_ONE, "GET", "/x") for _ in range(2)], ["script-answer", "standalone-answer"]
        )  # script finished after its one step; the standalone rule now wins over the global one
        self.arm(SIMULATOR_ONE, generation=1, rules=[])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/x"), "global-answer")
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/unlisted"))
        decision = self.engine.decide(SIMULATOR_ONE, request("GET", "/x"))
        self.assertEqual((decision.origin, decision.origin_name), ("global", "global-answer"))

    def test_every_mock_simulator_gets_it_and_a_script_violation_still_beats_it(self):
        self.write("library/scripts/s.json", {"name": "s", "steps": [rule("first", "/a"), rule("second", "/b")]})
        self.write_global([rule("global-b", "/b")])
        self.arm(SIMULATOR_ONE, scripts=["scripts/s.json"])
        self.arm(SIMULATOR_TWO)
        self.assertEqual(self.served(SIMULATOR_TWO, "GET", "/b"), "global-b")
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/b"))  # the script owns /b: violation, the global tier is skipped
        self.assertIsInstance(self.violation_of(SIMULATOR_ONE, "GET", "/b"), OutOfOrderViolation)

    def test_not_applied_in_observe_or_off(self):
        self.write_global([rule("global-a", "/a")])
        for mode, expected in (("observe", None), ("off", None), ("mock", "global-a")):
            with self.subTest(mode=mode):
                self.arm(SIMULATOR_ONE, mode=mode)
                self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a"), expected)

    def test_global_rules_are_references_or_inline_and_honour_filters(self):
        self.write("library/rules/ref.json", rule("by-reference", "/ref", filter="query.v=1"))
        self.write_global(["rules/ref.json", rule("inline", "/inline")])
        self.arm(SIMULATOR_ONE)
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/ref?v=1"), "by-reference")
        self.assertIsNone(self.served(SIMULATOR_ONE, "GET", "/ref?v=2"))
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/inline"), "inline")
        self.assertEqual(self.engine.global_report(), {"rules": ["by-reference", "inline"], "errors": []})

    def test_global_rules_have_no_state(self):
        self.write_global([rule("always", "/a")])
        self.arm(SIMULATOR_ONE)
        self.assertEqual([self.served(SIMULATOR_ONE, "GET", "/a") for _ in range(3)], ["always"] * 3)

    def test_the_file_is_reloaded_when_it_changes_and_load_errors_are_reported(self):
        self.arm(SIMULATOR_ONE)
        self.assertEqual(self.engine.global_report(), {"rules": [], "errors": []})  # no file is fine
        self.write_global([rule("good", "/good"), rule("bad-filter", "/bad", filter="nonsense"), "rules/missing.json", rule("down", "/", kind="refuse")])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/good"), "good")
        report = self.engine.global_report()
        self.assertEqual(report["rules"], ["good"])
        self.assertEqual(len(report["errors"]), 3)  # the invalid filter, the missing reference and the refuse rule
        self.assertIn("rules[1].filter", report["errors"][0]["message"])
        (self.data_root / "global.json").write_text("{nope")
        self.assertEqual(self.engine.global_report()["rules"], [])
        self.assertEqual(self.engine.global_report()["errors"][0]["reference"], "global.json")
        self.write_global([rule("fixed", "/good")])
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/good"), "fixed")

    def test_unknown_keys_in_global_json_are_a_load_error(self):
        self.write("global.json", {"rules": [], "scripts": []})
        self.assertEqual(self.engine.global_report()["rules"], [])
        self.assertIn("unknown key", self.engine.global_report()["errors"][0]["message"])

    def test_read_and_atomic_write(self):
        self.assertEqual(self.engine.read_global(), {"rules": []})
        definition = {"rules": [rule("a", "/a", filter="query.x=1")]}
        self.assertEqual(self.engine.write_global(definition), ())
        self.assertEqual(self.engine.read_global(), definition)
        self.assertEqual(sorted(path.name for path in self.data_root.iterdir() if path.name.startswith(".")), [])  # no temp file left behind
        self.arm(SIMULATOR_ONE)
        self.assertEqual(self.served(SIMULATOR_ONE, "GET", "/a?x=1"), "a")

    def test_an_invalid_write_changes_nothing_and_returns_the_errors(self):
        self.engine.write_global({"rules": [rule("a", "/a")]})
        errors = self.engine.write_global({"rules": [rule("fine", "/b"), rule("bad", "/c", filter="nonsense")]})
        self.assertEqual(len(errors), 1)
        self.assertIn("invalid filter", errors[0][1])
        self.assertEqual(self.engine.read_global(), {"rules": [rule("a", "/a")]})
        self.assertTrue(self.engine.write_global("not an object"))
        self.assertTrue(self.engine.write_global({"rules": "nope"}))
        self.assertEqual(self.engine.read_global(), {"rules": [rule("a", "/a")]})


if __name__ == "__main__":
    unittest.main()
