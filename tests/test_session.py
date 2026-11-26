import json
import unittest
from types import SimpleNamespace
from unittest import mock

from sim_proxy.session import SessionLog
from tests.support import SIMULATOR_ONE, SIMULATOR_TWO, DataRootTestCase, exchange_fields, fake_flow

DEFAULT_FILE_NAME = "session.ndjson"


def read_lines(path):
    return [json.loads(text) for text in path.read_text().splitlines()]


class SessionStoreTests(DataRootTestCase):
    def test_sequence_numbers_start_at_one_per_simulator_and_ascend(self):
        first = self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a"))
        second = self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("b"))
        other = self.session_store.append_exchange(SIMULATOR_TWO, exchange_fields("c"))
        self.assertEqual((first["seq"], second["seq"], other["seq"]), (1, 2, 1))
        self.assertEqual([line["seq"] for line in read_lines(self.session_store.log_path(SIMULATOR_ONE))], [1, 2])

    def test_the_file_is_the_one_default_file_per_simulator_with_owner_only_access(self):
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a"))
        path = self.data_root / "session" / SIMULATOR_ONE / DEFAULT_FILE_NAME
        self.assertTrue(path.is_file())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sorted(entry.name for entry in (self.data_root / "session").rglob("*") if entry.is_file()), [DEFAULT_FILE_NAME])

    def test_every_line_is_newline_terminated_compact_json(self):
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a", url="https://api.example.com/café"))
        raw = self.session_store.log_path(SIMULATOR_ONE).read_bytes()
        self.assertTrue(raw.endswith(b"\n"))
        self.assertEqual(raw.count(b"\n"), 1)
        self.assertIn("café".encode("utf-8"), raw)  # not escaped

    def test_exchange_and_report_lines_share_one_counter(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("flow-a"))
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.call(SIMULATOR_ONE, "/home", "flow-b")
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("flow-b"))
        (report_line,) = self.session_store.flush_reports("flow-b")
        self.assertEqual(report_line["seq"], 3)
        lines = read_lines(self.session_store.log_path(SIMULATOR_ONE))
        self.assertEqual([(line["seq"], line["kind"]) for line in lines], [(1, "exchange"), (2, "exchange"), (3, "report")])

    def test_read_exchanges_honours_since_seq_and_limit_and_skips_report_lines(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("flow-a"))
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.call(SIMULATOR_ONE, "/home", "flow-b")
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("flow-b"))
        self.session_store.flush_reports("flow-b")  # seq 3 is a report line
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("flow-c"))  # seq 4
        lines, last = self.session_store.read_exchanges(SIMULATOR_ONE, 0, 50)
        self.assertEqual(([line["seq"] for line in lines], last), ([1, 2, 4], 4))
        lines, last = self.session_store.read_exchanges(SIMULATOR_ONE, 1, 1)
        self.assertEqual(([line["seq"] for line in lines], last), ([2], 2))
        lines, last = self.session_store.read_exchanges(SIMULATOR_ONE, 2, 50)
        self.assertEqual(([line["seq"] for line in lines], last), ([4], 4))
        self.assertEqual(self.session_store.read_exchanges(SIMULATOR_ONE, 4, 50), ([], 4))
        self.assertEqual(self.session_store.read_exchanges(SIMULATOR_TWO, 0, 50), ([], 0))

    def test_read_exchanges_ignores_a_trailing_partial_line(self):
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a"))
        with open(self.session_store.log_path(SIMULATOR_ONE), "ab") as file_handle:
            file_handle.write(b'{"kind":"exchange","seq":2,"flowId":"half')
        lines, last = self.session_store.read_exchanges(SIMULATOR_ONE, 0, 50)
        self.assertEqual(([line["flowId"] for line in lines], last), (["a"], 1))

    def test_read_exchanges_returns_nothing_when_the_file_was_removed_behind_the_proxys_back(self):
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a"))
        self.session_store.log_path(SIMULATOR_ONE).unlink()
        self.assertEqual(self.session_store.read_exchanges(SIMULATOR_ONE, 0, 50), ([], 1))

    def test_read_exchanges_returns_the_full_lines_with_bodies(self):
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a", response_content=b'{"ok":true}'))
        (line,), _ = self.session_store.read_exchanges(SIMULATOR_ONE, 0, 50)
        self.assertEqual(line["response"]["bodyText"], '{"ok":true}')

    def test_remove_all_deletes_the_files_and_resets_the_counters(self):
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a"))
        self.session_store.append_exchange(SIMULATOR_TWO, exchange_fields("b"))
        self.assertEqual(self.session_store.remove_all(), sorted([SIMULATOR_ONE, SIMULATOR_TWO]))
        self.assertEqual(list((self.data_root / "session").glob(f"*/{DEFAULT_FILE_NAME}")), [])
        self.assertEqual(self.session_store.known_udids(), [])
        self.assertEqual(self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("c"))["seq"], 1)

    def test_remove_all_also_removes_a_file_left_by_an_earlier_process(self):
        stale = self.data_root / "session" / SIMULATOR_ONE / DEFAULT_FILE_NAME
        stale.parent.mkdir(parents=True)
        stale.write_text('{"kind":"exchange","seq":9}\n')
        self.assertEqual(self.session_store.remove_all(), [SIMULATOR_ONE])
        self.assertFalse(stale.exists())
        self.assertFalse(stale.parent.exists())

    def test_remove_all_leaves_other_files_and_other_directories_alone(self):
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a"))
        neighbour = self.data_root / "session" / SIMULATOR_ONE / "notes.txt"
        neighbour.write_text("keep")
        stranger = self.data_root / "session" / "not-a-udid" / DEFAULT_FILE_NAME
        stranger.parent.mkdir(parents=True)
        stranger.write_text("keep")
        self.session_store.remove_all()
        self.assertFalse(self.session_store.log_path(SIMULATOR_ONE).exists())
        self.assertEqual((neighbour.read_text(), stranger.read_text()), ("keep", "keep"))  # the UDID directory is not empty: it stays


class ConfiguredLocationTests(DataRootTestCase):
    def setUp(self):
        super().setUp()
        self.logs = self.data_root / "elsewhere" / "logs"
        self.state = type(self.state)(self.data_root, {"SIM_LOG_PARENT_DIR": str(self.logs), "SIM_LOG_FILENAME": "test"})
        self.session_store = self.state.session_store()

    def test_lines_go_to_the_configured_path_and_not_to_the_default(self):
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a"))
        self.assertTrue((self.logs / SIMULATOR_ONE / "test.ndjson").is_file())
        self.assertFalse((self.data_root / "session").exists())

    def test_remove_all_deletes_at_the_configured_path_and_resets_the_counter(self):
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a"))
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("b"))
        self.assertEqual(self.session_store.remove_all(), [SIMULATOR_ONE])
        self.assertFalse((self.logs / SIMULATOR_ONE / "test.ndjson").exists())
        self.assertEqual(self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("c"))["seq"], 1)

    def test_remove_all_only_touches_the_configured_file_name(self):
        other = self.logs / SIMULATOR_ONE / "session.ndjson"
        other.parent.mkdir(parents=True)
        other.write_text("{}\n")
        self.session_store.append_exchange(SIMULATOR_ONE, exchange_fields("a"))
        self.session_store.remove_all()
        self.assertTrue(other.exists())

    def test_a_misconfigured_location_removes_nothing_and_does_not_raise(self):
        broken = type(self.state)(self.data_root, {"SIM_LOG_PARENT_DIR": "relative/dir"})
        with self.assertLogs("sim_proxy.session", level="ERROR"):
            self.assertEqual(broken.session_store().remove_all(), [])


class SessionLogTests(DataRootTestCase):
    def setUp(self):
        super().setUp()
        self.session_log = SessionLog(self.state)

    def read_lines(self, simulator_udid=SIMULATOR_ONE):
        return read_lines(self.session_store.log_path(simulator_udid))

    def test_a_completed_call_gets_an_exchange_line_with_the_documented_shape(self):
        flow = fake_flow(
            "flow-a",
            decision={"rule": "first", "script": "home", "step": 0},
            metadata={"sim_mock_served": True, "sim_generation": 3, "sim_watched": [{"script": "s", "rule": "w"}]},
        )
        self.session_log.response(flow)
        (line,) = self.read_lines()
        self.assertEqual(
            line,
            {
                "kind": "exchange",
                "schemaVersion": 1,
                "seq": 1,
                "flowId": "flow-a",
                "id": "flow-a",
                "endpointKey": "GET /home",
                "startedAt": 1700000000.5,
                "endedAt": 1700000000.75,
                "durationMs": 250.0,
                "request": {
                    "method": "GET",
                    "url": "https://api.example.com/home?x=1",
                    "headers": {"Accept": "*/*", "Authorization": "<redacted>"},
                    "bodyText": None,
                    "bodyTruncated": False,
                },
                "response": {"status": 200, "headers": {"Content-Type": "application/json"}, "bodyText": '{"ok":true}', "bodyTruncated": False},
                "isMockServed": True,
                "isReplay": False,
                "sim": {"mode": "mock", "generation": 3, "rule": "first", "script": "home", "step": 0, "watched": [{"script": "s", "rule": "w"}]},
            },
        )

    def test_request_and_response_bodies_are_recorded_and_undecodable_ones_are_null(self):
        self.session_log.response(fake_flow("flow-a", request_body=b'{"amount":5}', response_body=b"\xff\xfe\x00"))
        (line,) = self.read_lines()
        self.assertEqual(line["request"]["bodyText"], '{"amount":5}')
        self.assertIsNone(line["response"]["bodyText"])

    def test_an_errored_call_carries_a_failure_instead_of_a_response(self):
        self.session_log.error(fake_flow("flow-a", status=None, error_message="Client disconnected."))
        (line,) = self.read_lines()
        self.assertNotIn("response", line)
        self.assertEqual(line["failure"], {"kind": "clientDisconnected", "message": "Client disconnected."})
        self.assertEqual(line["endedAt"], 1700000000.9)

    def test_mode_off_and_unidentified_flows_are_not_logged(self):
        self.session_log.response(fake_flow("flow-a", mode="off"))
        self.session_log.response(fake_flow("flow-b", simulator_udid=None))
        self.assertEqual(self.session_store.known_udids(), [])
        self.assertFalse((self.data_root / "session").exists())

    def test_one_flow_is_logged_once_per_run_of_it(self):
        flow = fake_flow("flow-a")
        self.session_log.response(flow)
        self.session_log.response(flow)  # response and a later error hook of the same flow
        self.assertEqual(len(self.read_lines()), 1)

    def test_a_replay_gives_a_second_line_with_the_same_flow_id_and_a_higher_seq(self):
        flow = fake_flow("flow-a", decision={"rule": "first"}, metadata={"sim_mock_served": True})
        self.session_log.response(flow)
        flow.is_replay = "request"
        self.session_log.requestheaders(flow)
        for key in ("sim_decision", "sim_watched", "sim_mock_served"):
            self.assertNotIn(key, flow.metadata)
        self.session_log.response(flow)
        first, second = self.read_lines()
        self.assertEqual((first["flowId"], second["flowId"]), ("flow-a", "flow-a"))
        self.assertEqual((first["seq"], second["seq"]), (1, 2))
        self.assertEqual((first["isReplay"], second["isReplay"]), (False, True))
        self.assertEqual(second["sim"], {"mode": "mock"})

    def test_requestheaders_leaves_a_normal_request_alone(self):
        flow = fake_flow("flow-a", decision={"rule": "first"})
        self.session_log.requestheaders(flow)
        self.assertEqual(flow.metadata["sim_decision"], {"rule": "first"})

    def test_the_log_files_of_an_earlier_process_are_removed_on_running(self):
        stale = self.session_store.log_path(SIMULATOR_ONE)
        stale.parent.mkdir(parents=True)
        stale.write_text("{}\n")
        master = SimpleNamespace(addons=SimpleNamespace(get=lambda name: None))
        with mock.patch("sim_proxy.session.ctx", SimpleNamespace(master=master)):
            self.session_log.running()
        self.assertFalse(stale.exists())

    def test_running_connects_the_store_refresh_signal_when_a_view_exists(self):
        view = SimpleNamespace(sig_store_refresh=mock.Mock(), store_count=lambda: 0)
        master = SimpleNamespace(addons=SimpleNamespace(get=lambda name: view))
        with mock.patch("sim_proxy.session.ctx", SimpleNamespace(master=master)):
            self.session_log.running()
        view.sig_store_refresh.connect.assert_called_once_with(self.session_log._on_store_refresh)

    def test_a_store_refresh_clears_the_log_only_when_the_store_is_empty(self):
        self.session_log.response(fake_flow("flow-a"))
        remaining = {"count": 3}
        view = SimpleNamespace(store_count=lambda: remaining["count"])
        master = SimpleNamespace(addons=SimpleNamespace(get=lambda name: view))
        with mock.patch("sim_proxy.session.ctx", SimpleNamespace(master=master)):
            self.session_log._on_store_refresh()  # a refilter or partial removal: keep the file
            self.assertTrue(self.session_store.log_path(SIMULATOR_ONE).exists())
            remaining["count"] = 0
            self.session_log._on_store_refresh()
        self.assertFalse(self.session_store.log_path(SIMULATOR_ONE).exists())
        self.assertEqual(self.session_store.known_udids(), [])
        self.session_log.response(fake_flow("flow-b"))
        self.assertEqual([line["seq"] for line in self.read_lines()], [1])  # seq restarts

    def test_a_store_refresh_without_a_view_does_nothing(self):
        self.session_log.response(fake_flow("flow-a"))
        master = SimpleNamespace(addons=SimpleNamespace(get=lambda name: None))
        with mock.patch("sim_proxy.session.ctx", SimpleNamespace(master=master)):
            self.session_log._on_store_refresh()
        self.assertTrue(self.session_store.log_path(SIMULATOR_ONE).exists())

    def test_a_failure_while_writing_is_swallowed(self):
        broken = SessionLog(SimpleNamespace(session_store=lambda: (_ for _ in ()).throw(RuntimeError("boom"))))
        with self.assertLogs("sim_proxy.session", level="ERROR"):
            broken.response(fake_flow("flow-a"))  # must not raise

    def test_a_finished_report_is_written_after_the_finishing_exchange_with_flow_references(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        for flow_id in ("flow-a", "flow-b"):
            decision = self.call(SIMULATOR_ONE, "/home", flow_id)
            self.assertEqual(self.session_store.report_lines(SIMULATOR_ONE), [])  # waits for the finishing flow's exchange line
            self.session_log.response(fake_flow(flow_id, decision={"rule": decision.rule.name, "script": "home"}))
        lines = self.read_lines()
        self.assertEqual([(line["seq"], line["kind"]) for line in lines], [(1, "exchange"), (2, "exchange"), (3, "report")])
        self.assertEqual([(call["seq"], call["flowId"]) for call in lines[2]["answeredCalls"]], [(1, "flow-a"), (2, "flow-b")])
        self.assertEqual(self.reports_directory_files(SIMULATOR_ONE), [])
        self.assertFalse((self.data_root / "udid" / SIMULATOR_ONE / "reports").exists())

    def test_an_abandoned_report_goes_to_the_log_file_and_never_to_the_reports_directory(self):
        self.write_two_step_script()
        self.arm(SIMULATOR_ONE, scripts=["scripts/home.json"])
        self.call(SIMULATOR_ONE, "/home", "flow-a")
        self.session_log.response(fake_flow("flow-a"))
        self.run_tracker.abandon(SIMULATOR_ONE, "home")
        kinds = [(line["kind"], line.get("status") if line["kind"] == "report" else line["response"]["status"]) for line in self.read_lines()]
        self.assertEqual(kinds, [("exchange", 200), ("report", "abandoned")])
        self.assertEqual(self.reports_directory_files(SIMULATOR_ONE), [])


if __name__ == "__main__":
    unittest.main()
