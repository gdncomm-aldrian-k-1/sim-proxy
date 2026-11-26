import unittest
from pathlib import Path
from unittest import mock

from sim_proxy.errors import ConfigurationError
from sim_proxy.log_location import (
    describe_log_location,
    log_filename,
    log_parent_directory,
    simulator_log_path,
)

UDID = "11111111-1111-1111-1111-111111111111"
DATA_ROOT = Path("/data/root")


class LogLocationTests(unittest.TestCase):
    def test_defaults_are_the_session_directory_under_the_data_root_and_session_ndjson(self):
        self.assertEqual(simulator_log_path(DATA_ROOT, UDID, {}), DATA_ROOT / "session" / UDID / "session.ndjson")
        self.assertEqual(log_parent_directory(DATA_ROOT, {}), DATA_ROOT / "session")
        self.assertEqual(log_filename({}), "session.ndjson")

    def test_the_variables_override_the_parent_directory_and_the_file_name(self):
        environment = {"SIM_LOG_PARENT_DIR": "/tmp/sim-logs", "SIM_LOG_FILENAME": "test"}
        self.assertEqual(simulator_log_path(DATA_ROOT, UDID, environment), Path("/tmp/sim-logs") / UDID / "test.ndjson")

    def test_each_variable_works_alone(self):
        self.assertEqual(simulator_log_path(DATA_ROOT, UDID, {"SIM_LOG_FILENAME": "run-1.a"}), DATA_ROOT / "session" / UDID / "run-1.a.ndjson")
        self.assertEqual(simulator_log_path(DATA_ROOT, UDID, {"SIM_LOG_PARENT_DIR": "/tmp/x"}), Path("/tmp/x") / UDID / "session.ndjson")

    def test_an_empty_variable_means_unset(self):
        environment = {"SIM_LOG_PARENT_DIR": "", "SIM_LOG_FILENAME": ""}
        self.assertEqual(simulator_log_path(DATA_ROOT, UDID, environment), DATA_ROOT / "session" / UDID / "session.ndjson")

    def test_a_relative_parent_directory_is_rejected(self):
        with self.assertRaises(ConfigurationError) as raised:
            log_parent_directory(DATA_ROOT, {"SIM_LOG_PARENT_DIR": "logs"})
        self.assertIn("SIM_LOG_PARENT_DIR", str(raised.exception))

    def test_a_file_name_with_a_slash_a_space_or_only_dots_is_rejected(self):
        for bad in ("a/b", "..", ".", "with space", "x.ndjson/", "é"):
            with self.subTest(bad=bad), self.assertRaises(ConfigurationError):
                log_filename({"SIM_LOG_FILENAME": bad})

    def test_the_extension_is_always_ndjson_and_a_dotted_name_keeps_its_dots(self):
        self.assertEqual(log_filename({"SIM_LOG_FILENAME": "session.ndjson"}), "session.ndjson.ndjson")
        self.assertEqual(log_filename({"SIM_LOG_FILENAME": ".hidden"}), ".hidden.ndjson")

    def test_the_process_environment_is_used_when_no_mapping_is_given(self):
        with mock.patch.dict("os.environ", {"SIM_LOG_PARENT_DIR": "/tmp/from-process", "SIM_LOG_FILENAME": "proc"}):
            self.assertEqual(simulator_log_path(DATA_ROOT, UDID), Path("/tmp/from-process") / UDID / "proc.ndjson")

    def test_describe_shows_the_pattern(self):
        self.assertEqual(describe_log_location(DATA_ROOT, {"SIM_LOG_PARENT_DIR": "/tmp/x", "SIM_LOG_FILENAME": "t"}), "/tmp/x/<UDID>/t.ndjson")


if __name__ == "__main__":
    unittest.main()
