"""sim_proxy.config_log: the configuration log file, its line shape and its never-raise contract (stdlib only, no mitmproxy)."""

import json
import tempfile
import unittest
from pathlib import Path

from sim_proxy import config_log
from tests.support import SIMULATOR_ONE


class ConfigLogPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)
        self.data_root = self.root / "data"

    def test_the_per_simulator_path_is_under_logs(self) -> None:
        self.assertEqual(
            config_log.config_log_path(self.data_root, SIMULATOR_ONE),
            self.data_root / "logs" / SIMULATOR_ONE / "log.ndjson",
        )

    def test_the_global_path_is_the_proxy_log(self) -> None:
        self.assertEqual(config_log.config_log_path(self.data_root), self.data_root / "logs" / "proxy.ndjson")

    def test_a_path_that_is_not_a_udid_is_refused(self) -> None:
        for value in ("../escape", "nope", "", "1111", str(self.root / "absolute")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    config_log.config_log_path(self.data_root, value)


class ConfigLogWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)
        self.data_root = self.root / "data"

    def written_lines(self, simulator_udid=None):
        path = config_log.config_log_path(self.data_root, simulator_udid)
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def test_the_file_is_created_on_first_write_with_mode_0600(self) -> None:
        path = config_log.config_log_path(self.data_root, SIMULATOR_ONE)
        self.assertFalse(path.exists())
        written = config_log.write_config_line(self.data_root, config_log.EVENT_MANIFEST_LOADED, simulator_udid=SIMULATOR_ONE)
        self.assertEqual(written, path)
        self.assertTrue(path.is_file())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_lines_are_appended_not_overwritten(self) -> None:
        config_log.write_config_line(self.data_root, config_log.EVENT_MANIFEST_LOADED, simulator_udid=SIMULATOR_ONE, generation=1)
        config_log.write_config_line(
            self.data_root, config_log.EVENT_RULE_LOAD_FAILED, level="error", simulator_udid=SIMULATOR_ONE, reference="rules/a.json"
        )
        config_log.write_config_line(self.data_root, config_log.EVENT_GLOBAL_LOAD_FAILED, level="error")
        self.assertEqual(2, len(self.written_lines(SIMULATOR_ONE)))
        self.assertEqual(1, len(self.written_lines()))
        self.assertEqual(
            [config_log.EVENT_MANIFEST_LOADED, config_log.EVENT_RULE_LOAD_FAILED],
            [line["event"] for line in self.written_lines(SIMULATOR_ONE)],
        )

    def test_every_line_carries_the_required_fields_and_omits_the_absent_ones(self) -> None:
        config_log.write_config_line(self.data_root, config_log.EVENT_MANIFEST_LOADED, simulator_udid=SIMULATOR_ONE, generation=3)
        (line,) = self.written_lines(SIMULATOR_ONE)
        self.assertEqual(["time", "level", "event", "udid", "generation"], list(line))
        self.assertEqual("info", line["level"])
        self.assertTrue(line["time"].endswith("Z"))

        error_line = config_log.config_log_line(
            config_log.EVENT_MANIFEST_INVALID,
            level="error",
            simulator_udid=SIMULATOR_ONE,
            reference="manifest.json",
            message="legacy manifest format",
            errors=[{"reference": "scripts/a.json", "message": "not found"}],
        )
        self.assertEqual(
            {"time", "level", "event", "udid", "reference", "message", "errors"},
            set(error_line),
        )
        self.assertEqual([{"reference": "scripts/a.json", "message": "not found"}], error_line["errors"])

    def test_writing_to_an_unusable_root_never_raises(self) -> None:
        blocking_file = self.root / "blocking"
        blocking_file.write_text("not a directory", encoding="utf-8")
        with self.assertLogs("sim_proxy.config_log", level="ERROR"):
            self.assertIsNone(
                config_log.write_config_line(blocking_file / "logs", config_log.EVENT_MANIFEST_LOADED, simulator_udid=SIMULATOR_ONE)
            )
            self.assertIsNone(config_log.write_config_line(blocking_file / "logs", config_log.EVENT_GLOBAL_LOAD_FAILED))

    def test_reading_a_missing_log_gives_no_lines(self) -> None:
        self.assertEqual([], config_log.read_config_lines(config_log.config_log_path(self.data_root, SIMULATOR_ONE)))
