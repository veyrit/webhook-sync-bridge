import re
import statistics
import unittest

from scripts.benchmark import STAGES, benchmark


class BenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = benchmark(events=50, trials=2)

    def test_output_inventory(self):
        self.assertEqual(set(self.report), {"python_version", "sqlite_version", "platform_system",
                                           "platform_machine", "events_per_stage", "trials", "stages",
                                           "deterministic_sha256"})
        self.assertEqual((self.report["trials"], self.report["events_per_stage"]), (2, 50))
        self.assertEqual(set(self.report["stages"]), set(STAGES))
        self.assertIsNotNone(re.fullmatch("[0-9a-f]{64}", self.report["deterministic_sha256"]))

    def test_stage_measurements(self):
        for stage in STAGES:
            with self.subTest(stage=stage):
                metric = self.report["stages"][stage]
                self.assertEqual(len(metric["trial_ms"]), 2)
                self.assertEqual(len(metric["trial_rss_kib"]), 2)
                self.assertAlmostEqual(statistics.median(metric["trial_ms"]), metric["median_ms"], delta=0.001)
                self.assertEqual(metric["peak_rss_kib"], max(metric["trial_rss_kib"]))
                self.assertGreater(min(metric["trial_ms"]), 0)
                self.assertGreater(min(metric["trial_rss_kib"]), 0)
                self.assertAlmostEqual(metric["events_per_second"] * metric["median_ms"] / 1000,
                                       50, delta=0.05)

    def test_invalid_events(self):
        for count in (0, -1, True):
            with self.subTest(events=count), self.assertRaises(ValueError):
                benchmark(count, 2)

    def test_invalid_trials(self):
        for trials in (0, -1, False):
            with self.subTest(trials=trials), self.assertRaises(ValueError):
                benchmark(3, trials)
