"""Fast examples for the independent oracle, projections, and live peers."""

import copy
import unittest

from scripts import stress_data as data
from scripts import verify_stress as stress


class StressTests(unittest.TestCase):
    def setUp(self):
        self.stream = data.workload(24)
        self.expected = data.Reference().ingest(self.stream).expected()

    def reject(self, message):
        # Simulate a common-mode counting error in both projections. Independent
        # invariants must still detect it after the equality comparison.
        with self.assertRaisesRegex(AssertionError, message):
            stress.check_outputs(self.expected, copy.deepcopy(self.expected))

    def test_audit_parity(self):
        actual = copy.deepcopy(self.expected)
        actual["audit"][0][6] = "different"
        with self.assertRaisesRegex(AssertionError, "oracle mismatch in audit"):
            stress.check_outputs(self.expected, actual)

    def test_conservation(self):
        self.expected["ledger"]["inbox_events"] += 1
        self.reject("inbox conservation")

    def test_unique_effect_count(self):
        self.expected["effects"].pop()
        self.reject("target effect count")

    def test_dlq_conservation(self):
        self.expected["dlq"].clear()
        self.reject("DLQ conservation")

    def test_superseded_post(self):
        seq = next(row["event_seq"] for row in self.expected["inbox"] if row["delivery_state"] == "superseded")
        self.expected["posts"].append([seq, 1])
        self.reject("superseded POST")

    def test_causal_regression(self):
        self.expected["effects"][1] = self.expected["effects"][0]
        self.reject("causal regression")

    def test_repeated_fresh_key_runs(self):
        first = stress.exercise(24)
        second = stress.exercise(24)
        self.assertEqual(first, second)
        self.assertEqual(first["states"]["dead_lettered"], 1)
        self.assertGreater(first["posts"], first["states"]["delivered"])

    def test_poll_prefix_and_denial(self):
        rows = self.expected["audit"]
        first_poll = len(self.stream.pushes)
        end_page_one = first_poll + len(self.stream.pages[0])
        self.assertEqual(rows[end_page_one][5:7], ["auth_denied", "SIGNATURE_INVALID"])
        self.assertEqual(rows[end_page_one][7], rows[end_page_one + 1][7])

    def test_semantic_duplicate_of_poll_event(self):
        matches = [r for r in self.expected["audit"] if r[3] == "cross-ingress"]
        self.assertEqual([r[5] for r in matches], ["admitted", "duplicate_ignored"])
        self.assertEqual(matches[0][8], matches[1][8])
        self.assertNotEqual(matches[0][7], matches[1][7])

    def test_receipt_has_no_leases(self):
        report = self.expected["ledger"]
        self.assertNotIn("delivery_head_chain_sha256", report)
        self.assertNotIn("lease_token", data.wire(self.expected).decode("ascii"))
        self.assertEqual(report["head_chain_sha256"], self.expected["audit"][-1][-1])

    def test_retiring_and_active_used(self):
        self.assertEqual({row[4] for row in self.expected["audit"]}, {"previous", "current"})

    def test_crash_retry_posts(self):
        self.assertEqual([attempt for seq, attempt in self.expected["posts"] if seq == 1], [1, 2])
        self.assertEqual(sum(e["event_seq"] == 1 for e in self.expected["effects"]), 1)

    def test_seed_reconstructs_order(self):
        self.assertEqual(data.workload(24), self.stream)
        self.assertGreaterEqual(data.workload().operations, 5000)
