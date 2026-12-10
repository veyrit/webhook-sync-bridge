import tempfile
import unittest
from pathlib import Path

from scripts import architecture


class ArchitectureTests(unittest.TestCase):
    def test_generated_diagram(self):
        architecture.check(architecture.PATH)
        self.assertEqual(architecture.PATH.read_bytes(), architecture.render())

    def test_pipeline_labels(self):
        text = architecture.render().decode()
        for label in ("Push webhooks", "Loopback API poller", "Key-ring HMAC", "SQLite STRICT store",
                      "Fenced delivery worker", "Idempotent target", "Dead-letter queue", "Ledger verifier"):
            self.assertIn(label, text)

    def test_stale_diagram(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            path = Path(tmp, "diagram.svg")
            path.write_bytes(architecture.render().replace(b"Key-ring HMAC", b"Unused label"))
            with self.assertRaises(ValueError):
                architecture.check(path)

    def test_foreign_namespace(self):
        raw = architecture.render().replace(b"www.w3.org/2000/svg", b"example.invalid/svg")
        with self.assertRaises(ValueError):
            architecture.validate(raw)

    def test_script_element(self):
        raw = architecture.render().replace(b"</svg>", b"<script/></svg>")
        with self.assertRaises(ValueError):
            architecture.validate(raw)

    def test_external_attribute(self):
        raw = architecture.render().replace(b'id="title"', b'id="title" href="external.svg"')
        with self.assertRaises(ValueError):
            architecture.validate(raw)

    def test_external_paint(self):
        raw = architecture.render().replace(b'fill="#ffffff"', b'fill="url(external.svg)"')
        with self.assertRaises(ValueError):
            architecture.validate(raw)

    def test_stylesheet_processing_instruction(self):
        with self.assertRaises(ValueError):
            architecture.validate(b'<?xml-stylesheet href="foreign.css"?>' + architecture.render())
