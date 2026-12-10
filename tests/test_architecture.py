import tempfile
import unittest
import xml.etree.ElementTree as ET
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

    def diagram(self):
        return ET.fromstring(architecture.render())

    def validate(self, svg):
        architecture.validate(ET.tostring(svg, encoding="utf-8"))

    def add_label(self, svg, x, y, value="A", size=10, **attributes):
        label = ET.SubElement(svg, f"{{{architecture.NS}}}text", {
            "x": str(x), "y": str(y), "font-size": str(size), "font-weight": "400",
            "font-family": "Inter,Arial,sans-serif", "fill": "#122e38", **attributes,
        })
        label.text = value
        return label

    def add_path(self, svg, d):
        return ET.SubElement(svg, f"{{{architecture.NS}}}path", {
            "d": d, "fill": "none", "stroke": "#00685c", "stroke-width": "3",
            "stroke-linejoin": "round", "stroke-linecap": "round",
        })

    def test_replay_history_old_connector_collision(self):
        svg = self.diagram()
        self.assertTrue(any("M1055 361 V452" in node.get("d", "") for node in svg))
        label = next(node for node in svg if node.text == "Replay history")
        label.attrib.update({"x": "966", "y": "416", "text-anchor": "start"})
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_connector_clearance(self):
        svg = self.diagram()
        self.add_label(svg, 100, 618)
        # The text ends at y=621. The connector's 1.5 px half-stroke counts.
        path = self.add_path(svg, "M90 630.5 H150")
        self.validate(svg)
        path.set("d", "M90 630.499 H150")
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_diagonal_arrowhead_clearance(self):
        svg = self.diagram()
        # Extend the canvas to isolate a diagonal wing from the live panels.
        background = svg.find(f"{{{architecture.NS}}}rect")
        svg.set("height", "744")
        svg.set("viewBox", "0 0 1200 744")
        background.set("height", "744")
        self.add_label(svg, 100, 680)
        # Both endpoints and the vertical shaft are > 9.5 px from the label.
        # The closest point is in the open right wing, projected onto its diagonal.
        path = self.add_path(svg, "M80 710 V678 M60 663 L80 678 L107 651")
        self.validate(svg)
        path.set("d", "M80 710 V679 M60 664 L80 679 L107 652")
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_panel_inset_clearance(self):
        svg = self.diagram()
        panel = svg.find("*[@id='store']")
        label = svg.find("*[@id='store-title']")
        right = int(panel.get("x")) + int(panel.get("width"))
        label.attrib.update({"text-anchor": "end", "x": str(right - 9)})
        self.validate(svg)
        for x in (str(right - 8), str(right + 1)):
            with self.subTest(x=x), self.assertRaises(ValueError):
                label.set("x", x)
                self.validate(svg)

    def test_panels_require_assigned_labels(self):
        svg = self.diagram()
        svg.remove(svg.find("*[@id='poll-title']"))
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_exterior_clearance(self):
        svg = self.diagram()
        panel = svg.find("*[@id='target']")
        bottom = int(panel.get("y")) + int(panel.get("height"))
        # Baseline minus 8.5 px ascent is 8 px past the 1 px outer border.
        label = self.add_label(svg, panel.get("x"), f"{bottom + 17}.5")
        self.validate(svg)
        label.set("y", f"{bottom + 17}.499")
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_panel_pair_clearance(self):
        svg = self.diagram()
        target = svg.find("*[@id='target']")
        worker = svg.find("*[@id='worker']")
        # Both panel strokes contribute one pixel to the required distance.
        width = int(worker.get("x")) - int(target.get("x")) - 10
        target.set("width", str(width))
        self.validate(svg)
        target.set("width", f"{width}.001")
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_viewport_text_margin(self):
        svg = self.diagram()
        label = self.add_label(svg, 8, 620)
        self.validate(svg)
        label.set("x", "7.999")
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_viewport_panel_margin(self):
        svg = self.diagram()
        panel = svg.find("*[@id='push']")
        right = int(panel.get("x")) + int(panel.get("width"))
        panel.attrib.update({"x": "9", "width": str(right - 9)})
        self.validate(svg)
        panel.set("x", "8.999")
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_viewport_path_margin(self):
        svg = self.diagram()
        path = self.add_path(svg, "M9.5 612 V630")
        self.validate(svg)
        path.set("d", "M9.499 612 V630")
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_text_pair_clearance(self):
        svg = self.diagram()
        self.add_label(svg, 100, 615, **{"text-anchor": "end"})
        second = self.add_label(svg, 104, 615)
        self.validate(svg)
        second.set("x", "103.999")
        with self.assertRaises(ValueError):
            self.validate(svg)
        second.attrib.update({"x": "95", "y": "630.5"})
        self.validate(svg)
        second.set("y", "630.499")
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_diagonal_text_separation(self):
        svg = self.diagram()
        self.add_label(svg, 100, 615, **{"text-anchor": "end"})
        second = self.add_label(svg, 103, "629.5")
        self.validate(svg)  # 3 px on both axes, Euclidean distance > 4 px
        second.set("y", "628.5")
        with self.assertRaises(ValueError):
            self.validate(svg)

    def test_anchor_sets_both_text_edges(self):
        for anchor, x in (("middle", 10), ("end", 15)):
            with self.subTest(anchor=anchor):
                svg = self.diagram()
                label = self.add_label(svg, x, 620, "W")
                self.validate(svg)
                label.set("text-anchor", anchor)
                with self.assertRaises(ValueError):
                    self.validate(svg)

    def test_wide_uppercase_and_bold_advances(self):
        for glyph, x, weight in (("W", "1173", "400"), ("A", "1175.5", "400"), ("a", "1176", "700")):
            with self.subTest(glyph=glyph):
                svg = self.diagram()
                self.add_label(svg, x, 620, glyph, 20, **{"font-weight": weight})
                with self.assertRaises(ValueError):
                    self.validate(svg)

    def test_path_moveto_starts_new_subpath(self):
        svg = self.diagram()
        self.add_label(svg, 100, 618)
        self.add_path(svg, "M40 618 H70 M150 618 H180")
        self.validate(svg)

    def test_invalid_path_data(self):
        for data in ("M50 620 Q70 610 90 620", "M50 620 L90", "L50 620", "M50 620 H80 garbage"):
            with self.subTest(data=data):
                svg = self.diagram()
                self.add_path(svg, data)
                with self.assertRaises(ValueError):
                    self.validate(svg)

    def test_implicit_path_coordinates(self):
        # Each additional pair after M implies L; subsequent H, V, L operands
        # repeat their command. The last implicit segment crosses the label.
        for d in ("M40 617 70 617 150 617", "M40 617 H70 150",
                  "M104 633 V632 606", "M40 617 L70 617 150 617"):
            with self.subTest(path=d):
                svg = self.diagram()
                self.add_label(svg, 100, 618)
                self.add_path(svg, d)
                with self.assertRaises(ValueError):
                    self.validate(svg)

    def test_generated_clearance_measurements(self):
        architecture.check(architecture.PATH)
        gaps = architecture.validate(architecture.PATH.read_bytes())
        for category in ("connector", "panel_inset", "panel_exterior", "panel_gap", "viewport"):
            self.assertGreaterEqual(gaps[category], 8, category)
        self.assertGreaterEqual(gaps["text_pair"], 4)
        for label in ("Claim eligible event", "Replay history"):
            for obstacle in ("connector", "panel"):
                self.assertGreaterEqual(gaps[f"{label}:{obstacle}"], 12, (label, obstacle))
