"""Render and check the standalone runtime architecture diagram."""
import argparse
import re
import xml.etree.ElementTree as ET
from fractions import Fraction
from math import isqrt
from typing import NamedTuple
from itertools import combinations
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "docs/architecture.svg"
NS = "http://www.w3.org/2000/svg"
INK = "#122e38"
TEAL = "#00685c"
PAPER = "#f7f8f3"
WHITE = "#ffffff"
MUTED = "#39555d"


def render():
    parts = [
        f'<svg xmlns="{NS}" width="1200" height="644" viewBox="0 0 1200 644" role="img" aria-labelledby="title desc">',
        '<title id="title">Webhook sync bridge architecture</title>',
        '<desc id="desc">Signed push and poll inputs pass HMAC verification before JSON parsing. '
        'SQLite records events and their entity watermarks, cursor checkpoints and audit history. '
        'The worker makes at-least-once HTTP POST attempts. A target can apply one side effect for repeated '
        'POSTs by atomically persisting the Idempotency-Key with the effect and honoring that key on retry. '
        'The fencing token protects local SQLite settlement. Operators can inspect and replay dead letters. '
        'The ledger verifier checks both audit chains.</desc>',
        f'<rect width="1200" height="644" fill="{PAPER}"/>',
    ]

    def label(x, y, value, size=18, color=INK, weight=400, *, id=None):
        identity = f' id="{id}"' if id else ""
        parts.append(f'<text{identity} x="{x}" y="{y}" font-family="Inter,Arial,sans-serif" font-size="{size}" '
                     f'font-weight="{weight}" fill="{color}">{escape(value)}</text>')

    def box(id, x, y, width, height, fill=WHITE, stroke=INK):
        parts.append(f'<rect id="{id}" x="{x}" y="{y}" width="{width}" height="{height}" rx="8" '
                     f'fill="{fill}" stroke="{stroke}" stroke-width="2"/>')

    def route(path):
        parts.append(f'<path d="{path}" fill="none" stroke="{TEAL}" stroke-width="3" '
                     'stroke-linecap="round" stroke-linejoin="round"/>')

    label(26, 41, "WEBHOOK SYNC BRIDGE", 16, TEAL, 700)
    label(26, 90, "From signed ingress to settled delivery", 33, INK, 700)
    label(26, 126, "SQLite commits each admission decision and its audit record in one transaction.", 17, MUTED)

    # Both ingress paths converge at the same authentication boundary.
    route("M349 206 H365 V255 H382 M349 304 H365 V255 M372 248 L382 255 L372 262")
    route("M644 255 H677 M667 248 L677 255 L667 262")
    route("M680 361 V403 H480 V452 M473 442 L480 452 L487 442")
    route("M1055 361 V452 M1048 442 L1055 452 L1062 442")
    route("M310 520 H285 M295 513 L285 520 L295 527")
    route("M637 493 H661 M651 486 L661 493 L651 500")
    route("M661 541 H637 M647 534 L637 541 L647 548")

    box("push", 26, 166, 323, 80)
    label(42, 199, "Push webhooks", 18, INK, 700, id="push-title")
    label(42, 229, "Timestamp + raw body", 16, MUTED, id="push-1")
    box("poll", 26, 264, 323, 80)
    label(42, 297, "Loopback API poller", 18, INK, 700, id="poll-title")
    label(42, 327, "Signed cursor + page", 16, MUTED, id="poll-1")

    box("auth", 382, 187, 262, 136, fill="#e0f2eb", stroke=TEAL)
    label(398, 225, "Key-ring HMAC", 20, INK, 700, id="auth-title")
    label(398, 262, "Verify before JSON", 15, id="auth-1")
    label(398, 293, "Active / retiring", 15, MUTED, id="auth-2")

    box("store", 677, 157, 497, 204, fill=INK)
    label(699, 197, "SQLite STRICT store", 23, WHITE, 700, id="store-title")
    label(699, 236, "Inbox and entity high-water marks", 16, WHITE, id="store-1")
    label(699, 269, "Per-source cursor checkpoints", 16, WHITE, id="store-2")
    label(699, 301, "Admission and delivery hash chains", 16, WHITE, id="store-3")
    label(699, 334, "FULL sync / DELETE rollback journal", 15, "#b5dad3", id="store-4")

    label(512, 431, "Claim eligible event", 15, TEAL)
    label(860, 409, "Replay history", 15, TEAL)
    box("target", 26, 452, 259, 140)
    label(40, 490, "Idempotent target", 16, INK, 700, id="target-title")
    label(40, 525, "Loopback HTTP POST", 15, id="target-1")
    label(40, 556, "Idempotency-Key", 16, MUTED, id="target-2")
    box("worker", 310, 452, 327, 140, fill="#e0f2eb", stroke=TEAL)
    label(326, 490, "Fenced delivery worker", 16, INK, 700, id="worker-title")
    label(326, 525, "Causal order + backoff", 15, id="worker-1")
    label(326, 556, "Recover expired leases", 15, MUTED, id="worker-2")
    box("dlq", 661, 452, 254, 140)
    label(676, 490, "Dead-letter queue", 16, INK, 700, id="dlq-title")
    label(676, 525, "Inspect failures", 16, id="dlq-1")
    label(676, 556, "Replay to pending", 15, MUTED, id="dlq-2")
    box("verifier", 940, 452, 234, 140)
    label(956, 490, "Ledger verifier", 16, INK, 700, id="verifier-title")
    label(956, 525, "Both hash chains", 15, id="verifier-1")
    label(956, 556, "Reconcile state", 15, MUTED, id="verifier-2")
    parts.append('</svg>')
    return ("\n".join(parts) + "\n").encode("utf-8")


# Stable slot IDs associate each panel with its title and numbered body labels.
# Edits to the wording still go through the same containment and clearance checks.
PANEL_BODY_LINES = {"push": 1, "poll": 1, "auth": 2, "store": 4,
                    "target": 2, "worker": 2, "dlq": 2, "verifier": 2}
CALLOUTS = {"Claim eligible event", "Replay history"}
NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")


def _number(value):
    if value is None or not NUMBER.fullmatch(value):
        raise ValueError("expected an SVG number")
    return Fraction(value)


class Box(NamedTuple):
    left: Fraction
    top: Fraction
    right: Fraction
    bottom: Fraction

    def expand(self, radius):
        return Box(self.left - radius, self.top - radius, self.right + radius, self.bottom + radius)

    def inset(self, inner):
        return min(inner.left - self.left, inner.top - self.top,
                   self.right - inner.right, self.bottom - inner.bottom)

    def distance2(self, other):
        dx = max(self.left - other.right, other.left - self.right, 0)
        dy = max(self.top - other.bottom, other.top - self.bottom, 0)
        return dx * dx + dy * dy


def _rectangle(x, y, width, height):
    if width <= 0 or height <= 0:
        raise ValueError("empty SVG rectangle")
    return Box(x, y, x + width, y + height)


def _tokens(data):
    # Keep every non-whitespace character, including unsupported commands, so
    # partially parsed SVG paths cannot quietly lose a segment.
    tokens = re.findall(NUMBER.pattern + r"|[^ \t\r\n]", data)
    for i, token in enumerate(tokens):
        if token == "," and (i == 0 or i + 1 == len(tokens)
                             or not NUMBER.fullmatch(tokens[i-1]) or not NUMBER.fullmatch(tokens[i+1])):
            raise ValueError("misplaced SVG coordinate separator")
    return [token for token in tokens if token != ","]


def _path_segments(data):
    tokens = _tokens(data)
    segments = []
    command = None
    point = None
    i = 0
    while i < len(tokens):
        if tokens[i] in ("M", "H", "V", "L"):
            command = tokens[i]
            i += 1
        if point is None and command != "M":
            raise ValueError("SVG path must start with M")
        count = 2 if command in ("M", "L") else 1
        if i + count > len(tokens):
            raise ValueError("incomplete SVG path command")
        values = tuple(_number(token) for token in tokens[i:i+count])
        i += count
        if command == "H":
            end = values[0], point[1]
        elif command == "V":
            end = point[0], values[0]
        else:
            end = values
        if command == "M":
            command = "L"  # Later pairs in this subpath are implicit lines.
        else:
            segments.append((point, end))
        point = end
    if not segments:
        raise ValueError("SVG path has no line segments")
    return segments


def _text_box(element):
    x, y = _number(element.get("x")), _number(element.get("y"))
    size = _number(element.get("font-size"))
    label = element.text
    weight = element.get("font-weight", "400")
    anchor = element.get("text-anchor", "start")
    if not label or size <= 0 or weight not in ("400", "700") or anchor not in ("start", "middle", "end"):
        raise ValueError("invalid SVG text metrics")
    # Width factors in hundredths of an em for Inter, Arial and sans-serif.
    units = sum(112 if char in "MWmw@%#&" else 90 if char.isupper() else 78 for char in label)
    width = units * size / 100
    if weight == "700":
        width *= Fraction(21, 20)
    left = x - width * {"start": 0, "middle": Fraction(1, 2), "end": 1}[anchor]
    return Box(left, y - size * Fraction(17, 20), left + width, y + size * Fraction(3, 10))


def _point_segment_distance2(x, y, start, end):
    dx, dy = end[0] - start[0], end[1] - start[1]
    rx, ry = x - start[0], y - start[1]
    length2 = dx * dx + dy * dy
    projection = rx * dx + ry * dy
    if projection <= 0:
        return rx * rx + ry * ry
    if projection >= length2:
        return (x - end[0]) ** 2 + (y - end[1]) ** 2
    return (rx * dy - ry * dx) ** 2 / length2


def _segment_distance2(box, start, end, bounds):
    if bounds.left == bounds.right or bounds.top == bounds.bottom:
        return box.distance2(bounds)
    # Clip the segment parameter to both closed axis slabs. This catches a
    # diagonal passing through the box even when both its endpoints are outside.
    entry, exit_ = 0, 1
    for a, b, lower, upper in ((start[0], end[0], box.left, box.right),
                               (start[1], end[1], box.top, box.bottom)):
        near, far = sorted(((lower - a) / (b - a), (upper - a) / (b - a)))
        entry, exit_ = max(entry, near), min(exit_, far)
    if entry <= exit_:
        return Fraction(0)
    # Disjoint segment/rectangle: the closest pair includes a segment endpoint
    # or a rectangle corner. Project corners onto the finite segment.
    endpoints = (box.distance2(Box(x, y, x, y)) for x, y in (start, end))
    corners = (_point_segment_distance2(x, y, start, end)
               for x in (box.left, box.right) for y in (box.top, box.bottom))
    return min(*endpoints, *corners)


def _stroke_radius(element):
    width = _number(element.get("stroke-width", "1"))
    if width < 0:
        raise ValueError("negative SVG stroke width")
    return width / 2 if element.get("stroke", "none") != "none" else Fraction(0)


def _reported_gap(squared, radius=Fraction(0)):
    """Floor sqrt(squared) - radius to 0.001 px for display, using integers only."""
    scale = 1000 * radius.denominator
    length = isqrt(squared.numerator * scale**2 // squared.denominator)
    return Fraction((length - 1000 * radius.numerator) // radius.denominator, 1000)


def geometry_clearances(svg):
    """Validate the diagram in viewBox units, returning the observed minimum gaps."""
    view = _tokens(svg.get("viewBox", ""))
    if len(view) != 4:
        raise ValueError("expected a four-coordinate viewBox")
    viewport = _rectangle(*map(_number, view))
    boxes = {}
    labels = []
    paths = []
    background = False
    minima = {}

    def observe(kind, distance):
        minima[kind] = min(minima.get(kind, distance), distance)

    def in_view(box):
        margin = viewport.inset(box)
        if margin < 8:
            raise ValueError("viewport margin below 8 px")
        observe("viewport", margin)

    owners = {f"{panel}-{slot}": panel for panel, n in PANEL_BODY_LINES.items()
              for slot in ("title", *range(1, n + 1))}
    seen_slots = set()
    for element in svg:
        if len(element):
            raise ValueError("nested SVG content is unsupported")
        name = element.get("id")
        if element.tag == f"{{{NS}}}rect":
            box = _rectangle(_number(element.get("x", "0")), _number(element.get("y", "0")),
                             _number(element.get("width")), _number(element.get("height")))
            radius = _stroke_radius(element)
            if box == viewport and not background and radius == 0:
                background = True
                continue
            if name not in PANEL_BODY_LINES or name in boxes:
                raise ValueError("unexpected or duplicate panel")
            in_view(box.expand(radius))
            boxes[name] = box, radius
        elif element.tag == f"{{{NS}}}text":
            if name in owners:
                if name in seen_slots:
                    raise ValueError("duplicate panel label")
                seen_slots.add(name)
            box = _text_box(element)
            in_view(box)
            labels.append((element.text, owners.get(name), box))
        elif element.tag == f"{{{NS}}}path":
            radius = _stroke_radius(element)
            for start, end in _path_segments(element.get("d", "")):
                left, right = sorted((start[0], end[0]))
                top, bottom = sorted((start[1], end[1]))
                bounds = Box(left, top, right, bottom)
                in_view(bounds.expand(radius))
                paths.append((start, end, bounds, radius))
    if not background or boxes.keys() != PANEL_BODY_LINES.keys() or seen_slots != owners.keys() or not paths:
        raise ValueError("incomplete architecture diagram")

    for (box, radius), (other, other_radius) in combinations(boxes.values(), 2):
        panel_gap2 = box.expand(radius).distance2(other.expand(other_radius))
        if panel_gap2 < 8 ** 2:
            raise ValueError("panel separation below 8 px")
        observe("panel_gap", _reported_gap(panel_gap2))

    for label, owner, text in labels:
        for name, (panel, radius) in boxes.items():
            if name == owner:
                inset = panel.inset(text) - radius
                if inset < 8:
                    raise ValueError(f"panel inset below 8 px: {label}")
                observe("panel_inset", inset)
            else:
                exterior2 = text.distance2(panel.expand(radius))
                if exterior2 < 8 ** 2:
                    raise ValueError(f"exterior panel clearance below 8 px: {label}")
                gap = _reported_gap(exterior2)
                observe("panel_exterior", gap)
                if label in CALLOUTS:
                    observe(label + ":panel", gap)
        for start, end, bounds, radius in paths:
            distance2 = _segment_distance2(text, start, end, bounds)
            if distance2 < (8 + radius) ** 2:
                raise ValueError(f"connector clearance below 8 px: {label}")
            gap = _reported_gap(distance2, radius)
            observe("connector", gap)
            if label in CALLOUTS:
                observe(label + ":connector", gap)

    for (label, _, text), (other_label, _, other) in combinations(labels, 2):
        separation2 = text.distance2(other)
        if separation2 < 4 ** 2:
            raise ValueError(f"text separation below 4 px: {label} / {other_label}")
        observe("text_pair", _reported_gap(separation2))
    return minima


def validate(raw):
    if b"<!" in raw or b"<?" in raw:
        raise ValueError("unexpected XML declaration or processing instruction")
    svg = ET.fromstring(raw)
    if svg.tag != f"{{{NS}}}svg":
        raise ValueError("invalid SVG root")
    allowed = {"svg", "title", "desc", "rect", "text", "path"}
    attributes = {"id", "width", "height", "viewBox", "role", "aria-labelledby", "fill", "stroke",
                  "x", "y", "rx", "stroke-width", "stroke-linecap", "stroke-linejoin", "font-family",
                  "font-size", "font-weight", "text-anchor", "d"}
    for element in svg.iter():
        if element.tag not in {f"{{{NS}}}{name}" for name in allowed}:
            raise ValueError("unexpected SVG element")
        if element.attrib.keys() - attributes:
            raise ValueError("unexpected SVG attribute")
        for name in ("fill", "stroke"):
            if not re.fullmatch(r"none|#[0-9a-f]{6}", element.get(name, "none")):
                raise ValueError("external or invalid SVG paint")
    return geometry_clearances(svg)


def check(path):
    raw = path.read_bytes()
    validate(raw)
    if raw != render():
        raise ValueError("architecture diagram differs from renderer")


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--check", action="store_true")
    if not parser.parse_args().check:
        PATH.write_bytes(render())
    check(PATH)
    print("ARCHITECTURE PASS")


if __name__ == "__main__":
    main()
