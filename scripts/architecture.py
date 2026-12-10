"""Render and check the standalone runtime architecture diagram."""
import argparse
import re
import xml.etree.ElementTree as ET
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
        '<desc id="desc">Signed webhook bodies and cursor-bound loopback poll pages pass HMAC verification '
        'before JSON parsing. SQLite records admission, watermarks and cursors. A fenced worker posts eligible '
        'events to an idempotent target and records delivery or a dead letter. The verifier replays both audit chains.</desc>',
        f'<rect width="1200" height="644" fill="{PAPER}"/>',
    ]

    def label(x, y, value, size=18, color=INK, weight=400):
        parts.append(f'<text x="{x}" y="{y}" font-family="Inter,Arial,sans-serif" font-size="{size}" '
                     f'font-weight="{weight}" fill="{color}">{escape(value)}</text>')

    def box(x, y, width, height, fill=WHITE, stroke=INK):
        parts.append(f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="8" '
                     f'fill="{fill}" stroke="{stroke}" stroke-width="2"/>')

    def route(path):
        parts.append(f'<path d="{path}" fill="none" stroke="{TEAL}" stroke-width="3" '
                     'stroke-linecap="round" stroke-linejoin="round"/>')

    label(36, 41, "WEBHOOK SYNC BRIDGE", 16, TEAL, 700)
    label(36, 88, "From signed ingress to settled delivery", 38, INK, 700)
    label(36, 122, "Authentication covers the original bytes. SQLite commits the decision and its audit record together.",
          19, MUTED)

    # Both ingress paths converge at the same authentication boundary.
    route("M264 211 H285 V255 H310 M264 302 H285 V255 M300 248 L310 255 L300 262")
    route("M539 255 H583 M573 248 L583 255 L573 262")
    route("M680 361 V403 H480 V452 M473 442 L480 452 L487 442")
    route("M1055 361 V452 M1048 442 L1055 452 L1062 442")
    route("M318 520 H264 M274 513 L264 520 L274 527")
    route("M614 493 H664 M654 486 L664 493 L654 500")
    route("M664 541 H614 M624 534 L614 541 L624 548")

    box(36, 170, 228, 82)
    label(54, 204, "Push webhooks", 23, INK, 700)
    label(54, 232, "Timestamp + raw body", 16, MUTED)
    box(36, 262, 228, 82)
    label(54, 296, "Loopback API poller", 21, INK, 700)
    label(54, 324, "Signed cursor + page", 16, MUTED)

    box(310, 187, 229, 136, fill="#e0f2eb", stroke=TEAL)
    label(328, 224, "Key-ring HMAC", 24, INK, 700)
    label(328, 260, "Verify before JSON", 18)
    label(328, 291, "Active or retiring key", 16, MUTED)

    box(583, 157, 581, 204, fill=INK)
    label(607, 198, "SQLite STRICT store", 29, WHITE, 700)
    label(607, 236, "Inbox and entity high-water marks", 21, WHITE)
    label(607, 269, "Per-source cursor checkpoints", 19, WHITE)
    label(607, 301, "Admission and delivery hash chains", 19, WHITE)
    label(607, 335, "FULL synchronous writes  /  DELETE rollback journal", 16, "#b5dad3")

    label(492, 432, "Claim eligible event", 15, TEAL)
    label(966, 416, "Replay history", 15, TEAL)
    box(36, 452, 228, 140)
    label(54, 490, "Idempotent target", 22, INK, 700)
    label(54, 525, "Loopback HTTP POST", 17)
    label(54, 556, "Stable Idempotency-Key", 16, MUTED)
    box(318, 452, 296, 140, fill="#e0f2eb", stroke=TEAL)
    label(336, 490, "Fenced delivery worker", 22, INK, 700)
    label(336, 525, "Causal order and backoff", 18)
    label(336, 556, "Lease recovery and settlement", 16, MUTED)
    box(664, 452, 235, 140)
    label(682, 490, "Dead-letter queue", 22, INK, 700)
    label(682, 525, "Inspect terminal errors", 17)
    label(682, 556, "Replay to pending", 16, MUTED)
    box(946, 452, 218, 140)
    label(964, 490, "Ledger verifier", 23, INK, 700)
    label(964, 525, "Verify both chains", 18)
    label(964, 556, "Reconcile stored state", 16, MUTED)
    parts.append('</svg>')
    return ("\n".join(parts) + "\n").encode("utf-8")


def validate(raw):
    if b"<!" in raw or b"<?" in raw:
        raise ValueError("unexpected XML declaration or processing instruction")
    svg = ET.fromstring(raw)
    if svg.tag != f"{{{NS}}}svg":
        raise ValueError("invalid SVG root")
    allowed = {"svg", "title", "desc", "rect", "text", "path"}
    attributes = {"id", "width", "height", "viewBox", "role", "aria-labelledby", "fill", "stroke",
                  "x", "y", "rx", "stroke-width", "stroke-linecap", "stroke-linejoin", "font-family",
                  "font-size", "font-weight", "d"}
    for element in svg.iter():
        if element.tag not in {f"{{{NS}}}{name}" for name in allowed}:
            raise ValueError("unexpected SVG element")
        if element.attrib.keys() - attributes:
            raise ValueError("unexpected SVG attribute")
        for name in ("fill", "stroke"):
            if not re.fullmatch(r"none|#[0-9a-f]{6}", element.get(name, "none")):
                raise ValueError("external or invalid SVG paint")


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
