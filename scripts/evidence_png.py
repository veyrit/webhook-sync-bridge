"""Draw the release evidence cards using RGB pixels and stored DEFLATE blocks."""

import struct


WIDTH, HEIGHT = 1000, 750
FONT = {
    "A": (14, 17, 17, 31, 17, 17, 17), "B": (30, 17, 17, 30, 17, 17, 30),
    "C": (14, 17, 16, 16, 16, 17, 14), "D": (30, 17, 17, 17, 17, 17, 30),
    "E": (31, 16, 16, 30, 16, 16, 31), "F": (31, 16, 16, 30, 16, 16, 16),
    "G": (14, 17, 16, 23, 17, 17, 15), "H": (17, 17, 17, 31, 17, 17, 17),
    "I": (14, 4, 4, 4, 4, 4, 14), "J": (7, 2, 2, 2, 2, 18, 12),
    "K": (17, 18, 20, 24, 20, 18, 17), "L": (16, 16, 16, 16, 16, 16, 31),
    "M": (17, 27, 21, 21, 17, 17, 17), "N": (17, 25, 25, 21, 19, 19, 17),
    "O": (14, 17, 17, 17, 17, 17, 14), "P": (30, 17, 17, 30, 16, 16, 16),
    "Q": (14, 17, 17, 17, 21, 18, 13), "R": (30, 17, 17, 30, 20, 18, 17),
    "S": (15, 16, 16, 14, 1, 1, 30), "T": (31, 4, 4, 4, 4, 4, 4),
    "U": (17, 17, 17, 17, 17, 17, 14), "V": (17, 17, 17, 17, 17, 10, 4),
    "W": (17, 17, 17, 21, 21, 21, 10), "X": (17, 17, 10, 4, 10, 17, 17),
    "Y": (17, 17, 10, 4, 4, 4, 4), "Z": (31, 1, 2, 4, 8, 16, 31),
    "0": (14, 17, 19, 21, 25, 17, 14), "1": (4, 12, 4, 4, 4, 4, 14),
    "2": (14, 17, 1, 2, 4, 8, 31), "3": (30, 1, 1, 14, 1, 1, 30),
    "4": (2, 6, 10, 18, 31, 2, 2), "5": (31, 16, 16, 30, 1, 1, 30),
    "6": (14, 16, 16, 30, 17, 17, 14), "7": (31, 1, 2, 4, 8, 8, 8),
    "8": (14, 17, 17, 14, 17, 17, 14), "9": (14, 17, 17, 15, 1, 1, 14),
    " ": (0, 0, 0, 0, 0, 0, 0), "-": (0, 0, 0, 31, 0, 0, 0),
    "_": (0, 0, 0, 0, 0, 0, 31), "/": (1, 1, 2, 4, 8, 16, 16),
    ".": (0, 0, 0, 0, 0, 12, 12), ":": (0, 12, 12, 0, 12, 12, 0),
    "&": (12, 18, 20, 8, 21, 18, 13),
}


def _crc_entry(octet):
    value = octet
    for _ in range(8):
        value = (value >> 1) ^ (0xedb88320 if value & 1 else 0)
    return value


_CRC_TABLE = tuple(_crc_entry(n) for n in range(256))


def crc32(raw):
    value = 0xffffffff
    for byte in raw:
        value = _CRC_TABLE[(value ^ byte) & 255] ^ (value >> 8)
    return value ^ 0xffffffff


def adler32(raw):
    a, b = 1, 0
    for start in range(0, len(raw), 5552):
        for byte in raw[start:start + 5552]:
            a += byte
            b += a
        a %= 65521
        b %= 65521
    return (b << 16) | a


def stored_stream(raw):
    """RFC 1950 header, byte-aligned RFC 1951 stored blocks and Adler-32."""
    result = bytearray(b"\x78\x01")
    for offset in range(0, max(1, len(raw)), 65535):
        block = raw[offset:offset + 65535]
        final = offset + len(block) == len(raw)
        result.extend(struct.pack("<BHH", int(final), len(block), len(block) ^ 0xffff))
        result.extend(block)
    result.extend(struct.pack(">I", adler32(raw)))
    return bytes(result)


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc32(kind + data))


PAPER = bytes((246, 246, 239))
INK = bytes((20, 43, 55))
MUTED = bytes((72, 91, 96))
RULE = bytes((184, 197, 191))
WHITE = bytes((255, 255, 255))


class Card:
    def __init__(self):
        self.pixels = bytearray(PAPER * (WIDTH * HEIGHT))

    def rect(self, x, y, width, height, color):
        stripe = color * width
        for line in range(y, y + height):
            start = 3 * (line * WIDTH + x)
            self.pixels[start:start + len(stripe)] = stripe

    def text(self, x, y, label, scale, color):
        label = str(label).upper()
        if x + len(label) * 6 * scale > WIDTH or y + 7 * scale > HEIGHT:
            raise ValueError("evidence label exceeds card bounds")
        for char in label:
            for row, pattern in enumerate(FONT[char]):
                for col in range(5):
                    if pattern & (16 >> col):
                        self.rect(x + col * scale, y + row * scale, scale, scale, color)
            x += scale * 6

    def png(self):
        stride = WIDTH * 3
        rows = b"".join(b"\x00" + self.pixels[i:i + stride] for i in range(0, len(self.pixels), stride))
        header = struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0)
        return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", stored_stream(rows)) + chunk(b"IEND", b"")


def render(stage, evidence):
    if stage == "before":
        accent = bytes((170, 66, 38))
        title = "Before bridge governance"
        subtitle = "Raw multi-source ingress & fault stream"
        metrics = [("Source feeds", len(evidence["source_events"])),
                   ("Transient HTTP", evidence["transient_http_status"]),
                   ("Poison HTTP", evidence["poison_http_status"])]
        details = [
            ("Ingress", "Billing webhooks / Orders webhooks / Orders poll"),
            ("Retry", "Reserialized event with the original idempotency key"),
            ("Conflict", "Payload changed under an existing idempotency key"),
            ("Late update", "Lower sequence for a shared orders entity"),
            ("Worker crash", "Target applied the POST before local settlement"),
        ]
        foot = "Synthetic input / signed push and pull"
    elif stage == "after":
        accent = bytes((0, 109, 94))
        title = "After bridge reconciliation"
        subtitle = "Verified ledger & idempotent delivery"
        metrics = [("Inbox events", evidence["inbox_events"]),
                   ("Delivered", evidence["delivery_states"]["delivered"]),
                   ("Superseded", evidence["superseded_events"])]
        cursor = " / ".join(f"{k} {v}" for k, v in sorted(evidence["source_cursors"].items()))
        details = [
            ("Target effects", f"{evidence['target_effects']} applied / {evidence['target_double_writes']} double writes"),
            ("Causal order", f"{evidence['causal_order_regressions']} regressions"),
            ("Recovery", f"{evidence['recovered_leases']} lease recovered / {evidence['replayed_dlq_events']} DLQ replayed"),
            ("Poll cursor", cursor),
            ("Admission head", evidence["head_chain_sha256"]),
        ]
        foot = "Reconciled with verify-ledger / synthetic workload"
    else:
        raise ValueError("unknown evidence stage")

    card = Card()
    card.rect(0, 0, WIDTH, 185, INK)
    card.rect(0, 185, WIDTH, 8, accent)
    card.text(44, 30, "Webhook sync bridge / release evidence", 2, WHITE)
    card.text(44, 73, title, 4, WHITE)
    card.text(44, 135, subtitle, 2, WHITE)
    for i, (name, count) in enumerate(metrics):
        x = 45 + i * 315
        card.text(x, 224, name, 2, MUTED)
        card.text(x, 257, count, 5, accent)
        if i:
            card.rect(x - 24, 221, 2, 77, RULE)
    card.rect(44, 325, 912, 2, INK)
    for i, (label, value) in enumerate(details):
        top = 349 + i * 66
        card.text(44, top, label, 2, accent)
        # Allow a full 64-hex chain head at a legible two pixels per bitmap cell.
        x = 44 if label == "Admission head" else 244
        y = top + 23 if label == "Admission head" else top
        card.text(x, y, value, 2, INK)
        card.rect(44, top + 49, 912, 1, RULE)
    card.text(44, 705, foot, 2, MUTED)
    return card.png()
