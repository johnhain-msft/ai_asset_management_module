"""Deterministic PNG icons for Microsoft 365 app packages, in pure Python.

color.png   192x192, full colour: accent background with a white mark in the 120x120 safe area.
outline.png 32x32, white on transparent only (Graph rejects any other colour).
The mark is chosen from the asset id, so each agent gets a stable, distinct icon.
"""

from __future__ import annotations

import hashlib
import struct
import zlib


def _png(width: int, height: int, rows: list[bytes]) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + row for row in rows)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)  # 8-bit RGBA
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def _mark(seed: str):
    """Return inside(x, y) for a unit-square mark centred at (0.5, 0.5)."""
    variant = hashlib.sha256(seed.encode()).digest()[0] % 3

    def ring(x: float, y: float) -> bool:
        d = ((x - 0.5) ** 2 + (y - 0.5) ** 2) ** 0.5
        return 0.28 <= d <= 0.46

    def diamond(x: float, y: float) -> bool:
        d = abs(x - 0.5) + abs(y - 0.5)
        return 0.22 <= d <= 0.48

    def frame(x: float, y: float) -> bool:
        d = max(abs(x - 0.5), abs(y - 0.5))
        return 0.24 <= d <= 0.44

    return (ring, diamond, frame)[variant]


def _hex(color: str) -> tuple[int, int, int]:
    color = color.lstrip("#")
    return int(color[0:2], 16), int(color[2:4], 16), int(color[4:6], 16)


def color_icon(seed: str, accent: str, size: int = 192) -> bytes:
    inside = _mark(seed)
    bg = bytes((*_hex(accent), 255))
    white = b"\xff\xff\xff\xff"
    safe, offset = 120, (size - 120) // 2
    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            in_safe = offset <= x < offset + safe and offset <= y < offset + safe
            on = in_safe and inside((x - offset + 0.5) / safe, (y - offset + 0.5) / safe)
            row += white if on else bg
        rows.append(bytes(row))
    return _png(size, size, rows)


def outline_icon(seed: str, size: int = 32) -> bytes:
    inside = _mark(seed)
    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            row += b"\xff\xff\xff\xff" if inside((x + 0.5) / size, (y + 0.5) / size) else b"\x00\x00\x00\x00"
        rows.append(bytes(row))
    return _png(size, size, rows)


def png_info(data: bytes) -> tuple[int, int, set[tuple[int, int, int, int]]]:
    """Decode our own non-interlaced 8-bit RGBA PNGs (filter 0): width, height, distinct pixels."""
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
    pos, width, height, idat = 8, 0, 0, b""
    while pos < len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        kind = data[pos + 4 : pos + 8]
        body = data[pos + 8 : pos + 8 + length]
        if kind == b"IHDR":
            width, height, depth, ctype = struct.unpack(">IIBB", body[:10])
            assert (depth, ctype) == (8, 6), "expected 8-bit RGBA"
        elif kind == b"IDAT":
            idat += body
        pos += 12 + length
    raw = zlib.decompress(idat)
    stride = width * 4 + 1
    pixels = set()
    for y in range(height):
        row = raw[y * stride : (y + 1) * stride]
        assert row[0] == 0, "unsupported filter"
        for x in range(width):
            pixels.add(tuple(row[1 + x * 4 : 5 + x * 4]))
    return width, height, pixels
