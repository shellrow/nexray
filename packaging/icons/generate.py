#!/usr/bin/env python3
"""Generate Nexray's geometric N package icons using the Python standard library."""

import math
from pathlib import Path
import struct
import zlib


def segment_distance(x, y, start, end):
    dx, dy = end[0] - start[0], end[1] - start[1]
    t = max(0, min(1, ((x - start[0]) * dx + (y - start[1]) * dy) / (dx * dx + dy * dy)))
    return math.hypot(x - start[0] - t * dx, y - start[1] - t * dy)


def chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))


def png(size):
    points = [(0.28, 0.72), (0.28, 0.28), (0.72, 0.72), (0.72, 0.28)]
    pixels = bytearray()
    for row in range(size):
        pixels.append(0)
        for col in range(size):
            samples = []
            for sy in (0.25, 0.75):
                for sx in (0.25, 0.75):
                    x, y = (col + sx) / size, (row + sy) / size
                    inset_x, inset_y = max(abs(x - 0.5) - 0.32, 0), max(abs(y - 0.5) - 0.32, 0)
                    color = (13, 15, 18, 255) if math.hypot(inset_x, inset_y) <= 0.14 else (0, 0, 0, 0)
                    if min(segment_distance(x, y, a, b) for a, b in zip(points, points[1:])) <= 0.045:
                        color = (76, 210, 190, 255)
                    samples.append(color)
            pixels.extend(round(sum(s[c] for s in samples) / len(samples)) for c in range(4))
    header = struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header) + chunk(b'IDAT', zlib.compress(pixels, 9)) + chunk(b'IEND', b'')


if __name__ == '__main__':
    destination = Path(__file__).resolve().parent
    (destination / 'nexray.png').write_bytes(png(512))
    sizes = (16, 32, 48, 64, 128, 256)
    images = [png(size) for size in sizes]
    offset = 6 + 16 * len(images)
    entries = bytearray()
    for size, data in zip(sizes, images):
        entries.extend(struct.pack('<BBBBHHII', size % 256, size % 256, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    (destination / 'nexray.ico').write_bytes(struct.pack('<HHH', 0, 1, len(images)) + entries + b''.join(images))
