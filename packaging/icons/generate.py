#!/usr/bin/env python3
"""Generate Nexray's packet scan icons using the Python standard library."""

from pathlib import Path
import struct
import zlib


def rounded_box(x, y, half_width, half_height, radius):
    """Test a point against a centered rectangle with rounded corners."""
    if abs(x) > half_width or abs(y) > half_height:
        return False
    dx = max(0.0, abs(x) - half_width + radius)
    dy = max(0.0, abs(y) - half_height + radius)
    return dx * dx + dy * dy <= radius * radius


def sample(x, y, size):
    # The design grid runs from 0 to 100 in both dimensions.
    if not rounded_box(x - 50, y - 50, 47, 47, 21):
        return (0, 0, 0, 0)
    depth = (100 - y) / 100
    background = (round(5 + 7 * depth), round(13 + 13 * depth), round(25 + 18 * depth), 255)

    # A narrow diagonal ray lights up the payload inside each packet frame.
    ray = x - (51 + (50 - y) * 0.53)
    row = round((y - 50) / 17)
    if -1 <= row <= 1:
        packet_y = y - (50 + row * 17)
        packet_x = x - (50 + row * 2.5) + packet_y * 0.21
        if rounded_box(packet_x, packet_y, 29, 6.3, 2.8):
            if -3.6 <= ray <= 6.4:
                # One payload mark per packet appears in the exposed cross section.
                if size >= 48 and abs(packet_y) < 1.3 and -1.9 < ray < 2.7 + row:
                    return (16, 102, 111, 255)
                return (91, 242, 220, 255)
            # The header field is visible immediately to the left of the payload.
            stroke = 2.8 if size >= 48 else 3.8
            if not rounded_box(packet_x, packet_y, 29 - stroke, 6.3 - stroke, 1.3):
                return (75, 181, 204, 255)
            if size >= 48 and abs(packet_x + 18.5) < 1.25:
                return (75, 181, 204, 255)
            return (14, 44, 60, 255)

    return background


def chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))


def png(size):
    pixels = bytearray()
    # Give the smallest ICO frames extra samples for crisp edges at native size.
    grid = 4 if size <= 64 else 2
    offsets = [(i + 0.5) / grid for i in range(grid)]
    for row in range(size):
        pixels.append(0)
        for col in range(size):
            samples = [sample((col + dx) * 100 / size, (row + dy) * 100 / size, size)
                       for dy in offsets for dx in offsets]
            opaque = [color for color in samples if color[3]]
            if opaque:
                pixels.extend(round(sum(color[c] for color in opaque) / len(opaque)) for c in range(3))
                pixels.append(round(255 * len(opaque) / len(samples)))
            else:
                pixels.extend((0, 0, 0, 0))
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
