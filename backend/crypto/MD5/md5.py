"""MD5 implemented from its mathematical operations for learning only."""

import math
import struct

_MASK = 0xFFFFFFFF
_SHIFTS = (
    [7, 12, 17, 22] * 4
    + [5, 9, 14, 20] * 4
    + [4, 11, 16, 23] * 4
    + [6, 10, 15, 21] * 4
)
_CONSTANTS = [
    int(abs(math.sin(i + 1)) * (2**32)) & _MASK
    for i in range(64)
]


def _left_rotate(value, amount):
    value &= _MASK
    return ((value << amount) | (value >> (32 - amount))) & _MASK


def md5(message):
    """Return the MD5 digest of text or bytes as a 32-character hex string."""
    if isinstance(message, str):
        message = message.encode("utf-8")
    else:
        message = bytes(message)

    bit_length = (len(message) * 8) & 0xFFFFFFFFFFFFFFFF
    message += b"\x80"
    message += b"\x00" * ((56 - len(message) % 64) % 64)
    message += struct.pack("<Q", bit_length)

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    for offset in range(0, len(message), 64):
        words = struct.unpack("<16I", message[offset:offset + 64])
        a, b, c, d = a0, b0, c0, d0

        for i in range(64):
            if i < 16:
                f = (b & c) | (~b & d)
                g = i
            elif i < 32:
                f = (d & b) | (~d & c)
                g = (5 * i + 1) % 16
            elif i < 48:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | ~d)
                g = (7 * i) % 16

            value = (a + f + _CONSTANTS[i] + words[g]) & _MASK
            value = (b + _left_rotate(value, _SHIFTS[i])) & _MASK
            a, b, c, d = d, value, b, c

        a0 = (a0 + a) & _MASK
        b0 = (b0 + b) & _MASK
        c0 = (c0 + c) & _MASK
        d0 = (d0 + d) & _MASK

    return struct.pack("<4I", a0, b0, c0, d0).hex()
