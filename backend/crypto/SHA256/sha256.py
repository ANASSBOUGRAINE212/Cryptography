"""SHA-256 implemented from its compression function for learning purposes."""

MASK_32 = 0xFFFFFFFF
DIGEST_SIZE = 32
BLOCK_SIZE = 64

INITIAL_STATE = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

ROUND_CONSTANTS = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotate_right(value, amount):
    """Rotate a 32-bit word right by amount bits."""
    return ((value >> amount) | (value << (32 - amount))) & MASK_32


def _choose(x, y, z):
    return (x & y) ^ (~x & z)


def _majority(x, y, z):
    return (x & y) ^ (x & z) ^ (y & z)


def _small_sigma_zero(value):
    return _rotate_right(value, 7) ^ _rotate_right(value, 18) ^ (value >> 3)


def _small_sigma_one(value):
    return _rotate_right(value, 17) ^ _rotate_right(value, 19) ^ (value >> 10)


def _big_sigma_zero(value):
    return _rotate_right(value, 2) ^ _rotate_right(value, 13) ^ _rotate_right(value, 22)


def _big_sigma_one(value):
    return _rotate_right(value, 6) ^ _rotate_right(value, 11) ^ _rotate_right(value, 25)


def sha256_bytes(message):
    """Return the 32-byte SHA-256 digest of a string or bytes-like message."""
    if isinstance(message, str):
        message = message.encode("utf-8")
    else:
        message = bytes(message)

    # Append one 1 bit, enough zero bits, then the original bit length.
    bit_length = len(message) * 8
    padded = message + b"\x80"
    padded += bytes((56 - len(padded) % BLOCK_SIZE) % BLOCK_SIZE)
    padded += (bit_length & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")

    state = list(INITIAL_STATE)
    for block_offset in range(0, len(padded), BLOCK_SIZE):
        block = padded[block_offset:block_offset + BLOCK_SIZE]
        schedule = [int.from_bytes(block[i:i + 4], "big") for i in range(0, BLOCK_SIZE, 4)]

        # Expand the sixteen input words into the 64-word message schedule.
        for index in range(16, 64):
            new_word = (
                _small_sigma_one(schedule[index - 2])
                + schedule[index - 7]
                + _small_sigma_zero(schedule[index - 15])
                + schedule[index - 16]
            ) & MASK_32
            schedule.append(new_word)

        a, b, c, d, e, f, g, h = state
        for index in range(64):
            temp1 = (h + _big_sigma_one(e) + _choose(e, f, g)
                     + ROUND_CONSTANTS[index] + schedule[index]) & MASK_32
            temp2 = (_big_sigma_zero(a) + _majority(a, b, c)) & MASK_32
            a, b, c, d, e, f, g, h = (
                (temp1 + temp2) & MASK_32, a, b, c,
                (d + temp1) & MASK_32, e, f, g,
            )

        state = [
            (old + new) & MASK_32
            for old, new in zip(state, (a, b, c, d, e, f, g, h))
        ]

    return b"".join(word.to_bytes(4, "big") for word in state)


def sha256(message):
    """Return a 64-character lowercase hexadecimal SHA-256 digest."""
    return sha256_bytes(message).hex()


def hmac_sha256(key, message):
    """Compute HMAC-SHA-256 using this module's own SHA-256 implementation."""
    key, message = bytes(key), bytes(message)
    if len(key) > BLOCK_SIZE:
        key = sha256_bytes(key)
    key = key.ljust(BLOCK_SIZE, b"\x00")
    inner_key = bytes(value ^ 0x36 for value in key)
    outer_key = bytes(value ^ 0x5C for value in key)
    inner_digest = sha256_bytes(inner_key + message)
    return sha256_bytes(outer_key + inner_digest)
