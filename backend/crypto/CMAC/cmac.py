"""AES-CMAC implemented from the block-cipher operations in this project."""


BLOCK_SIZE = 16
_R_B = 0x87


def _aes_encrypt(block, key, encrypt_block):
    result = encrypt_block(list(block), list(key), verbose=False)
    result = bytes(result)
    if len(result) != BLOCK_SIZE:
        raise ValueError("AES block function must return exactly 16 bytes")
    return result


def _double(block):
    """Multiply by x in CMAC's 128-bit field to derive a subkey."""
    value = int.from_bytes(block, "big")
    carry = value >> 127
    value = (value << 1) & ((1 << 128) - 1)
    if carry:
        value ^= _R_B
    return value.to_bytes(BLOCK_SIZE, "big")


def aes_cmac(message, key, encrypt_block):
    """Return the 16-byte AES-CMAC tag for bytes-like message and key."""
    message, key = bytes(message), bytes(key)
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")

    zero = bytes(BLOCK_SIZE)
    subkey1 = _double(_aes_encrypt(zero, key, encrypt_block))
    subkey2 = _double(subkey1)
    # A complete final block is combined with K1. Otherwise, append the
    # CMAC 1-bit followed by zero bits and combine with K2.
    has_complete_last_block = bool(message) and len(message) % BLOCK_SIZE == 0
    full_block_bytes = (len(message) // BLOCK_SIZE) * BLOCK_SIZE
    if has_complete_last_block:
        last = bytes(a ^ b for a, b in zip(message[-BLOCK_SIZE:], subkey1))
        prefix = message[:-BLOCK_SIZE]
    else:
        remainder = message[full_block_bytes:]
        padded = remainder + b"\x80" + bytes(BLOCK_SIZE - len(remainder) - 1)
        last = bytes(a ^ b for a, b in zip(padded, subkey2))
        prefix = message[:full_block_bytes]

    # CBC-MAC chain: encrypt each message block XORed with the previous state.
    state = zero
    for offset in range(0, len(prefix), BLOCK_SIZE):
        block = prefix[offset:offset + BLOCK_SIZE]
        state = _aes_encrypt(bytes(a ^ b for a, b in zip(state, block)), key, encrypt_block)
    return _aes_encrypt(bytes(a ^ b for a, b in zip(state, last)), key, encrypt_block)


def verify_cmac(message, key, tag, encrypt_block):
    """Check an AES-CMAC tag without leaking where it differs."""
    expected = aes_cmac(message, key, encrypt_block)
    supplied = bytes(tag)
    difference = len(expected) ^ len(supplied)
    for left, right in zip(expected, supplied):
        difference |= left ^ right
    return difference == 0
