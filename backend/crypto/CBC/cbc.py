"""Manual CBC mode built around the project's AES single-block functions."""

import secrets

BLOCK_SIZE = 16


def xor_blocks(left, right):
    """XOR two equal-length byte strings."""
    if len(left) != len(right):
        raise ValueError("XOR inputs must have equal lengths")
    return bytes(a ^ b for a, b in zip(left, right))


def pkcs7_pad(data):
    """Pad bytes to an AES block boundary (including a full padding block)."""
    padding_size = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([padding_size]) * padding_size


def pkcs7_unpad(data):
    """Remove and validate PKCS#7 padding."""
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("Padded plaintext must contain complete AES blocks")
    padding_size = data[-1]
    if not 1 <= padding_size <= BLOCK_SIZE:
        raise ValueError("Invalid PKCS#7 padding")
    if data[-padding_size:] != bytes([padding_size]) * padding_size:
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-padding_size]


def encrypt_cbc(plaintext, key, encrypt_block, iv=None):
    """CBC-encrypt arbitrary bytes using an AES block-encryption function.

    Returns (iv, ciphertext). The block function takes/returns lists of bytes.
    """
    plaintext = bytes(plaintext)
    iv = secrets.token_bytes(BLOCK_SIZE) if iv is None else bytes(iv)
    if len(iv) != BLOCK_SIZE:
        raise ValueError("CBC IV must be exactly 16 bytes")

    padded = pkcs7_pad(plaintext)
    previous = iv
    ciphertext = bytearray()

    for offset in range(0, len(padded), BLOCK_SIZE):
        block = padded[offset:offset + BLOCK_SIZE]
        mixed = xor_blocks(block, previous)
        encrypted = bytes(encrypt_block(list(mixed), list(key), verbose=False))
        if len(encrypted) != BLOCK_SIZE:
            raise ValueError("AES block function must return exactly 16 bytes")
        ciphertext.extend(encrypted)
        previous = encrypted

    return iv, bytes(ciphertext)


def decrypt_cbc(ciphertext, key, decrypt_block, iv):
    """CBC-decrypt and unpad bytes using an AES block-decryption function."""
    ciphertext = bytes(ciphertext)
    iv = bytes(iv)
    if len(iv) != BLOCK_SIZE:
        raise ValueError("CBC IV must be exactly 16 bytes")
    if not ciphertext or len(ciphertext) % BLOCK_SIZE:
        raise ValueError("CBC ciphertext must contain complete AES blocks")

    previous = iv
    plaintext = bytearray()
    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[offset:offset + BLOCK_SIZE]
        decrypted = bytes(decrypt_block(list(block), list(key)))
        if len(decrypted) != BLOCK_SIZE:
            raise ValueError("AES block function must return exactly 16 bytes")
        plaintext.extend(xor_blocks(decrypted, previous))
        previous = block

    return pkcs7_unpad(bytes(plaintext))
