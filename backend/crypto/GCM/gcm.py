"""AES-GCM authenticated encryption implemented with AES block operations."""

import secrets

BLOCK_SIZE = 16
_MASK128 = (1 << 128) - 1
_REDUCTION = 0xE1000000000000000000000000000000


def _aes_encrypt(block, key, encrypt_block):
    result = encrypt_block(list(block), list(key), verbose=False)
    result = bytes(result)
    if len(result) != BLOCK_SIZE:
        raise ValueError("AES block function must return exactly 16 bytes")
    return result


def _gf_multiply(left, right):
    """Multiply 128-bit field elements modulo GCM's reduction polynomial."""
    product = 0
    value = right
    for bit in range(128):
        if (left >> (127 - bit)) & 1:
            product ^= value
        value = (value >> 1) ^ (_REDUCTION if value & 1 else 0)
    return product & _MASK128


def _ghash(hash_subkey, aad, ciphertext):
    """Hash AAD and ciphertext blocks, then append their bit lengths."""
    state = 0
    h = int.from_bytes(hash_subkey, "big")
    combined = bytes(aad) + bytes((-len(aad)) % 16) + bytes(ciphertext) + bytes((-len(ciphertext)) % 16)
    combined += (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    for offset in range(0, len(combined), 16):
        state = _gf_multiply(state ^ int.from_bytes(combined[offset:offset + 16], "big"), h)
    return state.to_bytes(16, "big")


def _inc32(counter):
    return counter[:12] + ((int.from_bytes(counter[12:], "big") + 1) & 0xFFFFFFFF).to_bytes(4, "big")


def _counter_crypt(data, key, j0, encrypt_block):
    """XOR data with AES-encrypted counter blocks (GCM's CTR step)."""
    result = bytearray()
    counter = j0
    for offset in range(0, len(data), BLOCK_SIZE):
        counter = _inc32(counter)
        stream = _aes_encrypt(counter, key, encrypt_block)
        chunk = data[offset:offset + BLOCK_SIZE]
        result.extend(a ^ b for a, b in zip(chunk, stream))
    return bytes(result)


def _j0(iv, hash_subkey):
    """Build the initial counter; 12-byte IVs use GCM's direct fast path."""
    iv = bytes(iv)
    if len(iv) == 12:
        return iv + b"\x00\x00\x00\x01"
    padded = iv + bytes((-len(iv)) % 16) + bytes(8) + (len(iv) * 8).to_bytes(8, "big")
    state = 0
    h = int.from_bytes(hash_subkey, "big")
    for offset in range(0, len(padded), 16):
        state = _gf_multiply(state ^ int.from_bytes(padded[offset:offset + 16], "big"), h)
    return state.to_bytes(16, "big")


def encrypt_gcm(plaintext, key, encrypt_block, iv=None, aad=b"", tag_length=16):
    """Encrypt and authenticate data; return (IV, ciphertext, authentication tag).

    A fresh 96-bit IV is generated unless one is supplied. Never reuse an IV
    with the same key. AAD is authenticated but is not encrypted.
    """
    plaintext, key, aad = bytes(plaintext), bytes(key), bytes(aad)
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    if not 12 <= tag_length <= 16:
        raise ValueError("GCM tag length must be between 12 and 16 bytes")
    iv = secrets.token_bytes(12) if iv is None else bytes(iv)
    if not iv:
        raise ValueError("GCM IV must not be empty")
    h = _aes_encrypt(bytes(16), key, encrypt_block)
    j0 = _j0(iv, h)
    ciphertext = _counter_crypt(plaintext, key, j0, encrypt_block)
    # The tag combines AES(J0) with GHASH over AAD and ciphertext.
    tag = bytes(a ^ b for a, b in zip(_aes_encrypt(j0, key, encrypt_block), _ghash(h, aad, ciphertext)))
    return iv, ciphertext, tag[:tag_length]


def decrypt_gcm(ciphertext, key, encrypt_block, iv, tag, aad=b""):
    """Verify the GCM tag before decrypting; raise ValueError if it is invalid."""
    ciphertext, key, iv, tag, aad = bytes(ciphertext), bytes(key), bytes(iv), bytes(tag), bytes(aad)
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    if not 12 <= len(tag) <= 16:
        raise ValueError("GCM tag length must be between 12 and 16 bytes")
    if not iv:
        raise ValueError("GCM IV must not be empty")
    h = _aes_encrypt(bytes(16), key, encrypt_block)
    j0 = _j0(iv, h)
    expected = bytes(a ^ b for a, b in zip(_aes_encrypt(j0, key, encrypt_block), _ghash(h, aad, ciphertext)))[:len(tag)]
    difference = 0
    for left, right in zip(expected, tag):
        difference |= left ^ right
    if difference:
        raise ValueError("GCM authentication failed")
    return _counter_crypt(ciphertext, key, j0, encrypt_block)
