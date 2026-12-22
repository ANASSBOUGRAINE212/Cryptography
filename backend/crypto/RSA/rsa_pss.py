"""Educational RSASSA-PSS signatures using the project's raw RSA primitives.

This module implements PSS encoding with SHA-256 and a 32-byte random salt.
It demonstrates the math; use a well-reviewed cryptography library in real
applications.
"""

import hashlib
import secrets

from backend.crypto.SHA256.sha256 import DIGEST_SIZE, sha256_bytes

HASH_SIZE = DIGEST_SIZE
SALT_SIZE = HASH_SIZE
TRAILER_BYTE = 0xBC
FAST_HASH_THRESHOLD = 64 * 1024


def _hash_message(message):
    """Hash large envelopes with the platform's optimized SHA-256 routine.

    The digest is standard SHA-256 either way, so signatures stay compatible
    with the project's PSS implementation. Small teaching examples continue
    to use the SHA-256 implementation in this repository.
    """
    message = bytes(message)
    if len(message) > FAST_HASH_THRESHOLD:
        return hashlib.sha256(message).digest()
    return sha256_bytes(message)


def _mgf1(seed, mask_length):
    """MGF1 mask generation using SHA-256, as defined by PKCS #1."""
    if mask_length < 0 or mask_length > (1 << 32) * HASH_SIZE:
        raise ValueError("Requested PSS mask length is too large")
    mask = bytearray()
    for counter in range((mask_length + HASH_SIZE - 1) // HASH_SIZE):
        mask.extend(sha256_bytes(seed + counter.to_bytes(4, "big")))
    return bytes(mask[:mask_length])


def _encode_message(message, modulus_bits, salt):
    """Build EMSA-PSS encoded bytes before the RSA private-key operation."""
    message = bytes(message)
    encoded_bits = modulus_bits - 1
    encoded_length = (encoded_bits + 7) // 8
    if encoded_length < HASH_SIZE + len(salt) + 2:
        raise ValueError("RSA key is too small for SHA-256 PSS")

    message_hash = _hash_message(message)
    hash_input = bytes(8) + message_hash + salt
    h_value = sha256_bytes(hash_input)

    data_length = encoded_length - HASH_SIZE - 1
    padding_length = encoded_length - HASH_SIZE - len(salt) - 2
    data_block = bytes(padding_length) + b"\x01" + salt
    mask = _mgf1(h_value, data_length)
    masked_block = bytearray(left ^ right for left, right in zip(data_block, mask))

    unused_high_bits = 8 * encoded_length - encoded_bits
    masked_block[0] &= 0xFF >> unused_high_bits
    return bytes(masked_block) + h_value + bytes([TRAILER_BYTE])


def sign(message, private_key):
    """Create a randomized RSA-PSS/SHA-256 signature.

    `private_key` is the existing project's (d, n) tuple. The returned value
    is a bytes object sized to the RSA modulus.
    """
    private_exponent, modulus = private_key
    modulus_bits = modulus.bit_length()
    modulus_length = (modulus_bits + 7) // 8
    salt = secrets.token_bytes(SALT_SIZE)
    encoded = _encode_message(message, modulus_bits, salt)
    encoded_integer = int.from_bytes(encoded, "big")
    signature_integer = pow(encoded_integer, private_exponent, modulus)
    return signature_integer.to_bytes(modulus_length, "big")


def verify(message, signature, public_key):
    """Return True if signature is a valid RSA-PSS/SHA-256 signature."""
    public_exponent, modulus = public_key
    signature = bytes(signature)
    modulus_bits = modulus.bit_length()
    modulus_length = (modulus_bits + 7) // 8
    if len(signature) != modulus_length:
        return False

    signature_integer = int.from_bytes(signature, "big")
    if signature_integer >= modulus:
        return False

    encoded_integer = pow(signature_integer, public_exponent, modulus)
    encoded_bits = modulus_bits - 1
    encoded_length = (encoded_bits + 7) // 8
    try:
        encoded = encoded_integer.to_bytes(encoded_length, "big")
    except OverflowError:
        return False

    if encoded_length < HASH_SIZE + SALT_SIZE + 2 or encoded[-1] != TRAILER_BYTE:
        return False

    data_length = encoded_length - HASH_SIZE - 1
    masked_block = bytearray(encoded[:data_length])
    h_value = encoded[data_length:data_length + HASH_SIZE]
    unused_high_bits = 8 * encoded_length - encoded_bits
    if masked_block[0] & (0xFF << (8 - unused_high_bits) & 0xFF):
        return False

    mask = _mgf1(h_value, data_length)
    data_block = bytearray(left ^ right for left, right in zip(masked_block, mask))
    data_block[0] &= 0xFF >> unused_high_bits

    padding_length = encoded_length - HASH_SIZE - SALT_SIZE - 2
    if data_block[:padding_length] != bytes(padding_length):
        return False
    if data_block[padding_length] != 1:
        return False

    salt = bytes(data_block[-SALT_SIZE:])
    message_hash = _hash_message(message)
    expected_hash = sha256_bytes(bytes(8) + message_hash + salt)
    return h_value == expected_hash
