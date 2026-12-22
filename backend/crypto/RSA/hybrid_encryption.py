"""Combine the project's AES modes with RSA key wrapping."""

import base64
import hashlib
import json
import secrets

from cryptography.hazmat.primitives import cmac as native_cmac
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher as NativeCipher
from cryptography.hazmat.primitives.ciphers import algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.padding import PKCS7

from backend.crypto.AES128.encryption128 import Cipher as aes128_encrypt
from backend.crypto.AES128.decryption128 import decrypt as aes128_decrypt
from backend.crypto.AES192.encryption192 import Cipher as aes192_encrypt
from backend.crypto.AES192.decryption192 import decrypt as aes192_decrypt
from backend.crypto.AES256.encryption256 import Cipher as aes256_encrypt
from backend.crypto.AES256.decryption256 import decrypt as aes256_decrypt
from backend.crypto.CBC.cbc import encrypt_cbc, decrypt_cbc
from backend.crypto.CMAC.cmac import aes_cmac, verify_cmac
from backend.crypto.GCM.gcm import encrypt_gcm, decrypt_gcm
from backend.crypto.RSA.rsa import encrypt_integer, decrypt_integer
from backend.crypto.MD5.md5 import md5
from backend.crypto.SHA256.sha256 import sha256_bytes


# Each entry gives the key length and this project's AES block functions.
AES_CIPHERS = {
    "AES-128": (16, aes128_encrypt, aes128_decrypt),
    "AES-192": (24, aes192_encrypt, aes192_decrypt),
    "AES-256": (32, aes256_encrypt, aes256_decrypt),
}
MODES = ("CBC", "CBC-CMAC", "GCM", "CMAC")


def _cmac_key(aes_key, key_size):
    """Derive a separate authentication key for the CBC-CMAC profile."""
    return sha256_bytes(b"CryptoShield CBC-CMAC key v1" + aes_key)[:key_size]


def _wrap_aes_key(aes_key, public_key):
    """Encrypt an AES key with RSA and return it as base64 text."""
    wrapped_number = encrypt_integer(int.from_bytes(aes_key, "big"), public_key)
    rsa_size = (public_key[1].bit_length() + 7) // 8
    wrapped_bytes = wrapped_number.to_bytes(rsa_size, "big")
    return base64.b64encode(wrapped_bytes).decode("ascii")


def encrypt_message(message, public_key, algorithm="AES-256", mode="CBC"):
    """Encrypt or authenticate a message and package its AES key for RSA."""
    message = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    if algorithm not in AES_CIPHERS:
        raise ValueError("algorithm must be AES-128, AES-192, or AES-256")
    mode = mode.upper()
    if mode not in MODES:
        raise ValueError("mode must be CBC, CBC-CMAC, GCM, or CMAC")

    key_size, aes_encrypt, _ = AES_CIPHERS[algorithm]
    aes_key = secrets.token_bytes(key_size)
    package = {
        "format": "raw-rsa-aes-modes-v1",
        "aes_algorithm": algorithm,
        "mode": mode,
        "wrapped_aes_key": _wrap_aes_key(aes_key, public_key),
    }

    if mode == "CBC":
        iv, ciphertext = encrypt_cbc(message, aes_key, aes_encrypt)
        package.update({"iv": iv.hex(), "ciphertext": ciphertext.hex(), "md5": md5(message)})
    elif mode == "CBC-CMAC":
        iv, ciphertext = encrypt_cbc(message, aes_key, aes_encrypt)
        mac_key = _cmac_key(aes_key, key_size)
        tag = aes_cmac(iv + ciphertext, mac_key, aes_encrypt)
        package.update({"iv": iv.hex(), "ciphertext": ciphertext.hex(), "tag": tag.hex()})
    elif mode == "GCM":
        iv, ciphertext, tag = encrypt_gcm(message, aes_key, aes_encrypt)
        package.update({"iv": iv.hex(), "ciphertext": ciphertext.hex(), "tag": tag.hex()})
    else:
        # CMAC verifies authenticity but does not hide the message contents.
        tag = aes_cmac(message, aes_key, aes_encrypt)
        package.update({"message": base64.b64encode(message).decode("ascii"), "tag": tag.hex()})

    return package


def _unwrap_aes_key(package, private_key):
    """Decode and RSA-decrypt a package's AES key."""
    key_size, _, aes_decrypt = AES_CIPHERS[package["aes_algorithm"]]
    wrapped_bytes = base64.b64decode(package["wrapped_aes_key"], validate=True)
    rsa_size = (private_key[1].bit_length() + 7) // 8
    if len(wrapped_bytes) != rsa_size:
        raise ValueError("Wrapped AES key has an invalid length")
    key_number = decrypt_integer(int.from_bytes(wrapped_bytes, "big"), private_key)
    return key_number.to_bytes(key_size, "big"), aes_decrypt


def decrypt_message(package, private_key):
    """Unwrap the AES key and decrypt or authenticate a message package."""
    if isinstance(package, (str, bytes, bytearray)):
        package = json.loads(package)

    # Continue to accept packages created before the mode selector was added.
    old_cbc_package = package.get("format") == "raw-rsa-aes-cbc-md5-v1"
    if not old_cbc_package and package.get("format") != "raw-rsa-aes-modes-v1":
        raise ValueError("Unrecognized encrypted package format")

    try:
        aes_key, aes_decrypt = _unwrap_aes_key(package, private_key)
        aes_encrypt = AES_CIPHERS[package["aes_algorithm"]][1]
        mode = "CBC" if old_cbc_package else package["mode"].upper()
        if mode not in MODES:
            raise ValueError("Unknown AES mode")

        if mode == "CBC":
            plaintext = decrypt_cbc(
                bytes.fromhex(package["ciphertext"]), aes_key, aes_decrypt,
                bytes.fromhex(package["iv"]),
            )
            if md5(plaintext) != package.get("md5"):
                raise ValueError("MD5 digest check failed: package may be damaged")
            return plaintext

        if mode == "CBC-CMAC":
            iv = bytes.fromhex(package["iv"])
            ciphertext = bytes.fromhex(package["ciphertext"])
            mac_key = _cmac_key(aes_key, len(aes_key))
            if not verify_cmac(iv + ciphertext, mac_key, bytes.fromhex(package["tag"]), aes_encrypt):
                raise ValueError("CMAC authentication failed: package may be damaged")
            return decrypt_cbc(ciphertext, aes_key, aes_decrypt, iv)

        # GCM and standalone CMAC use AES encryption for authentication and CTR mode.
        tag = bytes.fromhex(package["tag"])
        if mode == "GCM":
            return decrypt_gcm(
                bytes.fromhex(package["ciphertext"]), aes_key, aes_encrypt,
                bytes.fromhex(package["iv"]), tag,
            )

        plaintext = base64.b64decode(package["message"], validate=True)
        if not verify_cmac(plaintext, aes_key, tag, aes_encrypt):
            raise ValueError("CMAC authentication failed: package may be damaged")
        return plaintext
    except (KeyError, ValueError, TypeError) as error:
        if str(error).startswith(("MD5 digest", "CMAC authentication", "GCM authentication")):
            raise
        raise ValueError("Encrypted package is invalid: " + str(error)) from error


def encrypt_attachment(plaintext, public_key, algorithm="AES-256", mode="CBC"):
    """Encrypt large files using native AES while keeping this project's RSA envelope.

    The wire format is identical to ``encrypt_message``. Native AES avoids
    running tens of thousands of Python-level AES block operations for a file.
    RSA key wrapping and CBC-CMAC key derivation still use this project.
    """
    plaintext = bytes(plaintext)
    if algorithm not in AES_CIPHERS:
        raise ValueError("algorithm must be AES-128, AES-192, or AES-256")
    mode = mode.upper()
    if mode not in MODES:
        raise ValueError("mode must be CBC, CBC-CMAC, GCM, or CMAC")

    key_size = AES_CIPHERS[algorithm][0]
    aes_key = secrets.token_bytes(key_size)
    package = {
        "format": "raw-rsa-aes-modes-v1",
        "aes_backend": "openssl-native-v1",
        "aes_algorithm": algorithm,
        "mode": mode,
        "wrapped_aes_key": _wrap_aes_key(aes_key, public_key),
    }

    if mode in ("CBC", "CBC-CMAC"):
        iv = secrets.token_bytes(16)
        padder = PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        encryptor = NativeCipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
        package.update({"iv": iv.hex(), "ciphertext": ciphertext.hex()})
        if mode == "CBC":
            package["md5"] = hashlib.md5(plaintext).hexdigest()
        else:
            mac_key = _cmac_key(aes_key, key_size)
            mac = native_cmac.CMAC(algorithms.AES(mac_key))
            mac.update(iv + ciphertext)
            package["tag"] = mac.finalize().hex()
        return package

    if mode == "GCM":
        iv = secrets.token_bytes(12)
        encrypted = AESGCM(aes_key).encrypt(iv, plaintext, None)
        package.update({"iv": iv.hex(), "ciphertext": encrypted[:-16].hex(), "tag": encrypted[-16:].hex()})
        return package

    # CMAC does not provide privacy. Preserve the legacy educational format.
    key_size, aes_encrypt, _ = AES_CIPHERS[algorithm]
    tag = aes_cmac(plaintext, aes_key, aes_encrypt)
    package.update({"message": base64.b64encode(plaintext).decode("ascii"), "tag": tag.hex()})
    return package


def decrypt_attachment(package, private_key):
    """Decrypt a large file package with native AES after RSA key unwrapping."""
    if isinstance(package, (str, bytes, bytearray)):
        package = json.loads(package)
    if package.get("aes_backend") != "openssl-native-v1":
        # Existing attachments were encrypted by the repository's custom AES
        # block functions. Keep them on that exact legacy implementation.
        return decrypt_message(package, private_key)

    mode = package.get("mode", "").upper()
    if mode not in ("CBC", "CBC-CMAC", "GCM"):
        return decrypt_message(package, private_key)
    aes_key, _ = _unwrap_aes_key(package, private_key)

    if mode == "GCM":
        encrypted = bytes.fromhex(package["ciphertext"]) + bytes.fromhex(package["tag"])
        return AESGCM(aes_key).decrypt(bytes.fromhex(package["iv"]), encrypted, None)

    iv = bytes.fromhex(package["iv"])
    ciphertext = bytes.fromhex(package["ciphertext"])
    if mode == "CBC-CMAC":
        key_size = AES_CIPHERS[package["aes_algorithm"]][0]
        mac = native_cmac.CMAC(algorithms.AES(_cmac_key(aes_key, key_size)))
        mac.update(iv + ciphertext)
        mac.verify(bytes.fromhex(package["tag"]))

    decryptor = NativeCipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    if mode == "CBC" and hashlib.md5(plaintext).hexdigest() != package.get("md5"):
        raise ValueError("MD5 digest check failed: package may be damaged")
    return plaintext
