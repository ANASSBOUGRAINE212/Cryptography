"""Known-answer and integrity tests for CryptoShield's educational crypto."""

import hashlib
import unittest

from backend.crypto.AES128.decryption128 import decrypt as aes128_decrypt
from backend.crypto.AES128.encryption128 import Cipher as aes128_encrypt
from backend.crypto.AES192.decryption192 import decrypt as aes192_decrypt
from backend.crypto.AES192.encryption192 import Cipher as aes192_encrypt
from backend.crypto.AES256.decryption256 import decrypt as aes256_decrypt
from backend.crypto.AES256.encryption256 import Cipher as aes256_encrypt
from backend.crypto.CBC.cbc import decrypt_cbc, encrypt_cbc
from backend.crypto.CMAC.cmac import aes_cmac, verify_cmac
from backend.crypto.GCM.gcm import decrypt_gcm, encrypt_gcm
from backend.crypto.MD5.md5 import md5
from backend.crypto.RSA.rsa import generate_keys
from backend.crypto.RSA.rsa_pss import sign, verify
from backend.crypto.SHA256.sha256 import sha256_bytes
from backend.crypto.TLS.certificates import (
    create_self_signed_certificate,
    verify_self_signed_certificate,
)


class CryptoKnownAnswerTests(unittest.TestCase):
    def test_aes_block_vectors_and_inverse(self):
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        vectors = (
            (bytes(range(16)), aes128_encrypt, aes128_decrypt,
             "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (bytes(range(24)), aes192_encrypt, aes192_decrypt,
             "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (bytes(range(32)), aes256_encrypt, aes256_decrypt,
             "8ea2b7ca516745bfeafc49904b496089"),
        )
        for key, encrypt, decrypt, expected in vectors:
            with self.subTest(key_bits=len(key) * 8):
                ciphertext = bytes(encrypt(list(plaintext), list(key), verbose=False))
                self.assertEqual(ciphertext.hex(), expected)
                self.assertEqual(bytes(decrypt(list(ciphertext), list(key))), plaintext)

    def test_cbc_nist_vector_and_round_trip(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        used_iv, ciphertext = encrypt_cbc(plaintext, key, aes128_encrypt, iv)
        self.assertEqual(ciphertext[:16].hex(), "7649abac8119b246cee98e9b12e9197d")
        self.assertEqual(decrypt_cbc(ciphertext, key, aes128_decrypt, used_iv), plaintext)

    def test_cmac_nist_vector_and_tamper_detection(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        tag = aes_cmac(b"", key, aes128_encrypt)
        self.assertEqual(tag.hex(), "bb1d6929e95937287fa37d129b756746")
        self.assertTrue(verify_cmac(b"", key, tag, aes128_encrypt))
        self.assertFalse(verify_cmac(b"changed", key, tag, aes128_encrypt))

    def test_gcm_nist_vector_and_tamper_detection(self):
        key = bytes(16)
        iv = bytes(12)
        plaintext = bytes(16)
        used_iv, ciphertext, tag = encrypt_gcm(plaintext, key, aes128_encrypt, iv=iv)
        self.assertEqual(ciphertext.hex(), "0388dace60b6a392f328c2b971b2fe78")
        self.assertEqual(tag.hex(), "ab6e47d42cec13bdf53a67b21257bddf")
        self.assertEqual(decrypt_gcm(ciphertext, key, aes128_encrypt, used_iv, tag), plaintext)
        tampered_tag = bytes([tag[0] ^ 1]) + tag[1:]
        with self.assertRaisesRegex(ValueError, "authentication failed"):
            decrypt_gcm(ciphertext, key, aes128_encrypt, used_iv, tampered_tag)

    def test_hash_vectors(self):
        self.assertEqual(sha256_bytes(b"abc"), hashlib.sha256(b"abc").digest())
        self.assertEqual(md5(b"abc"), hashlib.md5(b"abc").hexdigest())

    def test_rsa_pss_and_certificate_signature(self):
        public_key, private_key = generate_keys()
        message = b"CryptoShield PSS and certificate test"
        signature = sign(message, private_key)
        self.assertTrue(verify(message, signature, public_key))
        self.assertFalse(verify(message + b"!", signature, public_key))

        certificate = create_self_signed_certificate("test.local", public_key, private_key)
        self.assertEqual(verify_self_signed_certificate(certificate), public_key)
        certificate["subject"] = "tampered.local"
        with self.assertRaisesRegex(ValueError, "self-signature is invalid"):
            verify_self_signed_certificate(certificate)


if __name__ == "__main__":
    unittest.main()
