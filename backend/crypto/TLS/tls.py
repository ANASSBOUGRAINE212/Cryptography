"""A small TLS-inspired teaching protocol built on this project's AES-GCM.

This is NOT TLS and is not interoperable with browsers or TLS servers. It
demonstrates an ephemeral Diffie-Hellman exchange, HKDF key derivation,
RSA-PSS certificate signatures, Finished-message checks, and encrypted
application records. The client must already trust a pinned self-signed
certificate. This is not X.509 or a full public-key infrastructure. Use only
for learning and never to protect real information.
"""

import base64
import json
import secrets
import socket
from hmac import compare_digest

from backend.crypto.AES128.encryption128 import Cipher as aes128_encrypt
from backend.crypto.AES192.encryption192 import Cipher as aes192_encrypt
from backend.crypto.AES256.encryption256 import Cipher as aes256_encrypt
from backend.crypto.GCM.gcm import decrypt_gcm, encrypt_gcm
from backend.crypto.RSA.rsa_pss import sign, verify
from backend.crypto.SHA256.sha256 import DIGEST_SIZE, hmac_sha256, sha256_bytes
from backend.crypto.TLS.certificates import (
    canonical_json,
    certificate_fingerprint,
    verify_self_signed_certificate,
)


PROTOCOL_NAME = "TLS-EDU/1.0"
MAX_FRAME_SIZE = 1_048_576
IV_SIZE = 12
AES_CIPHERS = {
    128: (16, aes128_encrypt),
    192: (24, aes192_encrypt),
    256: (32, aes256_encrypt),
}

# RFC 3526, 2048-bit MODP group (group 14), used here for teaching DH.
DH_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC"
    "2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F836"
    "55D23DCA3AD961C62F356208552BB9ED529077096966D670C"
    "354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E"
    "772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BC"
    "BF6955817183995497CEA956AE515D2261898FA051015728E"
    "5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
DH_GENERATOR = 2
DH_SIZE = (DH_PRIME.bit_length() + 7) // 8


def _hkdf_extract(salt, input_key_material):
    """HKDF-Extract: turn the DH result into a pseudorandom key."""
    return hmac_sha256(salt, input_key_material)


def _hkdf_expand(pseudorandom_key, label, length):
    """HKDF-Expand for one named protocol key."""
    info = PROTOCOL_NAME.encode("ascii") + b" " + label.encode("ascii")
    output = b""
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac_sha256(pseudorandom_key, previous + info + bytes([counter]))
        output += previous
        counter += 1
    return output[:length]


def _send_frame(connection, message):
    """Send one JSON message preceded by its four-byte length."""
    encoded = canonical_json(message)
    if len(encoded) > MAX_FRAME_SIZE:
        raise ValueError("Message is too large")
    connection.sendall(len(encoded).to_bytes(4, "big") + encoded)


def _receive_exactly(connection, byte_count):
    """Read exactly byte_count bytes, even if TCP splits the data."""
    chunks = bytearray()
    while len(chunks) < byte_count:
        part = connection.recv(byte_count - len(chunks))
        if not part:
            raise ConnectionError("Peer closed the connection")
        chunks.extend(part)
    return bytes(chunks)


def _receive_frame(connection):
    """Receive and decode one length-prefixed JSON message."""
    length = int.from_bytes(_receive_exactly(connection, 4), "big")
    if not 0 < length <= MAX_FRAME_SIZE:
        raise ValueError("Invalid message length")
    return json.loads(_receive_exactly(connection, length).decode("utf-8"))


def _make_finished_key(master_secret, side):
    return _hkdf_expand(master_secret, side + " finished", DIGEST_SIZE)


def _certificate_verify_input(transcript):
    """Bind the server's RSA-PSS signature to this handshake transcript."""
    context = b"TLS-EDU server CertificateVerify"
    return bytes([0x20]) * 64 + context + b"\x00" + sha256_bytes(transcript)


def _finished_value(finished_key, transcript):
    transcript_hash = sha256_bytes(transcript)
    return hmac_sha256(finished_key, transcript_hash).hex()


def _make_session(connection, shared_secret, client_random, server_random, transcript, aes_bits):
    """Derive send/receive keys and IVs for the selected AES-GCM size."""
    salt = client_random + server_random
    master_secret = _hkdf_extract(salt, shared_secret)
    if connection.is_client:
        send_label, receive_label = "client write", "server write"
    else:
        send_label, receive_label = "server write", "client write"

    key_size, connection.aes_encrypt = AES_CIPHERS[aes_bits]
    connection.aes_bits = aes_bits
    connection.send_key = _hkdf_expand(master_secret, send_label + " key", key_size)
    connection.receive_key = _hkdf_expand(master_secret, receive_label + " key", key_size)
    connection.send_iv = _hkdf_expand(master_secret, send_label + " iv", IV_SIZE)
    connection.receive_iv = _hkdf_expand(master_secret, receive_label + " iv", IV_SIZE)
    connection.send_sequence = 0
    connection.receive_sequence = 0
    connection.transcript = transcript


class SecureConnection:
    """Encrypted application records after the teaching handshake completes."""

    def __init__(self, connection, is_client):
        self.socket = connection
        self.is_client = is_client
        self.send_key = None
        self.receive_key = None
        self.aes_bits = None
        self.aes_encrypt = None
        self.send_iv = None
        self.receive_iv = None
        self.send_sequence = 0
        self.receive_sequence = 0
        self.transcript = b""

    @staticmethod
    def _nonce(base_iv, sequence_number):
        """Make a unique 96-bit nonce by XORing the sequence into the IV."""
        sequence_bytes = sequence_number.to_bytes(IV_SIZE, "big")
        return bytes(left ^ right for left, right in zip(base_iv, sequence_bytes))

    def send(self, plaintext):
        """Encrypt and send one UTF-8 string or bytes-like application message."""
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        plaintext = bytes(plaintext)
        sequence = self.send_sequence
        aad = PROTOCOL_NAME.encode("ascii") + sequence.to_bytes(8, "big")
        nonce = self._nonce(self.send_iv, sequence)
        _, ciphertext, tag = encrypt_gcm(
            plaintext, self.send_key, self.aes_encrypt, iv=nonce, aad=aad
        )
        self.send_sequence += 1
        _send_frame(self.socket, {
            "type": "application_data",
            "sequence": sequence,
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "tag": tag.hex(),
        })

    def receive(self):
        """Receive, authenticate, and return one application message as bytes."""
        record = _receive_frame(self.socket)
        sequence = self.receive_sequence
        if record.get("type") != "application_data" or record.get("sequence") != sequence:
            raise ValueError("Unexpected record type or sequence number")
        ciphertext = base64.b64decode(record["ciphertext"], validate=True)
        tag = bytes.fromhex(record["tag"])
        aad = PROTOCOL_NAME.encode("ascii") + sequence.to_bytes(8, "big")
        nonce = self._nonce(self.receive_iv, sequence)
        plaintext = decrypt_gcm(
            ciphertext, self.receive_key, self.aes_encrypt, nonce, tag, aad=aad
        )
        self.receive_sequence += 1
        return plaintext

    def close(self):
        self.socket.close()


def client_handshake(connection, trusted_certificate, expected_server_name, aes_bits=128):
    """Handshake as client and authenticate the server against a pinned cert."""
    if aes_bits not in AES_CIPHERS:
        raise ValueError("AES size must be 128, 192, or 256 bits")
    session = SecureConnection(connection, is_client=True)
    private_value = secrets.randbelow(DH_PRIME - 3) + 2
    public_value = pow(DH_GENERATOR, private_value, DH_PRIME)
    client_random = secrets.token_bytes(32)
    client_hello = {
        "protocol": PROTOCOL_NAME,
        "random": client_random.hex(),
        "dh_public": format(public_value, "x"),
        "aes_bits": aes_bits,
    }
    client_hello_bytes = canonical_json(client_hello)
    _send_frame(connection, client_hello)

    server_hello = _receive_frame(connection)
    if server_hello.get("protocol") != PROTOCOL_NAME:
        raise ValueError("Server does not support this teaching protocol")
    server_random = bytes.fromhex(server_hello["random"])
    server_public = int(server_hello["dh_public"], 16)
    negotiated_aes_bits = server_hello.get("aes_bits")
    if negotiated_aes_bits != aes_bits or negotiated_aes_bits not in AES_CIPHERS:
        raise ValueError("Server selected an unsupported AES size")
    if not 2 <= server_public <= DH_PRIME - 2:
        raise ValueError("Server sent an invalid DH public value")

    server_hello_bytes = canonical_json(server_hello)
    transcript = client_hello_bytes + server_hello_bytes
    shared_secret = pow(server_public, private_value, DH_PRIME).to_bytes(DH_SIZE, "big")
    _make_session(session, shared_secret, client_random, server_random, transcript, negotiated_aes_bits)

    certificate_message = _receive_frame(connection)
    if certificate_message.get("type") != "certificate":
        raise ValueError("Server did not provide a certificate")
    certificate = certificate_message.get("certificate")
    if not isinstance(certificate, dict):
        raise ValueError("Server certificate is malformed")
    if certificate_fingerprint(certificate) != certificate_fingerprint(trusted_certificate):
        raise ValueError("Server certificate does not match the trusted certificate")
    if certificate.get("subject") != expected_server_name:
        raise ValueError("Server certificate name does not match")
    certificate_public_key = verify_self_signed_certificate(certificate)
    transcript += canonical_json(certificate_message)

    certificate_verify = _receive_frame(connection)
    if certificate_verify.get("type") != "certificate_verify":
        raise ValueError("Server did not prove it owns the certificate key")
    try:
        signature = bytes.fromhex(certificate_verify["signature"])
    except (KeyError, ValueError) as error:
        raise ValueError("Server CertificateVerify message is malformed") from error
    if not verify(_certificate_verify_input(transcript), signature, certificate_public_key):
        raise ValueError("Server CertificateVerify signature is invalid")
    transcript += canonical_json(certificate_verify)

    server_finished = _receive_frame(connection)
    expected = _finished_value(_make_finished_key(
        _hkdf_extract(client_random + server_random, shared_secret), "server"
    ), transcript)
    if not compare_digest(server_finished.get("verify_data", ""), expected):
        raise ValueError("Server handshake check failed")

    transcript += canonical_json(server_finished)
    client_finished_key = _make_finished_key(
        _hkdf_extract(client_random + server_random, shared_secret), "client"
    )
    client_finished = {"type": "finished", "verify_data": _finished_value(client_finished_key, transcript)}
    _send_frame(connection, client_finished)
    return session


def server_handshake(connection, certificate, private_key):
    """Handshake as server and prove identity using its certificate key."""
    session = SecureConnection(connection, is_client=False)
    client_hello = _receive_frame(connection)
    if client_hello.get("protocol") != PROTOCOL_NAME:
        raise ValueError("Client does not support this teaching protocol")
    client_random = bytes.fromhex(client_hello["random"])
    client_public = int(client_hello["dh_public"], 16)
    aes_bits = client_hello.get("aes_bits")
    if (len(client_random) != 32 or not 2 <= client_public <= DH_PRIME - 2
            or aes_bits not in AES_CIPHERS):
        raise ValueError("Client sent invalid handshake data")

    private_value = secrets.randbelow(DH_PRIME - 3) + 2
    public_value = pow(DH_GENERATOR, private_value, DH_PRIME)
    server_random = secrets.token_bytes(32)
    server_hello = {
        "protocol": PROTOCOL_NAME,
        "random": server_random.hex(),
        "dh_public": format(public_value, "x"),
        "aes_bits": aes_bits,
    }
    client_hello_bytes = canonical_json(client_hello)
    server_hello_bytes = canonical_json(server_hello)
    _send_frame(connection, server_hello)

    transcript = client_hello_bytes + server_hello_bytes
    shared_secret = pow(client_public, private_value, DH_PRIME).to_bytes(DH_SIZE, "big")
    _make_session(session, shared_secret, client_random, server_random, transcript, aes_bits)

    certificate_message = {"type": "certificate", "certificate": certificate}
    _send_frame(connection, certificate_message)
    transcript += canonical_json(certificate_message)

    certificate_verify = {
        "type": "certificate_verify",
        "signature": sign(_certificate_verify_input(transcript), private_key).hex(),
    }
    _send_frame(connection, certificate_verify)
    transcript += canonical_json(certificate_verify)

    master_secret = _hkdf_extract(client_random + server_random, shared_secret)
    server_finished = {
        "type": "finished",
        "verify_data": _finished_value(_make_finished_key(master_secret, "server"), transcript),
    }
    _send_frame(connection, server_finished)
    transcript += canonical_json(server_finished)

    client_finished = _receive_frame(connection)
    expected = _finished_value(_make_finished_key(master_secret, "client"), transcript)
    if client_finished.get("type") != "finished" or not compare_digest(
        client_finished.get("verify_data", ""), expected
    ):
        raise ValueError("Client handshake check failed")
    return session
