"""Textbook raw RSA for learning only; do not use to protect real data."""

import secrets

PUBLIC_EXPONENT = 65537


def gcd(a, b):
    while b:
        a, b = b, a % b
    return abs(a)


def mod_inverse(value, modulus):
    old_r, r = value, modulus
    old_s, s = 1, 0
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError("value has no modular inverse")
    return old_s % modulus


def is_probable_prime(candidate, rounds=40):
    if candidate < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for prime in small_primes:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False

    d = candidate - 1
    power_of_two = 0
    while d % 2 == 0:
        power_of_two += 1
        d //= 2

    for _ in range(rounds):
        witness = secrets.randbelow(candidate - 3) + 2
        value = pow(witness, d, candidate)
        if value in (1, candidate - 1):
            continue
        for _ in range(power_of_two - 1):
            value = pow(value, 2, candidate)
            if value == candidate - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if gcd(PUBLIC_EXPONENT, candidate - 1) == 1 and is_probable_prime(candidate):
            return candidate


def generate_keys(bits=2048):
    """Return (public_key, private_key), each represented by (exponent, n)."""
    if bits < 2048 or bits % 2:
        raise ValueError("Use an even RSA key size of at least 2048 bits")

    p = generate_prime(bits // 2)
    q = generate_prime(bits // 2)
    while q == p:
        q = generate_prime(bits // 2)

    n = p * q
    phi = (p - 1) * (q - 1)
    e = PUBLIC_EXPONENT
    d = mod_inverse(e, phi)
    return (e, n), (d, n)


def encrypt_integer(message, public_key):
    e, n = public_key
    if not isinstance(message, int) or not 0 <= message < n:
        raise ValueError("RSA message integer must be in the range 0 <= m < n")
    return pow(message, e, n)



def decrypt_integer(ciphertext, private_key):
    d, n = private_key
    if not isinstance(ciphertext, int) or not 0 <= ciphertext < n:
        raise ValueError("RSA ciphertext integer must be in the range 0 <= c < n")
    return pow(ciphertext, d, n)
