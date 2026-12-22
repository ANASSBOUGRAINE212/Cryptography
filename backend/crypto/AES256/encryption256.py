from functools import lru_cache

from .AESencryption256 import addRoundKey, subBytes, shiftRows, mixColumns, keyExpansion


@lru_cache(maxsize=32)
def _cached_round_keys(key_bytes):
    """Expand a given AES key once, then reuse immutable round keys per block."""
    return tuple(tuple(round_key) for round_key in keyExpansion(list(key_bytes)))


def cached_key_expansion(key):
    return _cached_round_keys(bytes(key))
def printMatrix(state):
    for r in range(4):
        print([
            state[r],
            state[r + 4],
            state[r + 8],
            state[r + 12]
        ])

def Cipher(state,key, *, verbose=True):
    round_keys = cached_key_expansion(key)
    addRoundKey(state, round_keys[0])
    if verbose:
        print("state after the initial roundKey:")
        printMatrix(state)
    for round in range(1, 14):
        subBytes(state)
        shiftRows(state)
        mixColumns(state)
        addRoundKey(state, round_keys[round])

    subBytes(state)
    if verbose:
        print("\nAfter the last subBytes:")
        printMatrix(state)

    shiftRows(state)
    if verbose:
        print("\nAfter the last shiftRows:")
        printMatrix(state)

    addRoundKey(state, round_keys[14])
    if verbose:
        print("last key round :")
        printMatrix(round_keys[14])

    return state
