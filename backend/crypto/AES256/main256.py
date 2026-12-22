from .AESencryption256 import keyExpansion
from .encryption256 import Cipher
from .decryption256 import decrypt  
import random

key = [random.randint(0, 255) for _ in range(32)]
data = b"hello12345678901"

state = list(data)


def printMatrix(state):
    for r in range(4):
        print([
            state[r],
            state[r + 4],
            state[r + 8],
            state[r + 12]
        ])


print("Initial plaintext:")
printMatrix(state)

print("\nInitial key:")
printMatrix(key)

# Encryption
ciphertext = Cipher(state[:], key)

print("\nCiphertext:")
printMatrix(ciphertext)
round_keys = keyExpansion(key)

print("Number of round keys:", len(round_keys))
print("Round key lengths:", [len(rk) for rk in round_keys])

# Decryption
decrypted = decrypt(ciphertext[:], key)

print("\nDecrypted plaintext:")
printMatrix(decrypted)

print("\nDecrypted text:", bytes(decrypted))
print("Key length:", len(key), "bytes")
print("Key size:", len(key) * 8, "bits")