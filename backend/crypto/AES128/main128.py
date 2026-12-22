from .encryption128 import Cipher
from .decryption128 import decrypt  
import random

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

# Decryption
decrypted = decrypt(ciphertext[:], key)

print("\nDecrypted plaintext:")
printMatrix(decrypted)

print("\nDecrypted text:", bytes(decrypted))