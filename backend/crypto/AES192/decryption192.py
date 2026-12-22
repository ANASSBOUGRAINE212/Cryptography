from .AESdecryption192 import addRoundKey, rotate, shiftRowsInv, subBytesInv, invmixColumns
from .encryption192 import cached_key_expansion
def printMatrix(state):
    for r in range(4):
        print([
            state[r],
            state[r + 4],
            state[r + 8],
            state[r + 12]
        ])

def decrypt(ciphertext, key):
    state = ciphertext[:]
    round_keys = cached_key_expansion(key)

    addRoundKey(state, round_keys[12])

    for round in range(11, 0, -1):
        shiftRowsInv(state)
        subBytesInv(state)
        addRoundKey(state, round_keys[round])
        invmixColumns(state)


    shiftRowsInv(state)
    subBytesInv(state)
    addRoundKey(state, round_keys[0])

    return state
