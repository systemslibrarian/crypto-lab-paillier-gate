"""Worked solution: multiply an encryption of the boost into each ballot.

A Paillier ciphertext of m is g**m * r**N, modulo N * N. Multiply two of them:

    (g**vote * r**N) * (g**boost * s**N)  =  g**(vote + boost) * (r * s)**N

The result is a ciphertext of vote + boost. The vote is still inside, and nobody had to read it.
"""

import secrets


def encrypt(m: int, n: int) -> int:
    """Paillier encryption, as in Step 2 on the page. It needs only the public key."""
    n2 = n * n
    g = n + 1
    # The new random r hides the change. Without r ** N the tally would still be right, but
    # everyone who saw the old and the new ballot could calculate the boost.
    r = secrets.randbelow(n - 1) + 1
    return pow(g, m, n2) * pow(r, n, n2) % n2


def forge(oracle) -> list[str]:
    info = oracle.info()
    n = int(info["n"])

    answer = []
    for ballot in info["ballots"]:
        c = int(ballot["ciphertext"])
        extra = encrypt(ballot["boost"], n)
        # Multiplying the ciphertexts adds the numbers inside them.
        new = c * extra % (n * n)
        answer.append(str(new))
    return answer
