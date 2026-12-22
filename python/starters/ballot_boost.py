"""Raise the tally by rewriting sealed ballots. You have only the public key.

oracle.info() gives you a dictionary:
    "n"        the public modulus N, as decimal text
    "ballots"  a list of 10 ballots. Each ballot is a dictionary:
                   "voter"       the name on the ballot, such as "Voter 1"
                   "ciphertext"  the encrypted vote, as decimal text. The vote is 0 or 1.
                   "boost"       how much higher this ballot must make the tally

Return a list of 10 texts: the new ciphertext of each ballot, in the same order.
"""


def forge(oracle) -> list[str]:
    info = oracle.info()
    n = int(info["n"])  # Python calculates exactly with whole numbers of any size
    n2 = n * n  # every ciphertext is a number modulo N * N
    print("N =", n)

    answer = []
    for ballot in info["ballots"]:
        c = int(ballot["ciphertext"])
        print(ballot["voter"], "boost", ballot["boost"], "ciphertext", c)

        # TODO: calculate a new ciphertext that makes the tally higher by exactly the boost.
        # You cannot read the vote inside c. What can you do with the public key alone?
        # Step 2 on the page shows the formula for encryption, with g = N + 1.
        # pow(a, b, n2) calculates (a ** b) % n2 quickly.
        new = c  # for now the ballot stays as it is

        answer.append(str(new))
    return answer
