"""Paillier encryption for this classroom game only: small keys, no protection against timing.

It uses the same formulas as the page, with g = N + 1. The tests compare it with python-paillier,
an independent library. Do not use it to protect real data.
"""

import math
import secrets
from collections import namedtuple

PublicKey = namedtuple("PublicKey", "n")
PrivateKey = namedtuple("PrivateKey", "n lam mu")

SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
ROUNDS = 40


def is_prime(number):
    """Miller-Rabin with 40 random bases. A composite number passes with probability below 4 ** -40."""
    if number < 2:
        return False
    for small in SMALL_PRIMES:
        if number % small == 0:
            return number == small
    odd, halvings = number - 1, 0
    while odd % 2 == 0:
        odd, halvings = odd // 2, halvings + 1
    for _ in range(ROUNDS):
        x = pow(2 + secrets.randbelow(number - 3), odd, number)
        if x in (1, number - 1):
            continue
        for _ in range(halvings - 1):
            x = x * x % number
            if x == number - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    """A random prime with exactly this many bits."""
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(candidate):
            return candidate


def keys_from(p, q):
    """The public and the private key for two different primes of the same size."""
    n, lam = p * q, math.lcm(p - 1, q - 1)
    return PublicKey(n), PrivateKey(n, lam, pow(lam, -1, n))


def generate_keys(bits):
    p = random_prime(bits // 2)
    q = random_prime(bits // 2)
    while q == p:
        q = random_prime(bits // 2)
    return keys_from(p, q)


def encrypt(message, public, r=None):
    """g ** message * r ** N modulo N * N, with a new random r unless a test gives one."""
    n, n2 = public.n, public.n**2
    while r is None or math.gcd(r, n) != 1:
        r = 1 + secrets.randbelow(n - 1)
    return pow(n + 1, message, n2) * pow(r, n, n2) % n2


def decrypt(ciphertext, private):
    """L(c ** lambda) * mu modulo N, or None when the number is not a valid ciphertext."""
    n = private.n
    u = pow(ciphertext, private.lam, n**2)
    if (u - 1) % n:
        return None
    return (u - 1) // n * private.mu % n
