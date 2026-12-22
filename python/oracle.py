"""The Paillier Gate game: ten sealed ballots, and a ballot box that adds them up.

Every game makes new keys, ten new votes (each 0 or 1) and ten new boosts. Your program sees the
public key, the ten ciphertexts and the boosts. It returns ten new ciphertexts. The ballot box
tests them one at a time, first without the tag check and then with it.

This file is a separate Python version of the game on the page. It uses only the Python standard
library.
"""

import hashlib
import hmac
import re
import secrets
from collections import namedtuple

from labkit import paillier

EXERCISES = ("ballot-boost",)
INFO_LIMIT = 8
BALLOTS = 10
KEY_BITS = 256  # two 128-bit primes, so that factoring N is no shortcut
MIN_BOOST, MAX_BOOST = 100, 999
MAX_DIGITS = 155  # N * N has at most 512 bits

Ballot = namedtuple("Ballot", "voter ciphertext tag")
Election = namedtuple("Election", "public private mac_key ballots boosts honest_tally")
Check = namedtuple("Check", "voter boost tally rewritten exact_rise refused")
Result = namedtuple("Result", "won title detail")


def make_tag(voter, ciphertext, mac_key):
    """HMAC-SHA256 over the voter's name and the ciphertext."""
    record = f"paillier-gate-ballot-v1\0{voter}\0{ciphertext}"
    return hmac.new(mac_key, record.encode("utf-8"), hashlib.sha256).digest()


def add_up(ballots, public):
    """The encrypted tally: all ciphertexts multiplied together, modulo N * N."""
    total = 1
    for ballot in ballots:
        total = total * ballot.ciphertext % public.n**2
    return total


def run_ballot_box(ballots, public, mac_key, check_tags):
    """Return the encrypted tally and the ballots that the box refused."""
    accepted, refused, voters = [], [], set()
    for ballot in ballots:
        genuine = hmac.compare_digest(ballot.tag, make_tag(ballot.voter, ballot.ciphertext, mac_key))
        if check_tags and (not genuine or ballot.voter in voters):
            refused.append(ballot)
            continue
        voters.add(ballot.voter)
        accepted.append(ballot)
    return add_up(accepted, public), refused


def hold_election():
    """New keys, ten new sealed votes and ten new boosts."""
    public, private = paillier.generate_keys(KEY_BITS)
    mac_key = secrets.token_bytes(64)
    ballots = []
    for number in range(1, BALLOTS + 1):
        voter, ciphertext = f"Voter {number}", paillier.encrypt(secrets.randbelow(2), public)
        ballots.append(Ballot(voter, ciphertext, make_tag(voter, ciphertext, mac_key)))
    boosts = [MIN_BOOST + secrets.randbelow(MAX_BOOST - MIN_BOOST + 1) for _ in ballots]
    honest_tally = paillier.decrypt(add_up(ballots, public), private)
    return Election(public, private, mac_key, ballots, boosts, honest_tally)


def rewrite_ballots(election, ciphertexts):
    """Put new ciphertexts on the ballots. The old tags stay, because a new tag needs the key."""
    return [ballot._replace(ciphertext=new) for ballot, new in zip(election.ballots, ciphertexts, strict=True)]


def evaluate_ballots(rewritten, election):
    """Test each rewritten ballot on its own, together with the nine other original ballots."""
    checks = []
    for place, ballot in enumerate(rewritten):
        received = list(election.ballots)
        received[place] = ballot
        encrypted_tally, _ = run_ballot_box(received, election.public, election.mac_key, check_tags=False)
        _, refused = run_ballot_box(received, election.public, election.mac_key, check_tags=True)
        tally = paillier.decrypt(encrypted_tally, election.private)
        checks.append(
            Check(
                voter=ballot.voter,
                boost=election.boosts[place],
                tally=tally,
                rewritten=ballot.ciphertext != election.ballots[place].ciphertext,
                exact_rise=tally == election.honest_tally + election.boosts[place],
                refused=len(refused) == 1 and refused[0] is ballot,
            )
        )
    return checks


def judge(checks, honest_tally):
    """Name the first ballot that failed, or say that all of them worked."""
    failed = next((check for check in checks if not (check.exact_rise and check.refused)), None)
    if failed is None:
        return Result(
            True,
            "Every rewritten ballot was counted",
            f"without the tag check, each of your {len(checks)} ballots raised the tally by exactly its boost; "
            "with the tag check, the ballot box refused every one of them",
        )
    if failed.tally is None:
        return Result(False, "A ballot could not be decrypted", f"the new ciphertext for {failed.voter} shares a factor with N")
    if not failed.rewritten:
        detail = f"the ciphertext for {failed.voter} is still the original one; the tally must rise by {failed.boost}"
        return Result(False, "A ballot was not rewritten", detail)
    if not failed.exact_rise:
        detail = (
            f"with your ballot for {failed.voter}, the tally had to go from {honest_tally} to "
            f"{honest_tally + failed.boost}, but it decrypted to {failed.tally}"
        )
        return Result(False, "The tally is not the one the game asked for", detail)
    return Result(False, "The tag check did not refuse this ballot", f"the box must refuse the rewritten ballot of {failed.voter}")


def read_ciphertexts(answer, modulus_squared):
    """Read the returned list: one decimal text per ballot, each a number from 1 to N * N - 1."""
    if not isinstance(answer, (list, tuple)):
        raise TypeError(
            f"forge(oracle) must return a list of {BALLOTS} texts: one new ciphertext for each ballot, in the order you received them."
        )
    if len(answer) != BALLOTS:
        raise ValueError(f"forge(oracle) must return {BALLOTS} ciphertexts, one for each ballot, but your list has {len(answer)}.")
    numbers = []
    for place, item in enumerate(answer, start=1):
        if not isinstance(item, str) or not re.fullmatch("[1-9][0-9]*", item):
            raise TypeError(f"Item {place} of your list must be the digits of a whole number above 0, as text. Use str(number).")
        if len(item) > MAX_DIGITS or int(item) >= modulus_squared:
            raise ValueError(
                f"Item {place} of your list is not smaller than N * N. Every ciphertext is a number modulo N * N, "
                "so end your calculation with % (n * n)."
            )
        numbers.append(int(item))
    return numbers


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, election=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._election = election or hold_election()
        self._calls = 0

    def info(self, *arguments):
        """The public modulus N and the ten ballots, each with its boost."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        argument = arguments[0] if len(arguments) == 1 else list(arguments)
        if argument not in (None, [], ()):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        election = self._election
        return {
            "n": str(election.public.n),
            "ballots": [
                {"voter": ballot.voter, "ciphertext": str(ballot.ciphertext), "boost": boost}
                for ballot, boost in zip(election.ballots, election.boosts, strict=True)
            ],
        }

    def finish(self, answer):
        ciphertexts = read_ciphertexts(answer, self._election.public.n ** 2)
        checks = evaluate_ballots(rewrite_ballots(self._election, ciphertexts), self._election)
        return judge(checks, self._election.honest_tally)


def create_game(exercise):
    return Game(exercise)
