"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import paillier  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "ballot-boost.json").read_text(encoding="utf-8"))
ROWS = FIXTURE["ballots"]
WRONG_TALLY = "The tally is not the one the game asked for"


def fixture_election():
    public, private = paillier.keys_from(int(FIXTURE["p"]), int(FIXTURE["q"]))
    ballots = [oracle.Ballot(row["voter"], int(row["ciphertext"]), bytes.fromhex(row["tag"])) for row in ROWS]
    boosts = [row["boost"] for row in ROWS]
    return oracle.Election(public, private, bytes.fromhex(FIXTURE["mac_key_hex"]), ballots, boosts, int(FIXTURE["honest_tally"]))


def column(name):
    return [row[name] for row in ROWS]


def play(rule):
    """One fresh game with a rule that turns (ciphertext, boost, public key, place, all) into a number."""
    game = oracle.create_game("ballot-boost")
    facts = game.info()
    public = paillier.PublicKey(int(facts["n"]))
    received = [int(ballot["ciphertext"]) for ballot in facts["ballots"]]
    return game.finish(
        [str(rule(c, ballot["boost"], public, place, received)) for place, (c, ballot) in enumerate(zip(received, facts["ballots"]))]
    )


class PaillierTests(unittest.TestCase):
    def test_python_paillier_and_openssl_values_are_reproduced(self):
        election = fixture_election()
        public, private = election.public, election.private
        self.assertEqual(str(public.n), FIXTURE["n"])
        for row, ballot in zip(ROWS, election.ballots):
            self.assertEqual(paillier.encrypt(row["vote"], public, int(row["r"])), ballot.ciphertext)
            self.assertEqual(str(paillier.encrypt(row["boost"], public, int(row["boost_r"]))), row["replaced"])
            self.assertEqual(paillier.decrypt(ballot.ciphertext, private), row["vote"])
            self.assertEqual(oracle.make_tag(row["voter"], ballot.ciphertext, election.mac_key), ballot.tag)
            self.assertEqual(oracle.make_tag(row["voter"], row["rewritten"], election.mac_key).hex(), row["tag_of_rewritten"])
        for name in ("rewritten", "added", "replaced"):
            ciphertexts = [int(text) for text in column(name)]
            checks = oracle.evaluate_ballots(oracle.rewrite_ballots(election, ciphertexts), election)
            self.assertEqual([str(check.tally) for check in checks], column(f"tally_{name}"), name)
            self.assertTrue(all(check.refused for check in checks), name)

    def test_keys_have_the_stated_size_and_decrypt(self):
        self.assertEqual((oracle.KEY_BITS, oracle.MAX_DIGITS), (256, 155))
        self.assertEqual(len(str(2 ** (2 * oracle.KEY_BITS) - 1)), oracle.MAX_DIGITS)
        for _ in range(3):
            public, private = paillier.generate_keys(oracle.KEY_BITS)
            self.assertIn(public.n.bit_length(), (255, 256))
            self.assertEqual(paillier.decrypt(paillier.encrypt(123, public), private), 123)
        self.assertIn(oracle.hold_election().public.n.bit_length(), (255, 256))
        self.assertIsNone(paillier.decrypt(public.n, private))
        self.assertEqual([n for n in range(60) if paillier.is_prime(n)], [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59])
        for prime in (2**61 - 1, 2**89 - 1, 2**127 - 1):
            self.assertTrue(paillier.is_prime(prime))
        # 3215031751 passes for the bases 2, 3, 5 and 7; 561 is a Carmichael number.
        for composite in (561, 3215031751, (2**61 - 1) * (2**89 - 1), (2**127 - 1) ** 2):
            self.assertFalse(paillier.is_prime(composite))


class GameTests(unittest.TestCase):
    def test_multiplying_wins_and_adding_swapping_or_keeping_never_does(self):
        for _ in range(3):
            self.assertTrue(play(lambda c, boost, public, *_: c * paillier.encrypt(boost, public) % public.n**2).won)
            for title, rule in (
                (WRONG_TALLY, lambda c, boost, public, *_: (c + paillier.encrypt(boost, public)) % public.n**2),
                (WRONG_TALLY, lambda c, boost, public, place, received: received[place - 1]),
                (WRONG_TALLY, lambda c, boost, *_: boost),
                ("A ballot was not rewritten", lambda c, *_: c),
            ):
                result = play(rule)
                self.assertEqual((result.won, result.title), (False, title))

    def test_each_win_condition_matters_on_its_own(self):
        election = fixture_election()
        good = oracle.rewrite_ballots(election, [int(text) for text in column("rewritten")])

        def judged(place, inside=election, **changes):
            ballots = [ballot._replace(**changes) if index == place else ballot for index, ballot in enumerate(good)]
            checks = oracle.evaluate_ballots(ballots, inside)
            result = oracle.judge(checks, inside.honest_tally)
            return checks[place].exact_rise, checks[place].refused, result.won, result.title

        self.assertEqual(judged(0), (True, True, True, "Every rewritten ballot was counted"))
        for place in (0, 9):
            for step in (-1, 1):
                extra = paillier.encrypt(ROWS[place]["boost"] + step, election.public)
                new = election.ballots[place].ciphertext * extra % election.public.n**2
                self.assertEqual(judged(place, ciphertext=new), (False, True, False, WRONG_TALLY))
        retagged = bytes.fromhex(ROWS[4]["tag_of_rewritten"])
        not_refused = (True, False, False, "The tag check did not refuse this ballot")
        self.assertEqual(judged(4, tag=retagged), not_refused)
        damaged = list(election.ballots)
        damaged[7] = damaged[7]._replace(tag=b"")
        self.assertEqual(judged(4, election._replace(ballots=damaged))[1:3], (False, False))
        self.assertEqual(judged(4, election._replace(ballots=damaged), tag=retagged)[1:3], (False, False))
        self.assertEqual(judged(2, ciphertext=election.public.n), (False, True, False, "A ballot could not be decrypted"))
        self.assertEqual(judged(2, ciphertext=election.ballots[2].ciphertext), (False, False, False, "A ballot was not rewritten"))

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = oracle.Game("ballot-boost", fixture_election()).info()
        ballots = [{key: row[key] for key in ("voter", "ciphertext", "boost")} for row in ROWS]
        self.assertEqual(facts, {"n": FIXTURE["n"], "ballots": ballots})
        elections = [oracle.hold_election() for _ in range(6)]
        for name in ("public", "mac_key", "boosts"):
            self.assertEqual(len({str(getattr(election, name)) for election in elections}), 6, name)
        votes = [[paillier.decrypt(ballot.ciphertext, election.private) for ballot in election.ballots] for election in elections]
        self.assertGreater(len({str(row) for row in votes}), 1)
        self.assertEqual({vote for row in votes for vote in row}, {0, 1})
        for election, row in zip(elections, votes):
            self.assertEqual(election.honest_tally, sum(row))
            self.assertEqual(len({ballot.ciphertext for ballot in election.ballots}), oracle.BALLOTS)
            self.assertTrue(all(oracle.MIN_BOOST <= boost <= oracle.MAX_BOOST for boost in election.boosts))

    def test_wrong_answers_stop_the_game_with_the_same_words_as_the_page(self):
        good = column("rewritten")
        square = int(FIXTURE["n"]) ** 2

        def finish(answer):
            return oracle.Game("ballot-boost", fixture_election()).finish(answer)

        def third(item):
            return good[:2] + [item] + good[3:]

        self.assertTrue(finish(good).won)
        self.assertTrue(finish(tuple(good)).won)
        self.assertFalse(finish(third(str(square - 1))).won)
        widest = 2**512  # N * N of a 256-bit N can have 155 digits
        self.assertEqual(oracle.read_ciphertexts(third(str(widest - 1)), widest)[2], widest - 1)
        for wrong in ("1", 7, None, b"0123456789", {"message": good[0], "tag": good[1]}):
            with self.assertRaisesRegex(TypeError, "must return a list of 10 texts"):
                finish(wrong)
        for wrong in ([], good[1:], [*good, "1"]):
            with self.assertRaisesRegex(ValueError, f"one for each ballot, but your list has {len(wrong)}"):
                finish(wrong)
        for wrong in (7, None, True, b"5", "", "0", "-5", "007", "1.0", "1e5", "0x1f", " 5", "5\n", "\u0663"):
            with self.assertRaisesRegex(TypeError, "^Item 3 of your list must be the digits of a whole number above 0, as text"):
                finish(third(wrong))
        for wrong in (str(square), str(square * 5), "1" + "0" * 16_000):
            with self.assertRaisesRegex(ValueError, "^Item 3 of your list is not smaller than N"):
                finish(third(wrong))

    def test_info_takes_no_argument_and_has_a_limit(self):
        for wrong in ("Voter 1", 0, False, {}, [1]):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                oracle.create_game("ballot-boost").info(wrong)
        self.assertEqual(oracle.INFO_LIMIT, 8)
        game = oracle.Game("ballot-boost", fixture_election())
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        with self.assertRaises(ValueError):
            oracle.create_game("something-else")


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_the_starter_do_not(self):
        source = (ROOT / "solutions" / "ballot_boost.py").read_text(encoding="utf-8")
        line, control = "new = c * extra % (n * n)", "new = (c + extra) % (n * n)"
        self.assertEqual(source.count(line), 1)
        for text, won in ((source, True), (source.replace(line, control), False)):
            namespace = {}
            exec(text, namespace)
            for _ in range(3):
                self.assertIs(run_game.play(namespace["forge"], "ballot-boost").won, won)

    def test_the_command_line_plays_and_counts(self):
        for folder, line in (("solutions", "ballot-boost: 2/2 wins"), ("starters", "ballot-boost: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "ballot_boost.py"), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
