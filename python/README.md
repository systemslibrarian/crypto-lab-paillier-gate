# Paillier Gate Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-paillier-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/ballot_boost.py` and read it. It already reads the ballots for you.
2. Run it. It returns every ballot unchanged, so it wins no games yet.

   ```sh
   python3 run_game.py starters/ballot_boost.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

| File | Your program receives | It must return |
| --- | --- | --- |
| `ballot_boost.py` | `oracle.info()`: the public modulus N and 10 sealed ballots, each with a boost | a list of 10 texts: the new ciphertext of each ballot, in the same order |

Each ballot holds one vote, 0 or 1. You cannot read it. The boost is the amount that your new ballot
must add to the tally, which is the sum of all votes. Every game makes new keys, new votes and new
boosts.

The game tests your ballots one at a time, together with the 9 other original ballots. You win when
two things are true for each of your 10 ballots:

1. Without the tag check, the tally is higher by exactly the boost.
2. With the tag check, the ballot box refuses the ballot.

You may call `oracle.info()` up to 8 times per game. Ciphertexts are too large to send as an `int`, so
they arrive as decimal text. Use `int(text)` to read one and `str(number)` to return one.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the ballot box and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: Paillier encryption with small keys, and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The encryption here is a small teaching program with keys that are far too short for real use. Real
systems need a maintained and reviewed library, and an election needs much more than encryption and
tags.
