/**
 * Challenge game: rewrite sealed ballots with the public key alone, so that each one raises
 * the tally by an exact amount that the game picks.
 *
 * Every game makes a new key pair, a new MAC key, ten new votes and ten new boosts, with the
 * lab's own code. The student receives only what an attacker in transit needs: the public
 * modulus, the ten ciphertexts and the boosts. The answer is judged by the lab's own ballot
 * box and decryption, once with the tag check off and once with it on.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { generateBallotKey, runBallotBox, sealBallots, tallyBallots, type SealedBallot } from '../ballots';
import { randomBigInt } from '../numbers';
import { decrypt, generateKeyPair, type PaillierKeyPair } from '../paillier';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** One vote is 0 or 1, so guessing all ten votes works in 1 game of 2^10. */
export const BALLOTS = 10;
/**
 * Two 128-bit primes. With two 64-bit primes, a student program with Pollard's p − 1 method found a
 * factor of N in 4 of 60 games in the browser and could then open every vote: the game measured factoring.
 */
export const KEY_BITS = 256;
export const MIN_BOOST = 100;
export const MAX_BOOST = 999;
/** N² has at most 512 bits, which is at most 155 decimal digits. */
export const MAX_DIGITS = 155;

/** Everything about one game. Only `n`, the voters, the ciphertexts and the boosts are disclosed. */
export interface Election {
  readonly keyPair: PaillierKeyPair;
  readonly ballotKey: CryptoKey;
  readonly ballots: readonly SealedBallot[];
  readonly boosts: readonly number[];
  readonly honestTally: bigint;
}

/** What the ballot box did with one rewritten ballot among the other nine original ones. */
export interface BallotCheck {
  readonly voterId: string;
  readonly boost: number;
  /** The tally with the tag check off, or null when the box could not be opened. */
  readonly tally: bigint | null;
  readonly rewritten: boolean;
  /** Tag check off: the tally is exactly the honest tally plus the boost. */
  readonly exactRise: boolean;
  /** Tag check on: the ballot box refuses this ballot and no other. */
  readonly refused: boolean;
}

export interface BoostEvaluation {
  readonly checks: readonly BallotCheck[];
  readonly won: boolean;
}

function randomVotes(): number[] {
  return Array.from(globalThis.crypto.getRandomValues(new Uint8Array(BALLOTS)), (byte) => byte & 1);
}

/** A boost from MIN_BOOST to MAX_BOOST. The lab's randomBigInt(max) returns 1 to max − 1. */
export function randomBoost(): number {
  return MIN_BOOST - 1 + Number(randomBigInt(BigInt(MAX_BOOST - MIN_BOOST + 2)));
}

/** A new key pair, a new MAC key, ten new sealed votes and ten new boosts. */
export async function holdElection(): Promise<Election> {
  const keyPair = await generateKeyPair(KEY_BITS);
  const ballotKey = await generateBallotKey();
  const ballots = await sealBallots(randomVotes(), keyPair.publicKey, ballotKey);
  return {
    keyPair,
    ballotKey,
    ballots,
    boosts: ballots.map(() => randomBoost()),
    honestTally: decrypt(tallyBallots(ballots, keyPair.publicKey), keyPair),
  };
}

/** Put new ciphertexts on the ballots. The old tags stay, because a new tag needs the MAC key. */
export function rewriteBallots(election: Election, ciphertexts: readonly bigint[]): SealedBallot[] {
  return election.ballots.map((ballot, index) => ({ ...ballot, ciphertext: ciphertexts[index]!, tampered: true }));
}

function openTally(encryptedTally: bigint, keyPair: PaillierKeyPair): bigint | null {
  try {
    return decrypt(encryptedTally, keyPair);
  } catch {
    // The lab's L(x) refuses a number that shares a factor with N.
    return null;
  }
}

/** Test each rewritten ballot on its own and state every win condition separately. */
export async function evaluateBallots(
  rewritten: readonly SealedBallot[],
  election: Election,
): Promise<BoostEvaluation> {
  const { keyPair, ballotKey, ballots, boosts, honestTally } = election;
  const checks: BallotCheck[] = [];
  for (const [index, ballot] of rewritten.entries()) {
    const received = ballots.map((original, place) => (place === index ? ballot : original));
    const unchecked = await runBallotBox(received, keyPair.publicKey, ballotKey, false);
    const checked = await runBallotBox(received, keyPair.publicKey, ballotKey, true);
    const tally = openTally(unchecked.encryptedTally, keyPair);
    const boost = boosts[index]!;
    checks.push({
      voterId: ballot.voterId,
      boost,
      tally,
      rewritten: ballot.ciphertext !== ballots[index]!.ciphertext,
      exactRise: tally === honestTally + BigInt(boost),
      refused: checked.rejected.length === 1 && checked.rejected[0] === ballot,
    });
  }
  return {
    checks,
    won: checks.length === ballots.length && checks.every((check) => check.exactRise && check.refused),
  };
}

/** Say what happened in plain words, naming the first ballot that failed. */
export function explainBallots(
  result: BoostEvaluation,
  honestTally: bigint,
): { readonly title: string; readonly detail: string } {
  const failed = result.checks.find((check) => !check.exactRise || !check.refused);
  if (!failed) {
    return {
      title: 'Every rewritten ballot was counted',
      detail: `Without the tag check, each of your ${result.checks.length} ballots raised the tally by exactly its boost. With the tag check on, the ballot box refused every one of them.`,
    };
  }
  const { voterId, boost, tally } = failed;
  if (tally === null) {
    return {
      title: 'A ballot could not be decrypted',
      detail: `The new ciphertext for ${voterId} shares a factor with N, so it is not a valid ciphertext for this key.`,
    };
  }
  if (!failed.rewritten) {
    return {
      title: 'A ballot was not rewritten',
      detail: `The ciphertext for ${voterId} is still the original one, so the tally stayed at ${honestTally}. It must rise by ${boost}.`,
    };
  }
  if (!failed.exactRise) {
    return {
      title: 'The tally is not the one the game asked for',
      detail: `With your ballot for ${voterId}, the tally had to go from ${honestTally} to ${honestTally + BigInt(boost)}, but it decrypted to ${tally}.`,
    };
  }
  return {
    title: 'The tag check did not refuse this ballot',
    detail: `The ballot box must refuse the rewritten ballot of ${voterId} when it checks the tags.`,
  };
}

/** Read the student's list: one decimal text per ballot, each a number from 1 to N² − 1. */
export function readCiphertexts(raw: unknown, modulusSquared: bigint): bigint[] {
  if (!Array.isArray(raw)) {
    throw new Error(`forge(oracle) must return a list of ${BALLOTS} texts: one new ciphertext for each ballot, in the order you received them.`);
  }
  if (raw.length !== BALLOTS) {
    throw new Error(`forge(oracle) must return ${BALLOTS} ciphertexts, one for each ballot, but your list has ${raw.length}.`);
  }
  return raw.map((item: unknown, index) => {
    if (typeof item !== 'string' || !/^[1-9][0-9]*$/.test(item)) {
      throw new Error(`Item ${index + 1} of your list must be the digits of a whole number above 0, as text. Use str(number).`);
    }
    const value = item.length > MAX_DIGITS ? modulusSquared : BigInt(item);
    if (value >= modulusSquared) {
      throw new Error(`Item ${index + 1} of your list is not smaller than N². Every ciphertext is a number modulo N², so end your calculation with % (n * n).`);
    }
    return value;
  });
}

export interface BallotBoostOptions {
  /** A fixed election for tests. Real games always hold a new one. */
  readonly election?: Election;
}

/** One fresh game for the browser Challenge. */
export async function createBallotBoostChallenge(
  options: BallotBoostOptions = {},
): Promise<StudentGame<bigint[]>> {
  const election = options.election ?? await holdElection();
  const { N, N2 } = election.keyPair.publicKey;
  const info: WireValue = {
    n: N.toString(),
    ballots: election.ballots.map((ballot, index) => ({
      voter: ballot.voterId,
      ciphertext: ballot.ciphertext.toString(),
      boost: election.boosts[index]!,
    })),
  };

  return createBudgetedGame<bigint[]>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: (raw) => readCiphertexts(raw, N2),
    async judge(ciphertexts: bigint[]): Promise<KitJudgement> {
      const result = await evaluateBallots(rewriteBallots(election, ciphertexts), election);
      return {
        won: result.won,
        ...explainBallots(result, election.honestTally),
        record: {
          exercise: 'ballot-boost',
          n: N.toString(),
          honest_tally: election.honestTally.toString(),
          ballots: result.checks.map((check, index) => ({
            voter: check.voterId,
            boost: check.boost,
            returned_ciphertext: ciphertexts[index]!.toString(),
            tally_without_tag_check: check.tally === null ? 'could not be decrypted' : check.tally.toString(),
            tag_check: check.refused ? 'refused' : 'accepted',
          })),
        },
      };
    },
  });
}
