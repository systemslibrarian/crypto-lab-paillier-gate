import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { beforeAll, describe, expect, it } from 'vitest';

/** Made with plain Python integers and the OpenSSL command line, and checked with python-paillier. Not made with this lab's code. */
import fixture from '../python/fixtures/ballot-boost.json';
import { forgeBallot, verifyBallot, type SealedBallot } from '../src/ballots';
import {
  BALLOTS,
  INFO_LIMIT,
  KEY_BITS,
  MAX_BOOST,
  MAX_DIGITS,
  MIN_BOOST,
  createBallotBoostChallenge,
  evaluateBallots,
  explainBallots,
  holdElection,
  randomBoost,
  readCiphertexts,
  rewriteBallots,
  type Election,
} from '../src/challenge/ballot-boost';
import { keyPairFromRecovered, recoverPrivateKey } from '../src/factor';
import { modPow } from '../src/numbers';
import { decrypt, encrypt, type PaillierPublicKey } from '../src/paillier';

const REFUSAL = 'With the tag check on, the ballot box refused every one of them.';

let election: Election;
let rewritten: SealedBallot[];

const publicKey = (n: string): PaillierPublicKey => {
  const N = BigInt(n);
  return { N, g: N + 1n, N2: N * N, bitLength: N.toString(2).length };
};

const column = (name: 'ciphertext' | 'rewritten' | 'added' | 'replaced'): bigint[] =>
  fixture.ballots.map((ballot) => BigInt(ballot[name]));

beforeAll(async () => {
  const key = publicKey(fixture.n);
  const macKey = Uint8Array.from(fixture.mac_key_hex.match(/../g)!, (byte) => Number.parseInt(byte, 16));
  election = {
    keyPair: keyPairFromRecovered(key, recoverPrivateKey(key, BigInt(fixture.p))),
    ballotKey: await crypto.subtle.importKey('raw', macKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
    ballots: fixture.ballots.map(({ voter, ciphertext, tag }) => ({
      voterId: voter, ciphertext: BigInt(ciphertext), tag, tampered: false,
    })),
    boosts: fixture.ballots.map((ballot) => ballot.boost),
    honestTally: BigInt(fixture.honest_tally),
  };
  rewritten = rewriteBallots(election, column('rewritten'));
});

type Info = { n: string; ballots: { voter: string; ciphertext: string; boost: number }[] };
const info = async (game: StudentGame<bigint[]>): Promise<Info> =>
  await game.oracles.info([]) as unknown as Info;

/** Play one game with a rule that turns each received ballot into a new ciphertext. */
async function play(
  rule: (ballot: { c: bigint; boost: bigint; place: number }, key: PaillierPublicKey, all: bigint[]) => bigint,
  game?: StudentGame<bigint[]>,
) {
  const current = game ?? await createBallotBoostChallenge();
  const given = await info(current);
  const key = publicKey(given.n);
  const all = given.ballots.map((ballot) => BigInt(ballot.ciphertext));
  const answer = given.ballots.map(({ boost }, place) =>
    rule({ c: all[place]!, boost: BigInt(boost), place }, key, all).toString());
  return current.finish(current.parseResult(answer));
}

describe('Ballot boost Challenge', () => {
  it('pins the limits and discloses only N, the voters, the ciphertexts and the boosts', async () => {
    expect([INFO_LIMIT, BALLOTS, KEY_BITS, MIN_BOOST, MAX_BOOST, MAX_DIGITS]).toEqual([8, 10, 256, 100, 999, 155]);
    expect(((1n << BigInt(2 * KEY_BITS)) - 1n).toString()).toHaveLength(MAX_DIGITS);
    const game = await createBallotBoostChallenge({ election });
    expect(Object.keys(game.oracles)).toEqual(['info']);
    expect(await info(game)).toEqual({
      n: fixture.n,
      ballots: fixture.ballots.map(({ voter, ciphertext, boost }) => ({ voter, ciphertext, boost })),
    });
  });

  it('agrees with python-paillier and OpenSSL on every ciphertext, tag and tally', async () => {
    const { keyPair, ballotKey } = election;
    const { N, g, N2 } = keyPair.publicKey;
    const formula = (m: number, r: string): string => ((modPow(g, BigInt(m), N2) * modPow(BigInt(r), N, N2)) % N2).toString();
    expect(keyPair.privateKey.q).toBe(BigInt(fixture.q));
    for (const [index, ballot] of fixture.ballots.entries()) {
      expect(formula(ballot.vote, ballot.r)).toBe(ballot.ciphertext);
      expect(formula(ballot.boost, ballot.boost_r)).toBe(ballot.replaced);
      expect(decrypt(BigInt(ballot.ciphertext), keyPair)).toBe(BigInt(ballot.vote));
      expect(await verifyBallot(election.ballots[index]!, ballotKey)).toBe(true);
      expect(await verifyBallot({ ...rewritten[index]!, tag: ballot.tag_of_rewritten }, ballotKey)).toBe(true);
      expect(await verifyBallot(rewritten[index]!, ballotKey)).toBe(false);
    }
    const tallies = async (name: 'rewritten' | 'added' | 'replaced'): Promise<unknown> => {
      const result = await evaluateBallots(rewriteBallots(election, column(name)), election);
      return [result.won, result.checks.map((check) => check.tally!.toString())];
    };
    expect(await tallies('rewritten')).toEqual([true, fixture.ballots.map((ballot) => ballot.tally_rewritten)]);
    expect(await tallies('added')).toEqual([false, fixture.ballots.map((ballot) => ballot.tally_added)]);
    expect(await tallies('replaced')).toEqual([false, fixture.ballots.map((ballot) => ballot.tally_replaced)]);
  });

  it('is won by multiplying in an encrypted boost, and never by adding, swapping or keeping ballots', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const won = await play(({ c, boost }, key) => forgeBallot(c, boost, key).forgedCiphertext);
      expect(won).toMatchObject({ won: true, title: 'Every rewritten ballot was counted' });

      const wrong = 'The tally is not the one the game asked for';
      expect(await play(({ c, boost }, key) => (c + encrypt(boost, key).ciphertext) % key.N2)).toMatchObject({ won: false, title: wrong });
      expect(await play(({ place }, _key, all) => all[(place + 1) % all.length]!)).toMatchObject({ won: false, title: wrong });
      expect(await play(({ boost }) => boost)).toMatchObject({ won: false, title: wrong });
      expect(await play(({ c }) => c)).toMatchObject({ won: false, title: 'A ballot was not rewritten' });
    }
  });

  it('holds a new election with new keys, votes, randomness and boosts for every game', async () => {
    const elections = await Promise.all(Array.from({ length: 6 }, holdElection));
    const different = (values: readonly unknown[]): number => new Set(values.map(String)).size;
    const votes = elections.map(({ ballots, keyPair }) => ballots.map((ballot) => decrypt(ballot.ciphertext, keyPair)));

    expect(different(elections.map(({ keyPair }) => keyPair.publicKey.N))).toBe(6);
    expect(different(votes)).toBeGreaterThan(1);
    expect(new Set(votes.flat())).toEqual(new Set([0n, 1n]));
    expect(different(elections.map(({ boosts }) => boosts))).toBe(6);
    for (const [index, { keyPair, ballotKey, ballots, boosts, honestTally }] of elections.entries()) {
      expect([255, 256]).toContain(keyPair.publicKey.bitLength);
      expect([ballots.length, boosts.length, different(ballots.map((ballot) => ballot.ciphertext))]).toEqual([10, 10, 10]);
      expect(different(boosts)).toBeGreaterThan(1);
      expect(honestTally).toBe(votes[index]!.reduce((sum, vote) => sum + vote, 0n));
      expect(await verifyBallot(ballots[0]!, ballotKey)).toBe(true);
      expect(await verifyBallot(ballots[0]!, elections[(index + 1) % 6]!.ballotKey)).toBe(false);
    }

    const draws = Array.from({ length: 20_000 }, randomBoost);
    expect([Math.min(...draws), Math.max(...draws)]).toEqual([MIN_BOOST, MAX_BOOST]);
  });

  it('needs the exact tally without the tag check and a refusal with it, for every ballot', async () => {
    const { ballots, keyPair } = election;
    const swapIn = (place: number, ballot: SealedBallot): SealedBallot[] =>
      rewritten.map((other, index) => (index === place ? ballot : other));
    const conditions = async (list: SealedBallot[], place: number, inside: Election = election): Promise<unknown> => {
      const { won, checks } = await evaluateBallots(list, inside);
      const { exactRise, refused } = checks[place]!;
      return { exactRise, refused, won };
    };
    expect(await conditions(rewritten, 0)).toEqual({ exactRise: true, refused: true, won: true });

    // One vote too many or too few, on one ballot only.
    for (const place of [0, 9]) {
      for (const boost of [election.boosts[place]! - 1, election.boosts[place]! + 1]) {
        const { forgedCiphertext } = forgeBallot(ballots[place]!.ciphertext, BigInt(boost), keyPair.publicKey);
        expect(await conditions(swapIn(place, { ...ballots[place]!, ciphertext: forgedCiphertext }), place))
          .toEqual({ exactRise: false, refused: true, won: false });
      }
    }
    // The right tally with a genuine tag: only the ballot box could make that tag.
    const retagged = { ...rewritten[4]!, tag: fixture.ballots[4]!.tag_of_rewritten };
    expect(await conditions(swapIn(4, retagged), 4)).toEqual({ exactRise: true, refused: false, won: false });
    // The box must refuse the rewritten ballot, and no original ballot.
    const damaged = { ...election, ballots: ballots.map((ballot, index) => (index === 7 ? { ...ballot, tag: '' } : ballot)) };
    expect(await conditions(rewritten, 4, damaged)).toEqual({ exactRise: true, refused: false, won: false });
    expect(await conditions(swapIn(4, retagged), 4, damaged)).toEqual({ exactRise: true, refused: false, won: false });
    // Nine good ballots are not enough.
    expect(await conditions(rewritten.slice(0, 9), 8)).toEqual({ exactRise: true, refused: true, won: false });
  });

  it('names the first thing that went wrong in plain words', async () => {
    const explain = async (list: readonly SealedBallot[]): Promise<string> => {
      const { title, detail } = explainBallots(await evaluateBallots(list, election), election.honestTally);
      return `${title}: ${detail}`;
    };
    const change = (place: number, changes: Partial<SealedBallot>): SealedBallot[] =>
      rewritten.map((ballot, index) => (index === place ? { ...ballot, ...changes } : ballot));
    const third = fixture.ballots[2]!;

    expect(await explain(rewritten)).toBe(`Every rewritten ballot was counted: Without the tag check, each of your 10 ballots raised the tally by exactly its boost. ${REFUSAL}`);
    expect(await explain(change(2, { ciphertext: election.keyPair.publicKey.N })))
      .toBe('A ballot could not be decrypted: The new ciphertext for Voter 3 shares a factor with N, so it is not a valid ciphertext for this key.');
    expect(await explain(change(2, { ciphertext: BigInt(third.ciphertext) })))
      .toBe(`A ballot was not rewritten: The ciphertext for Voter 3 is still the original one, so the tally stayed at 6. It must rise by ${third.boost}.`);
    expect(await explain(rewriteBallots(election, column('replaced'))))
      .toBe(`The tally is not the one the game asked for: With your ballot for Voter 1, the tally had to go from 6 to ${6 + fixture.ballots[0]!.boost}, but it decrypted to ${fixture.ballots[0]!.tally_replaced}.`);
    expect(await explain(change(2, { tag: third.tag_of_rewritten })))
      .toBe('The tag check did not refuse this ballot: The ballot box must refuse the rewritten ballot of Voter 3 when it checks the tags.');
  });

  it('stops the game on a wrong list, a wrong number, an argument to info() or too many calls', async () => {
    const { N2 } = election.keyPair.publicKey;
    const good = column('rewritten').map(String);
    const third = (item: unknown): unknown[] => good.map((text, index) => (index === 2 ? item : text));
    const game = await createBallotBoostChallenge({ election });
    expect(game.parseResult(good)).toEqual(column('rewritten'));
    expect(readCiphertexts(third((N2 - 1n).toString()), N2)[2]).toBe(N2 - 1n);
    expect(readCiphertexts(third('1'), N2)[2]).toBe(1n);
    // The longest possible ciphertext: N² of a 256-bit N can have 155 digits.
    const widest = 1n << 512n;
    expect(readCiphertexts(third((widest - 1n).toString()), widest)[2]).toBe(widest - 1n);

    for (const wrong of ['1', 7, null, new Uint8Array(10), { message: good[0], tag: good[1] }]) {
      expect(() => game.parseResult(wrong)).toThrow(/must return a list of 10 texts/);
    }
    for (const wrong of [[], good.slice(1), [...good, '1']]) {
      expect(() => game.parseResult(wrong)).toThrow(`one for each ballot, but your list has ${wrong.length}.`);
    }
    for (const wrong of [7, null, new Uint8Array(32), '', '0', '-5', '007', '1.0', '1e5', '0x1f', ' 5', '5\n', '\u0663']) {
      expect(() => game.parseResult(third(wrong))).toThrow(/^Item 3 of your list must be the digits of a whole number above 0, as text/);
    }
    for (const wrong of [N2, N2 * 5n, 10n ** 16_000n]) {
      expect(() => game.parseResult(third(wrong.toString()))).toThrow(/^Item 3 of your list is not smaller than N²/);
    }

    await expect(game.oracles.info('Voter 1')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info([])).rejects.toThrow(/ended/);
    const busy = await createBallotBoostChallenge({ election });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info(null);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
  });

  it('records what the ballot box did with every ballot', async () => {
    const game = await createBallotBoostChallenge({ election });
    const answer = column('rewritten');
    answer[1] = election.keyPair.publicKey.N;
    answer[2] = election.ballots[2]!.ciphertext;
    const outcome = await game.finish(answer);
    const record = outcome.record as unknown as { ballots: unknown[] };
    expect(outcome).toMatchObject({ won: false, title: 'A ballot could not be decrypted' });
    expect(record).toMatchObject({ exercise: 'ballot-boost', n: fixture.n, honest_tally: '6' });
    expect(record.ballots).toHaveLength(10);
    expect(record.ballots.slice(0, 3)).toEqual([
      { voter: 'Voter 1', boost: fixture.ballots[0]!.boost, returned_ciphertext: fixture.ballots[0]!.rewritten, tally_without_tag_check: fixture.ballots[0]!.tally_rewritten, tag_check: 'refused' },
      { voter: 'Voter 2', boost: fixture.ballots[1]!.boost, returned_ciphertext: fixture.n, tally_without_tag_check: 'could not be decrypted', tag_check: 'refused' },
      { voter: 'Voter 3', boost: fixture.ballots[2]!.boost, returned_ciphertext: fixture.ballots[2]!.ciphertext, tally_without_tag_check: '6', tag_check: 'accepted' },
    ]);
  });
});
