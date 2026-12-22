/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/ballot-boost.ts';
export const testFile = 'tests/ballot-boost.test.ts';

const contract = 'pins the limits and discloses only N, the voters, the ciphertexts and the boosts';
const published = 'agrees with python-paillier and OpenSSL on every ciphertext, tag and tally';
const attack = 'is won by multiplying in an encrypted boost, and never by adding, swapping or keeping ballots';
const newGame = 'holds a new election with new keys, votes, randomness and boosts for every game';
const conditions = 'needs the exact tally without the tag check and a refusal with it, for every ballot';
const words = 'names the first thing that went wrong in plain words';
const errors = 'stops the game on a wrong list, a wrong number, an argument to info() or too many calls';
const record = 'records what the ballot box did with every ballot';

const WON = 'won: checks.length === ballots.length && checks.every((check) => check.exactRise && check.refused),';
const REFUSED = 'refused: checked.rejected.length === 1 && checked.rejected[0] === ballot,';

export const mutations = [
  // The win conditions, each removed or loosened on its own.
  { name: 'a tally that is too high is good enough', owner: conditions,
    before: 'exactRise: tally === honestTally + BigInt(boost),',
    after: 'exactRise: tally !== null && tally >= honestTally + BigInt(boost),' },
  { name: 'any other tally is good enough', owner: attack,
    before: 'exactRise: tally === honestTally + BigInt(boost),',
    after: 'exactRise: tally !== honestTally,' },
  { name: 'the exact tally is dropped from the win', owner: conditions,
    before: WON, after: WON.replace('check.exactRise && ', '') },
  { name: 'the refusal is dropped from the win', owner: conditions,
    before: WON, after: WON.replace(' && check.refused', '') },
  { name: 'one good ballot is enough', owner: conditions,
    before: WON, after: WON.replace('every', 'some') },
  { name: 'missing ballots are forgiven', owner: conditions,
    before: WON, after: WON.replace('checks.length === ballots.length && ', '') },
  { name: 'the decision of the tag check is ignored', owner: conditions,
    before: REFUSED, after: 'refused: true,' },
  { name: 'the box may also refuse an original ballot', owner: conditions,
    before: REFUSED, after: 'refused: checked.rejected.includes(ballot),' },
  { name: 'the box may refuse another ballot instead', owner: conditions,
    before: REFUSED, after: 'refused: checked.rejected.length === 1,' },

  // How the ballot box is used.
  { name: 'the tags are never checked', owner: attack,
    before: 'const checked = await runBallotBox(received, keyPair.publicKey, ballotKey, true);',
    after: 'const checked = await runBallotBox(received, keyPair.publicKey, ballotKey, false);' },
  { name: 'the tags are always checked', owner: attack,
    before: 'const unchecked = await runBallotBox(received, keyPair.publicKey, ballotKey, false);',
    after: 'const unchecked = await runBallotBox(received, keyPair.publicKey, ballotKey, true);' },
  { name: 'all new ballots are tested together', owner: published,
    before: '(place === index ? ballot : original)',
    after: '(rewritten[place] ?? original)' },
  { name: 'a number that cannot be decrypted counts as 0', owner: words,
    before: 'return null;', after: 'return 0n;' },
  { name: 'the explanation forgets the tag check', owner: words,
    before: 'const failed = result.checks.find((check) => !check.exactRise || !check.refused);',
    after: 'const failed = result.checks.find((check) => !check.exactRise);' },
  { name: 'an unchanged ballot counts as rewritten', owner: words,
    before: 'rewritten: ballot.ciphertext !== ballots[index]!.ciphertext,', after: 'rewritten: true,' },

  // What is new in every game.
  { name: 'every game has the same key pair', owner: newGame,
    before: 'const keyPair = await generateKeyPair(KEY_BITS);',
    after: 'const keyPair = await (globalThis.sameKeys ??= generateKeyPair(KEY_BITS));' },
  { name: 'every game has the same MAC key', owner: newGame,
    before: 'const ballotKey = await generateBallotKey();',
    after: 'const ballotKey = await (globalThis.sameMacKey ??= generateBallotKey());' },
  { name: 'every vote is 1', owner: newGame,
    before: '(byte) => byte & 1', after: '() => 1' },
  { name: 'every boost is the same', owner: newGame,
    before: 'boosts: ballots.map(() => randomBoost()),', after: 'boosts: ballots.map(() => MIN_BOOST),' },
  { name: 'the largest boost is never drawn', owner: newGame,
    before: 'MAX_BOOST - MIN_BOOST + 2', after: 'MAX_BOOST - MIN_BOOST + 1' },
  { name: 'the smallest boost is never drawn', owner: newGame,
    before: 'return MIN_BOOST - 1 + Number', after: 'return MIN_BOOST + Number' },
  { name: 'the honest tally is wrong', owner: newGame,
    before: 'honestTally: decrypt(tallyBallots(ballots, keyPair.publicKey), keyPair),', after: 'honestTally: 0n,' },

  // The limits and the values that each game hands out.
  { name: 'fewer ballots than the page says', owner: contract,
    before: 'export const BALLOTS = 10;', after: 'export const BALLOTS = 9;' },
  { name: 'a key that Pollard p − 1 factors in some games', owner: contract,
    before: 'export const KEY_BITS = 256;', after: 'export const KEY_BITS = 128;' },
  { name: 'the digit limit is one too small', owner: contract,
    before: 'export const MAX_DIGITS = 155;', after: 'export const MAX_DIGITS = 154;' },
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;', after: 'export const INFO_LIMIT = 9;' },
  { name: 'the call limit is not enforced', owner: errors,
    before: 'publicLimit: INFO_LIMIT,', after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'a smaller boost than the page says', owner: contract,
    before: 'export const MIN_BOOST = 100;', after: 'export const MIN_BOOST = 1;' },
  { name: 'a larger boost than the page says', owner: contract,
    before: 'export const MAX_BOOST = 999;', after: 'export const MAX_BOOST = 1_000;' },
  { name: 'the wrong modulus is disclosed', owner: contract,
    before: "  const info: WireValue = {\n    n: N.toString(),", after: "  const info: WireValue = {\n    n: N2.toString()," },
  { name: 'the names of the voters are withheld', owner: contract,
    before: '      voter: ballot.voterId,', after: "      voter: ''," },
  { name: 'the ciphertexts are withheld', owner: contract,
    before: 'ciphertext: ballot.ciphertext.toString(),', after: "ciphertext: '1'," },
  { name: 'the boosts are withheld', owner: contract,
    before: 'boost: election.boosts[index]!,', after: 'boost: 0,' },
  { name: 'the honest tally is disclosed before the answer', owner: contract,
    before: 'boost: election.boosts[index]!,', after: 'boost: election.boosts[index]!, honest: election.honestTally.toString(),' },

  // Wrong answers must be errors, never losses or wins.
  { name: 'an answer that is not a list is read as an empty list', owner: errors,
    before: 'if (!Array.isArray(raw)) {', after: 'if (!Array.isArray(raw)) raw = [];\n  if (!Array.isArray(raw)) {' },
  { name: 'a longer list is accepted', owner: errors,
    before: 'if (raw.length !== BALLOTS) {', after: 'if (raw.length < BALLOTS) {' },
  { name: 'a shorter list is accepted', owner: errors,
    before: 'if (raw.length !== BALLOTS) {', after: 'if (raw.length > BALLOTS) {' },
  { name: 'numbers are accepted as well as text', owner: errors,
    before: "typeof item !== 'string' || ", after: '' },
  { name: 'zero and leading zeros are accepted', owner: errors,
    before: '/^[1-9][0-9]*$/', after: '/^[0-9]+$/' },
  { name: 'anything may follow the digits', owner: errors,
    before: '/^[1-9][0-9]*$/', after: '/^[1-9][0-9]*/' },
  { name: 'the longest possible ciphertext is refused', owner: errors,
    before: 'item.length > MAX_DIGITS ?', after: 'item.length >= MAX_DIGITS ?' },
  { name: 'ciphertexts must be smaller than N instead of N²', owner: errors,
    before: 'parseResult: (raw) => readCiphertexts(raw, N2),', after: 'parseResult: (raw) => readCiphertexts(raw, N),' },
  { name: 'N² itself is accepted', owner: errors,
    before: 'if (value >= modulusSquared) {', after: 'if (value > modulusSquared) {' },
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!empty) throw', after: 'if (false && !empty) throw' },

  // What the page and the exported file say after the game.
  { name: 'the record hides a refusal', owner: record,
    before: "tag_check: check.refused ? 'refused' : 'accepted',", after: "tag_check: 'accepted'," },
  { name: 'the record shows the wrong tally', owner: record,
    before: "'could not be decrypted' : check.tally.toString(),", after: "'could not be decrypted' : election.honestTally.toString()," },
];
