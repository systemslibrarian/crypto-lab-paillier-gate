/**
 * The words and settings of the Challenge panel. The panel itself is a shared component.
 * The game and its rules are in challenge/ballot-boost.ts.
 */

import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import ballotBoostSolution from '../python/solutions/ballot_boost.py?raw';
import ballotBoostStarter from '../python/starters/ballot_boost.py?raw';
import {
  BALLOTS,
  INFO_LIMIT,
  KEY_BITS,
  MAX_BOOST,
  MIN_BOOST,
  createBallotBoostChallenge,
} from './challenge/ballot-boost';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const API_HINT =
  `def forge(oracle) -> list[str]. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "n", the public modulus N as decimal text, and "ballots", a list of ${BALLOTS} dictionaries. Each of these has "voter" (a name), "ciphertext" (decimal text) and "boost" (a whole number from ${MIN_BOOST} to ${MAX_BOOST}).`;

const QUICK_REFERENCE =
  'In this lab, <code>forge(oracle)</code> returns a list of texts, one for each ballot. <code>int(text)</code> turns decimal text into a whole number, and <code>str(number)</code> turns it back into text. <code>pow(a, b, m)</code> calculates <code>a ** b % m</code> quickly.';

export const ballotBoost: StudentExercise<bigint[]> = {
  id: 'paillier-ballot-boost',
  label: `Rewrite ${BALLOTS} sealed ballots`,
  description:
    'Each ballot holds one vote, 0 or 1, encrypted under the public key. You see the ciphertext, but not the vote. For each ballot, the game also names a boost. This is the amount that your new ballot must add to the tally, which is the sum of all votes.',
  inputHint:
    `Return a list of ${BALLOTS} texts: the new ciphertext of each ballot, in the order you received them. Write each one with str(number), because a number this large cannot be sent as an int.`,
  apiHint: API_HINT,
  metric: {
    kind: 'forgery',
    explanation:
      `Success is the share of fresh games you won. A game counts as won only when each of your ${BALLOTS} ballots raises the tally by exactly its boost without the tag check, and the ballot box refuses all ${BALLOTS} with the tag check. The result is about the ballot box in this lab. It says nothing about a real election system.`,
  },
  card: {
    construction:
      `A vote m is encrypted as in Step 2: c = gᵐ · rᴺ mod N², with g = N + 1 and a new random r. N has ${KEY_BITS - 1} or ${KEY_BITS} bits here, and its two secret primes have ${KEY_BITS / 2} bits each. Factoring N, as in Step 1, takes far longer than your program has. The ballot box also made a tag for each ballot, with HMAC-SHA256 over the voter’s name and the ciphertext. You do not have the key for the tags, so your new ballots keep the old tags. The tag check is the Encrypt-then-MAC check of Scenario B: the ballot box refuses every ballot whose tag does not fit its name and ciphertext.`,
    game:
      `You receive N and ${BALLOTS} sealed ballots, each with its boost. Return ${BALLOTS} new ciphertexts. The lab tests them one at a time. It puts one new ballot into the ballot box together with the ${BALLOTS - 1} other original ballots, first without the tag check and then with it.`,
    budget: `Reading the ballots is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game: ${BALLOTS} ciphertexts.`,
    predict:
      `Suppose that a program throws each ballot away and sends its own encryption of the boost. How often is the tally right for one ballot? How often is it right for all ${BALLOTS}?`,
    links: [
      { href: 'https://doi.org/10.1007/3-540-48910-X_16', label: 'P. Paillier (1999): the encryption scheme of this lab' },
      { href: 'https://doi.org/10.1007/3-540-44586-2_9', label: 'I. Damgård and M. Jurik (2001): Paillier encryption and voting' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: ballotBoostStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: ballotBoostSolution,
    title: 'Multiply an encryption of the boost into each ballot',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      `Step 3 shows that multiplying two ciphertexts modulo N² adds the numbers inside them. So the program encrypts the boost with the public key and multiplies the result into the ballot. The new ballot holds the secret vote plus the boost. The program never learns the vote and never needs the private key, so a larger N would not stop it. A program that sends only its own encryption of the boost loses the vote. Its tally is right only when the vote was 0, so it is right for all ${BALLOTS} ballots in about 1 game of ${(2 ** BALLOTS).toLocaleString('en-US')}. With the tag check on, the lab sends the same new ballots. The ballot box refuses them because each old tag belongs to the old ciphertext, and only the ballot box has the key to make a new tag.`,
  },
  createGame: () => createBallotBoostChallenge(),
};

export function mountPaillierGateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [ballotBoost],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Raise an encrypted tally by exact amounts, using only the public key.',
    intro:
      'In Scenario B, a button rewrote one sealed ballot for you. Now you write that attack yourself in Python and measure how often it works. Your program cannot read a vote, but it can still change what the ballot box counts. Then the lab turns on the tag check (Encrypt-then-MAC), and the ballot box must refuse the same ballots.',
    rules:
      `Every game makes new keys, ${BALLOTS} new votes and ${BALLOTS} new boosts. You win a game when two things are true for each of your ${BALLOTS} ballots. Without the tag check, the ballot raises the tally by exactly its boost. With the tag check, the ballot box refuses the ballot. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new keys and new ballots. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what oracle.info() gave your program in the last game, and the first ballot that failed, if one did. Your program never sees a vote or a key.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run the starter without changing it. Every ballot still has a genuine tag, but you do not win. Explain why.',
        'Replace each ballot with your own encryption of its boost. Predict the tally for a ballot that held a 1. Then run the program and read the result of the last game.',
        'Write the attack and compare your measured success with your prediction.',
        'In your attack, add the two ciphertexts instead of multiplying them. Explain what happens to the tally.',
        'Explain why the ballot box refuses your ballots when it checks the tags. Then name one kind of cheating in Scenario B that the tag check does not stop.',
      ],
      handIn: 'Hand in your program, the file from Export experiment JSON after your last run, and your answers.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'paillier-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'paillier-gate-challenge.json',
    onMount: (mounted) => {
      // The shared quick reference says that forge() returns a message and a tag. Here it returns a list.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if (item.textContent?.includes('return m, t')) item.innerHTML = QUICK_REFERENCE;
      }
    },
  });
}
