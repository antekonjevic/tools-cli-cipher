import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';
import { UsageError } from './errors.js';

/**
 * Asks for a line without showing what is typed. Prompts go to stderr, so stdout stays clean.
 * @param {string} question
 * @returns {Promise<string>}
 */
export function askHidden(question) {
  if (!process.stdin.isTTY) {
    throw new UsageError('There is no terminal to ask for the passphrase. Use --passphrase-stdin.');
  }
  const silent = new Writable({ write: (_chunk, _encoding, done) => done() });
  const lines = createInterface({ input: process.stdin, output: silent, terminal: true, historySize: 0 });
  // Only ask now: creating the interface is what stops the terminal from showing what is typed.
  process.stderr.write(question);
  return new Promise((resolve, reject) => {
    let answered = false;
    lines.once('line', (line) => {
      answered = true;
      lines.close();
      resolve(line);
    });
    lines.once('SIGINT', () => {
      lines.close();
      process.stderr.write('\n');
      process.exit(130);
    });
    lines.once('close', () => {
      process.stderr.write('\n');
      if (!answered) reject(new UsageError('No passphrase was given'));
    });
  });
}

/**
 * Reads exactly `count` lines from standard input. Only the line endings are removed.
 * @param {number} count
 */
export async function readLines(count) {
  const pieces = [];
  for await (const piece of process.stdin) pieces.push(piece);
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(Buffer.concat(pieces));
  } catch {
    throw new UsageError('Standard input is not valid UTF-8');
  }
  const lines = text.split(/\r?\n/);
  if (lines.at(-1) === '') lines.pop();
  if (lines.length !== count || lines.includes('')) {
    throw new UsageError(`Expected ${count === 1 ? 'one line' : `${count} lines`} on standard input, and none empty`);
  }
  return lines;
}
