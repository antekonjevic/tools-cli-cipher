// The key file and the recovery file.

import { randomBytes, randomInt } from 'node:crypto';
import { lstat, mkdir, open, readFile, realpath, rename, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import {
  CipherError,
  createMasterKey,
  createRecoveryKey,
  formatRecoveryKey,
  lockKey,
  parseRecoveryKey,
  unlockKey,
} from '../core/index.js';
import { KeyError, UsageError } from './errors.js';
import { askHidden, readLines } from './prompt.js';

/** @param {string} keyFile */
export const recoveryFile = (keyFile) => `${keyFile}.recovery`;

/** @param {string} path */
async function exists(path) {
  try {
    await lstat(path);
    return true;
  } catch (error) {
    if (/** @type {any} */ (error).code === 'ENOENT') return false;
    throw error;
  }
}

/**
 * Creates a file that must not exist yet.
 * @param {string} path
 * @param {Uint8Array} bytes
 */
async function createFile(path, bytes) {
  const file = await open(path, 'wx', 0o600);
  try {
    await file.writeFile(bytes);
    await file.sync();
  } catch (error) {
    await rm(path, { force: true });
    throw error;
  } finally {
    await file.close();
  }
}

/** @param {string} path */
async function readKey(path) {
  try {
    return new Uint8Array(await readFile(path));
  } catch (error) {
    const { code, message } = /** @type {any} */ (error);
    if (code === 'ENOENT') throw new KeyError(`There is no key file at ${path}. Create one with "cipher init".`);
    throw new KeyError(`Can't read the key file: ${message}`);
  }
}

/**
 * @param {string} path
 * @param {Uint8Array} lockedKey
 * @param {import('../core/format.js').Secret} secret
 */
async function unlock(path, lockedKey, secret) {
  try {
    return await unlockKey(lockedKey, secret);
  } catch (error) {
    if (error instanceof CipherError) throw new KeyError(`Can't unlock ${path}: ${error.message}`);
    throw error;
  }
}

async function suggestPassphrase() {
  const text = await readFile(new URL('./wordlist.txt', import.meta.url), 'utf8');
  const words = text.split('\n').filter((line) => line !== '' && !line.startsWith('#'));
  return Array.from({ length: 6 }, () => words[randomInt(words.length)]).join(' ');
}

async function askNewPassphrase() {
  const suggestion = await suggestPassphrase();
  process.stderr.write(`Suggested passphrase:\n\n  ${suggestion}\n\n`);
  const typed = await askHidden('Press Enter to use it, or type your own: ');
  if (typed === '') return suggestion;
  if ((await askHidden('Type it again: ')) !== typed) throw new UsageError("The passphrases don't match");
  return typed;
}

/**
 * Unlocks the master key for encrypting and decrypting.
 * @param {string} keyFile
 * @param {boolean} fromStdin
 */
export async function openMasterKey(keyFile, fromStdin) {
  const lockedKey = await readKey(keyFile);
  const passphrase = fromStdin ? (await readLines(1))[0] : await askHidden('Passphrase: ');
  if (passphrase === '') throw new KeyError('The passphrase is empty');
  return unlock(keyFile, lockedKey, { passphrase });
}

/**
 * @param {string} keyFile
 * @param {{ recovery: boolean, fromStdin: boolean }} options
 */
export async function createKeys(keyFile, { recovery, fromStdin }) {
  const paths = recovery ? [keyFile, recoveryFile(keyFile)] : [keyFile];
  for (const path of paths) {
    if (await exists(path)) throw new KeyError(`${path} already exists, and is never overwritten`);
  }
  const passphrase = fromStdin ? (await readLines(1))[0] : await askNewPassphrase();

  const masterKey = createMasterKey();
  const lockedKey = await lockKey(masterKey, { passphrase });
  await mkdir(dirname(keyFile), { recursive: true, mode: 0o700 });
  if (!recovery) {
    await createFile(keyFile, lockedKey);
    console.log(`Created ${keyFile}`);
    console.log('Keep a copy of this file and the passphrase. Without both, your files are lost.');
    return;
  }

  const recoveryKey = createRecoveryKey();
  await createFile(recoveryFile(keyFile), await lockKey(masterKey, { recoveryKey }));
  try {
    await createFile(keyFile, lockedKey);
  } catch (error) {
    await rm(recoveryFile(keyFile), { force: true });
    throw error;
  }
  console.log(`Created ${keyFile}`);
  console.log(`Created ${recoveryFile(keyFile)}`);
  console.log(`\nRecovery key, shown only now:\n\n  ${formatRecoveryKey(recoveryKey)}\n`);
  console.log('Keep copies of both files. To open your files you need the first file and the passphrase,');
  console.log('or the second file and the recovery key.');
}

/**
 * @param {string} keyFile
 * @param {{ recovery: boolean, fromStdin: boolean }} options
 */
export async function changePassphrase(keyFile, { recovery, fromStdin }) {
  const source = recovery ? recoveryFile(keyFile) : keyFile;
  const lockedKey = await readKey(source);
  if (recovery) await checkReplaceable(keyFile, lockedKey);

  const lines = fromStdin ? await readLines(2) : undefined;
  const current = lines?.[0] ?? (await askHidden(recovery ? 'Recovery key: ' : 'Current passphrase: '));
  if (current === '') throw new KeyError('Nothing was typed');
  const masterKey = await unlock(source, lockedKey, recovery ? readRecoveryKey(current) : { passphrase: current });

  const passphrase = lines?.[1] ?? (await askNewPassphrase());
  const replacement = await lockKey(masterKey, { passphrase });
  // The old key file is about to go, so make sure that the new one opens.
  await unlock(keyFile, replacement, { passphrase });
  // If the key file is a link, replace what it points to.
  const target = (await exists(keyFile)) ? await realpath(keyFile) : keyFile;
  const temporary = join(dirname(target), `.cipher-${randomBytes(8).toString('hex')}.tmp`);
  await createFile(temporary, replacement);
  try {
    await rename(temporary, target);
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }
  console.log(`Changed the passphrase of ${keyFile}`);
  console.log('Older copies of this file still open with the old passphrase.');
}

/** @param {string} text */
function readRecoveryKey(text) {
  try {
    return { recoveryKey: parseRecoveryKey(text) };
  } catch (error) {
    throw new KeyError(/** @type {Error} */ (error).message);
  }
}

/**
 * Recovery may replace a missing or damaged key file, but not one for another master key.
 * @param {string} keyFile
 * @param {Uint8Array} recoveryLockedKey
 */
async function checkReplaceable(keyFile, recoveryLockedKey) {
  if (!(await exists(keyFile))) return;
  const current = Buffer.from(await readKey(keyFile));
  const keyId = Buffer.from(recoveryLockedKey).subarray(8, 16);
  if (current.subarray(0, 4).toString('latin1') !== 'CPHK' || !current.subarray(8, 16).equals(keyId)) {
    throw new KeyError(`${keyFile} doesn't belong to this recovery file. Move it away first.`);
  }
}
