// Encrypts, decrypts and checks single files.

import { createHash, randomBytes } from 'node:crypto';
import { constants, rmSync } from 'node:fs';
import { lstat, mkdir, open, readdir, rename, rm, unlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { CipherError, decryptStream, encryptStream } from '../core/index.js';
import { encryptedSize, isEncrypted, keyId, readKeyId } from '../core/format.js';
import { ConflictError } from './errors.js';

export const EXTENSION = '.enc';

const READ_SIZE = 256 * 1024;
const TEMPORARY = /^\.cipher-[0-9a-f]{16}\.tmp$/;
// Setting a modification time can round it, so times this close count as equal.
const SAME_TIME_NS = 2_000_000n;

/** @typedef {import('node:fs/promises').FileHandle} FileHandle */
/** @typedef {import('node:fs').BigIntStats} Stats */

/** Temporary files that exist now, to remove if the process is stopped. */
const temporaries = /** @type {Set<string>} */ (new Set());

export function removeTemporaries() {
  for (const path of temporaries) rmSync(path, { force: true });
}

/**
 * @param {string} path
 * @returns {Promise<Stats | undefined>}
 */
async function statIfExists(path) {
  try {
    return await lstat(path, { bigint: true });
  } catch (error) {
    if (/** @type {any} */ (error).code === 'ENOENT') return undefined;
    throw error;
  }
}

/** Opens a file to read, but never follows a link that has taken its place. */
const openToRead = (/** @type {string} */ path) => open(path, constants.O_RDONLY | constants.O_NOFOLLOW);

/** @param {FileHandle} file */
async function* readPieces(file) {
  while (true) {
    const { bytesRead, buffer } = await file.read(new Uint8Array(READ_SIZE), 0, READ_SIZE);
    if (bytesRead === 0) return;
    yield buffer.subarray(0, bytesRead);
  }
}

/**
 * @param {string} path
 * @param {number} size
 */
async function readStart(path, size) {
  const file = await openToRead(path);
  try {
    const { bytesRead, buffer } = await file.read(new Uint8Array(size), 0, size, 0);
    return buffer.subarray(0, bytesRead);
  } finally {
    await file.close();
  }
}

/** @param {string} path */
async function hashFile(path) {
  const hash = createHash('sha256');
  const file = await openToRead(path);
  try {
    for await (const piece of readPieces(file)) hash.update(piece);
  } finally {
    await file.close();
  }
  return hash.digest('hex');
}

/**
 * Decrypts a file and returns the SHA-256 of its contents.
 * @param {Uint8Array} masterKey
 * @param {string} path
 * @param {FileHandle} [destination]
 */
async function decryptContents(masterKey, path, destination) {
  const hash = createHash('sha256');
  const file = await openToRead(path);
  try {
    for await (const piece of ReadableStream.from(readPieces(file)).pipeThrough(decryptStream(masterKey))) {
      hash.update(piece);
      await destination?.writeFile(piece);
    }
  } finally {
    await file.close();
  }
  return hash.digest('hex');
}

/**
 * Writes a temporary file next to `target`, then gives it its final name.
 * If anything fails, only the temporary file is lost.
 * @param {string} target
 * @param {bigint} mtimeNs
 * @param {(file: FileHandle, path: string) => Promise<void>} write
 */
async function writeAtomically(target, mtimeNs, write) {
  await mkdir(dirname(target), { recursive: true });
  const temporary = join(dirname(target), `.cipher-${randomBytes(8).toString('hex')}.tmp`);
  temporaries.add(temporary);
  try {
    const file = await open(temporary, 'wx', 0o600);
    try {
      await write(file, temporary);
      const seconds = Number(mtimeNs) / 1e9;
      await file.utimes(seconds, seconds);
      await file.sync();
    } finally {
      await file.close();
    }
    await rename(temporary, target);
  } finally {
    await rm(temporary, { force: true });
    temporaries.delete(temporary);
  }
}

/**
 * Deletes an original whose encrypted copy has been verified.
 * @param {string} source
 * @param {Stats} verified
 * @param {string} target
 */
async function removeOriginal(source, verified, target) {
  // Make sure the new name of the encrypted file is on disk before the original goes.
  const folder = await open(dirname(target), 'r');
  try {
    await folder.sync();
  } finally {
    await folder.close();
  }
  await assertUnchanged(source, verified);
  await unlink(source);
}

/**
 * @param {string} path
 * @param {Stats} before
 */
async function assertUnchanged(path, before) {
  const now = await statIfExists(path);
  if (!now || now.ino !== before.ino || now.size !== before.size || now.mtimeNs !== before.mtimeNs) {
    throw new Error('The file changed while it was being read. Run the command again.');
  }
}

/**
 * @typedef {object} Job
 * @property {string} source
 * @property {string} target
 */

/**
 * @param {Uint8Array} masterKey
 * @param {Job} job
 * @param {{ overwrite: boolean, replace: boolean }} options
 * @returns {Promise<{ status: 'encrypted' | 'unchanged' | 'skipped', reason?: string }>}
 */
export async function encryptFile(masterKey, { source, target }, { overwrite, replace }) {
  const original = await lstat(source, { bigint: true });
  if (isEncrypted(await readStart(source, 4))) return { status: 'skipped', reason: 'already encrypted' };

  const existing = await statIfExists(target);
  if (existing && (await isUpToDate(masterKey, { source, target }, original, existing, { overwrite, replace }))) {
    if (replace) await removeOriginal(source, original, target);
    return { status: 'unchanged' };
  }

  await writeAtomically(target, original.mtimeNs, async (file, temporary) => {
    const hash = createHash('sha256');
    const input = await openToRead(source);
    try {
      const pieces = async function* () {
        for await (const piece of readPieces(input)) {
          hash.update(piece);
          yield piece;
        }
      };
      for await (const piece of ReadableStream.from(pieces()).pipeThrough(encryptStream(masterKey))) {
        await file.writeFile(piece);
      }
    } finally {
      await input.close();
    }
    if ((await decryptContents(masterKey, temporary)) !== hash.digest('hex')) {
      throw new Error('The encrypted copy does not match the original');
    }
    await assertUnchanged(source, original);
  });
  if (replace) await removeOriginal(source, original, target);
  return { status: 'encrypted' };
}

/**
 * Decides what to do with an existing encrypted file: true to keep it, false to replace it.
 * @param {Uint8Array} masterKey
 * @param {Job} job
 * @param {Stats} original
 * @param {Stats} existing
 * @param {{ overwrite: boolean, replace: boolean }} options
 */
async function isUpToDate(masterKey, { source, target }, original, existing, { overwrite, replace }) {
  if (!existing.isFile()) throw new ConflictError(`${target} exists and is not a regular file`);

  const age = original.mtimeNs - existing.mtimeNs;
  const sameTime = age < SAME_TIME_NS && age > -SAME_TIME_NS;
  // Before deleting an original, matching times and sizes are not enough.
  if (!replace && sameTime && existing.size === BigInt(encryptedSize(Number(original.size)))) {
    const id = readKeyId(await readStart(target, 16));
    if (id && Buffer.from(id).equals(await keyId(masterKey))) return true;
  }

  let encryptedHash;
  try {
    encryptedHash = await decryptContents(masterKey, target);
  } catch (error) {
    if (!(error instanceof CipherError)) throw error;
    if (overwrite) return false;
    throw new ConflictError(`${target} exists but can't be decrypted: ${error.message}. --overwrite replaces it.`);
  }
  if (encryptedHash === (await hashFile(source))) {
    if (!sameTime) {
      const file = await open(target, 'r+');
      try {
        const seconds = Number(original.mtimeNs) / 1e9;
        await file.utimes(seconds, seconds);
      } finally {
        await file.close();
      }
    }
    return true;
  }
  if (!overwrite && existing.mtimeNs - original.mtimeNs >= SAME_TIME_NS) {
    throw new ConflictError(`${target} is newer and has different contents. --overwrite replaces it.`);
  }
  return false;
}

/**
 * @param {Uint8Array} masterKey
 * @param {Job} job
 * @param {{ overwrite: boolean }} options
 * @returns {Promise<{ status: 'decrypted' | 'unchanged' }>}
 */
export async function decryptFile(masterKey, { source, target }, { overwrite }) {
  const encrypted = await lstat(source, { bigint: true });
  const existing = await statIfExists(target);
  if (existing && !existing.isFile()) throw new ConflictError(`${target} exists and is not a regular file`);
  if (existing && !overwrite) {
    if ((await decryptContents(masterKey, source)) === (await hashFile(target))) return { status: 'unchanged' };
    throw new ConflictError(`${target} exists and has different contents. --overwrite replaces it.`);
  }

  await writeAtomically(target, encrypted.mtimeNs, async (file) => {
    await decryptContents(masterKey, source, file);
    if (!overwrite && (await statIfExists(target))) {
      throw new ConflictError(`${target} was created while decrypting`);
    }
  });
  return { status: 'decrypted' };
}

/**
 * @param {Uint8Array} masterKey
 * @param {{ source: string }} job
 * @returns {Promise<{ status: 'verified' }>}
 */
export async function checkFile(masterKey, { source }) {
  await decryptContents(masterKey, source);
  return { status: 'verified' };
}

/**
 * @typedef {{ path: string, skipped?: string, error?: Error }} Found
 */

/**
 * Lists the files at `root`, which can be a file or a folder.
 * @param {string} root
 * @param {object} options
 * @param {(path: string, isFolder: boolean) => boolean} options.exclude
 * @param {Set<string>} options.ignored Identities (see `identify`) of files and folders to leave out
 * @returns {AsyncGenerator<Found>}
 */
export async function* findFiles(root, { exclude, ignored }) {
  let entry;
  try {
    entry = await lstat(root, { bigint: true });
  } catch (error) {
    yield { path: root, error: /** @type {Error} */ (error) };
    return;
  }
  yield* visit(root, entry);

  /**
   * @param {string} path
   * @param {Stats} stats
   * @returns {AsyncGenerator<Found>}
   */
  async function* visit(path, stats) {
    if (ignored.has(identify(stats))) return;
    if (stats.isSymbolicLink()) return yield { path, skipped: 'symbolic link' };
    if (stats.isFile()) return yield { path };
    if (!stats.isDirectory()) return yield { path, skipped: 'special file' };

    let names;
    try {
      names = (await readdir(path)).sort();
    } catch (error) {
      return yield { path, error: /** @type {Error} */ (error) };
    }
    for (const name of names) {
      const child = join(path, name);
      if (TEMPORARY.test(name)) {
        yield { path: child, skipped: 'left by a run that was stopped, and can be deleted' };
        continue;
      }
      try {
        const childStats = await lstat(child, { bigint: true });
        if (!exclude(child, childStats.isDirectory())) yield* visit(child, childStats);
      } catch (error) {
        yield { path: child, error: /** @type {Error} */ (error) };
      }
    }
  }
}

/**
 * Identifies a file or folder whatever path or letter case is used to reach it.
 * @param {Stats} stats
 */
export const identify = (stats) => `${stats.dev}:${stats.ino}`;
