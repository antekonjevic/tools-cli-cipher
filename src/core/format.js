// The format of locked keys and encrypted files.
//
// This module is internal. Functions here accept nonces, salts and file keys so that tests can
// reproduce the published values. Reusing any of them breaks the encryption, so index.js, the
// public entry point, always passes random ones.

import { scrypt } from '#scrypt';
import { CipherError } from './errors.js';

export const KEY_SIZE = 32;
export const CHUNK_SIZE = 65536;
export const TAG_SIZE = 16;
export const HEADER_SIZE = 76;
export const LOCKED_KEY_SIZE = 92;

const VERSION = 1;
const METHOD_PASSPHRASE = 1;
const METHOD_RECOVERY = 2;
const SCRYPT_LOG_N = 17;
const SCRYPT_MAX_LOG_N = 20;
const MAX_CHUNKS = 2 ** 32;

const FILE_MAGIC = ascii('CPHF');
const LOCKED_KEY_MAGIC = ascii('CPHK');
const EMPTY = new Uint8Array(0);

/** @param {string} text */
function ascii(text) {
  return new TextEncoder().encode(text);
}

/** @param {number} size */
export function randomBytes(size) {
  return crypto.getRandomValues(new Uint8Array(size));
}

/** @param {...Uint8Array} parts */
function concat(...parts) {
  const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

/** Not constant time: only for public values. */
function equal(/** @type {Uint8Array} */ a, /** @type {Uint8Array} */ b) {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/**
 * @param {unknown} key
 * @param {string} name
 * @returns {asserts key is Uint8Array}
 */
function assertKey(key, name) {
  if (!(key instanceof Uint8Array) || key.length !== KEY_SIZE) {
    throw new TypeError(`The ${name} must be a Uint8Array of ${KEY_SIZE} bytes`);
  }
}

/**
 * @param {Uint8Array} key
 * @param {Uint8Array} salt
 * @param {string} info
 * @param {number} [size]
 */
export async function hkdf(key, salt, info, size = KEY_SIZE) {
  const base = await crypto.subtle.importKey('raw', key, 'HKDF', false, ['deriveBits']);
  const params = { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) };
  return new Uint8Array(await crypto.subtle.deriveBits(params, base, size * 8));
}

/** @param {Uint8Array} key */
function importGcmKey(key) {
  return crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

/**
 * @param {CryptoKey} key
 * @param {Uint8Array} nonce
 * @param {Uint8Array} data
 * @param {Uint8Array} [aad]
 */
async function seal(key, nonce, data, aad = EMPTY) {
  const params = { name: 'AES-GCM', iv: nonce, additionalData: aad };
  return new Uint8Array(await crypto.subtle.encrypt(params, key, data));
}

/**
 * @param {CryptoKey} key
 * @param {Uint8Array} nonce
 * @param {Uint8Array} data
 * @param {Uint8Array} aad
 * @param {() => CipherError} failure
 */
async function open(key, nonce, data, aad, failure) {
  try {
    const params = { name: 'AES-GCM', iv: nonce, additionalData: aad };
    return new Uint8Array(await crypto.subtle.decrypt(params, key, data));
  } catch (error) {
    // Web Crypto reports a tag that doesn't match as OperationError. Anything else is a bug.
    if (/** @type {Error} */ (error)?.name === 'OperationError') throw failure();
    throw error;
  }
}

/** @param {Uint8Array} masterKey */
export function keyId(masterKey) {
  return hkdf(masterKey, EMPTY, 'cipher/v1/key-id', 8);
}

/** @param {Uint8Array} masterKey */
export function fileLockKey(masterKey) {
  return hkdf(masterKey, EMPTY, 'cipher/v1/lock-file-key');
}

/**
 * @param {Uint8Array} masterKey
 * @param {string} label
 */
export async function deriveKey(masterKey, label) {
  assertKey(masterKey, 'master key');
  if (typeof label !== 'string' || label === '') throw new TypeError('The label must be a non-empty string');
  return hkdf(masterKey, EMPTY, `cipher/v1/app/${label}`);
}

// Locked keys

/** @typedef {{ passphrase: string } | { recoveryKey: Uint8Array }} Secret */

/**
 * @param {Secret} secret
 * @returns {{ method: number, derive: (salt: Uint8Array, logN: number) => Promise<Uint8Array> }}
 */
function readSecret(secret) {
  const { passphrase, recoveryKey } = /** @type {any} */ (secret ?? {});
  if ((passphrase === undefined) === (recoveryKey === undefined)) {
    throw new TypeError('Give either a passphrase or a recovery key');
  }
  if (passphrase !== undefined) {
    if (typeof passphrase !== 'string' || passphrase === '') {
      throw new TypeError('The passphrase must be a non-empty string');
    }
    const bytes = new TextEncoder().encode(passphrase.normalize('NFC'));
    return { method: METHOD_PASSPHRASE, derive: (salt, logN) => scrypt(bytes, salt, 2 ** logN) };
  }
  assertKey(recoveryKey, 'recovery key');
  return { method: METHOD_RECOVERY, derive: (salt) => hkdf(recoveryKey, salt, 'cipher/v1/lock-master-key') };
}

/**
 * @param {Uint8Array} masterKey
 * @param {Secret} secret
 * @param {{ salt: Uint8Array, nonce: Uint8Array }} random
 */
export async function lockKeyWith(masterKey, secret, { salt, nonce }) {
  assertKey(masterKey, 'master key');
  const { method, derive } = readSecret(secret);
  const logN = method === METHOD_PASSPHRASE ? SCRYPT_LOG_N : 0;
  const start = concat(
    LOCKED_KEY_MAGIC,
    Uint8Array.of(VERSION, method, logN, 0),
    await keyId(masterKey),
    salt,
    nonce,
  );
  const lockKey = await importGcmKey(await derive(salt, logN));
  return concat(start, await seal(lockKey, nonce, masterKey, start));
}

/**
 * @param {Uint8Array} lockedKey
 * @param {Secret} secret
 */
export async function unlockKey(lockedKey, secret) {
  if (!(lockedKey instanceof Uint8Array)) throw new TypeError('The locked key must be a Uint8Array');
  const given = readSecret(secret);

  if (!equal(lockedKey.subarray(0, 4), LOCKED_KEY_MAGIC)) {
    throw new CipherError('NOT_CIPHER', 'This is not a cipher key');
  }
  if (lockedKey.length !== LOCKED_KEY_SIZE) {
    throw new CipherError('DAMAGED', `A locked key is ${LOCKED_KEY_SIZE} bytes, but this is ${lockedKey.length}`);
  }
  const [version, method, logN, reserved] = lockedKey.subarray(4, 8);
  if (version !== VERSION) throw new CipherError('UNSUPPORTED', `Unknown key version ${version}`);
  if (method !== METHOD_PASSPHRASE && method !== METHOD_RECOVERY) {
    throw new CipherError('UNSUPPORTED', `Unknown key method ${method}`);
  }
  const validLogN =
    method === METHOD_PASSPHRASE ? logN >= SCRYPT_LOG_N && logN <= SCRYPT_MAX_LOG_N : logN === 0;
  if (!validLogN) throw new CipherError('UNSUPPORTED', `Scrypt setting ${logN} is not allowed`);
  if (reserved !== 0) throw new CipherError('UNSUPPORTED', 'A reserved byte of the key is in use');
  if (method !== given.method) {
    const needed = method === METHOD_PASSPHRASE ? 'passphrase' : 'recovery key';
    throw new CipherError('WRONG_SECRET', `This key is locked with a ${needed}`);
  }

  const wrong = () => new CipherError('WRONG_SECRET', 'The secret is wrong, or the locked key is damaged');
  const start = lockedKey.slice(0, 44);
  const lockKey = await importGcmKey(await given.derive(lockedKey.slice(16, 32), logN));
  const masterKey = await open(lockKey, lockedKey.slice(32, 44), lockedKey.slice(44), start, wrong);
  if (!equal(await keyId(masterKey), lockedKey.subarray(8, 16))) throw wrong();
  return masterKey;
}

/**
 * The form shown to a person: 64 hex digits in groups of four.
 * @param {Uint8Array} recoveryKey
 */
export function formatRecoveryKey(recoveryKey) {
  assertKey(recoveryKey, 'recovery key');
  const hex = Array.from(recoveryKey, (byte) => byte.toString(16).padStart(2, '0')).join('');
  return /** @type {string[]} */ (hex.match(/.{4}/g)).join('-');
}

/** @param {string} text */
export function parseRecoveryKey(text) {
  const hex = text.replace(/[\s-]/g, '');
  if (!/^[0-9a-f]{64}$/i.test(hex)) {
    throw new CipherError('WRONG_SECRET', 'A recovery key has 64 digits, each 0 to 9 or a to f');
  }
  return Uint8Array.from(/** @type {string[]} */ (hex.match(/../g)), (pair) => parseInt(pair, 16));
}

// Encrypted files

/**
 * @param {{ context?: string | Uint8Array }} [options]
 * @returns {Uint8Array | undefined}
 */
function readContext({ context } = {}) {
  if (context === undefined) return undefined;
  const bytes = typeof context === 'string' ? new TextEncoder().encode(context) : context;
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    throw new TypeError('The context must be a non-empty string or Uint8Array');
  }
  return bytes.slice();
}

/**
 * @param {number} index
 * @param {boolean} last
 */
export function chunkNonce(index, last) {
  if (index >= MAX_CHUNKS) throw new RangeError('The file is too large');
  const nonce = new Uint8Array(12);
  // The chunk number is 11 bytes, but its maximum fits in the last 4 of them.
  new DataView(nonce.buffer).setUint32(7, index);
  nonce[11] = last ? 1 : 0;
  return nonce;
}

/**
 * Regroups a stream into blocks of `size` bytes. A full block is held back until more input
 * arrives, because only then is it certain that it isn't the last one.
 * @param {number} size
 */
function createBlocks(size) {
  const buffer = new Uint8Array(size);
  let filled = 0;
  return {
    /**
     * @param {unknown} input
     * @param {(block: Uint8Array) => Promise<void>} onBlock Called with each block that isn't the last
     */
    async push(input, onBlock) {
      if (!(input instanceof Uint8Array)) throw new TypeError('The stream must contain Uint8Arrays');
      let offset = 0;
      while (offset < input.length) {
        if (filled === size) {
          await onBlock(buffer);
          filled = 0;
        }
        const count = Math.min(size - filled, input.length - offset);
        buffer.set(input.subarray(offset, offset + count), filled);
        filled += count;
        offset += count;
      }
    },
    /** The last block, which can be shorter or empty. */
    rest: () => buffer.subarray(0, filled),
  };
}

/**
 * @param {Uint8Array} masterKey
 * @param {{ context?: string | Uint8Array } | undefined} options
 * @param {{ fileKey: Uint8Array, nonce: Uint8Array }} random
 * @returns {TransformStream<Uint8Array, Uint8Array>}
 */
export function encryptStreamWith(masterKey, options, { fileKey, nonce }) {
  assertKey(masterKey, 'master key');
  const context = readContext(options);
  const blocks = createBlocks(CHUNK_SIZE);
  let index = 0;
  /** @type {CryptoKey} */
  let key;

  return new TransformStream({
    async start(controller) {
      key = await importGcmKey(fileKey);
      const start = concat(
        FILE_MAGIC,
        Uint8Array.of(VERSION, context ? 1 : 0, 0, 0),
        await keyId(masterKey),
        nonce,
      );
      const lockKey = await importGcmKey(await fileLockKey(masterKey));
      const lockedFileKey = await seal(lockKey, nonce, fileKey, concat(start, context ?? EMPTY));
      controller.enqueue(concat(start, lockedFileKey));
    },
    transform(input, controller) {
      return blocks.push(input, async (block) => {
        controller.enqueue(await seal(key, chunkNonce(index++, false), block));
      });
    },
    async flush(controller) {
      controller.enqueue(await seal(key, chunkNonce(index, true), blocks.rest()));
    },
  });
}

/**
 * Checks a header and returns the file key.
 * @param {Uint8Array} masterKey
 * @param {Uint8Array} header
 * @param {Uint8Array | undefined} context
 */
async function openHeader(masterKey, header, context) {
  const magic = header.subarray(0, 4);
  if (!equal(magic, FILE_MAGIC.subarray(0, magic.length))) {
    throw new CipherError('NOT_CIPHER', 'This is not a cipher file');
  }
  if (header.length < HEADER_SIZE) throw new CipherError('DAMAGED', 'The file is cut off');
  const [version, flags, reserved1, reserved2] = header.subarray(4, 8);
  if (version !== VERSION) throw new CipherError('UNSUPPORTED', `Unknown file version ${version}`);
  if (flags > 1) throw new CipherError('UNSUPPORTED', `Unknown file flags ${flags}`);
  if (reserved1 !== 0 || reserved2 !== 0) {
    throw new CipherError('UNSUPPORTED', 'A reserved byte of the file is in use');
  }
  if (!equal(await keyId(masterKey), header.subarray(8, 16))) {
    throw new CipherError('WRONG_KEY', 'The file was encrypted with a different master key');
  }
  if (flags === 1 && !context) throw new CipherError('CONTEXT', 'The file needs a context');
  if (flags === 0 && context) throw new CipherError('CONTEXT', 'The file was made without a context');

  const lockKey = await importGcmKey(await fileLockKey(masterKey));
  const aad = concat(header.subarray(0, 28), context ?? EMPTY);
  return open(lockKey, header.slice(16, 28), header.slice(28), aad, () => {
    const reason = context ? 'The file is damaged, or the context is wrong' : 'The file is damaged';
    return new CipherError('DAMAGED', reason);
  });
}

/**
 * @param {Uint8Array} masterKey
 * @param {{ context?: string | Uint8Array }} [options]
 * @returns {TransformStream<Uint8Array, Uint8Array>}
 */
export function decryptStream(masterKey, options) {
  assertKey(masterKey, 'master key');
  const context = readContext(options);
  const header = new Uint8Array(HEADER_SIZE);
  const blocks = createBlocks(CHUNK_SIZE + TAG_SIZE);
  let headerFilled = 0;
  let index = 0;
  /** @type {CryptoKey | undefined} */
  let key;

  /**
   * @param {Uint8Array} chunk
   * @param {boolean} last
   */
  async function openChunk(chunk, last) {
    const damaged = () => new CipherError('DAMAGED', 'The file is damaged or cut off');
    if (chunk.length < TAG_SIZE) throw damaged();
    if (last && index > 0 && chunk.length === TAG_SIZE) throw damaged();
    const plaintext = await open(/** @type {CryptoKey} */ (key), chunkNonce(index, last), chunk, EMPTY, damaged);
    index += 1;
    return plaintext;
  }

  return new TransformStream({
    async transform(input, controller) {
      if (!(input instanceof Uint8Array)) throw new TypeError('The stream must contain Uint8Arrays');
      let body = input;
      if (!key) {
        const part = input.subarray(0, HEADER_SIZE - headerFilled);
        header.set(part, headerFilled);
        headerFilled += part.length;
        if (headerFilled < HEADER_SIZE) return;
        key = await importGcmKey(await openHeader(masterKey, header, context));
        body = input.subarray(part.length);
      }
      await blocks.push(body, async (chunk) => controller.enqueue(await openChunk(chunk, false)));
    },
    async flush(controller) {
      // Without a key the input ended inside the header, so this reports why it is invalid.
      if (!key) await openHeader(masterKey, header.subarray(0, headerFilled), context);
      const plaintext = await openChunk(blocks.rest(), true);
      if (plaintext.length > 0) controller.enqueue(plaintext);
    },
  });
}

/**
 * The size of the encrypted file for a plaintext of `size` bytes.
 * @param {number} size
 */
export function encryptedSize(size) {
  return HEADER_SIZE + size + TAG_SIZE * Math.max(1, Math.ceil(size / CHUNK_SIZE));
}

/**
 * The key ID in a file's header, or undefined if it isn't a version 1 cipher file.
 * @param {Uint8Array} header At least the first 16 bytes
 */
export function readKeyId(header) {
  if (!isEncrypted(header) || header.length < 16 || header[4] !== VERSION) return undefined;
  return header.slice(8, 16);
}

/** @param {Uint8Array} start At least the first 4 bytes of a file */
export function isEncrypted(start) {
  return equal(start.subarray(0, 4), FILE_MAGIC);
}
