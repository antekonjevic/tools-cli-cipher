// The public API.

import { KEY_SIZE, encryptStreamWith, lockKeyWith, randomBytes } from './format.js';

export { CipherError } from './errors.js';
export { decryptStream, deriveKey, formatRecoveryKey, parseRecoveryKey, unlockKey } from './format.js';

/** Creates a random master key: 32 bytes. */
export function createMasterKey() {
  return randomBytes(KEY_SIZE);
}

/** Creates a random recovery key: 32 bytes. */
export function createRecoveryKey() {
  return randomBytes(KEY_SIZE);
}

/**
 * Locks a master key with a passphrase or a recovery key.
 * @param {Uint8Array} masterKey
 * @param {import('./format.js').Secret} secret
 * @returns {Promise<Uint8Array>} 92 bytes
 */
export function lockKey(masterKey, secret) {
  return lockKeyWith(masterKey, secret, { salt: randomBytes(16), nonce: randomBytes(12) });
}

/**
 * Creates a stream that encrypts one file.
 * @param {Uint8Array} masterKey
 * @param {{ context?: string | Uint8Array }} [options]
 */
export function encryptStream(masterKey, options) {
  return encryptStreamWith(masterKey, options, { fileKey: randomBytes(KEY_SIZE), nonce: randomBytes(12) });
}
