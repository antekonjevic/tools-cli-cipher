import { scryptAsync } from '@noble/hashes/scrypt.js';

/**
 * @param {Uint8Array} passphrase
 * @param {Uint8Array} salt
 * @param {number} N
 * @returns {Promise<Uint8Array>} 32 bytes
 */
export function scrypt(passphrase, salt, N) {
  return scryptAsync(passphrase, salt, { N, r: 8, p: 1, dkLen: 32, maxmem: 256 * N * 8 });
}
