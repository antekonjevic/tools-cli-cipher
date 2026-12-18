import { scrypt as nodeScrypt } from 'node:crypto';

/**
 * @param {Uint8Array} passphrase
 * @param {Uint8Array} salt
 * @param {number} N
 * @returns {Promise<Uint8Array>} 32 bytes
 */
export function scrypt(passphrase, salt, N) {
  const r = 8;
  // scrypt needs 128 * N * r bytes. Node's default limit is below that.
  const options = { N, r, p: 1, maxmem: 256 * N * r };
  return new Promise((resolve, reject) => {
    nodeScrypt(passphrase, salt, 32, options, (error, key) => {
      if (error) reject(error);
      else resolve(new Uint8Array(key));
    });
  });
}
