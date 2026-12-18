/**
 * @typedef {'NOT_CIPHER' | 'UNSUPPORTED' | 'WRONG_SECRET' | 'WRONG_KEY' | 'CONTEXT' | 'DAMAGED'} CipherErrorCode
 */

/** An expected failure, identified by `code`. */
export class CipherError extends Error {
  /**
   * @param {CipherErrorCode} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = 'CipherError';
    this.code = code;
  }
}
