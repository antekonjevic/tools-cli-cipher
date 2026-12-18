import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { test } from 'node:test';
import * as core from '../src/core/index.js';
import {
  chunkNonce, encryptStreamWith, encryptedSize, fileLockKey, hkdf, keyId, lockKeyWith, readKeyId,
} from '../src/core/format.js';
import { scrypt as browserScrypt } from '../src/core/scrypt-browser.js';
import { scrypt as nodeScrypt } from '../src/core/scrypt-node.js';
import * as v from './helpers.js';

const { masterKey, passphrase, recoveryKey } = v;
const fails = (code) => ({ name: 'CipherError', code });
const decrypt = (bytes, options, key = masterKey) => v.run(core.decryptStream(key, options), bytes);
const encrypt = (bytes, options, key = masterKey) => v.run(core.encryptStream(key, options), bytes);
const flip = (bytes, i) => bytes.map((byte, j) => (i === j ? byte ^ 1 : byte));

test('reproduces the derived values', async () => {
  assert.equal(v.hex(await keyId(masterKey)), 'c8573785b1acb755');
  assert.equal(
    v.hex(await fileLockKey(masterKey)),
    '81421be2f1c12d775f6ded946e84b5d7b1c932bae80a2bd7206e834fd8491f3b',
  );
});

test('reproduces and opens the locked keys', async () => {
  for (const [secret, expected] of [
    [{ passphrase }, v.lockedWithPassphrase],
    [{ passphrase: passphrase.normalize('NFD') }, v.lockedWithPassphrase],
    [{ recoveryKey }, v.lockedWithRecoveryKey],
  ]) {
    assert.equal(v.hex(await lockKeyWith(masterKey, secret, v.keyRandom)), expected);
    assert.deepEqual(await core.unlockKey(v.unhex(expected), secret), masterKey);
  }
});

for (const { name, text, context, encrypted } of v.smallFiles) {
  test(`reproduces and decrypts: ${name}`, async () => {
    const plaintext = new TextEncoder().encode(text);
    const stream = encryptStreamWith(masterKey, { context }, v.fileRandom);
    assert.equal(v.hex(await v.run(stream, plaintext)), encrypted);
    assert.deepEqual(await decrypt(v.unhex(encrypted), { context }), plaintext);
  });
}

for (const { size, encryptedSize: expectedSize, hash } of v.largeFiles) {
  test(`reproduces and decrypts: ${size} bytes`, async () => {
    const plaintext = v.pattern(size);
    const encrypted = await v.run(encryptStreamWith(masterKey, {}, v.fileRandom), plaintext);
    assert.equal(encrypted.length, expectedSize);
    assert.equal(encryptedSize(size), expectedSize);
    assert.equal(await v.sha256(encrypted), hash);
    assert.deepEqual(await decrypt(encrypted), plaintext);
  });
}

test('gives the same result however the input is divided', async () => {
  const plaintext = v.pattern(150_000);
  const expected = await v.run(encryptStreamWith(masterKey, {}, v.fileRandom), plaintext, 150_000);
  for (const pieceSize of [7, 65_535, 65_536, 65_537, 65_552, 150_000]) {
    const encrypted = await v.run(encryptStreamWith(masterKey, {}, v.fileRandom), plaintext, pieceSize);
    assert.deepEqual(encrypted, expected, `encrypt, ${pieceSize}`);
    const decrypted = await v.run(core.decryptStream(masterKey), expected, pieceSize);
    assert.deepEqual(decrypted, plaintext, `decrypt, ${pieceSize}`);
  }
});

test('uses new random values every time', async () => {
  const plaintext = v.pattern(10);
  const [a, b] = [await encrypt(plaintext), await encrypt(plaintext)];
  assert.notDeepEqual(a.slice(16, 28), b.slice(16, 28), 'nonce');
  assert.notDeepEqual(a.slice(76), b.slice(76), 'contents');
  const [c, d] = [await core.lockKey(masterKey, { recoveryKey }), await core.lockKey(masterKey, { recoveryKey })];
  assert.notDeepEqual(c.slice(16, 44), d.slice(16, 44));
  assert.notDeepEqual(core.createMasterKey(), core.createMasterKey());
});

test('rejects a file with any header byte changed', async () => {
  for (const context of [undefined, 'media/42/content']) {
    const encrypted = await encrypt(v.pattern(5), { context });
    for (let i = 0; i < 76; i++) {
      const expected = i < 4 ? 'NOT_CIPHER' : i === 5 ? 'CONTEXT' : i < 8 ? 'UNSUPPORTED' : i < 16 ? 'WRONG_KEY' : 'DAMAGED';
      await assert.rejects(decrypt(flip(encrypted, i), { context }), fails(expected), `byte ${i}`);
    }
  }
});

test('rejects changed, cut off, reordered and extended files', async () => {
  const chunk = 65_552;
  const encrypted = await encrypt(v.pattern(200_000)); // 4 chunks
  const part = (from, to) => encrypted.slice(76 + from * chunk, 76 + to * chunk);
  const join = (...parts) => new Uint8Array(Buffer.concat(parts));
  const header = encrypted.slice(0, 76);

  for (const i of [76, 76 + chunk + 100, 76 + 2 * chunk - 1, encrypted.length - 1]) {
    await assert.rejects(decrypt(flip(encrypted, i)), fails('DAMAGED'), `byte ${i}`);
  }
  for (const size of [0, 3, 75, 76, 80, 76 + 100, 76 + chunk, 76 + 2 * chunk, 76 + 3 * chunk, encrypted.length - 1]) {
    await assert.rejects(decrypt(encrypted.slice(0, size)), fails('DAMAGED'), `cut to ${size}`);
  }
  await assert.rejects(decrypt(join(header, part(1, 2), part(0, 1), part(2, 4))), fails('DAMAGED'), 'swapped');
  await assert.rejects(decrypt(join(header, part(0, 1), part(2, 4))), fails('DAMAGED'), 'chunk missing');
  await assert.rejects(decrypt(join(encrypted, Uint8Array.of(0))), fails('DAMAGED'), 'byte added');
  await assert.rejects(decrypt(join(encrypted, part(3, 4))), fails('DAMAGED'), 'chunk added');
});

test('rejects an empty last chunk that is not the only chunk', async () => {
  // Built by hand, with valid tags, because the library never writes such a file.
  const key = await globalThis.crypto.subtle.importKey('raw', v.fileRandom.fileKey, 'AES-GCM', false, ['encrypt']);
  const seal = async (nonce, data) =>
    new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv: Uint8Array.from(nonce) }, key, data));
  const header = (await v.run(encryptStreamWith(masterKey, {}, v.fileRandom), v.pattern(1))).slice(0, 76);
  const first = await seal([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], v.pattern(65_536));
  const build = async (data) =>
    new Uint8Array(Buffer.concat([header, first, await seal([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1], data)]));

  assert.equal((await decrypt(await build(v.pattern(1)))).length, 65_537, 'the hand-built form is valid');
  await assert.rejects(decrypt(await build(new Uint8Array(0))), fails('DAMAGED'));
});

test('releases only checked plaintext before a failure', async () => {
  const plaintext = v.pattern(200_000);
  const encrypted = flip(await encrypt(plaintext), 76 + 65_552 * 2);
  const reader = new Blob([encrypted]).stream().pipeThrough(core.decryptStream(masterKey)).getReader();
  const released = [];
  await assert.rejects(async () => {
    for (let r = await reader.read(); !r.done; r = await reader.read()) released.push(r.value);
  }, fails('DAMAGED'));
  const bytes = new Uint8Array(Buffer.concat(released));
  assert.ok(bytes.length <= 131_072);
  assert.deepEqual(bytes, plaintext.slice(0, bytes.length));
});

test('rejects the wrong master key', async () => {
  await assert.rejects(decrypt(await encrypt(v.pattern(5)), {}, core.createMasterKey()), fails('WRONG_KEY'));
});

test('enforces the context', async () => {
  const plain = await encrypt(v.pattern(5));
  const bound = await encrypt(v.pattern(5), { context: 'a' });
  await assert.rejects(decrypt(bound, { context: 'b' }), fails('DAMAGED'));
  await assert.rejects(decrypt(bound), fails('CONTEXT'));
  await assert.rejects(decrypt(plain, { context: 'a' }), fails('CONTEXT'));
  assert.deepEqual(await decrypt(bound, { context: new TextEncoder().encode('a') }), v.pattern(5));
  for (const context of ['', new Uint8Array(0), null, 42]) {
    assert.throws(() => core.encryptStream(masterKey, { context }), TypeError);
    assert.throws(() => core.decryptStream(masterKey, { context }), TypeError);
  }
});

test('rejects wrong secrets and damaged locked keys', async () => {
  const locked = v.unhex(v.lockedWithPassphrase);
  const recovery = v.unhex(v.lockedWithRecoveryKey);
  await assert.rejects(core.unlockKey(locked, { passphrase: 'wrong' }), fails('WRONG_SECRET'));
  await assert.rejects(core.unlockKey(locked, { passphrase: `${passphrase} ` }), fails('WRONG_SECRET'));
  await assert.rejects(core.unlockKey(locked, { recoveryKey }), fails('WRONG_SECRET'));
  await assert.rejects(core.unlockKey(recovery, { passphrase }), fails('WRONG_SECRET'));
  await assert.rejects(core.unlockKey(recovery, { recoveryKey: core.createRecoveryKey() }), fails('WRONG_SECRET'));
  await assert.rejects(core.unlockKey(locked.slice(0, 91), { passphrase }), fails('DAMAGED'));

  for (let i = 0; i < 92; i++) {
    // A change of method (byte 5) or scrypt setting (byte 6) has its own error.
    await assert.rejects(core.unlockKey(flip(recovery, i), { recoveryKey }), { name: 'CipherError' }, `recovery ${i}`);
  }
  // One byte of every field is enough here, because each attempt runs scrypt.
  for (const i of [0, 4, 5, 6, 7, 8, 16, 32, 44, 91]) {
    await assert.rejects(core.unlockKey(flip(locked, i), { passphrase }), { name: 'CipherError' }, `passphrase ${i}`);
  }
});

test('rejects scrypt settings outside 17 to 20 before running scrypt', async () => {
  for (const setting of [0, 1, 16, 21, 30, 255]) {
    const locked = v.unhex(v.lockedWithPassphrase);
    locked[6] = setting;
    const started = performance.now();
    await assert.rejects(core.unlockKey(locked, { passphrase }), fails('UNSUPPORTED'));
    assert.ok(performance.now() - started < 50, `setting ${setting} ran scrypt`);
  }
});

test('validates secrets and keys', async () => {
  for (const secret of [undefined, {}, { passphrase: '' }, { passphrase, recoveryKey }, { recoveryKey: 'abc' }]) {
    await assert.rejects(core.lockKey(masterKey, secret), TypeError);
  }
  await assert.rejects(core.lockKey(new Uint8Array(31), { passphrase }), TypeError);
  assert.throws(() => core.encryptStream(new Uint8Array(16)), TypeError);
  await assert.rejects(v.run(core.encryptStream(masterKey), 'text'), TypeError);
});

test('formats and parses recovery keys', () => {
  const text = core.formatRecoveryKey(recoveryKey);
  assert.match(text, /^([0-9a-f]{4}-){15}[0-9a-f]{4}$/);
  assert.deepEqual(core.parseRecoveryKey(text), recoveryKey);
  assert.deepEqual(core.parseRecoveryKey(` ${text.toUpperCase().replaceAll('-', ' ')}\n`), recoveryKey);
  for (const bad of ['', text.slice(1), `${text}0`, text.replace('4', 'g')]) {
    assert.throws(() => core.parseRecoveryKey(bad), fails('WRONG_SECRET'));
  }
});

test('derives application keys in their own namespace', async () => {
  assert.deepEqual(
    await core.deriveKey(masterKey, 'dedupe'),
    await hkdf(masterKey, new Uint8Array(0), 'cipher/v1/app/dedupe'),
  );
});

test('rejects unknown versions, flags and reserved bytes', async () => {
  const encrypted = await encrypt(v.pattern(5));
  for (const [i, value] of [[4, 0], [4, 2], [5, 2], [5, 255], [6, 1], [7, 1]]) {
    const changed = encrypted.slice();
    changed[i] = value;
    await assert.rejects(decrypt(changed), fails('UNSUPPORTED'), `byte ${i} set to ${value}`);
  }
});

test('rejects a locked key whose key ID is for another master key', async () => {
  // Built by hand with a valid tag, because the library never writes such a key.
  const { salt, nonce } = v.keyRandom;
  const start = v.unhex(v.lockedWithRecoveryKey).slice(0, 44);
  start[8] ^= 1;
  const lockKey = await hkdf(recoveryKey, salt, 'cipher/v1/lock-master-key');
  const key = await globalThis.crypto.subtle.importKey('raw', lockKey, 'AES-GCM', false, ['encrypt']);
  const params = { name: 'AES-GCM', iv: nonce, additionalData: start };
  const sealed = new Uint8Array(await globalThis.crypto.subtle.encrypt(params, key, masterKey));
  const locked = new Uint8Array(Buffer.concat([start, sealed]));
  await assert.rejects(core.unlockKey(locked, { recoveryKey }), fails('WRONG_SECRET'));
});

test('numbers chunks up to the limit', () => {
  assert.equal(v.hex(chunkNonce(0, true)), '000000000000000000000001');
  assert.equal(v.hex(chunkNonce(2 ** 32 - 1, false)), '00000000000000ffffffff00');
  assert.throws(() => chunkNonce(2 ** 32, true), RangeError);
});

test('reads the key ID only from version 1 cipher files', async () => {
  const encrypted = await encrypt(new Uint8Array(0));
  assert.deepEqual(readKeyId(encrypted), await keyId(masterKey));
  assert.equal(readKeyId(encrypted.slice(0, 15)), undefined);
  assert.equal(readKeyId(flip(encrypted, 0)), undefined);
  assert.equal(readKeyId(flip(encrypted, 4)), undefined);
});

test('rejects values of the wrong type', async () => {
  await assert.rejects(core.unlockKey('key', { passphrase }), TypeError);
  for (const label of ['', undefined, 5]) await assert.rejects(core.deriveKey(masterKey, label), TypeError);
  await assert.rejects(v.run(core.decryptStream(masterKey), 'text'), TypeError);
});

test('the Node and browser versions of scrypt agree', async () => {
  const salt = v.keyRandom.salt;
  const secret = new TextEncoder().encode(passphrase);
  assert.deepEqual(await browserScrypt(secret, salt, 2 ** 17), await nodeScrypt(secret, salt, 2 ** 17));
});

test('passes on a failure of scrypt', async (t) => {
  t.mock.method(crypto, 'scrypt', (...args) => args.at(-1)(new Error('out of memory')));
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
  await assert.rejects(core.lockKey(masterKey, { passphrase }), /out of memory/);
});

test('keeps memory flat', async () => {
  // CIPHER_TEST_MB=4096 runs this with several gigabytes.
  const megabytes = Number(process.env.CIPHER_TEST_MB ?? 256);
  const piece = v.pattern(1024 * 1024);
  let sent = 0;
  let received = 0;
  let peak = 0;
  const before = process.memoryUsage().rss;
  const input = new ReadableStream({
    pull(controller) {
      if (sent++ === megabytes) controller.close();
      else controller.enqueue(piece);
    },
  });
  const output = input.pipeThrough(core.encryptStream(masterKey)).pipeThrough(core.decryptStream(masterKey));
  for await (const bytes of output) {
    received += bytes.length;
    peak = Math.max(peak, process.memoryUsage().rss);
  }
  assert.equal(received, megabytes * 1024 * 1024);
  const growth = Math.round((peak - before) / 1024 / 1024);
  assert.ok(growth < 200, `memory grew by ${growth} MB`);
});
