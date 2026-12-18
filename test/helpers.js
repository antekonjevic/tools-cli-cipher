// Runs in Node and in the browser test, so it only uses what both have.

const range = (from, to) => Uint8Array.from({ length: to - from + 1 }, (_, i) => from + i);

export const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
export const unhex = (text) => Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));
export const pattern = (size) => Uint8Array.from({ length: size }, (_, i) => i % 251);
export const sha256 = async (bytes) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));

/** Runs bytes through a transform stream, divided into pieces of `pieceSize`. */
export async function run(transform, bytes, pieceSize = 50_000) {
  let offset = 0;
  const input = new ReadableStream({
    pull(controller) {
      if (offset >= bytes.length) return controller.close();
      controller.enqueue(bytes.slice(offset, offset + pieceSize));
      offset += pieceSize;
    },
  });
  // Not new Response(stream).arrayBuffer(): Chromium replaces the stream's error with its own.
  const reader = input.pipeThrough(transform).getReader();
  const pieces = [];
  for (let r = await reader.read(); !r.done; r = await reader.read()) pieces.push(r.value);
  return new Uint8Array(await new Blob(pieces).arrayBuffer());
}

// Fixed test values. A correct implementation reproduces them exactly.

export const masterKey = range(0x00, 0x1f);
export const recoveryKey = range(0x40, 0x5f);
export const passphrase = 'šest nasumičnih riječi';
export const keyRandom = { salt: range(0x20, 0x2f), nonce: range(0x30, 0x3b) };
export const fileRandom = { fileKey: range(0x60, 0x7f), nonce: range(0x80, 0x8b) };

export const lockedWithPassphrase =
  '4350484b01011100c8573785b1acb755202122232425262728292a2b2c2d2e2f' +
  '303132333435363738393a3bc74d51fc87a7210a18a9ad53592fc6cd6621bd07' +
  'a8e330b577a719fd241b217c386b333cf3c800e8fbe4bdeca6c54e5f';

export const lockedWithRecoveryKey =
  '4350484b01020000c8573785b1acb755202122232425262728292a2b2c2d2e2f' +
  '303132333435363738393a3bd3575ae41d42cf4fc5c341bc2f5e5d077e7187b8' +
  '4289ed67f5702d4e45fc6163e2aa60996ac670de13d27b94c9572c18';

export const smallFiles = [
  {
    name: 'empty file, no context',
    text: '',
    encrypted:
      '4350484601000000c8573785b1acb755808182838485868788898a8b569b4dd3' +
      '03e0034e914c4042c43461b24a9f5da452fce155313ca6eb9a758bc419da553f' +
      'daee696662f1c4fc5a2504adf9c33b4596171fdd7710d4cc705cca60',
  },
  {
    name: '"hello", no context',
    text: 'hello',
    encrypted:
      '4350484601000000c8573785b1acb755808182838485868788898a8b569b4dd3' +
      '03e0034e914c4042c43461b24a9f5da452fce155313ca6eb9a758bc419da553f' +
      'daee696662f1c4fc5a2504adba85d34fcc1a608028f27bb5bae87ab7c521f9a719',
  },
  {
    name: '"hello" with a context',
    text: 'hello',
    context: 'media/42/content',
    encrypted:
      '4350484601010000c8573785b1acb755808182838485868788898a8b569b4dd3' +
      '03e0034e914c4042c43461b24a9f5da452fce155313ca6eb9a758bc4a18345bb' +
      'fd3b02bc2dcad3dba2625e69ba85d34fcc1a608028f27bb5bae87ab7c521f9a719',
  },
];

export const largeFiles = [
  { size: 65_536, encryptedSize: 65_628, hash: 'de7294974934ee75ac97136878cb6d3ed5243b6e4f69041cb07917797cbffe6b' },
  { size: 65_537, encryptedSize: 65_645, hash: '2a0e1d47104a33cb8e3b088f2abc0a472587696420c9939a78dc91c59f44719a' },
  { size: 131_072, encryptedSize: 131_180, hash: 'b7b515e218390fb20b870082f286a8b247cf5b084430dc7d04f53a4bc1259f3a' },
  { size: 200_000, encryptedSize: 200_140, hash: 'afa7e05ca8a700d0ebb73e0a3b91a1bed2ea5d8ad45bf34e904c9a7558dc64a1' },
];
