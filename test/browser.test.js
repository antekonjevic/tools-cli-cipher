import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { after, before, test } from 'node:test';
import { chromium, firefox, webkit } from 'playwright';
import * as core from '../src/core/index.js';
import * as v from './helpers.js';

const { masterKey, passphrase, recoveryKey } = v;
const root = new URL('../', import.meta.url);

// The browser loads the same source files. The import map does what a bundler does in a real app.
const page = `<!doctype html><script type="importmap">${JSON.stringify({
  imports: {
    '#scrypt': '/src/core/scrypt-browser.js',
    '@noble/hashes/': '/node_modules/@noble/hashes/',
  },
})}</script>`;

let server;
let origin;

before(async () => {
  server = createServer(async (request, response) => {
    if (request.url === '/') return response.setHeader('Content-Type', 'text/html').end(page);
    try {
      const body = await readFile(new URL(`.${request.url}`, root));
      response.setHeader('Content-Type', 'text/javascript').end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  // Web Crypto needs a secure context. Browsers treat localhost as one.
  origin = `http://localhost:${server.address().port}/`;
});

after(() => server.close());

for (const type of [chromium, firefox, webkit]) {
  test(`works in ${type.name()}, and exchanges files with Node`, async (t) => {
    let browser;
    try {
      browser = await type.launch();
    } catch (error) {
      // Chromium is required. The others run where they are installed.
      if (type === chromium || !/Executable doesn't exist/.test(error.message)) throw error;
      return t.skip(`run "npx playwright install ${type.name()}" to include it`);
    }
    try {
      const tab = await browser.newPage();
      await tab.goto(origin);

      const size = 200_000;
      const context = 'media/42/content';
      const fromNode = {
        file: v.hex(await v.run(core.encryptStream(masterKey, { context }), v.pattern(size))),
        key: v.hex(await core.lockKey(masterKey, { passphrase })),
      };

      const result = await tab.evaluate(async ({ size, context, fromNode }) => {
        const core = await import('/src/core/index.js');
        const { encryptStreamWith, lockKeyWith } = await import('/src/core/format.js');
        const v = await import('/test/helpers.js');
        const { masterKey, passphrase, recoveryKey } = v;
        const encryptFixed = (bytes, options) =>
          v.run(encryptStreamWith(masterKey, options, v.fileRandom), bytes);

        const damaged = v.unhex(fromNode.file);
        damaged[damaged.length - 1] ^= 1;

        return {
          lockedWithPassphrase: v.hex(await lockKeyWith(masterKey, { passphrase }, v.keyRandom)),
          lockedWithRecoveryKey: v.hex(await lockKeyWith(masterKey, { recoveryKey }, v.keyRandom)),
          small: await Promise.all(
            v.smallFiles.map(async (f) => v.hex(await encryptFixed(new TextEncoder().encode(f.text), f))),
          ),
          large: await Promise.all(v.largeFiles.map(async (f) => v.sha256(await encryptFixed(v.pattern(f.size))))),
          nodeFile: await v.sha256(
            await v.run(core.decryptStream(masterKey, { context }), v.unhex(fromNode.file)),
          ),
          nodeKey: v.hex(await core.unlockKey(v.unhex(fromNode.key), { passphrase })),
          damaged: await v.run(core.decryptStream(masterKey, { context }), damaged).then(
            () => 'accepted',
            (error) => error.code,
          ),
          file: v.hex(await v.run(core.encryptStream(masterKey, { context }), v.pattern(size))),
        };
      }, { size, context, fromNode });

      assert.equal(result.lockedWithPassphrase, v.lockedWithPassphrase);
      assert.equal(result.lockedWithRecoveryKey, v.lockedWithRecoveryKey);
      assert.deepEqual(result.small, v.smallFiles.map((f) => f.encrypted));
      assert.deepEqual(result.large, v.largeFiles.map((f) => f.hash));
      assert.equal(result.nodeFile, await v.sha256(v.pattern(size)));
      assert.equal(result.nodeKey, v.hex(masterKey));
      assert.equal(result.damaged, 'DAMAGED');
      const decrypted = await v.run(core.decryptStream(masterKey, { context }), v.unhex(result.file));
      assert.deepEqual(decrypted, v.pattern(size));
    } finally {
      await browser.close();
    }
  });
}
