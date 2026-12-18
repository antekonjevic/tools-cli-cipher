import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  PASSPHRASE, at, config, exists, fails, folder, inTerminal, list, mtime, ok, read, readBytes, shared, start, write,
} from './cli-helpers.js';

test('round trip with the configuration file', async () => {
  const large = Buffer.alloc(300_000, 'abc');
  await write('documents/a.txt', 'hello', 1_700_000_000);
  await write('documents/sub/š č.bin', large);
  await write('documents/empty', '');
  await ok(['encrypt']);
  assert.deepEqual(await list('encrypted'), ['documents/a.txt.enc', 'documents/empty.enc', 'documents/sub/š č.bin.enc']);
  assert.equal(await read('documents/a.txt'), 'hello', 'originals are kept');
  assert.equal(await mtime('encrypted/documents/a.txt.enc'), 1_700_000_000);
  assert.match(await ok(['check']), /3 verified/);

  await fs.rm(at('documents'), { recursive: true });
  await ok(['decrypt']);
  assert.deepEqual(await list('documents'), ['a.txt', 'empty', 'sub/š č.bin']);
  assert.equal(await read('documents/a.txt'), 'hello');
  assert.deepEqual(await readBytes('documents/sub/š č.bin'), large);
  assert.equal(await mtime('documents/a.txt'), 1_700_000_000);
  for (const path of ['documents/a.txt', 'encrypted/documents/a.txt.enc']) {
    assert.equal((await fs.stat(at(path))).mode & 0o777, 0o600, path);
  }
  assert.match(await ok(['encrypt']), /^3 unchanged\n$/);
});

test('without output folders, writes next to each file', async () => {
  await fs.rm(at('cipher.config.json'));
  await write('a.txt', 'one');
  await write('docs/b.txt', 'two');
  const key = ['--key-file', 'key'];
  await ok(['encrypt', 'a.txt', 'docs', ...key]);
  assert.ok((await exists('a.txt.enc')) && (await exists('docs/b.txt.enc')));
  await fs.rm(at('a.txt'));
  await fs.rm(at('docs/b.txt'));
  await ok(['decrypt', 'a.txt.enc', 'docs', ...key]);
  assert.equal(await read('a.txt'), 'one');
  assert.equal(await read('docs/b.txt'), 'two');
  assert.match(await ok(['encrypt', 'docs', ...key]), /1 unchanged, 1 skipped/, 'the .enc file is not encrypted again');
});

test('--output on the command line', async () => {
  await write('documents/sub/a.txt', 'one');
  await ok(['encrypt', 'documents', '--output', 'elsewhere']);
  assert.deepEqual(await list('elsewhere'), ['documents/sub/a.txt.enc']);

  await ok(['encrypt']);
  await ok(['decrypt', 'encrypted/documents/sub', '--output', 'x']);
  assert.deepEqual(await list('x'), ['documents/sub/a.txt'], 'starts from the configured output folder');

  await fs.rm(at('cipher.config.json'));
  await ok(['decrypt', 'encrypted', '--output', 'y', '--key-file', 'key']);
  assert.deepEqual(await list('y'), ['documents/sub/a.txt'], 'starts from the named folder');
  await ok(['decrypt', 'encrypted/documents/sub/a.txt.enc', '--output', 'z', '--key-file', 'key']);
  assert.deepEqual(await list('z'), ['a.txt']);
});

test('refuses to decrypt two files to the same place', async () => {
  await fs.rm(at('cipher.config.json'));
  await write('a/x.txt', '1');
  await write('b/x.txt', '2');
  const key = ['--key-file', 'key'];
  await ok(['encrypt', 'a', 'b', ...key]);
  await fails(2, ['decrypt', 'a', 'b', '--output', 'out', ...key], /would both be written/);
  assert.equal(await exists('out'), false);
});

test('replaces the encrypted copy of a changed file', async () => {
  await write('documents/a.txt', 'old', 1_700_000_000);
  await ok(['encrypt']);
  await write('documents/a.txt', 'new text', 1_700_000_100);
  assert.match(await ok(['encrypt']), /1 encrypted/);
  await fs.rm(at('documents/a.txt'));
  await ok(['decrypt']);
  assert.equal(await read('documents/a.txt'), 'new text');
});

test('a newer encrypted file with other contents is a conflict, as after git pull', async () => {
  // Another machine encrypts a newer version, which arrives here with a new modification time.
  await write('documents/a.txt', 'theirs', 1_700_000_100);
  await ok(['encrypt']);
  const theirs = await readBytes('encrypted/documents/a.txt.enc');
  await fs.utimes(at('encrypted/documents/a.txt.enc'), 1_700_000_500, 1_700_000_500);
  await write('documents/a.txt', 'ours', 1_700_000_000);

  await fails(1, ['encrypt'], /newer and has different contents/);
  await fails(1, ['encrypt', '--replace'], /newer and has different contents/);
  assert.deepEqual(await readBytes('encrypted/documents/a.txt.enc'), theirs);
  assert.equal(await read('documents/a.txt'), 'ours');

  await fails(1, ['decrypt'], /different contents/);
  assert.equal(await read('documents/a.txt'), 'ours');
  await ok(['decrypt', '--overwrite']);
  assert.equal(await read('documents/a.txt'), 'theirs');

  await write('documents/a.txt', 'ours', 1_700_000_000);
  await ok(['encrypt', '--overwrite']);
  await ok(['decrypt', '--output', 'out']);
  assert.equal(await read('out/documents/a.txt'), 'ours');
});

test('a new modification time alone does not rewrite the encrypted file', async () => {
  await write('documents/a.txt', 'same', 1_700_000_000);
  await ok(['encrypt']);
  const encrypted = await readBytes('encrypted/documents/a.txt.enc');
  for (const [path, seconds] of [['encrypted/documents/a.txt.enc', 1_700_000_500], ['documents/a.txt', 1_700_000_900]]) {
    await fs.utimes(at(path), seconds, seconds);
    assert.match(await ok(['encrypt']), /1 unchanged/);
    assert.deepEqual(await readBytes('encrypted/documents/a.txt.enc'), encrypted);
    assert.equal(await mtime('encrypted/documents/a.txt.enc'), await mtime('documents/a.txt'));
  }
});

test('does not replace files that it cannot decrypt', async () => {
  await write('documents/a.txt', 'text');
  await write('encrypted/documents/a.txt.enc', 'made by another program', 1_600_000_000);
  await fails(1, ['encrypt'], /not a cipher file/);
  assert.equal(await read('encrypted/documents/a.txt.enc'), 'made by another program');

  await ok(['encrypt', '--overwrite']);
  await fs.copyFile(join(shared, 'other'), at('other'));
  await fails(1, ['encrypt', '--key-file', 'other'], /different master key/);
});

test('--replace deletes originals only after checking the encrypted copy', async () => {
  await write('documents/a.txt', 'one', 1_700_000_000);
  await write('documents/b.txt', 'two', 1_700_000_000);
  await ok(['encrypt']);

  // Damage one copy, but keep its size and time so that it looks unchanged.
  const path = 'encrypted/documents/a.txt.enc';
  const bytes = await readBytes(path);
  bytes[bytes.length - 1] ^= 1;
  await write(path, bytes, 1_700_000_000);

  await fails(1, ['encrypt', '--replace'], /a\.txt.*damaged/);
  assert.deepEqual(await list('documents'), ['a.txt']);
  await ok(['encrypt', '--replace', '--overwrite']);
  assert.deepEqual(await list('documents'), []);
  await ok(['decrypt']);
  assert.equal((await read('documents/a.txt')) + (await read('documents/b.txt')), 'onetwo');
});

test('leaves out excluded, linked and protected files', async () => {
  await config({ source: ['.'], exclude: ['**/node_modules/**', '*.log', 'drafts'], output: 'encrypted', keyFile: 'key' });
  await write('a.txt', 'a');
  await write('a.log', 'excluded');
  await write('sub/b.log', 'kept, because * stays within the top folder');
  await write('sub/node_modules/x/y.js', 'excluded');
  await write('drafts/c.txt', 'excluded');
  await write('key.recovery', 'protected');
  await fs.symlink('a.txt', at('link'));
  for (let i = 0; i < 2; i++) assert.match(await ok(['encrypt']), /link \(symbolic link\)/);
  assert.deepEqual(await list('encrypted'), ['a.txt.enc', 'sub/b.log.enc'], 'not the configuration file');
  await ok(['encrypt', 'drafts', '--output', 'out']);
  assert.deepEqual(await list('out'), ['drafts/c.txt.enc'], 'a named path is not excluded');
});

test('one failure does not stop the others', async () => {
  for (const name of ['a', 'b', 'c']) await write(`documents/${name}`, name);
  await ok(['encrypt']);
  await fs.truncate(at('encrypted/documents/b.enc'), 80);
  await fails(1, ['check'], /b\.enc: .*damaged/);
  const { stdout } = await fails(1, ['decrypt', '--output', 'out'], /b\.enc/);
  assert.match(stdout, /2 decrypted, 1 failed/);
  assert.deepEqual(await list('out'), ['documents/a', 'documents/c'], 'nothing partial is left');
  await fails(1, ['encrypt', 'missing'], /missing: ENOENT/);
});

test('reports wrong usage with exit code 2', async () => {
  await write('documents/a.txt', 'a');
  await fails(2, ['nonsense'], /Unknown command/);
  await fails(2, ['encrypt', '--passphrase', 'x'], /Unknown option/);
  await fails(2, ['check', '--replace'], /Unknown option/);
  await fails(2, ['init', 'path'], /doesn't take paths/);
  await fails(2, ['encrypt', '--output', ''], /must not be empty/);
  await fails(2, ['encrypt', '..'], /outside/);
  await fails(2, ['encrypt', '--config', 'missing.json'], /Can't read/);
  await fails(2, ['encrypt'], /one line/, { input: `${PASSPHRASE}\nextra\n` });
  await config({ sources: ['typo'] });
  await fails(2, ['encrypt'], /Unknown setting "sources"/);
  await config({ source: 'documents' });
  await fails(2, ['encrypt'], /must be a list/);
  await write('cipher.config.json', '{');
  await fails(2, ['encrypt'], /not valid JSON/);
  const result = await start(['encrypt', 'documents', '--key-file', 'key', '--config', 'x.json']).done;
  assert.equal(result.code, 2);
});

test('reports key problems with exit code 3', async () => {
  await write('documents/a.txt', 'a');
  await fails(3, ['encrypt'], /secret is wrong/, { input: 'wrong\n' });
  await fails(3, ['encrypt'], /secret is wrong/, { input: ` ${PASSPHRASE}\n` });
  await fails(3, ['encrypt', '--key-file', 'missing'], /cipher init/);
  await fails(3, ['encrypt', '--key-file', 'cipher.config.json'], /not a cipher key/);
  await fails(3, ['init'], /already exists/);
  assert.equal(await exists('encrypted'), false);
});

test('changes the passphrase without touching encrypted files', async () => {
  await write('documents/a.txt', 'a');
  await ok(['encrypt']);
  await fs.rename(at('key'), at('real-key'));
  await fs.symlink('real-key', at('key'));
  await ok(['passphrase'], { input: `${PASSPHRASE}\nnew one\n` });
  assert.ok((await fs.lstat(at('key'))).isSymbolicLink(), 'a linked key file stays a link');
  assert.equal((await fs.stat(at('key'))).mode & 0o777, 0o600);
  await ok(['check'], { input: 'new one\n' });
  await fails(3, ['check'], /secret is wrong/);
});

test('recovers from a forgotten passphrase', async () => {
  const key = ['--key-file', 'keys/mine'];
  const output = await ok(['init', '--recovery', ...key]);
  const recoveryKey = output.match(/([0-9a-f]{4}-){15}[0-9a-f]{4}/)[0];
  assert.equal((await fs.stat(at('keys/mine.recovery'))).mode & 0o777, 0o600);
  await write('documents/a.txt', 'a');
  await ok(['encrypt', ...key]);

  const recover = ['passphrase', '--recovery', ...key];
  await fails(3, recover, /64 digits/, { input: 'nonsense\nnew\n' });
  await fails(3, recover, /secret is wrong/, { input: `${'0'.repeat(64)}\nnew\n` });
  await ok(recover, { input: `${recoveryKey.toUpperCase()}\nnew\n` });
  await ok(['check', ...key], { input: 'new\n' });

  await fs.rm(at('keys/mine'));
  await ok(recover, { input: `${recoveryKey}\nnewer\n` });
  await ok(['check', ...key], { input: 'newer\n' });

  await fs.copyFile(join(shared, 'other'), at('keys/mine'));
  await fails(3, recover, /doesn't belong/, { input: `${recoveryKey}\nnew\n` });
  assert.deepEqual(await readBytes('keys/mine'), await fs.readFile(join(shared, 'other')));
});

for (const signal of ['SIGKILL', 'SIGINT']) {
  test(`stopping with ${signal} at any point loses nothing`, async () => {
    const contents = (i) => Buffer.alloc(3_000_000, `file ${i} `);
    const names = Array.from({ length: 12 }, (_, i) => `f${i}`);
    let stopped = 0;
    for (let round = 0; round < 10; round++) {
      await fs.rm(at('encrypted'), { recursive: true, force: true });
      for (const [i, name] of names.entries()) await write(`documents/${name}`, contents(i));

      const { child, done } = start(['encrypt', '--replace', '--passphrase-stdin']);
      // Wait for the first finished file, then a little longer each round.
      await Promise.race([new Promise((resolve) => child.stdout.once('data', resolve)), done]);
      setTimeout(() => child.kill(signal), round * 7);
      const { code, signal: killedBy } = await done;
      if (killedBy === signal || code === 130) stopped += 1;

      const left = await list('documents');
      for (const [i, name] of names.entries()) {
        if (left.includes(name)) assert.deepEqual(await readBytes(`documents/${name}`), contents(i));
      }
      const encrypted = await list('encrypted');
      const temporary = encrypted.filter((path) => path.endsWith('.tmp'));
      if (signal === 'SIGINT') assert.deepEqual(temporary, [], 'temporary files are removed');
      await ok(['check']);
      await ok(['decrypt', '--output', 'out', '--overwrite']);
      for (const [i, name] of names.entries()) {
        if (!left.includes(name)) assert.deepEqual(await readBytes(`out/documents/${name}`), contents(i));
      }
      await fs.rm(at('out'), { recursive: true, force: true });
    }
    assert.ok(stopped >= 5, `only ${stopped} of 10 runs were stopped midway`);
  });
}

test('never shows a typed passphrase', async (t) => {
  const typed = 'first secret\\r';
  const created = await inTerminal(['init', '--key-file', 'typed'], [['type your own: ', typed], ['again: ', typed]]);
  if (!created) return t.skip('expect is not installed');
  assert.match(created.output, /Created .*typed/);
  const used = await inTerminal(['check', 'cipher.config.json', '--key-file', 'typed'], [['Passphrase: ', typed]]);
  assert.match(used.output, /not a cipher file/, 'the passphrase was accepted');
  assert.doesNotMatch(created.output + used.output, /first secret/);
});
