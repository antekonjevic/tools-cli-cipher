// What the CLI does when something goes wrong, and the less common inputs.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import * as fs from 'node:fs/promises';
import { test } from 'node:test';
import { promisify } from 'node:util';
import {
  PASSPHRASE, at, config, exists, fails, inTerminal, list, ok, read, readBytes, start, write,
} from './cli-helpers.js';

const asRoot = process.getuid?.() === 0 && 'permissions do not apply to root';
const noTemporaries = async (path) => {
  assert.deepEqual((await list(path)).filter((name) => name.endsWith('.tmp')), [], 'no temporary files are left');
};

test('a full disk loses nothing', async () => {
  const large = Buffer.alloc(500_000, 'x');
  await write('documents/a.bin', large);
  const fault = { diskFull: { path: '.tmp', writes: 3 } };
  await fails(1, ['encrypt', '--replace'], /a\.bin: ENOSPC/, { fault });
  assert.deepEqual(await readBytes('documents/a.bin'), large);
  assert.deepEqual(await list('encrypted'), []);

  await ok(['encrypt']);
  await fails(1, ['decrypt', '--output', 'out'], /ENOSPC/, { fault });
  assert.deepEqual(await list('out'), []);
});

test('a file that changes while it is encrypted is not deleted or given a wrong copy', async () => {
  for (const what of ['size', 'time', 'identity', 'existence']) {
    await write('documents/a.txt', 'original');
    const fault = { changeWhileReading: { path: 'documents/a.txt', what } };
    await fails(1, ['encrypt', '--replace'], /changed while it was being read/, { fault });
    assert.equal(await exists('documents/a.txt'), what !== 'existence', what);
    assert.deepEqual(await list('encrypted'), [], what);
  }
});

test('a file that is edited just before it would be deleted is kept', async () => {
  await write('documents/a.txt', 'original, ');
  const fault = { changeAfterRename: at('documents/a.txt') };
  await fails(1, ['encrypt', '--replace'], /changed while it was being read/, { fault });
  assert.equal(await read('documents/a.txt'), 'original, late edit');
});

test('an encrypted copy that does not match is discarded', async () => {
  await write('other.txt', 'something else');
  await ok(['encrypt', 'other.txt', '--output', 'o']);
  await write('documents/a.txt', 'original');
  const fault = { badCopy: at('o/other.txt.enc') };
  await fails(1, ['encrypt', '--replace'], /does not match the original/, { fault });
  assert.equal(await read('documents/a.txt'), 'original');
  assert.deepEqual(await list('encrypted'), []);
});

test('a destination that appears while decrypting is kept', async () => {
  await write('documents/a.txt', 'original');
  await ok(['encrypt', '--replace']);
  const fault = { createWhileReading: at('documents/a.txt') };
  await fails(1, ['decrypt'], /was created while decrypting/, { fault });
  assert.equal(await read('documents/a.txt'), 'from elsewhere');
  await noTemporaries('documents');
});

test('a destination that is not a regular file is kept', async () => {
  await write('documents/a.txt', 'a');
  await fs.mkdir(at('encrypted/documents/a.txt.enc'), { recursive: true });
  await fails(1, ['encrypt', '--overwrite'], /not a regular file/);
  await fs.rm(at('encrypted'), { recursive: true });
  await ok(['encrypt', '--replace']);
  await fs.symlink('/nonexistent', at('documents/a.txt'));
  await fails(1, ['decrypt', '--overwrite'], /not a regular file/);
  assert.ok((await fs.lstat(at('documents/a.txt'))).isSymbolicLink());
});

test('files and folders without permission are failures, and the rest continues', { skip: asRoot }, async () => {
  for (const name of ['a.txt', 'closed/b.txt', 'unsearchable/c.txt', 'locked.txt']) await write(`documents/${name}`, name);
  await ok(['encrypt']);
  await fs.chmod(at('documents/locked.txt'), 0);
  await fs.chmod(at('documents/closed'), 0);
  await fs.chmod(at('documents/unsearchable'), 0o400);
  const restore = () =>
    Promise.all(['closed', 'unsearchable'].map((name) => fs.chmod(at(`documents/${name}`), 0o700)));
  try {
    const { stdout, stderr } = await fails(1, ['encrypt', '--replace'], /EACCES/);
    assert.match(stdout, /1 unchanged, 3 failed/);
    for (const name of ['closed', 'unsearchable/c.txt', 'locked.txt']) assert.ok(stderr.includes(`documents/${name}: EACCES`), name);
  } finally {
    await restore();
  }
  assert.deepEqual(await list('documents'), ['closed/b.txt', 'locked.txt', 'unsearchable/c.txt']);

  // An existing copy that can't be read says nothing about its contents, so it stays.
  await write('documents/d.txt', 'd', 1_700_000_000);
  await write('encrypted/documents/d.txt.enc', 'unknown');
  await fs.chmod(at('encrypted/documents/d.txt.enc'), 0);
  await fails(1, ['encrypt', 'documents/d.txt', '--overwrite'], /EACCES/);
});

test('a folder that cannot be listed is shown as "." when it is the current one', { skip: asRoot }, async () => {
  await fs.mkdir(at('here'));
  await fs.chmod(at('here'), 0o300);
  try {
    await fails(1, ['encrypt', '.', '--key-file', at('key')], /^ {2}\.: EACCES/m, { cwd: at('here') });
  } finally {
    await fs.chmod(at('here'), 0o700);
  }
});

test('reports special files, stale temporary files and paths elsewhere', async () => {
  await promisify(execFile)('mkfifo', [at('pipe')]);
  await write('documents/.cipher-0123456789abcdef.tmp', 'stale');
  await write('documents/a.txt', 'a');
  await fs.mkdir(at('empty'));
  assert.match(await ok(['encrypt', 'pipe']), /pipe \(special file\)/);
  assert.match(await ok(['encrypt']), /left by a run that was stopped/);
  assert.equal(await ok(['encrypt', 'empty']), 'No files found\n');
  const elsewhere = await ok(['check', '../encrypted', '--key-file', '../key'], { cwd: at('empty') });
  assert.ok(elsewhere.includes(at('encrypted/documents/a.txt.enc')), 'shown as a full path');
});

test('control characters in file names do not reach the terminal', async () => {
  await write('documents/a\u001b[31m.txt', 'a');
  assert.match(await ok(['encrypt']), /documents\/a�\[31m\.txt/);
});

test('handles overlapping paths once, and files without a usable name', async () => {
  await write('documents/a.txt', 'a');
  assert.match(await ok(['encrypt', 'documents', 'documents/a.txt']), /^encrypted .*\n1 encrypted\n$/);
  await fs.copyFile(at('encrypted/documents/a.txt.enc'), at('renamed'));
  await fs.copyFile(at('encrypted/documents/a.txt.enc'), at('.enc'));
  assert.match(await ok(['check', 'renamed', '.enc']), /2 verified/);
  await fails(1, ['decrypt', 'renamed'], /doesn't end in \.enc/);
  await fails(1, ['decrypt', '.enc'], /doesn't end in \.enc/);
});

test('writes next to the originals when the output folder is the base folder', async () => {
  await config({ source: ['documents'], output: '.', decryptOutput: '.' });
  await write('documents/a.txt', 'a');
  await ok(['encrypt', '--replace']);
  assert.deepEqual(await list('documents'), ['a.txt.enc']);
  await config({ source: ['.'] });
  await ok(['encrypt', '--replace', '--exclude', 'key']);
  assert.ok(await exists('cipher.config.json'), 'the configuration file is never encrypted');
  await ok(['decrypt', 'documents']);
  assert.equal(await read('documents/a.txt'), 'a');
});

test('decrypts the sources when there is no output folder', async () => {
  await config({ source: ['documents'], decryptOutput: 'plain' });
  await write('documents/a.txt', 'a');
  await ok(['encrypt']);
  await ok(['decrypt']);
  assert.deepEqual(await list('plain'), ['documents/a.txt']);
});

test('checks the configuration, and its defaults and patterns', async () => {
  for (const text of ['null', '[]', '3']) {
    await write('cipher.config.json', text);
    await fails(2, ['encrypt'], /must contain a JSON object/);
  }
  await write('cipher.config.json', '{}');
  await fails(2, ['encrypt'], /Nothing to encrypt/);
  await fails(2, ['decrypt'], /Nothing to read/);
  await write('documents/a1.txt', 'a');
  await write('documents/a22.txt', 'a');
  await fails(3, ['encrypt', 'documents'], /\.config\/cipher\/key.*cipher init/);
  await ok(['init']);
  assert.ok(await exists('.config/cipher/key'));
  await ok(['encrypt', 'documents', '--output', 'out', '--exclude', '**/a?.txt', '--exclude', './']);
  assert.deepEqual(await list('out'), ['documents/a22.txt.enc']);
  await fails(2, ['encrypt', 'out', '--output', 'out'], /inside the output folder/);
});

test('prints help and the version', async () => {
  for (const args of [['--help'], ['help'], ['encrypt', '--help']]) {
    const { code, stdout } = await start(args).done;
    assert.equal(code, 0);
    assert.match(stdout, /^Usage: cipher/);
  }
  assert.equal((await start([]).done).code, 2);
  const { version } = JSON.parse(await fs.readFile(new URL('../package.json', import.meta.url)));
  assert.equal((await start(['--version']).done).stdout, `${version}\n`);
});

test('reads the passphrase from standard input only in the expected form', async () => {
  await write('documents/a.txt', 'a');
  await fails(2, ['encrypt'], /not valid UTF-8/, { input: Buffer.from([0xff, 0x0a]) });
  await fails(2, ['encrypt'], /one line/, { input: '' });
  await fails(2, ['passphrase'], /2 lines/);
  const result = await start(['encrypt']).done;
  assert.equal(result.code, 2);
  assert.match(result.stderr, /no terminal/);
});

test('reports key files that cannot be used', async () => {
  await write('documents/a.txt', 'a');
  await fs.mkdir(at('folder'));
  await fails(3, ['encrypt', '--key-file', 'folder'], /Can't read the key file: EISDIR/);
  await fails(3, ['encrypt', '--key-file', 'documents/a.txt/key'], /Can't read the key file: ENOTDIR/);
  await fails(1, ['init', '--key-file', 'documents/a.txt/key'], /ENOTDIR/);
  await fails(1, ['encrypt'], /scrypt ran out of memory/, { fault: { scrypt: true } });
});

test('a failure while writing keys leaves the old state', async () => {
  const recovery = ['init', '--recovery', '--key-file', 'mine'];
  await fails(1, recovery, /ENOSPC/, { fault: { diskFull: { path: 'mine', writes: 0 } } });
  assert.deepEqual([await exists('mine'), await exists('mine.recovery')], [false, false]);

  const key = await readBytes('key');
  const change = { input: `${PASSPHRASE}\nnew\n` };
  await fails(1, ['passphrase'], /EIO/, { ...change, fault: { rename: true } });
  await fails(1, ['passphrase'], /ENOSPC/, { ...change, fault: { diskFull: { path: '.tmp', writes: 0 } } });
  assert.deepEqual(await readBytes('key'), key);
  await noTemporaries('.');
});

test('asks for secrets in a terminal', async (t) => {
  const type = (text) => `${text}\\r`;
  const created = await inTerminal(['init', '--recovery', '--key-file', 'mine'], [['type your own: ', '\\r']]);
  if (!created) return t.skip('expect is not installed');
  assert.equal(created.code, 0, created.output);
  const suggested = created.output.match(/\n {2}([a-z-]+(?: [a-z-]+){5})\r/)[1];
  const recoveryKey = created.output.match(/([0-9a-f]{4}-){15}[0-9a-f]{4}/)[0];
  const key = ['--key-file', 'mine'];

  await write('documents/a.txt', 'a');
  await ok(['encrypt', ...key], { input: `${suggested}\n` });

  const mismatch = await inTerminal(['passphrase', ...key], [
    ['Current passphrase: ', type(suggested)], ['own: ', type('one')], ['again: ', type('two')],
  ]);
  assert.equal(mismatch.code, 2);
  assert.match(mismatch.output, /don't match/);
  await ok(['check', ...key], { input: `${suggested}\n` });

  const recovered = await inTerminal(['passphrase', '--recovery', ...key], [
    ['Recovery key: ', type(recoveryKey)], ['own: ', type('one')], ['again: ', type('one')],
  ]);
  assert.equal(recovered.code, 0, recovered.output);
  assert.ok(!recovered.output.includes(recoveryKey));
  await ok(['check', ...key], { input: 'one\n' });

  for (const [args, prompt, answer, code] of [
    [['check'], 'Passphrase: ', '\\r', 3],
    [['passphrase'], 'Current passphrase: ', '\\r', 3],
    [['check'], 'Passphrase: ', '\\004', 2], // Ctrl-D
    [['check'], 'Passphrase: ', '\\003', 130], // Ctrl-C
  ]) {
    const result = await inTerminal([...args, ...key], [[prompt, answer]]);
    assert.equal(result.code, code, result.output);
  }
});

test('two clones of a git repository', async () => {
  const git = (cwd, ...args) =>
    promisify(execFile)('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd: at(cwd) });
  const settings = JSON.stringify({ keyFile: '../key', source: ['secrets'], output: 'encrypted', decryptOutput: '.' });
  await write('one/cipher.config.json', settings);
  // Without the first slash, git would also ignore encrypted/secrets.
  await write('one/.gitignore', '/secrets/\n');
  await write('one/secrets/a.txt', 'version 1');
  await write('one/secrets/b.txt', 'b');
  const one = { cwd: at('one') };
  const two = { cwd: at('two') };
  const commit = async (folder) => {
    await git(folder, 'add', '.');
    await git(folder, 'commit', '-qm', 'change');
  };
  await git('one', 'init', '-q', '-b', 'main');
  await ok(['encrypt'], one);
  await commit('one');
  await git('.', 'clone', '-q', 'one', 'two');
  assert.equal(await exists('two/secrets'), false, 'plaintext is not in git');

  await ok(['decrypt'], two);
  assert.equal(await read('two/secrets/a.txt'), 'version 1');
  await ok(['encrypt'], two);
  assert.equal((await git('two', 'status', '--porcelain')).stdout, '', 'nothing to commit after a round trip');

  await write('one/secrets/a.txt', 'version 2');
  await ok(['encrypt'], one);
  assert.equal((await git('one', 'status', '--porcelain')).stdout, ' M encrypted/secrets/a.txt.enc\n');
  await commit('one');
  await git('two', 'pull', '-q');
  await fails(1, ['encrypt'], /a\.txt.*newer/, two);
  assert.equal((await git('two', 'status', '--porcelain')).stdout, '', 'the pulled version is kept');
  await fails(1, ['decrypt'], /a\.txt.*different contents/, two);
  await ok(['decrypt', '--overwrite'], two);
  assert.equal(await read('two/secrets/a.txt'), 'version 2');
});
