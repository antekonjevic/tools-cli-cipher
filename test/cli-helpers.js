import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, beforeEach } from 'node:test';
import { fileURLToPath } from 'node:url';

export const CLI = fileURLToPath(new URL('../src/cli/main.js', import.meta.url));
const FAULTS = new URL('./faults.js', import.meta.url).href;
export const PASSPHRASE = 'correct horse č';

/** A folder that holds one key pair, because creating keys is slow. */
export let shared;
/** A new folder for each test, with a copy of the key and a configuration file. */
export let folder;

/**
 * Runs the CLI. `fault` breaks something inside the process, see faults.js.
 */
export function start(args, { input = `${PASSPHRASE}\n`, cwd = folder, fault } = {}) {
  const command = fault ? ['--import', FAULTS, CLI, ...args] : [CLI, ...args];
  const env = { ...process.env, HOME: folder ?? cwd, CIPHER_FAULT: JSON.stringify(fault ?? {}) };
  const child = spawn(process.execPath, command, { cwd, env });
  child.stdin.on('error', () => {}); // the command can exit before it reads
  child.stdin.end(input);
  const result = { stdout: '', stderr: '' };
  child.stdout.on('data', (data) => (result.stdout += data));
  child.stderr.on('data', (data) => (result.stderr += data));
  const done = new Promise((resolve) => {
    child.on('close', (code, signal) => resolve({ ...result, code, signal }));
  });
  return { child, done };
}

/** Runs the CLI in a real terminal with expect(1). Undefined if expect is not installed. */
export async function inTerminal(args, conversation) {
  const steps = conversation.map(([prompt, answer]) => `expect "${prompt}"\nsend "${answer}"`).join('\n');
  const script = `set timeout 20\nspawn ${process.execPath} ${CLI} ${args.join(' ')}\n${steps}\nexpect eof\nexit [lindex [wait] 3]`;
  const child = spawn('expect', ['-c', script], { cwd: folder, env: { ...process.env, HOME: folder } });
  let output = '';
  child.stdout.on('data', (data) => (output += data));
  return new Promise((resolve) => {
    child.on('error', () => resolve(undefined));
    child.on('close', (code) => resolve({ code, output }));
  });
}

export const cipher = (args, options) => start([...args, '--passphrase-stdin'], options).done;

export async function ok(args, options) {
  const result = await cipher(args, options);
  assert.equal(result.code, 0, `cipher ${args.join(' ')}\n${result.stdout}${result.stderr}`);
  return result.stdout;
}

export async function fails(code, args, pattern, options) {
  const result = await cipher(args, options);
  assert.equal(result.code, code, `cipher ${args.join(' ')}\n${result.stdout}${result.stderr}`);
  assert.match(result.stderr, pattern);
  return result;
}

export const at = (path) => join(folder, path);
export const read = (path) => fs.readFile(at(path), 'utf8');
export const readBytes = (path) => fs.readFile(at(path));
export const exists = (path) => fs.lstat(at(path)).then(() => true, () => false);
export const mtime = async (path) => Math.round((await fs.stat(at(path))).mtimeMs / 1000);

export async function write(path, contents, seconds) {
  await fs.mkdir(dirname(at(path)), { recursive: true });
  await fs.writeFile(at(path), contents);
  if (seconds) await fs.utimes(at(path), seconds, seconds);
}

export const config = (values) => write('cipher.config.json', JSON.stringify({ keyFile: 'key', ...values }));

export async function list(path = '.') {
  const entries = await fs.readdir(at(path), { recursive: true, withFileTypes: true });
  return entries
    .filter((e) => !e.isDirectory())
    .map((e) => join(e.parentPath, e.name).slice(at(path).length + 1))
    .sort();
}

before(async () => {
  shared = await fs.realpath(await fs.mkdtemp(join(tmpdir(), 'cipher-test-')));
  for (const name of ['key', 'other']) await ok(['init', '--key-file', name], { cwd: shared });
});

after(() => fs.rm(shared, { recursive: true, force: true }));

beforeEach(async () => {
  folder = await fs.mkdtemp(join(shared, 'run-'));
  await fs.copyFile(join(shared, 'key'), at('key'));
  await config({ source: ['documents'], output: 'encrypted', decryptOutput: '.' });
});
