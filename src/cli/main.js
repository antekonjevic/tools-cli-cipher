#!/usr/bin/env node
// The command line.

import { readFileSync } from 'node:fs';
import { stat } from 'node:fs/promises';
import { constants } from 'node:os';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { contains, createExclude, loadConfig } from './config.js';
import { KeyError, UsageError } from './errors.js';
import { EXTENSION, checkFile, decryptFile, encryptFile, findFiles, identify, removeTemporaries } from './files.js';
import { changePassphrase, createKeys, openMasterKey, recoveryFile } from './keys.js';

const HELP = `Usage: cipher <command> [options]

Commands
  init                 Create a master key and a key file
  encrypt [path...]    Encrypt files and folders
  decrypt [path...]    Decrypt files and folders
  check [path...]      Verify encrypted files without writing anything
  passphrase           Change the passphrase

Options for encrypt and decrypt
  --output <folder>    Write here. Default: next to each file
  --overwrite          Replace files that differ instead of reporting a conflict

Options for encrypt
  --exclude <pattern>  Leave out matching files. Can be repeated
  --replace            Delete each original after its encrypted copy is verified

Options for init and passphrase
  --recovery           init: also create a recovery key
                       passphrase: use the recovery key to set a new passphrase

Options for all commands
  --config <file>      Default: cipher.config.json in the current folder
  --key-file <file>    Default: ~/.config/cipher/key
  --passphrase-stdin   Read the passphrase from standard input
  --help, --version
`;

/** @type {Record<string, import('node:util').ParseArgsConfig['options']>} */
const COMMANDS = {
  init: { recovery: { type: 'boolean' } },
  encrypt: {
    output: { type: 'string' },
    exclude: { type: 'string', multiple: true },
    overwrite: { type: 'boolean' },
    replace: { type: 'boolean' },
  },
  decrypt: { output: { type: 'string' }, overwrite: { type: 'boolean' } },
  check: {},
  passphrase: { recovery: { type: 'boolean' } },
};

/** @type {import('node:util').ParseArgsConfig['options']} */
const COMMON = {
  config: { type: 'string' },
  'key-file': { type: 'string' },
  'passphrase-stdin': { type: 'boolean' },
  help: { type: 'boolean' },
};

/** @typedef {import('./config.js').Config} Config */
/** @typedef {import('./files.js').Found & { target: string }} Item */

/** @param {string[]} args */
async function main(args) {
  const [command, ...rest] = args;
  if (command === undefined || command === '--help' || command === 'help') {
    process.stdout.write(HELP);
    return command === undefined ? 2 : 0;
  }
  if (command === '--version') {
    const { version } = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
    console.log(version);
    return 0;
  }
  if (!Object.hasOwn(COMMANDS, command)) throw new UsageError(`Unknown command "${command}"`);

  const { values, positionals } = parse(command, rest);
  if (values.help) {
    process.stdout.write(HELP);
    return 0;
  }
  const config = await loadConfig(values.config);
  if (values['key-file'] !== undefined) config.keyFile = resolve(values['key-file']);
  const fromStdin = values['passphrase-stdin'] ?? false;

  if (command === 'init' || command === 'passphrase') {
    if (positionals.length > 0) throw new UsageError(`"cipher ${command}" doesn't take paths`);
    const action = command === 'init' ? createKeys : changePassphrase;
    await action(config.keyFile, { recovery: values.recovery ?? false, fromStdin });
    return 0;
  }

  const paths = positionals.map((path) => resolve(path));
  const output = values.output === undefined ? undefined : resolve(values.output);
  let items;
  if (command === 'encrypt') {
    if (output) config.output = output;
    if (values.exclude) config.exclude = values.exclude;
    items = await planEncrypt(config, paths);
  } else {
    if (output) config.decryptOutput = output;
    items = await planDecrypt(config, paths, command === 'decrypt');
  }

  const options = { overwrite: values.overwrite ?? false, replace: values.replace ?? false };
  return run(items, {
    openKey: () => openMasterKey(config.keyFile, fromStdin),
    process: (masterKey, job) => {
      if (command === 'encrypt') return encryptFile(masterKey, job, options);
      if (command === 'decrypt') return decryptFile(masterKey, job, options);
      return checkFile(masterKey, job);
    },
  });
}

/**
 * @param {string} command
 * @param {string[]} args
 * @returns {{ values: any, positionals: string[] }}
 */
function parse(command, args) {
  let result;
  try {
    result = parseArgs({ args, options: { ...COMMON, ...COMMANDS[command] }, allowPositionals: true });
  } catch (error) {
    throw new UsageError(/** @type {Error} */ (error).message);
  }
  const given = [...Object.values(result.values).flat(), ...result.positionals];
  if (given.includes('')) throw new UsageError('Paths and options must not be empty');
  return result;
}

/**
 * @param {Config} config
 * @param {string[]} paths
 */
async function planEncrypt({ base, file, source, output, exclude, keyFile }, paths) {
  const roots = paths.length > 0 ? paths : source;
  if (roots.length === 0) throw new UsageError('Nothing to encrypt. Name a path, or set "source" in the configuration.');

  // An output folder that holds the base folder is the same as writing next to each original.
  const separateOutput = output !== undefined && !contains(output, base) ? output : undefined;
  if (output !== undefined) {
    for (const root of roots) {
      if (!contains(base, root)) {
        throw new UsageError(`${root} is outside ${base}, so it has no place in the output folder`);
      }
      if (separateOutput && contains(separateOutput, root)) {
        throw new UsageError(`${root} is inside the output folder`);
      }
    }
  }

  const ignored = await identifyAll([keyFile, recoveryFile(keyFile)]).catch((error) => {
    throw new KeyError(`Can't read the key file: ${error.message}`);
  });
  const others = [file, separateOutput].filter((path) => path !== undefined);
  for (const identity of await identifyAll(others)) ignored.add(identity);
  return plan(roots, {
    exclude: createExclude(base, exclude),
    ignored,
    place: (path) => (output === undefined ? path : join(output, relative(base, path))) + EXTENSION,
  });
}

/**
 * @param {Config} config
 * @param {string[]} paths
 * @param {boolean} needsTarget
 */
async function planDecrypt({ base, file, source, output, decryptOutput }, paths, needsTarget) {
  const roots = paths.length > 0 ? paths : output !== undefined ? [output] : source;
  if (roots.length === 0) throw new UsageError('Nothing to read. Name a path, or set "output" in the configuration.');

  return plan(roots, {
    exclude: () => false,
    ignored: new Set(),
    include: (path, root) => path === root || path.endsWith(EXTENSION),
    place: (path, root) => {
      if (!needsTarget) return path;
      const name = basename(path);
      if (!name.endsWith(EXTENSION) || name === EXTENSION) {
        throw new Error(`The name doesn't end in ${EXTENSION}, so there is no name for the decrypted file`);
      }
      const plain = path.slice(0, -EXTENSION.length);
      if (decryptOutput === undefined) return plain;
      let start = path === root ? dirname(path) : root;
      if (file && contains(base, path)) start = base;
      if (output !== undefined && contains(output, path)) start = output;
      return join(decryptOutput, relative(start, plain));
    },
  });
}

/**
 * Lists every file with its destination, before anything is written.
 * @param {string[]} roots
 * @param {object} options
 * @param {(path: string, isFolder: boolean) => boolean} options.exclude
 * @param {Set<string>} options.ignored
 * @param {(path: string, root: string) => boolean} [options.include]
 * @param {(path: string, root: string) => string} options.place
 */
async function plan(roots, { exclude, ignored, include = () => true, place }) {
  const items = /** @type {Map<string, Item>} */ (new Map());
  const targets = /** @type {Map<string, string>} */ (new Map());
  for (const root of roots) {
    for await (const found of findFiles(root, { exclude, ignored })) {
      if (items.has(found.path)) continue;
      if (found.skipped || found.error) {
        items.set(found.path, { ...found, target: '' });
        continue;
      }
      if (!include(found.path, root)) continue;
      try {
        const target = place(found.path, root);
        const other = targets.get(target);
        if (other) throw new UsageError(`${other} and ${found.path} would both be written to ${target}`);
        targets.set(target, found.path);
        items.set(found.path, { ...found, target });
      } catch (error) {
        if (error instanceof UsageError) throw error;
        items.set(found.path, { ...found, target: '', error: /** @type {Error} */ (error) });
      }
    }
  }
  return [...items.values()];
}

/**
 * Paths that don't exist are left out.
 * @param {string[]} paths
 */
async function identifyAll(paths) {
  const identities = /** @type {Set<string>} */ (new Set());
  for (const path of paths) {
    try {
      identities.add(identify(await stat(path, { bigint: true })));
    } catch (error) {
      if (/** @type {any} */ (error).code !== 'ENOENT') throw error;
    }
  }
  return identities;
}

/**
 * @param {Item[]} items
 * @param {object} actions
 * @param {() => Promise<Uint8Array>} actions.openKey
 * @param {(masterKey: Uint8Array, job: import('./files.js').Job) => Promise<{ status: string, reason?: string }>} actions.process
 */
async function run(items, { openKey, process: processFile }) {
  const counts = /** @type {Map<string, number>} */ (new Map());
  const failures = [];
  const needsKey = items.some((item) => !item.skipped && !item.error);
  const masterKey = needsKey ? await openKey() : new Uint8Array();

  for (const { path, target, skipped, error } of items) {
    let status = 'skipped';
    let reason = skipped;
    try {
      if (error) throw error;
      if (!skipped) ({ status, reason } = await processFile(masterKey, { source: path, target }));
    } catch (failure) {
      status = 'failed';
      failures.push(`  ${show(path)}: ${show(/** @type {Error} */ (failure).message, false)}`);
    }
    counts.set(status, (counts.get(status) ?? 0) + 1);
    if (status !== 'failed' && status !== 'unchanged') {
      console.log(`${status.padEnd(9)}  ${show(path)}${reason ? ` (${reason})` : ''}`);
    }
  }

  console.log([...counts].map(([status, count]) => `${count} ${status}`).join(', ') || 'No files found');
  if (failures.length === 0) return 0;
  console.error(`\nFailed:\n${failures.join('\n')}`);
  return 1;
}

/**
 * Shortens a path for display. Control characters in a file name must not reach the terminal.
 * @param {string} text
 * @param {boolean} [isPath]
 */
function show(text, isPath = true) {
  const short = isPath && contains(process.cwd(), text) ? relative(process.cwd(), text) || '.' : text;
  return short.replace(/\p{Cc}/gu, '�');
}

for (const signal of /** @type {const} */ (['SIGINT', 'SIGTERM', 'SIGHUP'])) {
  process.on(signal, () => {
    removeTemporaries();
    process.exit(128 + constants.signals[signal]);
  });
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  const { message } = /** @type {Error} */ (error);
  console.error(`cipher: ${message}`);
  if (error instanceof UsageError) console.error('Run "cipher --help" for usage.');
  process.exitCode = error instanceof UsageError ? 2 : error instanceof KeyError ? 3 : 1;
}
