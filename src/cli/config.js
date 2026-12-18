// Combines the configuration file with the command line.

import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { UsageError } from './errors.js';

const DEFAULT_CONFIG = 'cipher.config.json';
const DEFAULT_KEY_FILE = '~/.config/cipher/key';

const isText = (/** @type {unknown} */ value) => typeof value === 'string' && value !== '';
const isTextList = (/** @type {unknown} */ value) => Array.isArray(value) && value.every(isText);

/** @type {Record<string, [(value: unknown) => boolean, string]>} */
const SETTINGS = {
  keyFile: [isText, 'a path'],
  source: [isTextList, 'a list of paths'],
  exclude: [isTextList, 'a list of patterns'],
  output: [isText, 'a path'],
  decryptOutput: [isText, 'a path'],
};

/**
 * @typedef {object} Config
 * @property {string} base The folder that mirrored paths and patterns start from
 * @property {string} [file] The configuration file, if one was found
 * @property {string} keyFile
 * @property {string[]} source
 * @property {string[]} exclude
 * @property {string} [output]
 * @property {string} [decryptOutput]
 */

/**
 * @param {string} folder
 * @param {string} path
 */
function resolveFrom(folder, path) {
  const expanded = path === '~' || path.startsWith('~/') ? join(homedir(), path.slice(1)) : path;
  return resolve(folder, expanded);
}

/**
 * Whether `path` is `folder` itself or inside it.
 * @param {string} folder
 * @param {string} path
 */
export function contains(folder, path) {
  const rest = relative(folder, path);
  return rest !== '..' && !rest.startsWith(`..${sep}`) && !isAbsolute(rest);
}

/**
 * @param {string | undefined} option The value of --config
 * @returns {Promise<Config>}
 */
export async function loadConfig(option) {
  const path = resolve(option ?? DEFAULT_CONFIG);
  const base = dirname(path);
  let text;
  try {
    text = await readFile(path, 'utf8');
  } catch (error) {
    if (option === undefined && /** @type {any} */ (error).code === 'ENOENT') {
      return { base, keyFile: resolveFrom(base, DEFAULT_KEY_FILE), source: [], exclude: [] };
    }
    throw new UsageError(`Can't read ${path}: ${/** @type {Error} */ (error).message}`);
  }

  let values;
  try {
    values = JSON.parse(text);
  } catch (error) {
    throw new UsageError(`${path} is not valid JSON: ${/** @type {Error} */ (error).message}`);
  }
  if (typeof values !== 'object' || values === null || Array.isArray(values)) {
    throw new UsageError(`${path} must contain a JSON object`);
  }
  for (const [name, value] of Object.entries(values)) {
    if (!Object.hasOwn(SETTINGS, name)) throw new UsageError(`Unknown setting "${name}" in ${path}`);
    const [isValid, expected] = SETTINGS[name];
    if (!isValid(value)) throw new UsageError(`"${name}" in ${path} must be ${expected}`);
  }

  const optional = (/** @type {string | undefined} */ value) =>
    value === undefined ? undefined : resolveFrom(base, value);
  return {
    base,
    file: path,
    keyFile: resolveFrom(base, values.keyFile ?? DEFAULT_KEY_FILE),
    source: (values.source ?? []).map((/** @type {string} */ item) => resolveFrom(base, item)),
    exclude: values.exclude ?? [],
    output: optional(values.output),
    decryptOutput: optional(values.decryptOutput),
  };
}

/**
 * `**` matches across folders, `*` within one name and `?` one character.
 * @param {string} pattern
 */
function toRegExp(pattern) {
  const parts = pattern.normalize('NFC').replace(/^\.\//, '').replace(/\/$/, '').match(/\*\*\/|\*\*|\*|\?|[^*?]+/g) ?? [];
  const source = parts.map((part) => {
    if (part === '**/') return '(?:.*/)?';
    if (part === '**') return '.*';
    if (part === '*') return '[^/]*';
    if (part === '?') return '[^/]';
    return part.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&');
  });
  return new RegExp(`^${source.join('')}$`, 'su');
}

/**
 * @param {string} base
 * @param {string[]} patterns
 * @returns {(path: string, isFolder: boolean) => boolean}
 */
export function createExclude(base, patterns) {
  const expressions = patterns.map(toRegExp);
  return (path, isFolder) => {
    const name = relative(base, path).split(sep).join('/').normalize('NFC');
    // "folder/**" should skip the folder itself, not only each thing inside it.
    return expressions.some((e) => e.test(name) || (isFolder && e.test(`${name}/`)));
  };
}
