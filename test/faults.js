// Loaded into the CLI process with --import, to cause failures that are hard to cause for real.
// CIPHER_FAULT is JSON with one or more of the settings below. Paths are matched by their ending.

import crypto from 'node:crypto';
import { appendFileSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import fs from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';

const fault = JSON.parse(process.env.CIPHER_FAULT);
const { open, rename } = fs;

/** Changes a file in a way that only one of size, time, identity or existence shows. */
const change = {
  size(path) {
    const { atime, mtime } = statSync(path);
    appendFileSync(path, 'more');
    utimesSync(path, atime, mtime);
  },
  time: (path) => utimesSync(path, 1, 1),
  identity(path) {
    const { atime, mtime } = statSync(path);
    writeFileSync(`${path}.new`, readFileSync(path));
    utimesSync(`${path}.new`, atime, mtime);
    renameSync(`${path}.new`, path);
  },
  existence: (path) => rmSync(path),
};

let opened = 0;

fs.open = async (path, flags, mode) => {
  // The disk is full after `writes` successful writes to the file.
  if (fault.diskFull && path.endsWith(fault.diskFull.path) && flags === 'wx') {
    const file = await open(path, flags, mode);
    const { writeFile } = file;
    let left = fault.diskFull.writes;
    file.writeFile = async (data) => {
      if (left-- === 0) throw Object.assign(new Error('ENOSPC: no space left on device, write'), { code: 'ENOSPC' });
      return writeFile.call(file, data);
    };
    return file;
  }
  // The temporary file reads back as a valid encrypted file with other contents.
  if (fault.badCopy && path.endsWith('.tmp') && flags !== 'wx') return open(fault.badCopy, flags);
  // The second time the original is opened is to encrypt it. It changes right after that.
  if (fault.changeWhileReading && path.endsWith(fault.changeWhileReading.path) && ++opened === 2) {
    const file = await open(path, flags, mode);
    change[fault.changeWhileReading.what](path);
    return file;
  }
  // Another program creates the destination while the file is being decrypted.
  if (fault.createWhileReading && path.endsWith('.enc')) writeFileSync(fault.createWhileReading, 'from elsewhere');
  return open(path, flags, mode);
};

fs.rename = async (from, to) => {
  if (fault.rename) throw new Error('EIO: i/o error, rename');
  await rename(from, to);
  // The original is edited after its copy was verified, just before it would be deleted.
  if (fault.changeAfterRename) appendFileSync(fault.changeAfterRename, 'late edit');
};

if (fault.scrypt) {
  crypto.scrypt = (...args) => args.at(-1)(new Error('scrypt ran out of memory'));
}

syncBuiltinESMExports();
