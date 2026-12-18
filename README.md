# cipher

`cipher` encrypts files and folders with a passphrase. Each file becomes a
`.enc` file that can be stored anywhere, such as a git repository, a backup
drive or cloud storage.

```console
$ cipher encrypt notes
Passphrase:
encrypted  notes/todo.md
encrypted  notes/work/plan.md
2 encrypted

$ cipher decrypt notes        # later, where the originals are gone
Passphrase:
decrypted  notes/todo.md.enc
decrypted  notes/work/plan.md.enc
2 decrypted
```

It is one package with two parts:

- **A command line tool** for local files and folders.
- **A core library** that encrypts streams in Node and in browsers, for
  applications that encrypt before they upload.

What it does:

- **Authenticated encryption:** AES-256-GCM in 64 KiB chunks. A changed,
  cut-off or extended file is always rejected.
- **Any file size:** files are streamed, so memory use stays flat.
- **Careful with originals:** an encrypted copy is decrypted and compared
  before it counts. Nothing is deleted unless you ask, and a partial file never
  appears under its final name.
- **No dependencies** for the command line tool: Node.js built-ins only.

> [!WARNING]
> The algorithms are public standards, but this format and its code have had
> no independent review. Keep a second backup of anything irreplaceable, made
> with an established tool such as [age](https://github.com/FiloSottile/age).
>
> If you lose the passphrase, or the key file, your files can't be recovered.
> A [recovery key](#recovery-key) protects against a forgotten passphrase.

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Configuration](#configuration)
- [Using it with git](#using-it-with-git)
- [Recovery key](#recovery-key)
- [What stays visible](#what-stays-visible)
- [Using the library](#using-the-library)
- [Development](#development)
- [License](#license)

## Install

Requires Node.js 22 or later. cipher isn't published to npm; install it from a
clone of this repository:

```sh
cd tools-cli-cipher
npm install --global .
```

Or skip the install and add an alias to your shell profile:

```sh
alias cipher=/path/to/tools-cli-cipher/src/cli/main.js
```

cipher is tested on macOS. It should work on Linux. Windows is not supported.

## Quick start

Create your key once:

```console
$ cipher init --recovery
Suggested passphrase:

  value skydiver schedule travel avenging budget

Press Enter to use it, or type your own:
```

This writes a key file to `~/.config/cipher/key`. To decrypt you need **both**
that file and the passphrase, so keep a copy of the file somewhere safe, and
the passphrase in a password manager.

Then encrypt, verify and decrypt:

```sh
cipher encrypt notes     # notes/todo.md → notes/todo.md.enc
cipher check notes       # verify every .enc file, without writing anything
cipher decrypt notes     # notes/todo.md.enc → notes/todo.md
```

Originals are kept. Running `encrypt` again only processes files that changed.

## Commands

| Command | What it does |
|---|---|
| `cipher init` | Create a master key and a key file. |
| `cipher encrypt [path...]` | Encrypt files and folders. |
| `cipher decrypt [path...]` | Decrypt files and folders. |
| `cipher check [path...]` | Verify encrypted files without writing anything. |
| `cipher passphrase` | Change the passphrase. Encrypted files don't change. |

| Option | Commands | Description |
|---|---|---|
| `--output <folder>` | `encrypt`, `decrypt` | Write here instead of next to each file. The folder structure is repeated inside it. |
| `--overwrite` | `encrypt`, `decrypt` | Replace a file that differs instead of reporting a conflict. |
| `--exclude <pattern>` | `encrypt` | Leave out matching files. Repeatable. |
| `--replace` | `encrypt` | Delete each original after its encrypted copy has been verified. |
| `--recovery` | `init`, `passphrase` | Create a recovery key, or use it to set a new passphrase. |
| `--config <file>` | all | Default: `cipher.config.json` in the current folder. |
| `--key-file <file>` | all | Default: `~/.config/cipher/key`. |
| `--passphrase-stdin` | all | Read the passphrase from standard input instead of asking. |

The passphrase can't be given as an argument, because other programs on the
computer can see arguments.

**Conflicts.** cipher doesn't replace a file when that could lose data. If an
encrypted file is newer than your original and has different contents, or a
decrypted file already exists with different contents, it reports a conflict
and leaves both alone. `--overwrite` replaces the file.

**Exit codes.** One failed file doesn't stop the others.

| Code | Meaning |
|---|---|
| 0 | Everything succeeded |
| 1 | Some files failed |
| 2 | Wrong usage or configuration |
| 3 | Wrong passphrase or recovery key, or the key file can't be used |

## Configuration

With a `cipher.config.json` in a folder, `cipher encrypt` and `cipher decrypt`
work there without arguments:

```json
{
  "keyFile": "~/.config/cipher/key",
  "source": ["documents", "photos"],
  "exclude": ["**/.DS_Store", "**/node_modules/**"],
  "output": "encrypted",
  "decryptOutput": "."
}
```

| Setting | Meaning | Default |
|---|---|---|
| `keyFile` | The key file. | `~/.config/cipher/key` |
| `source` | What `encrypt` processes when no path is given. | None |
| `exclude` | Patterns to leave out when encrypting. `*` matches within one name, `**` across folders, `?` one character. | Nothing |
| `output` | Where encrypted files go. | Next to each original |
| `decryptOutput` | Where decrypted files go. | Next to each encrypted file |

With the configuration above, `documents/a.txt` is encrypted to
`encrypted/documents/a.txt.enc`, and decrypted back to `documents/a.txt`.

Relative paths start from the configuration file's folder. Every setting is
optional, and an unknown setting is an error. The file never holds a
passphrase.

cipher never encrypts its configuration file, its key files or the output
folder. It does encrypt everything else in a source folder, including hidden
files and a `.git` folder. If a source contains a repository, exclude it with
`"**/.git/**"`, above all before using `--replace`.

## Using it with git

To keep a folder readable on your computer and encrypted in the repository:

1. Add a `cipher.config.json` like the one above, with `output` and
   `decryptOutput` set.
2. Ignore the plaintext folders, **with a slash in front**:

   ```gitignore
   /documents/
   /photos/
   ```

   Without the slash, git also ignores `encrypted/documents/`, and the
   encrypted files are never committed.
3. Run `cipher encrypt` before you commit, and commit the `encrypted` folder.
4. After `git clone` or `git pull`, run `cipher decrypt` **before you edit**.
   It lists the files that differ from yours; `cipher decrypt --overwrite`
   takes the pulled versions.

Conflicts are detected by modification time. If you edit an old plaintext file
after pulling a newer encrypted one, `cipher encrypt` replaces the newer
version. It is still in the git history.

## Recovery key

`cipher init --recovery` also shows a recovery key, once:

```
6d42-4776-fef4-9b98-ec82-a93c-71bb-0639-ff19-54c5-00d8-d05a-8f02-e9ec-073a-a0a5
```

It writes a second file, `~/.config/cipher/key.recovery`. If you forget the
passphrase, that file and the recovery key set a new one:

```sh
cipher passphrase --recovery
```

Store the recovery key separately from the passphrase. Either one, with its
file, opens everything.

## What stays visible

cipher hides file contents. It does not hide:

- file and folder names,
- file sizes and modification times,
- how many files there are.

It also can't protect against a weak passphrase, or against malware on a
computer where the files are decrypted. Deleting an original with `--replace`
doesn't erase it from the disk, backups or version history.

## Using the library

The core has no file or network access: it takes bytes and keys, and returns
bytes. It uses Web Crypto and Web Streams, so the same code runs in Node and
in browsers.

```js
import { createMasterKey, lockKey, unlockKey, encryptStream, decryptStream } from 'cipher';

// Once per user: make a master key, and store it locked with the passphrase.
const masterKey = createMasterKey();
const lockedKey = await lockKey(masterKey, { passphrase }); // 92 bytes, safe to store

// Later: unlock it, then encrypt and decrypt streams.
const key = await unlockKey(lockedKey, { passphrase });
const context = 'media/42/content'; // optional: ties the file to its place
const encrypted = file.stream().pipeThrough(encryptStream(key, { context }));
const decrypted = encrypted.pipeThrough(decryptStream(key, { context }));
```

| Function | Returns | |
|---|---|---|
| `createMasterKey()` | 32 bytes | A new random master key. |
| `createRecoveryKey()` | 32 bytes | A new random recovery key. |
| `lockKey(masterKey, secret)` | Promise of 92 bytes | The master key, encrypted with the secret. Safe to store. |
| `unlockKey(lockedKey, secret)` | Promise of 32 bytes | The master key. Rejects if the secret is wrong. |
| `encryptStream(masterKey, { context })` | `TransformStream` | Encrypts one file. |
| `decryptStream(masterKey, { context })` | `TransformStream` | Decrypts one file. |
| `deriveKey(masterKey, label)` | Promise of 32 bytes | A separate key for another purpose, so that the master key is never used directly. |
| `formatRecoveryKey(recoveryKey)` | string | The recovery key as text to show a person. |
| `parseRecoveryKey(text)` | 32 bytes | The reverse. Ignores case, spaces and hyphens. |

- **Bytes** are `Uint8Array`s.
- **`secret`** is `{ passphrase }` or `{ recoveryKey }`. A master key can be
  locked more than once, for example with each of them.
- **`context`** is optional: a string or bytes. A file encrypted with a context
  only decrypts with the same one, so a valid file swapped in from elsewhere is
  rejected.
- **Errors** are `CipherError`s with a `code`: `NOT_CIPHER`, `UNSUPPORTED`,
  `WRONG_SECRET`, `WRONG_KEY`, `CONTEXT` or `DAMAGED`.
- **Decrypted output is released chunk by chunk**, each only after it has been
  verified. Don't treat it as the complete file until the stream ends without
  an error.
- **In a browser**, install `@noble/hashes` 2.4.0 as well, which provides
  scrypt, and use a bundler that supports the `imports` field of
  `package.json`. Read the decrypted stream with a reader, not with
  `new Response(stream)`: Chromium replaces the error with a general
  `TypeError`.

## Development

```sh
npm install
npx playwright install chromium firefox webkit
npm test            # all tests
npm run coverage    # the same, and fails below 100% coverage
```

`npm run coverage` needs Node.js 22.8 or later.

The tests run the core in Node and in three browsers, run the command line
tool as a separate process, and check the format against fixed test values.
Some command line tests need `expect` and `git`.

| Path | Contents |
|---|---|
| `src/core/` | The library: the format, and scrypt for each platform. |
| `src/cli/` | The command line tool. |
| `test/` | Tests. `faults.js` causes failures such as a full disk. |

## License

[MIT](LICENSE).

The passphrase word list in `src/cli/wordlist.txt` is the
[EFF large word list](https://www.eff.org/dice) by the Electronic Frontier
Foundation, used under
[CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
