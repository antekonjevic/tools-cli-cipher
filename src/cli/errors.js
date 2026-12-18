/** Wrong usage or configuration: exit code 2. */
export class UsageError extends Error {}

/** A wrong secret, or a key file that can't be used: exit code 3. */
export class KeyError extends Error {}

/** A file that was left alone because replacing it could lose data. */
export class ConflictError extends Error {}
