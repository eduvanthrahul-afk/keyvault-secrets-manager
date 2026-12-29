// keyvault.lock: a record of what an environment contained, kept in git, outside the server's reach.
//
// AEAD already stops the server forging, relabelling or moving a secret. What it cannot stop is REPLAY: a
// ciphertext that was once genuine stays genuine, so a stateless client can be served last month's
// password, or an environment with a secret left out. The lockfile gives the client a memory.
//
// Assumed attacker: controls the server and its database, but holds neither the environment key nor an
// access token's secret. Someone who can only edit the repository is covered too: each environment's entry
// has a MAC, so it cannot be edited without the environment key (deleting it makes checks fail).
//
//   lock key = HKDF(environment key, "lockfile")
//   keyId    = HMAC(lock key, [key-id, project, env])                       which key wrote this entry
//   digest   = HMAC(lock key, [secret, project, env, id, version, name, value])
//   mac      = HMAC(lock key, [environment, format, every field of the entry])
//
// Digests are keyed with 256 bits of entropy, so even a value like "true" cannot be guessed from the file.
// The file does show how many secrets there are, their ids and their version counters.
//
// Every environment has its own key and a token opens only one, so there is no key that could MAC the
// whole file. Instead each entry is MACed completely and the parser refuses anything outside the entries.

import { CryptoError, fromB64u, toB64u, utf8 } from './encoding';
import { deriveSubkey, equalBytes, hmacSha256 } from './primitives';
import type { EnvRef, SecretCiphertext, SecretPlaintext } from './vault';

export const LOCKFILE_NAME = 'keyvault.lock';
const FORMAT = 1;

export interface LockedSecret {
  id: string;
  version: number;
  digest: string;
}

/** A secret whose deletion was accepted. Ids are never reused, so seeing one again means a replay. */
export interface RemovedSecret {
  id: string;
  version: number;
}

export interface LockEntry extends EnvRef {
  /** Environment name when locked. Only a label for people reading the diff; never used for a decision. */
  name: string;
  keyVersion: number;
  keyId: string;
  secrets: LockedSecret[];
  removed: RemovedSecret[];
  mac: string;
}

export interface Lockfile {
  lockfileVersion: 1;
  environments: LockEntry[];
}

export interface LockableSecret extends Pick<SecretPlaintext, 'name' | 'value'> {
  id: string;
  version: number;
  /** Whether the ciphertext proves its version number, see isVersionBound(). */
  versionBound: boolean;
}

/** What the server currently serves for one environment, decrypted. */
export interface LockSubject extends EnvRef {
  name: string;
  /** Claimed by the server. Nothing binds it to the key, so it is only ever used to refuse, never to accept. */
  keyVersion: number;
  secrets: LockableSecret[];
}

export type LockProblemCode =
  | 'not-locked' // the file has no entry for this environment
  | 'tampered' // the entry was edited without the environment key
  | 'key-older' // the server is using a key from before the lock
  | 'key-rotated' // a different key with a higher version
  | 'key-mismatch' // key and claimed version do not fit together
  | 'missing'
  | 'rollback'
  | 'modified' // same version, other content
  | 'unproven-version' // the version number is not authenticated
  | 'reappeared' // deleted earlier, now served again
  | 'duplicate';

export interface LockProblem {
  code: LockProblemCode;
  message: string;
  id?: string;
  secret?: string;
}

export interface LockChange {
  kind: 'newer' | 'added';
  id: string;
  secret: string;
  version: number;
  lockedVersion?: number;
}

export interface LockReport {
  /** Any entry here means the data must not be used. */
  problems: LockProblem[];
  /** Allowed by default and reported; refused in frozen mode. */
  changes: LockChange[];
}

/** kv1 ciphertexts do not carry their version, so the server can put any version number on them. */
export function isVersionBound(c: Pick<SecretCiphertext, 'nameCiphertext'>): boolean {
  return c.nameCiphertext.startsWith('kv2.');
}

/** A MAC-only subkey. It cannot decrypt anything, so it may outlive the environment key in memory. */
export const deriveLockKey = (envKey: Uint8Array): Uint8Array => deriveSubkey(envKey, 'lockfile');

// A JSON array of strings and numbers is an unambiguous encoding: no two field lists give the same bytes.
const tag = (lockKey: Uint8Array, ...fields: unknown[]): string => toB64u(hmacSha256(lockKey, utf8(JSON.stringify(fields))));

function sameTag(a: string, b: string): boolean {
  return equalBytes(fromB64u(a), fromB64u(b));
}

const keyIdOf = (lockKey: Uint8Array, ref: EnvRef) => tag(lockKey, 'key-id', ref.projectId, ref.environmentId);

export function secretDigest(lockKey: Uint8Array, ref: EnvRef, s: Pick<LockableSecret, 'id' | 'version' | 'name' | 'value'>): string {
  if (!isVersion(s.version)) throw new CryptoError('Invalid version number');
  return tag(lockKey, 'secret', ref.projectId, ref.environmentId, s.id, s.version, s.name, s.value);
}

function macOf(lockKey: Uint8Array, e: Omit<LockEntry, 'mac'>): string {
  return tag(lockKey, 'environment', FORMAT, e.projectId, e.environmentId, e.name, e.keyVersion, e.keyId,
    [...e.secrets].sort(byId).map((s) => [s.id, s.version, s.digest]), [...e.removed].sort(byId).map((s) => [s.id, s.version]));
}

// Plain code unit order: localeCompare would make the file depend on the machine's locale.
const byId = (a: { id: string }, b: { id: string }) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

/** Records the current state. The caller must have dealt with the problems from checkLock() against `previous`. */
export function createLockEntry(lockKey: Uint8Array, now: LockSubject, previous?: LockEntry): LockEntry {
  const ref: EnvRef = { projectId: now.projectId, environmentId: now.environmentId };
  const present = new Set(now.secrets.map((s) => s.id));
  const removed = new Map<string, RemovedSecret>();
  for (const s of [...(previous?.removed ?? []), ...(previous?.secrets ?? [])]) {
    if (!present.has(s.id)) removed.set(s.id, { id: s.id, version: s.version });
  }
  const entry = {
    ...ref,
    name: now.name,
    keyVersion: now.keyVersion,
    keyId: keyIdOf(lockKey, ref),
    secrets: now.secrets.map((s) => ({ id: s.id, version: s.version, digest: secretDigest(lockKey, ref, s) })).sort(byId),
    removed: [...removed.values()].sort(byId),
  };
  return { ...entry, mac: macOf(lockKey, entry) };
}

export function findLockEntry(lock: Lockfile, ref: EnvRef): LockEntry | undefined {
  return lock.environments.find((e) => e.projectId === ref.projectId && e.environmentId === ref.environmentId);
}

/**
 * Compares what the server serves with the lock. What a malicious server can still do with each branch
 * that is let through:
 *  - newer: someone with the environment key wrote that version, because kv2 binds the number. The server
 *    may hold back even newer ones, so freshness is only guaranteed back to the lock. Version numbers on
 *    kv1 data are free text to the server, which is why a "newer" kv1 secret is refused.
 *  - added: also genuine, but it may be a secret that was deleted before it was ever locked. It cannot
 *    shadow a locked secret, because two secrets with one name are refused.
 *  - a secret that was never locked and is left out cannot be noticed.
 * Frozen mode closes the first two: anything but the exact locked state is refused.
 * The first lock is trust on first use.
 */
export function checkLock(lockKey: Uint8Array, entry: LockEntry | undefined, now: LockSubject): LockReport {
  const problems: LockProblem[] = [];
  const changes: LockChange[] = [];
  const problem = (code: LockProblemCode, message: string, s?: { id: string; name?: string }) =>
    problems.push({ code, message, ...(s && { id: s.id }), ...(s?.name && { secret: s.name }) });

  const names = new Set<string>();
  const current = new Map<string, LockableSecret>();
  for (const s of now.secrets) {
    if (names.has(s.name) || current.has(s.id)) problem('duplicate', `${s.name} was served twice; the real server never allows that`, s);
    names.add(s.name);
    current.set(s.id, s);
  }

  if (!entry || entry.projectId !== now.projectId || entry.environmentId !== now.environmentId) {
    problem('not-locked', `${now.name} (${now.environmentId}) has no entry in the lockfile`);
    return { problems, changes };
  }

  // A token's secret opens exactly one wrapped environment key and the server cannot make another, so the
  // key itself is trustworthy. The key VERSION is just a number the server sends.
  const ref: EnvRef = { projectId: now.projectId, environmentId: now.environmentId };
  const sameKey = sameTag(entry.keyId, keyIdOf(lockKey, ref));
  if (now.keyVersion < entry.keyVersion) {
    problem('key-older', `the server is using environment key version ${now.keyVersion}, older than the locked version ${entry.keyVersion}`);
  }
  if (sameKey) {
    if (!sameTag(entry.mac, macOf(lockKey, entry))) {
      problem('tampered', 'the lockfile entry was edited by hand or damaged: its authentication code does not match');
      return { problems, changes }; // nothing in the entry can be relied on
    }
    if (now.keyVersion > entry.keyVersion) {
      problem('key-mismatch', `the server claims key version ${now.keyVersion}, but the key is still the one locked as version ${entry.keyVersion}`);
    }
  } else if (now.keyVersion > entry.keyVersion) {
    // Digests and MAC belong to a key we do not have. Accepting would let the server bring back an old
    // token together with the data of that time. Ids and versions survive a rotation, so they are still
    // compared below, and a rotation can only be accepted when they do not go backwards.
    problem('key-rotated', `the environment key was rotated after locking (locked version ${entry.keyVersion}, now ${now.keyVersion}), so the locked contents cannot be checked`);
  } else if (now.keyVersion === entry.keyVersion) {
    problem('key-mismatch', `this token holds a different environment key than the one locked as version ${entry.keyVersion}`);
  }

  for (const locked of entry.secrets) {
    const s = current.get(locked.id);
    if (!s) {
      problem('missing', `a locked secret is missing (id ${locked.id}, version ${locked.version})`, locked);
    } else if (s.version < locked.version) {
      problem('rollback', `${s.name} is version ${s.version}, older than the locked version ${locked.version}`, s);
    } else if (!s.versionBound && (s.version !== locked.version || !sameKey)) {
      problem('unproven-version', `${s.name} claims version ${s.version}, but its old encryption format does not prove that; save it again or rotate the environment key`, s);
    } else if (s.version > locked.version) {
      changes.push({ kind: 'newer', id: s.id, secret: s.name, version: s.version, lockedVersion: locked.version });
    } else if (sameKey && !sameTag(locked.digest, secretDigest(lockKey, ref, s))) {
      // Possible with a key holder's help, or by keeping both of two concurrent writes of one version.
      problem('modified', `${s.name} is still version ${s.version}, but its contents differ from the lock`, s);
    }
  }
  const lockedIds = new Set(entry.secrets.map((s) => s.id));
  const removedIds = new Set(entry.removed.map((s) => s.id));
  for (const s of now.secrets) {
    if (removedIds.has(s.id)) problem('reappeared', `${s.name} was deleted earlier and is being served again`, s);
    else if (!lockedIds.has(s.id)) changes.push({ kind: 'added', id: s.id, secret: s.name, version: s.version });
  }
  return { problems, changes };
}

/** What `kv lock` must be told explicitly before it replaces an entry that has problems. */
export type LockConsent = 'none' | 'removed' | 'rotation' | 'force';

const CONSENT: Partial<Record<LockProblemCode, LockConsent>> = {
  'not-locked': 'none', // the first lock
  missing: 'removed', // a deletion, or a server hiding a secret
  'key-rotated': 'rotation', // a rotation, or an old token brought back with a made-up key version
};

export const consentFor = (p: LockProblem): LockConsent => CONSENT[p.code] ?? 'force';

// ------------------------------------------------------------- file format

export function withLockEntry(lock: Lockfile | undefined, entry: LockEntry): Lockfile {
  const others = (lock?.environments ?? []).filter((e) => e.environmentId !== entry.environmentId);
  return { lockfileVersion: FORMAT, environments: [...others, entry] };
}

/** Stable order and one line per secret, so a git diff shows exactly which secrets moved. */
export function serializeLockfile(lock: Lockfile): string {
  const list = (key: string, rows: string[], end: string) =>
    rows.length ? `      "${key}": [\n${rows.map((r) => `        ${r}`).join(',\n')}\n      ]${end}` : `      "${key}": []${end}`;
  const envs = [...lock.environments]
    .sort((a, b) => byId({ id: a.projectId + a.environmentId }, { id: b.projectId + b.environmentId }))
    .map((e) => [
      '    {',
      `      "projectId": ${JSON.stringify(e.projectId)},`,
      `      "environmentId": ${JSON.stringify(e.environmentId)},`,
      `      "name": ${JSON.stringify(e.name)},`,
      `      "keyVersion": ${e.keyVersion},`,
      `      "keyId": ${JSON.stringify(e.keyId)},`,
      list('secrets', [...e.secrets].sort(byId).map((s) => `{ "id": "${s.id}", "version": ${s.version}, "digest": "${s.digest}" }`), ','),
      list('removed', [...e.removed].sort(byId).map((s) => `{ "id": "${s.id}", "version": ${s.version} }`), ','),
      `      "mac": ${JSON.stringify(e.mac)}`,
      '    }',
    ].join('\n'));
  return `{\n  "lockfileVersion": ${FORMAT},\n  "environments": [${envs.length ? `\n${envs.join(',\n')}\n  ` : ''}]\n}\n`;
}

const isVersion = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1;
const isUuid = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v);
const isTag = (v: unknown): v is string => typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v);

/** Strict: unknown fields are refused, because no MAC would cover them. */
export function parseLockfile(text: string): Lockfile {
  const bad = (why: string): never => {
    throw new CryptoError(`Invalid lockfile: ${why}`);
  };
  if (/^(<{7}|>{7}) /m.test(text)) bad('it has unresolved merge conflicts. Take either side, then run kv lock again');
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch {
    bad('not valid JSON');
  }
  const fields = (v: unknown, where: string, ...keys: string[]): Record<string, unknown> => {
    if (typeof v !== 'object' || v === null || Array.isArray(v)) return bad(`${where} is not an object`);
    const extra = Object.keys(v).find((k) => !keys.includes(k));
    if (extra !== undefined) bad(`${where} has an unknown field ${JSON.stringify(extra)}`);
    const absent = keys.find((k) => !Object.hasOwn(v, k));
    if (absent) bad(`${where} has no "${absent}"`);
    return v as Record<string, unknown>;
  };
  const rows = (v: unknown, where: string, ...keys: string[]): Record<string, unknown>[] => {
    if (!Array.isArray(v)) return bad(`${where} is not a list`);
    return v.map((x) => {
      const r = fields(x, where, ...keys);
      if ('id' in r && !isUuid(r.id)) bad(`${where} has a malformed id`);
      if ('version' in r && !isVersion(r.version)) bad(`${where} has a malformed version`);
      if ('digest' in r && !isTag(r.digest)) bad(`${where} has a malformed digest`);
      return r;
    });
  };

  if (typeof root === 'object' && root !== null && 'lockfileVersion' in root && root.lockfileVersion !== FORMAT) {
    bad(`format ${JSON.stringify(root.lockfileVersion)} is not supported by this version of kv`);
  }
  const doc = fields(root, 'the file', 'lockfileVersion', 'environments');
  const seen = new Set<string>();
  const environments = rows(doc.environments, 'environments', 'projectId', 'environmentId', 'name', 'keyVersion', 'keyId', 'secrets', 'removed', 'mac').map((e) => {
    if (!isUuid(e.projectId) || !isUuid(e.environmentId)) return bad('an environment has a malformed id');
    if (typeof e.name !== 'string' || !isVersion(e.keyVersion) || !isTag(e.keyId) || !isTag(e.mac)) return bad(`environment ${e.environmentId} is malformed`);
    // First match wins when looking an entry up, so a second one could hide a problem from a reviewer.
    if (seen.has(e.environmentId)) bad(`environment ${e.environmentId} appears twice`);
    seen.add(e.environmentId);
    const secrets = rows(e.secrets, 'secrets', 'id', 'version', 'digest') as unknown as LockedSecret[];
    const removed = rows(e.removed, 'removed', 'id', 'version') as unknown as RemovedSecret[];
    const ids = [...secrets, ...removed].map((s) => s.id);
    if (new Set(ids).size !== ids.length) bad(`environment ${e.environmentId} lists a secret twice`);
    return { projectId: e.projectId, environmentId: e.environmentId, name: e.name, keyVersion: e.keyVersion, keyId: e.keyId, secrets, removed, mac: e.mac };
  });
  return { lockfileVersion: FORMAT, environments };
}
