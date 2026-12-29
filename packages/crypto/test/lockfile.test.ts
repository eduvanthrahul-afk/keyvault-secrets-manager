import { describe, expect, it } from 'vitest';
import {
  checkLock, consentFor, createLockEntry, decryptSecret, deriveLockKey, encryptSecret, findLockEntry, generateEnvironmentKey,
  isVersionBound, newId, parseLockfile, secretDigest, serializeLockfile, toB64u, withLockEntry,
  type LockableSecret, type LockSubject,
} from '../src';

const key = deriveLockKey(generateEnvironmentKey());
const [A, B, C] = [newId(), newId(), newId()].sort() as [string, string, string];
const secret = (id: string, name: string, value: string, version = 1, versionBound = true): LockableSecret => ({ id, name, value, version, versionBound });
const base: LockSubject = {
  projectId: newId(), environmentId: newId(), name: 'Production', keyVersion: 2,
  secrets: [secret(B, 'API_KEY', 'k-1', 3), secret(A, 'DATABASE_URL', 'postgres://x', 5)],
};
const entry = createLockEntry(key, base);
const serve = (secrets: LockableSecret[], over: Partial<LockSubject> = {}): LockSubject => ({ ...base, ...over, secrets });
const [api, db] = base.secrets as [LockableSecret, LockableSecret];
const codes = (now: LockSubject, k = key, e = entry) => checkLock(k, e, now).problems.map((p) => p.code);

describe('lockfile check', () => {
  it('accepts the locked state in any order', () => {
    expect(checkLock(key, entry, base)).toEqual({ problems: [], changes: [] });
    expect(checkLock(key, entry, serve([db, api]))).toEqual({ problems: [], changes: [] });
  });

  it('reports newer versions and additions as changes, not problems', () => {
    const r = checkLock(key, entry, serve([{ ...api, version: 4, value: 'k-2' }, db, secret(C, 'NEW', 'x')]));
    expect(r.problems).toEqual([]);
    expect(r.changes).toEqual([
      { kind: 'newer', id: B, secret: 'API_KEY', version: 4, lockedVersion: 3 },
      { kind: 'added', id: C, secret: 'NEW', version: 1 },
    ]);
  });

  it('catches an omitted secret, also when everything is gone', () => {
    const r = checkLock(key, entry, serve([api]));
    expect(r.problems).toMatchObject([{ code: 'missing', id: A }]);
    expect(r.problems[0]!.message).toContain(A);
    expect(codes(serve([]))).toEqual(['missing', 'missing']);
  });

  it('catches a replayed old version', () => {
    expect(checkLock(key, entry, serve([{ ...api, version: 2, value: 'old' }, db])).problems)
      .toMatchObject([{ code: 'rollback', secret: 'API_KEY', message: 'API_KEY is version 2, older than the locked version 3' }]);
  });

  it('catches other contents or another name under the same version', () => {
    expect(codes(serve([{ ...api, value: 'k-other' }, db]))).toEqual(['modified']);
    expect(codes(serve([{ ...api, name: 'API_KEY2' }, db]))).toEqual(['modified']);
  });

  it('refuses a "newer" kv1 secret, whose version number is only a claim of the server', () => {
    expect(codes(serve([{ ...api, version: 9, value: 'ancient', versionBound: false }, db]))).toEqual(['unproven-version']);
    // At the locked version the digest settles it.
    const old = serve([{ ...api, versionBound: false }, db]);
    expect(codes(old, key, createLockEntry(key, old))).toEqual([]);
    expect(codes(serve([{ ...api, value: 'older', versionBound: false }, db]))).toEqual(['modified']);
  });

  it('catches a deleted secret that comes back, at any version', () => {
    const relocked = createLockEntry(key, serve([db]), entry);
    expect(relocked.removed).toEqual([{ id: B, version: 3 }]);
    expect(codes(serve([db]), key, relocked)).toEqual([]);
    expect(codes(serve([db, api]), key, relocked)).toEqual(['reappeared']);
    expect(codes(serve([db, { ...api, version: 8 }]), key, relocked)).toEqual(['reappeared']);
    expect(createLockEntry(key, serve([db]), relocked).removed).toEqual([{ id: B, version: 3 }]); // remembered
  });

  it('catches one name served twice, which would let a deleted secret shadow the current one', () => {
    expect(codes(serve([api, db, secret(C, 'API_KEY', 'old')]))).toEqual(['duplicate']);
  });

  it('detects edits of the entry without the environment key', () => {
    const edits = [
      { secrets: entry.secrets.slice(1) },
      { secrets: entry.secrets.map((s) => ({ ...s, version: 1 })) },
      { keyVersion: 1 },
      { name: 'Staging' },
      { removed: [{ id: C, version: 1 }] },
    ];
    for (const e of edits) expect(codes(base, key, { ...entry, ...e })).toEqual(['tampered']);
    // An entry moved to another environment does not apply there.
    const other = serve(base.secrets, { environmentId: newId() });
    expect(codes(other)).toEqual(['not-locked']);
    expect(codes(other, key, { ...entry, environmentId: other.environmentId })).not.toEqual([]);
  });

  it('fails when the environment has no entry', () => {
    expect(checkLock(key, undefined, base).problems.map((p) => p.code)).toEqual(['not-locked']);
  });
});

describe('lockfile and environment keys', () => {
  const rotatedKey = deriveLockKey(generateEnvironmentKey());

  it('fails closed after a rotation and lets it be accepted only as a rotation', () => {
    const { problems } = checkLock(rotatedKey, entry, serve(base.secrets, { keyVersion: 3 }));
    expect(problems.map((p) => p.code)).toEqual(['key-rotated']);
    expect(consentFor(problems[0]!)).toBe('rotation');
  });

  it('still catches old and missing secrets across a rotation, since versions survive it', () => {
    const { problems } = checkLock(rotatedKey, entry, serve([{ ...api, version: 2 }], { keyVersion: 3 }));
    expect(problems.map((p) => p.code)).toEqual(['key-rotated', 'missing', 'rollback']);
    expect(problems.map(consentFor)).toEqual(['rotation', 'removed', 'force']);
    // Rotation rewrites everything as kv2, so unproven versions have no excuse here.
    expect(codes(serve([api, { ...db, versionBound: false }], { keyVersion: 3 }), rotatedKey)).toEqual(['key-rotated', 'unproven-version']);
  });

  it('does not treat an older or equal key version as a rotation', () => {
    expect(codes(serve(base.secrets, { keyVersion: 1 }), rotatedKey)).toEqual(['key-older']);
    expect(codes(serve(base.secrets, { keyVersion: 2 }), rotatedKey)).toEqual(['key-mismatch']);
    for (const v of [1, 2]) expect(consentFor(checkLock(rotatedKey, entry, serve(base.secrets, { keyVersion: v })).problems[0]!)).toBe('force');
  });

  it('notices a server that lies about the version of an unchanged key', () => {
    expect(codes(serve(base.secrets, { keyVersion: 9 }))).toEqual(['key-mismatch']);
    expect(codes(serve(base.secrets, { keyVersion: 1 }))).toEqual(['key-older']);
  });
});

describe('lockfile digests', () => {
  it('bind every field and cannot be recomputed without the key', () => {
    const digest = secretDigest(key, base, api);
    const variants = [
      secretDigest(key, { ...base, projectId: newId() }, api),
      secretDigest(key, { ...base, environmentId: newId() }, api),
      secretDigest(key, base, { ...api, id: C }),
      secretDigest(key, base, { ...api, version: 4 }),
      secretDigest(key, base, { ...api, name: 'API_KE', value: 'Yk-1' }), // moving a boundary
      secretDigest(key, base, { ...api, value: 'k-2' }),
      secretDigest(deriveLockKey(generateEnvironmentKey()), base, api), // guessing the value is not enough
    ];
    expect(new Set([digest, ...variants]).size).toBe(variants.length + 1);
  });

  it('agree with real ciphertexts', () => {
    const envKey = generateEnvironmentKey();
    const c = encryptSecret(envKey, base, A, { name: 'TOKEN', value: 'öö\u2028"' }, 7);
    expect(isVersionBound(c)).toBe(true);
    const s = { ...decryptSecret(envKey, base, A, { ...c, version: 7 }), id: A, version: 7, versionBound: true };
    const e = createLockEntry(deriveLockKey(envKey), serve([s]));
    expect(checkLock(deriveLockKey(envKey), parseLockfile(serializeLockfile(withLockEntry(undefined, e))).environments[0], serve([s])).problems).toEqual([]);
  });
});

describe('lockfile format', () => {
  const other = createLockEntry(deriveLockKey(generateEnvironmentKey()), { ...base, environmentId: newId(), secrets: [] });
  const text = serializeLockfile(withLockEntry(withLockEntry(undefined, entry), other));

  it('is deterministic, round-trips and gives each secret its own line', () => {
    const reversed = createLockEntry(key, serve([...base.secrets].reverse()));
    expect(serializeLockfile(withLockEntry(withLockEntry(undefined, other), reversed))).toBe(text);
    const parsed = parseLockfile(text);
    expect(serializeLockfile(parsed)).toBe(text);
    expect(findLockEntry(parsed, base)).toEqual(entry);
    expect(text.split('\n').filter((l) => l.includes(A))).toHaveLength(1);
    const changed = serializeLockfile(withLockEntry(parsed, createLockEntry(key, serve([api, { ...db, version: 6 }]))));
    const before = new Set(text.split('\n'));
    expect(changed.split('\n').filter((l) => !before.has(l))).toHaveLength(2); // the secret and the MAC
  });

  it('contains no names, values or key material', () => {
    for (const s of ['API_KEY', 'DATABASE_URL', 'k-1', 'postgres', toB64u(key)]) expect(text).not.toContain(s);
  });

  it('keeps the entries of other environments', () => {
    const next = withLockEntry(parseLockfile(text), createLockEntry(key, serve([db])));
    expect(next.environments).toHaveLength(2);
    expect(findLockEntry(next, other)).toEqual(other);
  });

  it('refuses anything that is not exactly the format', () => {
    const doc = () => JSON.parse(text);
    const edit = (f: (d: any) => void) => {
      const d = doc();
      f(d);
      return () => parseLockfile(JSON.stringify(d));
    };
    expect(() => parseLockfile('{')).toThrow(/not valid JSON/);
    expect(() => parseLockfile('[]')).toThrow(/not an object/);
    expect(() => parseLockfile(`<<<<<<< HEAD\n${text}`)).toThrow(/merge conflict/);
    expect(edit((d) => (d.lockfileVersion = 2))).toThrow(/not supported/);
    expect(edit((d) => (d.note = 'x'))).toThrow(/unknown field "note"/);
    expect(edit((d) => (d.environments[0].note = 'x'))).toThrow(/unknown field/);
    expect(edit((d) => delete d.environments[0].mac)).toThrow(/has no "mac"/);
    expect(edit((d) => d.environments.push(d.environments[0]))).toThrow(/appears twice/);
    const full = (d: any) => d.environments.find((e: any) => e.secrets.length);
    expect(edit((d) => full(d).secrets.push(full(d).secrets[0]))).toThrow(/lists a secret twice/);
    expect(edit((d) => full(d).removed.push({ id: A, version: 1 }))).toThrow(/lists a secret twice/);
    expect(edit((d) => (full(d).secrets[0].version = '3'))).toThrow(/malformed version/);
    expect(edit((d) => (full(d).secrets[0].id = 'x'))).toThrow(/malformed id/);
    expect(edit((d) => (full(d).secrets[0].digest = 'x'))).toThrow(/malformed digest/);
  });
});
